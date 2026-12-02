# Copyright (c) 2026 Juan Luna. All rights reserved.
# SPDX-License-Identifier: LicenseRef-Aegis-Commercial-1.0
# Licensed under the Aegis Commercial License 1.0; see LICENSE and NOTICE.
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import math
import os
import secrets
import shutil
import time
import uuid
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import timedelta
from secrets import randbelow
from threading import Lock
from typing import Annotated, Any, cast

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.middleware.base import BaseHTTPMiddleware

import aegis
from aegis.anchoring.rfc3161 import (
    HTTPXTimestampTransport,
    OpenSSLRFC3161Verifier,
    RFC3161AnchorClient,
)
from aegis.auth.apikey import AuditKeyAuth, ProxyKeyAuth
from aegis.auth.mtls import MTLSVerificationConfig, MTLSVerifier
from aegis.auth.oidc import HTTPXJWKSTransport, OIDCConfig, OIDCManager
from aegis.auth.principal import Principal
from aegis.config import AegisSettings, get_settings
from aegis.core import observability
from aegis.core.circuit_breaker import CircuitOpenError
from aegis.core.crypto_audit import AuditNode, CryptographicAuditLedger
from aegis.core.evidence_hash import StreamDigestRecorder, response_digests
from aegis.core.forensic import WAF_VERDICT_PASSED
from aegis.core.hsm import HSMSigningBackend
from aegis.core.mmr import MMR_PROOF_VERSION_V1
from aegis.core.normalization import canonical_normalize
from aegis.core.pci_detector import PCIScrubber
from aegis.core.phi_deidentifier import PHIDeidentifier
from aegis.core.pii_vault import (
    PIIMap,
    PIIVaultPolicy,
    inject_vault_instruction,
    restore_json,
    restore_text,
    tokenize_json,
)
from aegis.core.rag_injection_scanner import RAGInjectionScanner
from aegis.core.ratelimiter import RateLimitBackendUnavailable as LegacyRateLimitBackendUnavailable
from aegis.core.secrets import VaultManager
from aegis.core.session_manager import SessionLifecycleManager
from aegis.core.tenancy import TenantMismatch, tenant_from_headers
from aegis.core.text_delta_restore import restoring_delta_stream
from aegis.core.waf_session import WAFSessionTracker
from aegis.core.zk_native import forensic_preview_warning
from aegis.licensing.startup import StartupLicense, check_startup_license
from aegis.proxy.analyzer import ResponseAnalyzer
from aegis.proxy.attestation_api import build_attestation_router
from aegis.proxy.audit_api import build_audit_router
from aegis.proxy.body_limits import RequestBodyLimitMiddleware
from aegis.proxy.cloud_tenancy import CloudTenancy, TenancyError, parse_private_key
from aegis.proxy.dependencies import validate_audit_auth, validate_proxy_auth
from aegis.proxy.dmz_middleware import DMZSourceIPMiddleware
from aegis.proxy.edge import EdgeSecretMiddleware
from aegis.proxy.forwarder import LLMForwarder
from aegis.proxy.metering import Usage, UsageOutbox, cloud_config, usage_from_response
from aegis.proxy.rate_limiter import (
    DualRateLimiter,
    RateLimitBackendUnavailableError,
    RateLimitDecision,
    RedisRateLimitBackend,
    TokenReservation,
)
from aegis.proxy.schemas import AlertOut
from aegis.proxy.streaming import (
    BoundedStreamProxy,
    StreamAdmissionFullError,
    StreamAdmissionGate,
    StreamEvidenceSummary,
    TerminalCommitHandoff,
    guarded_stream,
)
from aegis.proxy.terminal_outbox import (
    TerminalOutbox,
    TerminalReplayContext,
    has_terminal_node,
    replay_pending,
)
from aegis.proxy.terminal_outbox import derive_mac_key as derive_outbox_mac_key
from aegis.proxy.waf import AegisWAF
from aegis.storage.s3_worm import Boto3S3WormProvider, ObjectLockMode, S3WormArchiver
from aegis.storage.segment_manifest import archive_finalized_segment
from aegis.telemetry.events import EventKind, EventOutcome, SecurityEvent, Severity
from aegis.telemetry.otel import TraceContext, inject_trace_context, parse_trace_context
from aegis.telemetry.siem import HTTPSIEMSink, SIEMExporter, SIEMFormat

logger = logging.getLogger(__name__)
_ALERT_BUFFER_SIZE = 10_000

# Strong references to fire-and-forget commit tasks. asyncio only holds a weak
# reference to tasks created with create_task; without this set a task can be
# garbage-collected mid-flight, silently dropping an audit commit. Tasks remove
# themselves via add_done_callback when they finish.
_BACKGROUND_TASKS: set[asyncio.Task[Any]] = set()


async def _with_jitter_measurement(coro: Any, enqueued_at: float) -> Any:
    """Wrap *coro* to record scheduling jitter as the first observable action."""
    observability.SCHEDULING_JITTER.observe(time.perf_counter() - enqueued_at)
    return await coro


def _spawn_background(coro: Any) -> asyncio.Task[Any]:
    """Schedule *coro* as a tracked background task that survives GC."""
    enqueued_at = time.perf_counter()
    task = asyncio.create_task(_with_jitter_measurement(coro, enqueued_at))
    _BACKGROUND_TASKS.add(task)
    observability.AUDIT_PENDING_COMMITS.set(len(_BACKGROUND_TASKS))

    def _on_done(t: asyncio.Task[Any]) -> None:
        _BACKGROUND_TASKS.discard(t)
        observability.AUDIT_PENDING_COMMITS.set(len(_BACKGROUND_TASKS))

    task.add_done_callback(_on_done)
    return task


# FIX-APP-01: Maximum concurrent analyzer instances.
# Mirrors the cap in SessionLifecycleManager to prevent unbounded memory growth
# when callers omit the x-session-id header (UUID-per-request path).
_MAX_ANALYZER_SESSIONS = 4_096


class RequestSmugglingProtectionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        cl_headers = request.headers.getlist("content-length")
        if len(cl_headers) > 1:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "detail": "Multiple Content-Length headers detected. Potential smuggling attack."
                },
            )

        te_header = request.headers.get("transfer-encoding")
        cl_header = request.headers.get("content-length")
        if te_header and "chunked" in te_header.lower() and cl_header:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={
                    "detail": (
                        "Both Transfer-Encoding: chunked and Content-Length present. "
                        "Potential smuggling attack."
                    )
                },
            )

        if te_header and "chunked" not in te_header.lower():
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Unsupported or ambiguous Transfer-Encoding detected."},
            )

        return cast("Response", await call_next(request))


class _AlertStore:
    def __init__(self, maxsize: int = _ALERT_BUFFER_SIZE) -> None:
        from collections import deque

        self._buf: deque[AlertOut] = deque(maxlen=maxsize)
        self._lock = asyncio.Lock()

    async def append(self, alert: AlertOut) -> None:
        async with self._lock:
            self._buf.append(alert)

    async def recent(self, n: int = 100) -> list[AlertOut]:
        async with self._lock:
            items = list(self._buf)
        return items[-n:]


@dataclass(frozen=True)
class _AnalysisJob:
    request_id: str
    session_id: str
    model: str
    logprobs_data: list[Any]
    sampling_params: dict[str, Any]
    raw_body: bytes
    response_bytes: bytes
    tenant_id: str
    phi_scrubbed: bool
    scrub_method: str
    analysis_timeout_seconds: float


async def _analysis_worker(state: _AppState) -> None:
    """Run optional response enrichment outside the client-visible request path."""
    while True:
        job = await state.analysis_queue.get()
        try:
            analyzer = state.get_analyzer(job.session_id)
            analysis = await asyncio.wait_for(
                asyncio.to_thread(
                    analyzer.analyze,
                    request_id=job.request_id,
                    model=job.model,
                    logprobs_data=job.logprobs_data,
                    sampling_params=job.sampling_params,
                ),
                timeout=job.analysis_timeout_seconds,
            )
            enrichment_params = dict(analysis.sampling_params)
            enrichment_params.update(
                {
                    "analysis_of": job.request_id,
                    "alerts": len(analysis.alerts),
                    "analysis_status": "complete",
                }
            )
            await asyncio.to_thread(
                state.ledger.commit_state,
                state_id=f"{job.request_id}:analysis",
                entropy=analysis.mean_entropy,
                payload=job.response_bytes[:65_536],
                tenant_id=job.tenant_id,
                sampling_params=enrichment_params,
                phi_scrubbed=job.phi_scrubbed,
                scrub_method=job.scrub_method,
                signer_name=job.session_id,
                signature_meaning="analysis-enrichment",
            )
            for alert in analysis.alerts:
                await state.alert_store.append(alert)
        except asyncio.CancelledError:
            raise
        except Exception:
            observability.ANALYSIS_ERRORS.inc()
            logger.exception("asynchronous response analysis failed")
        finally:
            state.analysis_queue.task_done()
            # CPython 3.11 can retain a pending cancellation across a
            # wait_for(to_thread(...)) boundary.  Do not re-enter queue.get()
            # after shutdown requested cancellation, even if an inner await
            # consumed the first CancelledError delivery.
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise asyncio.CancelledError


# FIX-APP-01: Bounded LRU cache for ResponseAnalyzer instances.
# The original dict[str, ResponseAnalyzer] had no eviction policy.
# Under no-session-id traffic (UUID-per-request), it grew without bound
# until OOM, identical to the BUG-05 pattern fixed in SessionLifecycleManager.
#
# Mechanism: OrderedDict preserves insertion order. On capacity hit the
# least-recently-used entry is popped from the front (last=False).
# Accessing an existing session moves it to the MRU end.
# Thread-safety: guarded by a Lock (sync, not async — get_analyzer is
# called in the request handler which is already running in an asyncio task;
# a threading.Lock here is sufficient to guard concurrent workers).
class _BoundedAnalyzerCache:
    """LRU-bounded cache for ResponseAnalyzer instances.

    Parameters
    ----------
    maxsize : int
        Maximum number of concurrent session analyzers held in memory.
        When the cap is reached the LRU entry is evicted.
    cfg : AegisSettings
        Application configuration. KL/JS/entropy thresholds are read here
        so that environment-variable overrides are respected at runtime.
        Note: Previously, ResponseAnalyzer was instantiated with hardcoded
        defaults, silently ignoring AegisSettings.kl_alert_threshold and siblings.
        This has been corrected to read thresholds from cfg when available.
    """

    def __init__(
        self, maxsize: int = _MAX_ANALYZER_SESSIONS, cfg: AegisSettings | None = None
    ) -> None:
        self._maxsize = maxsize
        self._cfg = cfg
        self._cache: OrderedDict[str, ResponseAnalyzer] = OrderedDict()
        self._lock = Lock()
        # Eviction telemetry for health checks
        self._eviction_count: int = 0
        self._total_gets: int = 0

    def get(self, session_id: str) -> ResponseAnalyzer:
        """Return the analyzer for *session_id*, creating it if absent.

        Accessing an existing entry moves it to the MRU position.
        """
        with self._lock:
            self._total_gets += 1
            if session_id in self._cache:
                self._cache.move_to_end(session_id)
                return self._cache[session_id]
            if len(self._cache) >= self._maxsize:
                evicted_id, _ = self._cache.popitem(last=False)
                self._eviction_count += 1
                logger.debug("_BoundedAnalyzerCache: evicted LRU session %s", evicted_id)
            # Read thresholds from cfg when available.
            if self._cfg is not None:
                analyzer = ResponseAnalyzer(
                    session_id=session_id,
                    kl_threshold=self._cfg.kl_alert_threshold,
                    js_threshold=self._cfg.js_alert_threshold,
                    entropy_alert_drop_bits=self._cfg.entropy_alert_threshold_bits,
                )
            else:
                analyzer = ResponseAnalyzer(session_id=session_id)
            self._cache[session_id] = analyzer
            return analyzer

    def remove(self, session_id: str) -> None:
        """Explicitly evict a session."""
        with self._lock:
            self._cache.pop(session_id, None)

    def size(self) -> int:
        with self._lock:
            return len(self._cache)

    def eviction_rate(self) -> float:
        """Fraction of gets that triggered an LRU eviction. Used by /health."""
        with self._lock:
            if self._total_gets == 0:
                return 0.0
            return self._eviction_count / self._total_gets


class _AppState:
    forwarder: LLMForwarder
    cloud_tenancy: CloudTenancy | None
    license: StartupLicense
    ledger: CryptographicAuditLedger
    sessions: SessionLifecycleManager
    ratelimiter: Any
    vault: VaultManager | None
    waf: AegisWAF
    # FIX-APP-01: replaced plain dict with bounded LRU cache.
    analyzers: _BoundedAnalyzerCache
    alert_store: _AlertStore
    analysis_queue: asyncio.Queue[_AnalysisJob]
    analysis_workers: list[asyncio.Task[Any]]
    # Terminal-evidence handoff owned by the app: stream teardown submits its
    # commit here synchronously, and the worker drains it outside the request
    # scope that Starlette cancels (AUD-03 / REG-D07).
    terminal_handoff: TerminalCommitHandoff
    # Opt-in durable spool behind the handoff (REG-D32); None when disabled.
    terminal_outbox: TerminalOutbox | None
    proxy_auth: ProxyKeyAuth
    audit_auth: AuditKeyAuth
    settings: AegisSettings
    # mTLS authentication handler; None when mTLS is not configured.
    # Checked by dependencies.py via getattr(state, "mtls_auth", None).
    mtls_auth: Any
    # FIX-APP-02: entropy guard helpers instantiated once at startup,
    # not on every request (was: per-request allocation in hot path).
    _entropy_taint_engine: Any
    _entropy_analyzer: Any
    _entropy_segmenter: Any
    # PHI de-identification scrubber (None when phi_deidentify=False).
    _phi_scrubber: PHIDeidentifier | None
    # PCI-DSS cardholder-data scrubber (None when pci_scrub=False).
    _pci_scrubber: PCIScrubber | None
    # Multi-turn behavioral WAF session tracker (Domain 5.1).
    waf_session_tracker: WAFSessionTracker
    # Cached free-bytes reading for the WAL volume preflight. Refreshed on a
    # short TTL because `disk_usage` is a statvfs and this runs per request.
    _wal_space_free: int | None = None
    _wal_space_checked_at: float = 0.0
    # Scans retrieved content -- tool results, RAG context -- for embedded
    # injection. None when rag_injection_scanning is off. Covers the indirect
    # case the WAF structurally cannot: a clean user turn carrying a poisoned
    # tool result the application fetched on the model's behalf.
    rag_scanner: RAGInjectionScanner | None
    # Optional best-effort copy of terminal streaming frames. JSONL is authoritative.
    native_stream_wal: Any
    # Caps concurrent governed SSE streams in this process. Per-stream memory is
    # already bounded; this bounds how many of those bounds are live at once.
    stream_gate: StreamAdmissionGate
    oidc_manager: OIDCManager | None
    enterprise_mtls_verifier: MTLSVerifier | None
    siem_exporter: SIEMExporter | None
    s3_archiver: S3WormArchiver | None
    rfc3161_client: RFC3161AnchorClient | None
    archive_task: asyncio.Task[None] | None
    # Cross-replica CRDT reconciliation. None whenever gossip is off, which is
    # the default. It reconciles an accumulator that is separate from the audit
    # ledger, so nothing on the evidence path reads this.
    gossip: Any
    # Multi-replica writer lease and global sequence (aegis.core.ha). None for
    # ha_mode='single'. When set, _require_intact_ledger consults it.
    ha: Any
    # Aegis Cloud usage metering (aegis.proxy.metering). None when it is off.
    usage_outbox: UsageOutbox | None
    usage_task: asyncio.Task[None] | None

    def get_analyzer(self, session_id: str) -> ResponseAnalyzer:
        return self.analyzers.get(session_id)

    def pii_vault_for(self, tenant_id: str) -> PIIVaultPolicy | None:
        """The effective vault policy for an organisation, or None when it is off.

        The argument is the extension point for per-organisation configuration
        (T2.8, internal config endpoint); in 5.1.0 the policy is gateway-wide
        and is validated when ``AegisSettings`` loads.
        """
        settings = getattr(self, "settings", None)
        if settings is None or not getattr(settings, "pii_vault_enabled", False):
            return None
        try:
            return PIIVaultPolicy.from_spec(settings.pii_vault_types)
        except ValueError:
            # Invalid config must not degrade to "no tokenisation": the full set
            # is used, which is the most protective behaviour.
            return PIIVaultPolicy()


# Deeper than any chat, completions or messages body needs, and far below the
# ~450 levels at which canonical_normalize exhausts the recursion limit. The
# WAF refuses more than ten levels itself, with evidence; this bound only has
# to stop a body before it can crash the parse (REG-D98).
_MAX_JSON_NESTING = 32


class _NestingExceededError(HTTPException):
    """A parsed body deeper than ``_MAX_JSON_NESTING``: a 400 that is recorded."""


def _json_nesting_exceeds(value: Any, limit: int) -> bool:
    """True when *value* holds a container more than *limit* levels deep.

    Iterative, so it cannot itself run out of stack on the input it guards.
    """
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _parse_request_json(raw_body: bytes) -> dict[str, Any]:
    """Parse, bound and canonicalise a request body, or answer 400.

    Every endpoint used to catch ``JSONDecodeError`` alone. Invalid UTF-8
    (``UnicodeDecodeError``), an integer longer than Python's digit limit
    (``ValueError``) and nesting past the recursion limit (``RecursionError``)
    escaped as 500s, and so did a valid body nested a few hundred levels,
    which ``canonical_normalize`` recursed into (REG-D98). A body that is not
    an object was accepted by the chat and completions endpoints and failed
    later on the first ``body.get``.
    """
    try:
        parsed = json.loads(raw_body)
    except (ValueError, RecursionError) as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    if _json_nesting_exceeds(parsed, _MAX_JSON_NESTING):
        raise _NestingExceededError(
            status_code=400, detail=f"JSON nesting exceeds {_MAX_JSON_NESTING} levels"
        )
    return cast(dict[str, Any], canonical_normalize(parsed))


async def _parse_governed_body(
    state: _AppState, raw_body: bytes, *, tenant_id: str | None, endpoint: str
) -> dict[str, Any]:
    """``_parse_request_json``, with a rejection node for a body refused for depth.

    Before the parse bound existed, a body nested past the WAF's ten-level
    guard reached the WAF and was refused 403 with a durable rejection node.
    The bound now refuses the deepest of those first, so it records them the
    same way, or the fix for REG-D98 would have removed evidence the gateway
    used to write. The node hashes the wire bytes: the body was refused before
    it was normalised. Bodies that do not parse, or are not objects, were never
    recorded and still are not.
    """
    try:
        return _parse_request_json(raw_body)
    except _NestingExceededError as exc:
        evidence = await _commit_rejection_evidence(
            state,
            rejection_code=400,
            reason_category="json_nesting",
            request_bytes=raw_body,
            tenant_id=tenant_id,
            endpoint=endpoint,
        )
        raise HTTPException(status_code=400, detail=exc.detail, headers=evidence) from None


def _extract_payload_text(body: dict[str, Any]) -> str:
    if "messages" in body:
        messages = body["messages"]
        parts: list[str] = []
        for m in messages if isinstance(messages, list) else [messages]:
            if not isinstance(m, dict):
                parts.append(str(m))
                continue
            content = m.get("content", "")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                # Content blocks used to reach the join as lists: TypeError,
                # a 500 whenever the entropy guard was on (REG-D98).
                parts.extend(
                    block["text"]
                    for block in content
                    if isinstance(block, dict) and isinstance(block.get("text"), str)
                )
        return " ".join(parts)
    if "prompt" in body:
        prompt = body["prompt"]
        return " ".join(map(str, prompt)) if isinstance(prompt, list) else str(prompt)
    return ""


def _outbound_trace_headers(request: Request) -> dict[str, str]:
    """Propagate the inbound W3C ``traceparent`` onto the outbound provider call.

    REG-013: the gap was that a caller's ``traceparent`` was accepted on the
    way in and simply discarded -- the upstream provider call never carried
    any trace context, so a distributed trace could not be stitched across
    Aegis's hop even when both sides otherwise supported it.

    Per the W3C Trace Context spec, a hop that does not create its own
    exported span still mints a fresh ``span-id`` when it forwards -- it does
    not resend the inbound `span-id` unchanged, which would make Aegis and
    its caller indistinguishable to anything reconstructing the trace. This
    mirrors the derivation ``TraceProvider.span()`` already uses for a real
    span: same ``trace_id`` as the parent, a new random ``span_id``, and the
    parent's own sampled flag. A missing or malformed inbound header gets a
    freshly synthesized trace context instead of silently forwarding nothing,
    so the outbound call always carries a valid ``traceparent``.

    This is header propagation only -- see ``CLM-101``. It does not create,
    record, or export any Aegis-owned span (``TraceProvider`` has no wired
    exporter on this path), and it establishes no timing, sampling-decision,
    or backend-visibility guarantee beyond the header itself being correct.
    """
    try:
        parent = parse_trace_context(request.headers)
    except ValueError:
        parent = None
    context = TraceContext(
        trace_id=parent.trace_id if parent is not None else secrets.token_hex(16),
        span_id=secrets.token_hex(8),
        sampled=parent.sampled if parent is not None else True,
        tracestate=parent.tracestate if parent is not None else None,
    )
    headers: dict[str, str] = {}
    inject_trace_context(context, headers)
    return headers


_WAL_SPACE_TTL_SECONDS = 5.0


def _take_writer_lease(cfg: AegisSettings) -> Any:
    """Return the HA controller holding this chain's writer lease; None for 'single'.

    ``main()`` normally takes the lease first, answering probes as a standby
    while it waits. A gateway started any other way (``uvicorn …:app``, a test,
    an embedding) gets one attempt here and refuses to start without the lease:
    opening a WAL another replica is writing is the failure this exists to stop.
    """
    from aegis.core import ha

    cfg.validate_ha()
    if cfg.ha_mode == ha.HA_MODE_SINGLE:
        return None
    controller = ha.active_controller()
    if controller is None:
        controller = ha.controller_from_settings(cfg)
        if controller is None or controller.lease is None:
            raise RuntimeError("ha_mode is set but no writer lease could be configured")
        if controller.lease.acquire() is None:
            raise ha.LeaseUnavailableError(
                f"the writer lease for chain {controller.chain_id} is held by another replica"
            )
        controller.start_keeper()
        ha.activate(controller)
    return controller


def _record_writer_handover(state: _AppState) -> None:
    """Record, as a signed node in the chain itself, which holder and epoch now write it."""
    from aegis.core import ha

    controller = state.ha
    if controller.sequencer is not None:
        state.ledger.add_commit_listener(controller.sequencer.notify)
    if controller.lease is not None:
        # The epoch counter lives in Redis; after Redis loses its data it
        # restarts below epochs this chain already records. Lift it above the
        # highest one before the handover is written or anything is sequenced.
        floor = ha.highest_recorded_epoch(state.ledger.iter_wal_nodes(), controller.chain_id)
        epoch = controller.lease.raise_epoch_above(floor)
        fault = getattr(state.ledger, "_fault_state", "healthy")
        if fault != "healthy":
            # The ledger refuses every commit while faulted. Start anyway, as a
            # single replica does: /audit/health reports the fault and
            # _require_intact_ledger answers 503 until the chain is repaired.
            logger.error(
                "writer handover for chain %s at epoch %d not recorded: ledger fault_state=%s",
                controller.chain_id,
                epoch,
                fault,
            )
            return
        state.ledger.commit_state(
            state_id=f"ha-lease-{controller.chain_id}-{epoch}",
            entropy=0.0,
            payload=ha.handover_record(controller),
            tenant_id="aegis-system",
            sampling_params={"model": "aegis-ha", "endpoint": "ha.writer_lease"},
        )


def _require_ha_admission(state: _AppState) -> None:
    """Refuse governed traffic unless this replica may write its chain right now."""
    if state.ha is None:
        return
    reason = state.ha.admission_error()
    if reason is None:
        return
    logger.error("governed request rejected by the high-availability guard: %s", reason)
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=f"This replica may not write evidence right now: {reason}",
    )


def _require_wal_headroom(state: _AppState) -> None:
    """Refuse at ingress when the WAL volume is below the configured floor.

    Disabled unless ``AEGIS_WAL_MIN_FREE_BYTES`` is set, and off by default.

    **This is not the thing that makes a full disk safe.** A commit onto a full
    volume already fails closed: the write or the ``fsync`` raises, the ledger
    latches ``wal_persist_failed``, and ``_require_intact_ledger`` answers 503
    from then on. Measured, not assumed -- see
    ``evidence/registry/reg-049_probe.txt``, which injects ``ENOSPC`` at both
    points and finds a raise and a latched fault, no deadlock, at either.

    What this adds is *when*. Without it the first failure is discovered after
    the provider has been called and billed, and the caller pays for a request
    whose evidence could never be written. With it that request is refused
    before dispatch.

    The result is cached for a few seconds because ``disk_usage`` is a
    ``statvfs`` and this runs on every governed request. A stale reading is
    acceptable precisely because this is an early warning rather than the
    guarantee: the commit path remains the thing that cannot be fooled.
    """
    floor = getattr(state.settings, "wal_min_free_bytes", 0)
    if not floor:
        return
    now = time.monotonic()
    cached = getattr(state, "_wal_space_checked_at", 0.0)
    if now - cached < _WAL_SPACE_TTL_SECONDS:
        free = getattr(state, "_wal_space_free", None)
    else:
        try:
            free = shutil.disk_usage(
                os.path.dirname(os.path.abspath(state.ledger.persistence_path))
            ).free
        except OSError:
            # An unreadable volume is not evidence of a full one, and refusing
            # traffic on a failed stat would invent an outage. The commit path
            # still decides.
            return
        state._wal_space_free = free
        state._wal_space_checked_at = now
    if free is None or free >= floor:
        return
    observability.AUDIT_COMMIT_ERRORS.inc()
    logger.error(
        "governed request rejected: WAL volume has %d bytes free, below the %d floor",
        free,
        floor,
    )
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=(
            f"Evidence storage below the configured floor ({free} bytes free, "
            f"{floor} required). Refusing before dispatch rather than after."
        ),
    )


async def _guard_retrieved_content(
    state: _AppState,
    body: dict[str, Any],
    *,
    tenant_id: str | None,
    endpoint: str,
) -> None:
    """Refuse a request whose *retrieved* content carries an injection payload.

    The WAF inspects what the caller sent. This inspects what the application
    fetched on the model's behalf -- tool results, function results, RAG context
    blocks -- which is a surface the WAF structurally cannot cover: in an
    indirect injection the user turn is clean and the payload rides in on data
    the caller never typed.

    Mechanism, and why it sits exactly here: the scan runs after the WAF and
    **before the forwarder is called**, so a poisoned context is never
    dispatched upstream and never billed. The refusal is committed to the same
    signed chain as any other rejection (``CLM-060``) before the error returns.

    This is detection over a finite pattern set, not a boundary. Passing it
    establishes that no declared pattern matched -- nothing about whether the
    retrieved content is safe (``UC-042`` applies to this layer exactly as it
    does to the WAF). Raising ``rag_injection_block_threshold`` admits more;
    ``rag_injection_scanning=False`` removes the detection entirely and weakens
    no evidence or durability property.
    """
    scanner = getattr(state, "rag_scanner", None)
    if scanner is None:
        return
    messages = body.get("messages")
    if not isinstance(messages, list):
        return
    for result in scanner.scan_messages(messages):
        if result.clean:
            continue
        observability.WAF_BLOCKS.labels(layer="rag_injection").inc()
        evidence = await _commit_rejection_evidence(
            state,
            rejection_code=403,
            reason_category="rag_injection_block",
            request_bytes=_rejection_evidence_bytes(body),
            tenant_id=tenant_id,
            endpoint=endpoint,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Prompt injection detected in retrieved context "
                f"({result.source_id}): {result.reason}"
            ),
            headers=evidence,
        )


def _rejection_evidence_bytes(body: dict[str, Any]) -> bytes:
    """Deterministic bytes standing for the request a guard refused.

    The normalised body is used rather than the raw wire bytes because it is
    what the guard actually inspected and judged, and it is available at every
    rejection site. It is hashed into the leaf, never stored.
    """
    try:
        return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()
    except (TypeError, ValueError):
        # A body that will not serialise still gets a durable rejection; the
        # hash then covers the repr rather than nothing.
        return repr(body).encode()


async def _commit_rejection_evidence(
    state: _AppState,
    *,
    rejection_code: int,
    reason_category: str,
    request_bytes: bytes,
    tenant_id: str | None = None,
    endpoint: str = "rejected",
) -> dict[str, str]:
    """Durably record a pre-admission refusal and return its response headers.

    **This never prevents the rejection.** A request the gateway decided to
    block stays blocked whether or not the evidence commit succeeds: an audit
    failure that re-admitted hostile input would invert the security property
    the audit exists to document. When the commit does not happen the caller
    still rejects, and the response says so via ``X-Aegis-Evidence-Status``
    rather than implying a durability that was not achieved.

    The commit is skipped outright when the ledger is already faulted. That is
    the same rule ``_require_intact_ledger`` applies to admitted traffic: a
    chain whose integrity is in question is not extended.

    Returns:
        Headers to attach to the error response. Always includes
        ``X-Aegis-Evidence-Status``; includes ``X-Aegis-Rejection-ID`` only
        when a node was actually committed.
    """
    fault = getattr(state.ledger, "_fault_state", "healthy")
    if fault != "healthy":
        logger.warning(
            "rejection evidence skipped: ledger fault_state=%s; refusing to extend chain", fault
        )
        return {"X-Aegis-Evidence-Status": "rejection-uncommitted"}
    try:
        # The ledger is synchronous and fsyncs; keep the event loop free.
        node = await asyncio.to_thread(
            state.ledger.commit_rejection,
            request_bytes=request_bytes,
            rejection_code=rejection_code,
            reason_category=reason_category,
            tenant_id=tenant_id,
            endpoint=endpoint,
        )
    except Exception:
        logger.exception("rejection evidence commit failed; rejecting without durable evidence")
        return {"X-Aegis-Evidence-Status": "rejection-uncommitted"}
    observability.AUDIT_CHAIN_NODES.set(len(state.ledger.chain))
    return {
        "X-Aegis-Rejection-ID": node.state_id,
        "X-Aegis-Evidence-Status": "durable-rejection",
    }


def _apply_request_entropy_guard(request: Request, body: dict[str, Any], state: _AppState) -> None:
    """Apply Shannon-entropy payload guard using pre-initialised state singletons.

    FIX-APP-02: TaintEngine, PayloadEntropyAnalyzer, and XDPDynamicSegmenter
    were previously instantiated on every request (a hot-path allocation for each
    call when request_entropy_guard=True).  They are now initialised once in the
    lifespan and reused from _AppState.  Both classes are stateless per-call, so
    sharing across requests is safe.
    """
    cfg = state.settings
    if not cfg.request_entropy_guard:
        return

    payload_text = _extract_payload_text(body)
    if not payload_text:
        return

    taint_engine = state._entropy_taint_engine
    analyzer = state._entropy_analyzer
    segmenter = state._entropy_segmenter

    tainted_payload = taint_engine.taint(payload_text, origin="CLIENT_REQUEST")
    allowed, entropy = analyzer.analyze_payload(payload_text)
    if not allowed:
        client_ip = request.client.host if request.client else "unknown"
        segmenter.block_ip_immediately(client_ip)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Payload rejected by entropy guard: entropy={entropy:.4f}",
        )
    if analyzer.detect_entropy_shift(payload_text):
        client_ip = request.client.host if request.client else "unknown"
        segmenter.block_ip_immediately(client_ip)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Payload rejected: abrupt entropy shift detected",
        )

    sanitized = taint_engine.sanitize_value(tainted_payload, "ENTROPY_WAF_PIPELINE")
    body["_sanitized_payload"] = sanitized.value


def _apply_phi_scrub_request(
    body: dict[str, Any], state: _AppState
) -> tuple[dict[str, Any], bool, str]:
    """Scrub PHI from request message content when phi_deidentify is enabled.

    Returns ``(body, phi_scrubbed, scrub_method)``.  The original dict is not
    mutated; a shallow copy is returned only when scrubbing actually fires.
    """
    scrubber = state._phi_scrubber
    if scrubber is None:
        return body, False, ""
    messages = body.get("messages")
    if not messages:
        return body, False, ""
    scrubbed_msgs, hits = scrubber.scrub_messages(messages)
    if hits:
        logger.debug("PHI scrubbed from request (%d entities): %s", sum(hits.values()), hits)
        new_body = dict(body)
        new_body["messages"] = scrubbed_msgs
        return new_body, True, "safe_harbor_regex"
    return body, False, ""


def _apply_phi_scrub_response(resp_json: dict[str, Any], state: _AppState) -> dict[str, Any]:
    """Scrub PHI from response choices[].message.content when phi_deidentify is enabled.

    Returns a (possibly modified) response dict.  The original is not mutated.
    """
    scrubber = state._phi_scrubber
    if scrubber is None:
        return resp_json
    choices = resp_json.get("choices")
    if not choices:
        return resp_json
    modified = False
    new_choices = []
    for choice in choices:
        msg = choice.get("message") if isinstance(choice, dict) else None
        if msg and isinstance(msg.get("content"), str):
            result = scrubber.scrub(msg["content"])
            if result.phi_detected:
                logger.debug(
                    "PHI scrubbed from response (%d entities): %s",
                    result.total_hits,
                    result.hits,
                )
                new_choice = dict(choice)
                new_choice["message"] = dict(msg)
                new_choice["message"]["content"] = result.text
                new_choices.append(new_choice)
                modified = True
                continue
        new_choices.append(choice)
    if modified:
        new_resp = dict(resp_json)
        new_resp["choices"] = new_choices
        return new_resp
    return resp_json


def _apply_pci_scrub_request(body: dict[str, Any], state: _AppState) -> tuple[dict[str, Any], bool]:
    """Scrub PCI cardholder data from request message content when pci_scrub is enabled.

    Returns ``(body, pci_scrubbed)``.  The original dict is not mutated; a shallow
    copy is returned only when scrubbing actually fires.
    """
    scrubber = state._pci_scrubber
    if scrubber is None:
        return body, False
    messages = body.get("messages")
    if not messages:
        return body, False
    modified = False
    new_messages = []
    for msg in messages:
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            result = scrubber.scan(msg["content"])
            if result.chd_detected:
                logger.debug(
                    "PCI scrubbed from request (%d PAN, %d CVV, %d track): brands=%s",
                    result.pan_count,
                    result.cvv_count,
                    result.track_count,
                    [b.value for b in result.brands],
                )
                new_msg = dict(msg)
                new_msg["content"] = result.text
                new_messages.append(new_msg)
                modified = True
                continue
        new_messages.append(msg)
    if modified:
        new_body = dict(body)
        new_body["messages"] = new_messages
        return new_body, True
    return body, False


def _apply_pci_scrub_response(resp_json: dict[str, Any], state: _AppState) -> dict[str, Any]:
    """Scrub PCI cardholder data from response choices[].message.content when pci_scrub is enabled.

    Returns a (possibly modified) response dict.  The original is not mutated.
    """
    scrubber = state._pci_scrubber
    if scrubber is None:
        return resp_json
    choices = resp_json.get("choices")
    if not choices:
        return resp_json
    modified = False
    new_choices = []
    for choice in choices:
        msg = choice.get("message") if isinstance(choice, dict) else None
        if msg and isinstance(msg.get("content"), str):
            result = scrubber.scan(msg["content"])
            if result.chd_detected:
                logger.debug(
                    "PCI scrubbed from response (%d PAN, %d CVV, %d track)",
                    result.pan_count,
                    result.cvv_count,
                    result.track_count,
                )
                new_choice = dict(choice)
                new_choice["message"] = dict(msg)
                new_choice["message"]["content"] = result.text
                new_choices.append(new_choice)
                modified = True
                continue
        new_choices.append(choice)
    if modified:
        new_resp = dict(resp_json)
        new_resp["choices"] = new_choices
        return new_resp
    return resp_json


def _scrub_anthropic_payload(
    payload: dict[str, Any], state: _AppState
) -> tuple[dict[str, Any], bool, str]:
    """Scrub native Anthropic text/content/system fields without changing shape."""
    changed = False
    methods: set[str] = set()

    def scrub_text(text: str) -> str:
        nonlocal changed
        result = text
        if state._phi_scrubber is not None:
            phi = state._phi_scrubber.scrub(result)
            if phi.phi_detected:
                result = phi.text
                changed = True
                methods.add("safe_harbor_regex")
        if state._pci_scrubber is not None:
            pci = state._pci_scrubber.scan(result)
            if pci.chd_detected:
                result = pci.text
                changed = True
                methods.add("pci_pan_mask")
        return result

    def visit(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            return {child_key: visit(child, child_key) for child_key, child in value.items()}
        if isinstance(value, list):
            return [visit(child, key) for child in value]
        if isinstance(value, str) and key in {"content", "system", "text"}:
            return scrub_text(value)
        return value

    result = visit(payload)
    assert isinstance(result, dict)
    return result, changed, "+".join(sorted(methods))


def _request_tenant(request: Request, principal: Principal) -> str:
    """The request's effective tenant, or 403 if it contradicts the key.

    ``X-Aegis-Host`` is written by the CloudFront Function and only arrives here
    if the edge middleware accepted the secret; the origin ``Host`` does not
    decide the tenant when that header is present.

    An Aegis Cloud key carries its API subdomain label (``endpoint``), which may
    differ from the organisation slug; the host is checked against that label,
    and the organisation slug stays the effective tenant.
    """
    endpoint = str(principal.attributes.get("endpoint") or "").strip()
    try:
        tenant = tenant_from_headers(
            request.headers.get("host", ""),
            request.headers.get("x-aegis-host", ""),
            request.url.path,
            endpoint or principal.tenant_id,
        )
    except TenantMismatch as exc:
        logger.warning(
            "request rejected: tenant in host/path does not match the authenticated key (path=%s)",
            request.url.path,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Tenant mismatch"
        ) from exc
    return principal.tenant_id if endpoint else tenant


def _apply_pii_vault_request(
    body: dict[str, Any], state: _AppState, tenant_id: str
) -> tuple[dict[str, Any], PIIMap | None]:
    """Tokenise the body when the organisation has the vault on.

    Returns the body (tokenised or untouched) and the ephemeral map that restores
    the response. With the vault off the map is None and the caller keeps the
    existing irreversible scrub.
    """
    policy = state.pii_vault_for(tenant_id)
    if policy is None:
        return body, None
    mapping = PIIMap()
    return tokenize_json(body, mapping, kinds=policy.kinds), mapping


def _vault_scrub_method(pii_map: PIIMap | None, scrub_method: str) -> str:
    """Prefix the scrub label with the vault when it ran."""
    if pii_map is None:
        return scrub_method
    return "+".join(part for part in ("pii_vault", scrub_method) if part)


def _with_vault_instruction(body: dict[str, Any], pii_map: PIIMap | None) -> dict[str, Any]:
    """Tell the model to keep the tokens verbatim when the request carries any."""
    if pii_map is None or not len(pii_map):
        return body
    return inject_vault_instruction(body)


def _restored_error_body(content: bytes, pii_map: PIIMap | None) -> bytes | None:
    """The provider's error body with the vault's tokens restored, for the client.

    ``None`` when no known token was restored. Restoration is textual: vault
    values are drawn from the rule alphabets (letters, digits, ``@._%+-``,
    spaces), none of which needs escaping inside a JSON string.
    """
    if pii_map is None or b"[[AEGIS:" not in content:
        return None
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None
    before = pii_map.restored
    restored = restore_text(text, pii_map)
    if pii_map.restored == before:
        return None
    return restored.encode("utf-8")


def _extract_logprobs(resp_json: dict[str, Any]) -> list[Any]:
    try:
        content = resp_json.get("choices", [])[0].get("logprobs", {}).get("content", [])
        return cast("list[Any]", content)
    except (IndexError, AttributeError):
        return []


def create_proxy_app(settings: AegisSettings | None = None) -> FastAPI:
    """Factory entry point documented in README for ``uvicorn --factory``."""
    return create_app(settings)


def _check_clock_sync(cfg: AegisSettings) -> None:
    """Refuse a strict start on an unsynchronised clock when the operator asks for it.

    Evidence timestamps come from the host clock. The check runs only when
    ``require_clock_sync`` is set; an undetermined status counts as unsynchronised.
    """
    if not cfg.require_clock_sync:
        return
    from aegis.core.clock_integrity import ClockIntegrityAssertion

    status = ClockIntegrityAssertion().assert_startup()
    if status.ntp_synchronized is True:
        return
    if cfg.security_enforcement_mode == "strict":
        raise RuntimeError(
            "strict runtime requires a synchronised clock: "
            f"{status.warning or status.source} (AEGIS_REQUIRE_CLOCK_SYNC=true)"
        )
    logger.warning("host clock not confirmed synchronised: %s", status.warning or status.source)


def create_app(settings: AegisSettings | None = None) -> FastAPI:
    cfg = settings or get_settings()

    # Publish enforcement posture on /metrics, not /health: the health contract
    # is that it never leaks config values. This is a single posture bit, so a
    # governed deployment can alert on a runtime that came up in development
    # mode. Set before any other construction so the gauge reflects the config
    # this process actually loaded.
    observability.SECURITY_ENFORCEMENT_MODE.set(
        1 if cfg.security_enforcement_mode == "strict" else 0
    )

    state = _AppState()
    state.settings = cfg
    state.mtls_auth = None  # populated in lifespan when mtls_required or ssl_ca_certs is set
    # Bounded LRU cache instead of unbounded plain dict.
    # cfg injected so ResponseAnalyzer reads thresholds from config.
    state.analyzers = _BoundedAnalyzerCache(maxsize=_MAX_ANALYZER_SESSIONS, cfg=cfg)
    state.alert_store = _AlertStore()
    state.analysis_queue = asyncio.Queue(maxsize=cfg.analysis_queue_size)
    state.analysis_workers = []
    state.terminal_handoff = TerminalCommitHandoff()
    state.terminal_outbox = None
    state.usage_outbox = None
    state.usage_task = None
    state.proxy_auth = ProxyKeyAuth(cfg)
    state.audit_auth = AuditKeyAuth(cfg)
    state.waf = AegisWAF(strict_mode=cfg.waf_strict_mode)
    state.rag_scanner = (
        RAGInjectionScanner(block_threshold=cfg.rag_injection_block_threshold)
        if cfg.rag_injection_scanning
        else None
    )
    state.stream_gate = StreamAdmissionGate(cfg.max_concurrent_streams)
    # set_function, not set(): the gate is mutated from guarded_stream's
    # finally (aegis/proxy/streaming.py), which deliberately does not import
    # observability, so there is no push site on release. Reading the gate's
    # own counters lazily at scrape time reflects live state without adding
    # that cross-module dependency. Called unconditionally, like every other
    # metric write in this module — the no-op stub accepts the same call
    # when prometheus_client is not installed.
    observability.STREAM_ADMISSION_ACTIVE.set_function(lambda: state.stream_gate.active)
    observability.STREAM_ADMISSION_REJECTED.set_function(lambda: state.stream_gate.rejected)
    state.waf_session_tracker = WAFSessionTracker(
        max_sessions=4_096,
        window=cfg.waf_session_window,
        cumulative_threshold=cfg.waf_session_cumulative_threshold,
        crescendo_turns=cfg.waf_session_crescendo_turns,
    )
    state._phi_scrubber = PHIDeidentifier() if cfg.phi_deidentify else None
    state._pci_scrubber = PCIScrubber() if cfg.pci_scrub else None
    if cfg.pii_vault_enabled and not cfg.pii_redact_tenant_id:
        # T2.6: the vault protects content, not the WAL session identifier.
        # Without pseudonymisation the tenant stays in clear in the evidence.
        logger.warning(
            "AEGIS_PII_VAULT_ENABLED is on but AEGIS_PII_REDACT_TENANT_ID is off: "
            "prompts are tokenized, tenant identifiers in the WAL are not pseudonymized"
        )

    # HSM/PKCS#11 signing backend (optional; degrades gracefully when unavailable).
    _hsm_backend: HSMSigningBackend | None = None
    if cfg.pkcs11_library_path:
        _hsm_backend = HSMSigningBackend(
            library_path=cfg.pkcs11_library_path,
            slot_id=cfg.pkcs11_slot_id,
            pin=cfg.pkcs11_pin,
            key_label=cfg.pkcs11_key_label,
            token_label=cfg.pkcs11_token_label,
        )
        if _hsm_backend.available:
            logger.info("HSM/PKCS#11 signing enabled (library=%s)", cfg.pkcs11_library_path)
        else:
            if cfg.security_enforcement_mode == "strict":
                raise RuntimeError(
                    "strict runtime cannot fall back from configured PKCS#11 signing backend"
                )
            logger.warning(
                "HSM/PKCS#11 library configured (%s) but backend not available in development mode",
                cfg.pkcs11_library_path,
            )

    _signing_key = cfg.signing_key
    if not _signing_key and not cfg.auth_disabled:
        import logging as _log

        _log.getLogger(__name__).warning(
            "AEGIS_SIGNING_KEY is not set. "
            "The audit chain will use an empty signing key — signatures are NOT cryptographically valid. "
            "Generate one with: python -c 'import secrets; print(secrets.token_hex(32))'"
        )
    # Multi-replica: the chain's writer lease is taken before the WAL is opened,
    # so a second writer never replays, locks or appends to it (aegis.core.ha).
    state.ha = _take_writer_lease(cfg)
    state.ledger = CryptographicAuditLedger(
        persistence_path=str(cfg.wal_path),
        signing_key=_signing_key,
        max_memory_nodes=cfg.max_memory_nodes,
        max_wal_bytes=cfg.max_wal_bytes,
        max_forensic_bytes=cfg.max_forensic_bytes,
        hsm_backend=_hsm_backend,
        require_strong_signing=cfg.security_enforcement_mode == "strict",
        mmr_hash_scheme=cfg.mmr_hash_scheme,
        pqc_identity_path=cfg.pqc_identity_path,
        trusted_public_keys=[
            key.strip() for key in cfg.trusted_signing_public_keys.split(",") if key.strip()
        ],
        enable_cryptographic_shredding=cfg.enable_cryptographic_shredding,
        shredder_vault_path=cfg.shredder_vault_path or None,
    )
    if state.ha is not None:
        _record_writer_handover(state)
    zk_preview_warning = forensic_preview_warning(cfg.max_forensic_bytes)
    if zk_preview_warning is not None:
        logger.warning(zk_preview_warning)
    state.native_stream_wal = None
    try:
        import aegis_rust  # type: ignore[import]

        native_path = f"{cfg.wal_path}.stream.rwal"
        state.native_stream_wal = aegis_rust.RustWal.open(native_path, 256 * 1024 * 1024)
        logger.info("Native Rust streaming WAL enabled: %s", native_path)
    except (ImportError, OSError, RuntimeError, ValueError) as exc:
        logger.warning(
            "Native Rust streaming WAL unavailable; JSONL WAL remains authoritative: %s", exc
        )

    def _commit_stream_evidence(**kwargs: Any) -> Any:
        """Commit once to the ledger and append one CRC-framed native WAL record."""
        node = state.ledger.commit_forensic_summary(**kwargs)
        native_stream_wal = state.native_stream_wal
        if native_stream_wal is not None:
            frame = {
                "frame_type": "aegis-stream-terminal-v1",
                "node": node.to_dict(),
                "node_hash": node.node_hash,
            }
            try:
                native_stream_wal.append(
                    json.dumps(frame, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                )
            except Exception:
                observability.NATIVE_STREAM_WAL_ERRORS.inc()
                logger.exception(
                    "Auxiliary Rust streaming WAL append failed; disabling the auxiliary "
                    "segment while preserving the authoritative JSONL terminal commit"
                )
                state.native_stream_wal = None
        return node

    rate_backend = (
        RedisRateLimitBackend(cfg.redis_url) if cfg.rate_limit_backend == "redis" else None
    )
    state.ratelimiter = DualRateLimiter(
        request_capacity=cfg.rate_limit_burst,
        request_refill_per_second=cfg.rate_limit_requests_per_minute / 60.0,
        token_capacity=cfg.rate_limit_token_capacity,
        token_refill_per_second=cfg.rate_limit_tokens_per_minute / 60.0,
        backend=rate_backend,
        max_buckets=cfg.rate_limit_max_buckets,
    )
    state.oidc_manager = None
    if cfg.auth_mode in {"oidc", "oidc_mtls"}:
        state.oidc_manager = OIDCManager(
            OIDCConfig(
                issuer=cfg.oidc_issuer,
                audience=cfg.oidc_audience,
                algorithms=cfg.get_oidc_algorithms(),
                tenant_claim=cfg.oidc_tenant_claim,
                roles_claim=cfg.oidc_roles_claim,
                leeway_seconds=cfg.oidc_leeway_seconds,
            ),
            HTTPXJWKSTransport(
                cfg.oidc_jwks_url,
                timeout=cfg.oidc_http_timeout_seconds,
            ),
        )
    state.enterprise_mtls_verifier = None
    if cfg.auth_mode in {"mtls", "api_key_mtls", "oidc_mtls"}:
        state.enterprise_mtls_verifier = MTLSVerifier(
            MTLSVerificationConfig(
                trusted_proxy_cidrs=cfg.get_mtls_proxy_cidrs(),
                allowed_sha256_fingerprints=cfg.get_mtls_fingerprints(),
                san_allowlist=cfg.get_mtls_san_allowlist(),
                tenant_san_prefix=cfg.mtls_tenant_san_prefix,
            )
        )
    state.siem_exporter = None
    if cfg.siem_url:
        state.siem_exporter = SIEMExporter(
            HTTPSIEMSink(
                cfg.siem_url,
                bearer_token=cfg.siem_bearer_token,
                timeout=cfg.webhook_timeout_seconds,
            ),
            cfg.siem_spool_path,
            output_format=SIEMFormat(cfg.siem_format),
            max_spool_rows=cfg.siem_spool_max_rows,
            max_spool_bytes=cfg.siem_spool_max_bytes,
            max_payload_bytes=cfg.siem_max_payload_bytes,
        )
    state.s3_archiver = None
    if cfg.s3_archive_enabled:
        state.s3_archiver = S3WormArchiver(
            Boto3S3WormProvider(region_name=cfg.s3_archive_region or None),
            bucket=cfg.s3_archive_bucket,
            journal_path=cfg.s3_archive_journal_path,
            spool_dir=cfg.s3_archive_spool_dir,
            retention=timedelta(days=cfg.s3_archive_retention_days),
            object_lock_mode=ObjectLockMode(cfg.s3_archive_lock_mode),
            max_spool_bytes=cfg.s3_archive_max_spool_bytes,
        )
    state.rfc3161_client = None
    if cfg.tsa_url:
        state.rfc3161_client = RFC3161AnchorClient(
            url=cfg.tsa_url,
            transport=HTTPXTimestampTransport(),
            verifier=OpenSSLRFC3161Verifier(ca_file=cfg.tsa_ca_file),
            evidence_dir=cfg.tsa_evidence_dir,
        )
    state.archive_task = None
    state.gossip = None

    # FIX-APP-02: pre-initialise entropy guard singletons.
    # These objects are stateless across requests; constructing them once avoids
    # repeated import + __init__ overhead on every guarded request.
    # If the imports fail (optional deps not installed), guard is a no-op at runtime.
    try:
        from aegis.core.entropy_analysis import PayloadEntropyAnalyzer
        from aegis.core.taint_analysis import TaintEngine
        from aegis.core.xdp_dynamic_segmentation import XDPDynamicSegmenter

        state._entropy_taint_engine = TaintEngine()
        state._entropy_analyzer = PayloadEntropyAnalyzer()
        state._entropy_segmenter = XDPDynamicSegmenter()
    except ImportError:
        state._entropy_taint_engine = None
        state._entropy_analyzer = None
        state._entropy_segmenter = None

    async def _archive_finalized_segments_worker() -> None:
        assert state.s3_archiver is not None
        while True:
            for segment_path in state.ledger.archived_segments:
                try:
                    await archive_finalized_segment(
                        segment_path,
                        archiver=state.s3_archiver,
                        prefix=cfg.s3_archive_prefix,
                        receipt_dir=cfg.s3_archive_spool_dir / "anchor-receipts",
                        anchor_client=state.rfc3161_client,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception(
                        "finalized WAL archival is degraded; local authoritative segment retained"
                    )
            await asyncio.sleep(5.0)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        cfg.validate_runtime_invariants()
        logging.basicConfig(
            level=getattr(logging, cfg.log_level),
            format="%(asctime)s %(levelname)s %(name)s — %(message)s",
        )
        state.license = check_startup_license(
            enforcement_mode=cfg.security_enforcement_mode,
            license_mode=cfg.license_mode,
            marker=cfg.wal_path.with_name(cfg.wal_path.name + ".evaluation.json"),
        )
        observability.setup_otel(service_name="aegis-proxy")
        # Before outbox replay: replay commits evidence, and a refused clock must
        # not have timestamped any of it.
        _check_clock_sync(cfg)

        async def _stop_siem_exporter_on_startup_failure() -> None:
            # Only ever registered from the `if state.siem_exporter is not None:`
            # block below, right after `.start()` — the assert restates that for
            # the type checker, which cannot see the registration site.
            assert state.siem_exporter is not None
            try:
                await asyncio.to_thread(state.siem_exporter.shutdown, 5.0, drain=False)
            except TimeoutError:
                logger.error("SIEM exporter did not stop before startup-failure cleanup deadline")

        async def _stop_s3_archiver_on_startup_failure() -> None:
            # Only ever registered from the `if state.s3_archiver is not None:`
            # block below, right after `.start()`; see the assert above.
            assert state.s3_archiver is not None
            if state.archive_task is not None:
                state.archive_task.cancel()
                await asyncio.gather(state.archive_task, return_exceptions=True)
            await state.s3_archiver.close(drain=True)

        async def _stop_analysis_workers_on_startup_failure() -> None:
            for worker in state.analysis_workers:
                worker.cancel()
            if not state.analysis_workers:
                return
            try:
                async with asyncio.timeout(cfg.analysis_shutdown_timeout_seconds):
                    await asyncio.gather(*state.analysis_workers, return_exceptions=True)
            except TimeoutError:
                pending_workers = [
                    worker.get_name() for worker in state.analysis_workers if not worker.done()
                ]
                logger.error(
                    "analysis worker shutdown exceeded %.3fs; pending=%s",
                    cfg.analysis_shutdown_timeout_seconds,
                    pending_workers,
                )

        # REG-D32 (opt-in): open the durable outbox and replay what a previous
        # process left pending, before the handoff starts and before traffic.
        # Replay refuses to extend a ledger whose fault state is not healthy.
        #
        # `startup_cleanup` stops every resource started below if ANYTHING from
        # here through `app.state.aegis = state` raises — not just the outbox.
        # A raise anywhere before `yield` makes `__aenter__` fail, and Starlette
        # then never runs this function's post-``yield`` shutdown half, so a
        # resource already started above the raising line would otherwise stay
        # live with nothing to stop it (REG-D48 covered only the outbox's own
        # `open()` raising; REG-D55 covered only the outbox itself for anything
        # raising after that). Each resource below registers its own stop
        # callback right after it starts, so the ``AsyncExitStack`` unwinds
        # every one of them, in reverse start order, before the exception
        # propagates. `pop_all()` disarms every callback once startup has fully
        # succeeded; ordinary shutdown then owns stopping everything, in the
        # post-``yield`` half.
        async with AsyncExitStack() as startup_cleanup:
            if cfg.terminal_outbox_enabled:
                outbox_path = cfg.terminal_outbox_path or cfg.wal_path.with_name(
                    cfg.wal_path.name + ".terminal-outbox.jsonl"
                )
                if not cfg.signing_key:
                    # The spool is authenticated with a key derived from the signing
                    # key; one nobody can authenticate must never be replayed, since
                    # replay signs what it reads.
                    raise RuntimeError(
                        "AEGIS_TERMINAL_OUTBOX_ENABLED requires AEGIS_SIGNING_KEY: the outbox "
                        "spool is authenticated with a key derived from it"
                    )
                outbox = TerminalOutbox.open(
                    outbox_path,
                    mac_key=derive_outbox_mac_key(cfg.signing_key),
                    max_bytes=cfg.terminal_outbox_max_bytes,
                )
                startup_cleanup.callback(outbox.close)
                report = await replay_pending(
                    outbox, ledger=state.ledger, commit=_commit_stream_evidence
                )
                if report.pending:
                    logger.warning(
                        "terminal outbox replay: pending=%d recovered=%d deduplicated=%d "
                        "failed=%d refused_fault_state=%s",
                        report.pending,
                        report.recovered,
                        report.deduplicated,
                        report.failed,
                        report.refused_fault_state or "-",
                    )
                state.terminal_outbox = outbox
                state.terminal_handoff.attach_outbox(
                    outbox, landed=lambda state_id: has_terminal_node(state.ledger, state_id)
                )
                startup_cleanup.callback(state.terminal_handoff.attach_outbox, None)
                observability.TERMINAL_OUTBOX_PENDING.set_function(lambda: outbox.pending_count)

            if state.siem_exporter is not None:
                state.siem_exporter.start()
                startup_cleanup.push_async_callback(_stop_siem_exporter_on_startup_failure)
            if state.s3_archiver is not None:
                await state.s3_archiver.start()
                state.archive_task = asyncio.create_task(
                    _archive_finalized_segments_worker(),
                    name="aegis-finalized-segment-archive",
                )
                startup_cleanup.push_async_callback(_stop_s3_archiver_on_startup_failure)

            # The terminal-evidence handoff worker is started here, on purpose:
            # this context is not inside any request's task group, so commits it
            # runs for a torn-down stream survive the cancellation Starlette
            # delivers to the response (AUD-03 / REG-D07).
            state.terminal_handoff.start()
            startup_cleanup.push_async_callback(
                state.terminal_handoff.stop, timeout=cfg.analysis_shutdown_timeout_seconds
            )

            # NOTE: the seccomp filter is applied LAST in this startup sequence
            # (just before `yield`), NOT here.  The async Rust forwarder's Tokio
            # runtime must spawn its worker threads and load the TLS trust store
            # while clone()/openat() are still permitted; once every subsystem has
            # initialised its threads and file descriptors we lock the process down.
            # See the "Seccomp lockdown" block below and seccomp_guard.py.

            lsm = None
            try:
                from aegis.core.lsm_guard import LSMGuard

                lsm = LSMGuard()
                if cfg.security_enforcement_mode == "strict" and cfg.require_lsm:
                    lsm.assert_enforcing()
                if not lsm.verify_confinement():
                    if cfg.security_enforcement_mode == "strict" and cfg.require_lsm:
                        raise RuntimeError(
                            "strict runtime requires active AppArmor/SELinux confinement"
                        )
                    logger.warning("LSM confinement unavailable; development runtime continues")
                else:
                    logger.info("LSM confinement verified — AppArmor/SELinux profile active.")
            except Exception as exc:
                if cfg.security_enforcement_mode == "strict" and cfg.require_lsm:
                    raise RuntimeError(f"LSM enforcement required but unavailable: {exc}") from exc
                logger.warning("LSM module unavailable in development runtime: %s", exc)

            cfg.wal_path.parent.mkdir(parents=True, exist_ok=True)

            state.vault = None
            if cfg.vault_url:
                state.vault = VaultManager(
                    vault_url=cfg.vault_url,
                    role_id=cfg.vault_role_id,
                    secret_id=cfg.vault_secret_id,
                )
                await state.vault.authenticate()

            backend_key = cfg.backend_api_key
            if state.vault and not backend_key:
                backend_key = (
                    await state.vault.get_secret(cfg.vault_backend_secret_path, "api_key") or ""
                )

            forwarder_cfg = cfg.model_copy(update={"backend_api_key": backend_key})

            from aegis.providers import build_provider

            provider = build_provider(
                cfg.provider,
                openrouter_site_url=cfg.openrouter_site_url,
                openrouter_site_name=cfg.openrouter_site_name,
                anthropic_api_version=cfg.anthropic_api_version,
            )

            egress_guard = cfg.get_egress_guard()
            state.forwarder = LLMForwarder(
                forwarder_cfg, provider=provider, egress_guard=egress_guard
            )
            await state.forwarder.start()
            startup_cleanup.push_async_callback(state.forwarder.stop)
            state.cloud_tenancy = None
            if cfg.auth_mode == "aegis_cloud":
                cloud = cloud_config()
                if cloud is None:
                    raise RuntimeError(
                        "auth_mode='aegis_cloud' requires AEGIS_CLOUD_URL and "
                        "AEGIS_CLOUD_INTERNAL_HMAC"
                    )
                private_hex = cfg.cloud_gateway_private_key.get_secret_value()
                state.cloud_tenancy = CloudTenancy(
                    cfg,
                    cloud_url=cloud[0],
                    secret=cloud[1],
                    private_key=parse_private_key(private_hex) if private_hex else None,
                    egress_guard=egress_guard,
                )
                startup_cleanup.push_async_callback(state.cloud_tenancy.stop)
            if cloud_config() is not None:
                state.usage_outbox = UsageOutbox(
                    cfg.wal_path.with_name(cfg.wal_path.name + ".usage-outbox.jsonl"),
                    egress_guard=egress_guard,
                )
                state.usage_task = asyncio.create_task(
                    state.usage_outbox.run(), name="aegis-usage-metering"
                )
            state.sessions = SessionLifecycleManager(max_sessions=4_096)
            state.analysis_workers = [
                asyncio.create_task(_analysis_worker(state), name=f"aegis-analysis-{index}")
                for index in range(cfg.analysis_worker_count)
            ]
            startup_cleanup.push_async_callback(_stop_analysis_workers_on_startup_failure)

            # Legacy SPIFFE header authentication is intentionally not activated.
            # Principal-first mTLS accepts direct TLS state or headers from an
            # explicitly allowlisted immediate proxy only.

            # ── Global evidence sequence (before seccomp: it opens a DB connection)
            if state.ha is not None and state.ha.sequencer is not None:
                await state.ha.sequencer.start(state.ledger.iter_wal_nodes)
                startup_cleanup.push_async_callback(state.ha.sequencer.stop)

            # ── Cross-replica gossip (before seccomp, and for a reason) ─────────
            # Starting the mesh reads three PEM files and binds a listener. Both
            # need syscalls the filter below is about to forbid, and doing it
            # afterwards fails looking like a TLS fault. Off by default.
            try:
                from aegis.consensus.runtime import start_gossip

                state.gossip = await start_gossip(cfg)
            except Exception as exc:
                if cfg.security_enforcement_mode == "strict":
                    raise RuntimeError(f"gossip was enabled but could not start: {exc}") from exc
                # Not silently skipped: a replica asked to join a mesh that did not
                # join looks healthy while diverging from every peer.
                logger.error(
                    "gossip was enabled but could not start; continuing without it: %s", exc
                )
                state.gossip = None
            if state.gossip is not None:
                startup_cleanup.push_async_callback(state.gossip.aclose)

            # ── Seccomp lockdown (applied LAST, after all subsystems init) ──────
            # Warm the Rust async runtime so its worker pool exists before we forbid
            # clone()/clone3(); then apply the strict syscall filter.  At this point
            # the forwarder's threads, the WAL file descriptors, and the TLS trust
            # store are all initialised, so the steady-state request path needs no
            # thread/process creation or new file opens.
            from aegis.core.rust_integration import warmup_rust_runtime

            warmup_rust_runtime()

            guard = None
            try:
                from aegis.core.seccomp_guard import (
                    SQLITE_SYSCALLS,
                    TERMINAL_OUTBOX_SYSCALLS,
                    SeccompGuard,
                    profile_with,
                )

                # REG-D104: each of these keeps a SQLite database it reads and
                # writes after lockdown; without the SQLite syscalls the first
                # archival pass or shredded commit killed the gateway.
                sqlite_after_lockdown = (
                    cfg.ha_sequencer_url.startswith("sqlite")
                    or cfg.s3_archive_enabled
                    or cfg.enable_cryptographic_shredding
                )
                extra_syscalls = SQLITE_SYSCALLS if sqlite_after_lockdown else frozenset()
                if cfg.terminal_outbox_enabled:
                    extra_syscalls |= TERMINAL_OUTBOX_SYSCALLS
                guard = (
                    SeccompGuard(profile_with(extra_syscalls)) if extra_syscalls else SeccompGuard()
                )
                if cfg.tsa_url and not guard.is_sandbox:
                    # REG-D105: RFC 3161 verification runs the openssl binary,
                    # and the profile forbids execve and process creation. The
                    # first anchor after lockdown killed the gateway; refuse
                    # here instead, before the filter is loaded.
                    raise RuntimeError(
                        "tsa_url is set, but RFC 3161 anchoring verifies each response "
                        "with the openssl binary, which the seccomp profile forbids "
                        "(execve). Unset AEGIS_TSA_URL and timestamp archived segment "
                        "manifests outside the gateway, or run without the filter "
                        "(development mode only)."
                    )
                if not guard.apply_filter():
                    if cfg.security_enforcement_mode == "strict" and cfg.require_seccomp:
                        raise RuntimeError("strict runtime requires an active seccomp filter")
                    logger.warning("Seccomp unavailable; development runtime continues")
            except Exception as exc:
                if cfg.security_enforcement_mode == "strict" and cfg.require_seccomp:
                    raise RuntimeError(
                        f"Seccomp enforcement required but unavailable: {exc}"
                    ) from exc
                logger.warning("Seccomp unavailable in development runtime: %s", exc)

            app.state.aegis = state
            startup_cleanup.pop_all()
        yield

        # First on the way down: a stream torn down by shutdown should land its
        # terminal evidence while the ledger is still open (AUD-03 / REG-D07).
        await state.terminal_handoff.stop(timeout=cfg.analysis_shutdown_timeout_seconds)
        if state.terminal_outbox is not None:
            state.terminal_handoff.attach_outbox(None)
            state.terminal_outbox.close()
            state.terminal_outbox = None
        if state.gossip is not None:
            # First on the way down: a peer's round against a listener that is
            # already gone logs a failure that reads like a fault and is only
            # shutdown.
            await state.gossip.aclose()
            state.gossip = None
        for worker in state.analysis_workers:
            worker.cancel()
        if state.archive_task is not None:
            state.archive_task.cancel()
            await asyncio.gather(state.archive_task, return_exceptions=True)
        if state.analysis_workers:
            try:
                async with asyncio.timeout(cfg.analysis_shutdown_timeout_seconds):
                    await asyncio.gather(*state.analysis_workers, return_exceptions=True)
            except TimeoutError:
                pending_workers = [
                    worker.get_name() for worker in state.analysis_workers if not worker.done()
                ]
                logger.error(
                    "analysis worker shutdown exceeded %.3fs; pending=%s",
                    cfg.analysis_shutdown_timeout_seconds,
                    pending_workers,
                )
        await state.forwarder.stop()
        tenancy_client = getattr(state, "cloud_tenancy", None)
        if tenancy_client is not None:
            await tenancy_client.stop()
        if state.usage_task is not None:
            state.usage_task.cancel()
            with suppress(asyncio.CancelledError):
                await state.usage_task
            if state.usage_outbox is not None:
                try:
                    await asyncio.wait_for(
                        state.usage_outbox.flush_once(),
                        timeout=cfg.analysis_shutdown_timeout_seconds,
                    )
                except Exception:  # noqa: BLE001 - unsent events stay on disk
                    logger.warning("final usage flush did not complete; events kept on disk")
        if state.siem_exporter is not None:
            try:
                await asyncio.to_thread(state.siem_exporter.shutdown, 5.0, drain=False)
            except TimeoutError:
                logger.error("SIEM exporter did not stop before shutdown deadline")
        if state.s3_archiver is not None:
            await state.s3_archiver.close(drain=True)
        await state.ratelimiter.close()
        state.sessions.close()
        if state.ha is not None and state.ha.sequencer is not None:
            await state.ha.sequencer.stop()
        state.ledger.close()
        if state.ha is not None:
            # Last: the lease is released only once this replica can no longer
            # append, so the next holder never shares the WAL with it.
            state.ha.stop()
        if _hsm_backend is not None:
            _hsm_backend.close()

    app = FastAPI(
        title="Aegis Latent Core",
        description=(
            "Forensic telemetry proxy for LLM inference pipelines. "
            "OpenAI-compatible drop-in with a Merkle-linked evidence ledger."
        ),
        version=aegis.__version__,
        docs_url="/docs" if cfg.debug_mode else None,
        redoc_url="/redoc" if cfg.debug_mode else None,
        openapi_url="/openapi.json" if cfg.debug_mode else None,
        lifespan=lifespan,
    )
    app.state.aegis = state

    # REG-D73: an unhandled exception used to reach Starlette's default, which
    # answers 500 with a text/plain "Internal Server Error". No traceback or
    # exception text ever reached the client, but every other error this API
    # returns is JSON, so clients had to special-case the one error they can
    # least predict. The body stays generic on purpose: exception text can carry
    # paths, identifiers or payload fragments. The traceback is logged here.
    @app.exception_handler(Exception)
    async def _unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    cors_origins = cfg.get_cors_origins()
    if cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=[
                "Link",
                "X-Aegis-Analysis-Status",
                "X-Aegis-Evidence-Status",
                "X-Aegis-MMR-Format",
                "X-Aegis-MMR-Leaf",
                "X-Aegis-MMR-Leaf-Count",
                "X-Aegis-MMR-Leaf-Index",
                "X-Aegis-MMR-Proof",
                "X-Aegis-MMR-Root",
                "X-Aegis-Proof-Status",
                "X-Aegis-Request-ID",
                "X-Aegis-Session-ID",
                "X-RateLimit-Limit-Requests",
                "X-RateLimit-Remaining-Requests",
                "X-RateLimit-Limit-Tokens",
                "X-RateLimit-Remaining-Tokens",
                "Retry-After",
            ],
        )

    app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=cfg.max_request_body_bytes)
    app.add_middleware(RequestSmugglingProtectionMiddleware)

    dmz_networks = cfg.get_dmz_networks()
    if dmz_networks:
        app.add_middleware(
            DMZSourceIPMiddleware,
            allowed_networks=dmz_networks,
            trust_proxy_headers=cfg.dmz_trust_proxy_headers,
        )

    # T1.6: the gateway's second barrier. Not registered without a secret:
    # the process is not behind CloudFront (development or local tests).
    if cfg.edge_secret:
        app.add_middleware(EdgeSecretMiddleware, secret=cfg.edge_secret)

    app.include_router(
        build_audit_router(
            state.ledger,
            validate_audit_auth,
            bundle_signing_key=cfg.forensic_bundle_signing_seed(),
            require_signed_bundle=cfg.security_enforcement_mode == "strict",
        ),
        prefix="/v1/audit",
    )
    app.include_router(build_attestation_router(), prefix="/v1/attestation")

    if observability.prometheus_available():
        from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

        @app.get("/metrics", include_in_schema=False)
        async def metrics() -> Response:
            """Prometheus metrics endpoint. Available when prometheus-client is installed."""
            return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    def _signer(principal: Principal) -> str:
        """Keyed pseudonym of the authenticated principal for ``signer_name``."""
        return cfg.principal_signer_ref(principal.auth_method, principal.subject)

    def _meter(
        principal: Principal, request_id: str, *, model: object, provider: str, usage: Usage
    ) -> None:
        """Queue one committed request for Cloud metering; never affects the response.

        The organisation is the authenticated principal's tenant, never a header.
        """
        if state.usage_outbox is None:
            return
        try:
            state.usage_outbox.record(
                request_id,
                tenant_id=principal.tenant_id,
                model=str(model or "unknown"),
                provider=provider,
                usage=usage,
            )
        except OSError:
            logger.exception("usage event not written to the metering outbox")

    async def _commit_evidence(
        rid: str,
        sid: str,
        raw_body: bytes,
        response_bytes: bytes,
        model: str,
        request_start: float,
        response_complete: bool,
        phi_scrubbed: bool = False,
        scrub_method: str = "",
        endpoint: str = "chat.completions",
        tenant_id: str | None = None,
        upstream_bytes: bytes | None = None,
        pii_restored: bool = False,
        *,
        signer_name: str,
    ) -> AuditNode:
        """Commit mandatory request-response evidence before any terminal response."""
        # PII redaction: replace tenant_id with a one-way hash prefix when
        # the operator has enabled it. The full session_id is retained in
        # memory for analysis; only the durable WAL record is pseudonymous.
        audit_identity = tenant_id or sid
        if cfg.pii_redact_tenant_id:
            audit_sid = hashlib.sha256(audit_identity.encode()).hexdigest()[:16]
        else:
            audit_sid = audit_identity

        commit_start = time.perf_counter()
        try:
            # The ledger remains synchronous by design; to_thread preserves
            # event-loop availability while this durability gate is awaited.
            #
            # The span covers the whole gate, fsync included. This is the
            # authoritative evidence commit, and it was the one operation on
            # this path a trace did not show: `aegis.waf.check` and
            # `aegis.forward` were instrumented while the commit that makes the
            # evidence durable — the thing the product exists to do — was not.
            # Entering the span on the event loop and doing the work on a worker
            # thread is deliberate: it measures the caller's wait, which is the
            # latency a durability gate actually imposes.
            with observability.record_span("aegis.wal.commit", endpoint=endpoint) as span:
                node = await asyncio.to_thread(
                    state.ledger.commit_forensic,
                    state_id=rid,
                    request_bytes=raw_body,
                    response_bytes=response_bytes,
                    entropy=0.0,
                    tenant_id=audit_sid,
                    model=model,
                    endpoint=endpoint,
                    sampling_params={
                        "evidence_status": "durable",
                        "response_complete": response_complete,
                        # T7.12: with the vault on, the provider's bytes
                        # (tokens) and the client's (restored) differ. The
                        # client hash is the signed `response_hash`; the provider
                        # hash stays in the same node record.
                        **response_digests(
                            upstream_bytes if upstream_bytes is not None else response_bytes,
                            response_bytes,
                        ).evidence_params(pii_restored=pii_restored),
                    },
                    phi_scrubbed=phi_scrubbed,
                    scrub_method=scrub_method,
                    signer_name=signer_name,
                    signature_meaning="request-response-evidence",
                    # Reaching this line means the WAF allowed the request: the
                    # check above raises HTTPException when it does not, so a
                    # blocked request never arrives at a durable commit. The
                    # verdict was previously implicit in that control flow and
                    # therefore unprovable; recording it puts the outcome inside
                    # the bytes the MMR commits to, where a proof can reach it.
                    waf_verdict=WAF_VERDICT_PASSED,
                )
                # Content-free by policy: no payload, tenant or subject value
                # ever becomes a span attribute, exactly as for metric labels.
                if span:
                    span.set_attribute("aegis.wal.durable", "true")
            commit_elapsed = time.perf_counter() - commit_start
            observability.AUDIT_COMMIT_DURATION.observe(commit_elapsed)
            observability.AUDIT_CHAIN_NODES.set(len(state.ledger.chain))
            observability.AUDIT_COMMIT_LAG.observe(time.perf_counter() - request_start)
            return node
        except Exception as exc:
            observability.AUDIT_COMMIT_ERRORS.inc()
            logger.exception("mandatory durable evidence commit failed")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Durable evidence unavailable; governed request rejected",
            ) from exc

    def _require_intact_ledger() -> None:
        """Reject governed traffic once the evidence chain is known to be broken.

        WAL replay sets ``_fault_state`` to ``wal_corrupt`` when it stops at a
        line it cannot parse. Until this guard existed the fault was reported on
        ``/health`` but not consulted at ingress, so the proxy kept forwarding
        requests and appending nodes on top of a prefix it had already failed to
        read back. Every node committed in that window links to a chain that
        cannot be replayed, which is the failure mode the evidence contract
        exists to prevent — and it is silent, because each individual commit
        succeeds.

        Fail closed instead: no forwarding, no new evidence. ``/health`` and
        ``/metrics`` stay reachable on purpose so an operator can still see the
        fault and the depth of the surviving chain.
        """
        _require_wal_headroom(state)
        _require_ha_admission(state)
        fault = getattr(state.ledger, "_fault_state", "healthy")
        if fault == "healthy":
            return
        observability.AUDIT_COMMIT_ERRORS.inc()
        logger.error(
            "governed request rejected: ledger fault_state=%s; refusing to extend "
            "an unreplayable evidence chain",
            fault,
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Evidence chain is not intact; governed requests are rejected",
        )

    def _proof_headers(node: AuditNode) -> dict[str, str]:
        if node.mmr_proof is None or not node.mmr_leaf_hash:
            return {}
        proof_json = json.dumps(
            node.mmr_proof, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        proof_value = base64.urlsafe_b64encode(proof_json).decode("ascii").rstrip("=")
        return {
            # Read off the proof rather than hardcoded: this header tells the
            # client which construction to verify under, so advertising v1
            # while serving a v2 proof would send it to the wrong leaf digest.
            "X-Aegis-MMR-Format": str(node.mmr_proof.get("version", MMR_PROOF_VERSION_V1)),
            "X-Aegis-MMR-Leaf": node.mmr_leaf_hash,
            "X-Aegis-MMR-Leaf-Index": str(node.mmr_leaf_index),
            "X-Aegis-MMR-Leaf-Count": str(node.mmr_leaf_count),
            "X-Aegis-MMR-Proof": proof_value,
            "X-Aegis-MMR-Root": node.merkle_root,
            "Link": (
                f'</v1/audit/proofs/{node.state_id}>; rel="aegis-inclusion-proof"; '
                'type="application/json"'
            ),
        }

    async def _validated_session(
        request: Request, candidate: object, body: dict[str, Any], tenant_id: str
    ) -> str:
        # Session IDs are echoed as HTTP headers and used as mapping keys.
        # Reject invalid values before quota, forwarding, or accepted evidence.
        if (
            isinstance(candidate, str)
            and 1 <= len(candidate) <= 256
            and all(0x21 <= ord(char) <= 0x7E for char in candidate)
        ):
            return candidate
        evidence = await _commit_rejection_evidence(
            state,
            rejection_code=422,
            reason_category="invalid_session_id",
            request_bytes=_rejection_evidence_bytes(body),
            tenant_id=tenant_id,
            endpoint=request.url.path,
        )
        raise HTTPException(
            status_code=422,
            detail="Session ID must contain 1..256 visible ASCII characters",
            headers=evidence,
        )

    def _requested_output_tokens(body: dict[str, Any]) -> int:
        value = body.get("max_completion_tokens", body.get("max_tokens"))
        if value is None:
            return cfg.rate_limit_default_output_tokens
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise HTTPException(
                status_code=422, detail="output token limit must be a positive integer"
            )
        if value > cfg.rate_limit_max_output_tokens:
            raise HTTPException(
                status_code=422,
                detail="requested output token limit exceeds the configured maximum",
            )
        return int(value)

    def _rate_headers(decision: RateLimitDecision) -> dict[str, str]:
        return {
            # The generic fields represent the request bucket. Dimension-specific
            # fields remain authoritative for clients that also reserve tokens.
            "X-RateLimit-Limit": str(cfg.rate_limit_burst),
            "X-RateLimit-Remaining": str(decision.request_remaining),
            "X-RateLimit-Limit-Requests": str(cfg.rate_limit_burst),
            "X-RateLimit-Remaining-Requests": str(decision.request_remaining),
            "X-RateLimit-Limit-Tokens": str(cfg.rate_limit_token_capacity),
            "X-RateLimit-Remaining-Tokens": str(decision.token_remaining),
        }

    async def _forwarder_for(principal: Principal) -> LLMForwarder:
        """The platform forwarder, or the tenant's own one in aegis_cloud mode."""
        tenancy = getattr(state, "cloud_tenancy", None)
        if tenancy is None or principal.auth_method != "aegis_cloud":
            return state.forwarder
        try:
            forwarder: LLMForwarder = await tenancy.forwarder_for(principal, state.forwarder)
        except TenancyError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None
        return forwarder

    async def _reserve_budget(
        principal: Principal,
        body: dict[str, Any],
    ) -> tuple[RateLimitDecision, TokenReservation]:
        try:
            decision = await state.ratelimiter.reserve(
                principal.tenant_id,
                principal.credential_id,
                _requested_output_tokens(body),
            )
        except (RateLimitBackendUnavailableError, LegacyRateLimitBackendUnavailable) as exc:
            observability.RATELIMIT_BACKEND_ERRORS.inc()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate-limit backend unavailable; request rejected",
            ) from exc
        if not decision.allowed or decision.reservation is None:
            observability.RATELIMIT_REJECTIONS.inc()
            headers = _rate_headers(decision)
            if math.isfinite(decision.retry_after):
                headers["Retry-After"] = str(max(1, math.ceil(decision.retry_after)))
            headers.update(
                await _commit_rejection_evidence(
                    state,
                    rejection_code=429,
                    reason_category="rate_limit",
                    request_bytes=_rejection_evidence_bytes(body),
                    tenant_id=principal.tenant_id,
                    endpoint="rate_limit",
                )
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Request or generated-token quota exceeded",
                headers=headers,
            )
        return decision, decision.reservation

    async def _settle_budget(
        reservation: TokenReservation,
        response_json: object,
        *,
        provider: str,
    ) -> RateLimitDecision | None:
        if not isinstance(response_json, dict):
            return await reservation.finalize(reservation.reserved)
        usage = response_json.get("usage")
        if not isinstance(usage, dict):
            return await reservation.finalize(reservation.reserved)
        field = "output_tokens" if provider == "anthropic" else "completion_tokens"
        actual = usage.get(field)
        if isinstance(actual, bool) or not isinstance(actual, int) or actual < 0:
            return await reservation.finalize(reservation.reserved)
        return await reservation.finalize(actual)

    def _emit_security_event(
        request_id: str,
        *,
        outcome: EventOutcome,
        duration_seconds: float,
        item_count: int = 1,
    ) -> None:
        exporter = state.siem_exporter
        if exporter is None:
            return
        event = SecurityEvent(
            kind=EventKind.REQUEST_COMPLETED,
            outcome=outcome,
            correlation_id=request_id,
            severity=Severity.INFO if outcome is EventOutcome.SUCCEEDED else Severity.WARNING,
            item_count=item_count,
            duration_ms=max(0.0, duration_seconds * 1000.0),
        )
        _spawn_background(asyncio.to_thread(exporter.submit, event))

    async def _durable_error_response(
        *,
        request_id: str,
        session_id: str,
        raw_body: bytes,
        model: str,
        request_start: float,
        status_code: int,
        content: bytes,
        endpoint: str = "chat.completions",
        tenant_id: str | None = None,
        client_content: bytes | None = None,
        signer_name: str,
    ) -> Response:
        """Persist an error response before exposing it to the caller.

        ``client_content`` is what the caller receives when the vault restored
        tokens the provider echoed. As on the success path, the signed
        ``response_hash`` is over the bytes the caller receives and the
        provider's bytes are recorded as the upstream digest.
        """
        delivered = content if client_content is None else client_content
        node = await _commit_evidence(
            request_id,
            session_id,
            raw_body,
            delivered,
            model,
            request_start,
            response_complete=True,
            endpoint=endpoint,
            tenant_id=tenant_id,
            upstream_bytes=content,
            pii_restored=client_content is not None,
            signer_name=signer_name,
        )
        error_response = Response(
            content=delivered,
            status_code=status_code,
            media_type="application/json",
        )
        error_response.headers.update(
            {
                "X-Aegis-Request-ID": request_id,
                "X-Aegis-Session-ID": session_id,
                "X-Aegis-Evidence-Status": "durable",
                "X-Aegis-Analysis-Status": "not-applicable",
            }
        )
        error_response.headers.update(_proof_headers(node))
        return error_response

    async def _settle_or_refuse(
        reservation: TokenReservation,
        response_json: object,
        *,
        provider: str,
        request_id: str,
        session_id: str,
        raw_body: bytes,
        model: str,
        request_start: float,
        endpoint: str,
        tenant_id: str,
        signer_name: str,
    ) -> RateLimitDecision | Response | None:
        """Do not expose provider output when final quota accounting fails."""
        try:
            decision = await _settle_budget(reservation, response_json, provider=provider)
        except (RateLimitBackendUnavailableError, LegacyRateLimitBackendUnavailable):
            observability.RATELIMIT_BACKEND_ERRORS.inc()
            code = status.HTTP_503_SERVICE_UNAVAILABLE
            content = b'{"detail":"Rate-limit settlement unavailable; response withheld"}'
        else:
            if decision is None or decision.allowed:
                return decision
            observability.RATELIMIT_REJECTIONS.inc()
            code = status.HTTP_429_TOO_MANY_REQUESTS
            content = b'{"detail":"Generated-token quota exceeded; response withheld"}'
        # This is a post-forwarding terminal error, not a pre-admission
        # rejection. The durable record covers the bytes actually returned.
        return await _durable_error_response(
            request_id=request_id,
            session_id=session_id,
            raw_body=raw_body,
            model=model,
            request_start=request_start,
            status_code=code,
            content=content,
            endpoint=endpoint,
            tenant_id=tenant_id,
            signer_name=signer_name,
        )

    def _enqueue_analysis(
        rid: str,
        sid: str,
        model: str,
        logprobs_data: list[Any],
        sampling_params: dict[str, Any],
        raw_body: bytes,
        response_bytes: bytes,
        phi_scrubbed: bool,
        scrub_method: str,
    ) -> bool:
        """Submit optional response enrichment without weakening evidence integrity."""
        if (
            cfg.analysis_sample_rate <= 0.0
            or randbelow(1_000_000) / 1_000_000 > cfg.analysis_sample_rate
        ):
            return False
        try:
            state.analysis_queue.put_nowait(
                _AnalysisJob(
                    request_id=rid,
                    session_id=sid,
                    model=model,
                    logprobs_data=logprobs_data,
                    sampling_params=sampling_params,
                    raw_body=raw_body,
                    response_bytes=response_bytes,
                    tenant_id=hashlib.sha256(sid.encode()).hexdigest()[:16]
                    if cfg.pii_redact_tenant_id
                    else sid,
                    phi_scrubbed=phi_scrubbed,
                    scrub_method=scrub_method,
                    analysis_timeout_seconds=cfg.analysis_timeout_seconds,
                )
            )
            return True
        except asyncio.QueueFull:
            observability.ANALYSIS_QUEUE_REJECTIONS.inc()
            logger.warning("response analysis queue full; durable evidence remains complete")
            return False

    @app.get("/health")
    async def health() -> JSONResponse:
        """Deep health check: ledger + analyzer cache pressure.

        Returns 200 when all subsystems are operational, 503 when any
        subsystem is degraded.  This endpoint is safe to expose to a
        load-balancer; it never leaks config values or key material.
        """
        ledger_nodes = len(state.ledger.chain)
        ledger_fault = getattr(state.ledger, "_fault_state", "healthy")
        ledger_healthy = ledger_fault == "healthy"

        eviction_rate = state.analyzers.eviction_rate()
        cache_size = state.analyzers.size()

        # LRU pressure threshold: >30% eviction rate signals the session cap
        # is too small for current traffic — increase _MAX_ANALYZER_SESSIONS.
        cache_healthy = eviction_rate < 0.30

        # Provider name: guard against mock objects during testing and
        # against the lifespan not yet having completed (startup race).
        _fwd = getattr(state, "forwarder", None)
        try:
            provider_name = str(_fwd.provider.name) if _fwd is not None else "unavailable"
        except Exception:
            provider_name = "unavailable"

        status_code = 200 if (ledger_healthy and cache_healthy) else 503
        overall = "healthy" if status_code == 200 else "degraded"
        # Liveness is not affected by HA state: a replica that may not write
        # right now is still a healthy process (readiness says the rest).
        ha_section = {"ha": state.ha.status()} if state.ha is not None else {}

        return JSONResponse(
            status_code=status_code,
            content={
                **ha_section,
                "status": overall,
                "ledger": {
                    "nodes": ledger_nodes,
                    "fault_state": ledger_fault,
                    "healthy": ledger_healthy,
                },
                "analyzer_cache": {
                    "size": cache_size,
                    "capacity": _MAX_ANALYZER_SESSIONS,
                    "eviction_rate": round(eviction_rate, 4),
                    "healthy": cache_healthy,
                },
                "provider": provider_name,
                "version": aegis.__version__,
            },
        )

    @app.get("/ready")
    async def ready() -> JSONResponse:
        """Readiness probe: confirms the forwarder client is initialised.

        Returns 200 once the lifespan startup has completed and the upstream
        httpx client is open.  Returns 503 before that window (edge case in
        slow-start environments).
        """
        forwarder_ready = (
            getattr(state, "forwarder", None) is not None and state.forwarder._client is not None
        )
        ha_reason = state.ha.admission_error() if state.ha is not None else None
        if forwarder_ready and ha_reason is not None:
            return JSONResponse(status_code=503, content={"status": "not-ready", "ha": ha_reason})
        status_code = 200 if forwarder_ready else 503
        return JSONResponse(
            status_code=status_code,
            content={"status": "ready" if forwarder_ready else "starting"},
        )

    @app.post("/v1/waf/evaluate")
    async def evaluate_waf(
        request: Request,
        principal: Annotated[Principal, Depends(validate_proxy_auth)],
    ) -> JSONResponse:
        """Evaluate one request with the effective WAF, without proxying or persisting it.

        This is deliberately a single-request WAF oracle, not a second policy engine:
        retrieved-content scanning, multi-turn session state, PII handling, rate limiting,
        provider dispatch and evidence commits do not run on this diagnostic path.
        """
        raw_body = await request.body()
        body = _parse_request_json(raw_body)
        _request_tenant(request, principal)
        with observability.record_span("aegis.waf.evaluate") as span:
            verdict = state.waf.inspect_payload(body)
            if span:
                span.set_attribute("waf.allowed", str(verdict.allowed))
        return JSONResponse(
            {
                "allowed": verdict.allowed,
                "reason": verdict.reason,
                "score": verdict.score,
                "shadow_blocked": verdict.shadow_blocked,
                "scope": "single-request-waf",
                "provider_forwarded": False,
                "evidence_persisted": False,
            }
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(
        request: Request,
        principal: Annotated[Principal, Depends(validate_proxy_auth)],
    ) -> Response:
        _require_intact_ledger()
        request_start = time.perf_counter()
        raw_body = await request.body()
        body = await _parse_governed_body(
            state, raw_body, tenant_id=principal.tenant_id, endpoint=request.url.path
        )
        request_tenant = _request_tenant(request, principal)

        with observability.record_span("aegis.waf.check") as sp:
            waf_result = state.waf.inspect_payload(body)
            if sp:
                sp.set_attribute("waf.allowed", str(waf_result.allowed))
        if not waf_result.allowed:
            layer = "layer1" if "Layer-1" in (waf_result.reason or "") else "layer2"
            observability.WAF_BLOCKS.labels(layer=layer).inc()
            evidence = await _commit_rejection_evidence(
                state,
                rejection_code=403,
                reason_category=f"waf_block_{layer}",
                request_bytes=_rejection_evidence_bytes(body),
                tenant_id=principal.tenant_id,
                endpoint=request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Payload rejected by WAF: {waf_result.reason}",
                headers=evidence,
            )

        # REG-010: retrieved content is scanned after the WAF and before the
        # forwarder, so a poisoned tool result is never dispatched upstream.
        await _guard_retrieved_content(
            state, body, tenant_id=principal.tenant_id, endpoint=request.url.path
        )

        # FIX-APP-02: pass state instead of cfg so the function uses the cached singletons.
        _apply_request_entropy_guard(request, body, state)

        # Best-effort PHI identifier redaction on the hot request path.
        # Scrubs 18 HIPAA identifier categories from message content before forwarding.
        # raw_body (used for audit) retains the original; body is the scrubbed copy.
        # T2.4: the reversible vault runs first, so the values it recognises are
        # kept in memory and sent as tokens. The PHI and PCI scrubbers then run on
        # the tokenised body and still mask what the vault does not recognise
        # (CVV, track data, unlabelled PHI). The caller's `user` id is kept for
        # session tracking before the vault tokenises it.
        caller_user = body.get("user")
        body, pii_map = _apply_pii_vault_request(body, state, request_tenant)
        body, _phi_scrubbed, _scrub_method = _apply_phi_scrub_request(body, state)

        # PCI-DSS cardholder-data scrubbing (PAN/CVV/Track) before forwarding.
        body, _pci_scrubbed = _apply_pci_scrub_request(body, state)
        if _pci_scrubbed:
            _scrub_method = (_scrub_method + "+pci_pan_mask").lstrip("+")
        _scrub_method = _vault_scrub_method(pii_map, _scrub_method)
        body = _with_vault_instruction(body, pii_map)

        # T2.4: with the vault on, the evidence commits to the tokenised body.
        # `raw_body` keeps the original values and must not end up in
        # the WAL preview.
        evidence_request_bytes = raw_body if pii_map is None else json.dumps(body).encode()

        session_id = (
            request.headers.get("x-aegis-session-id")
            or request.headers.get("x-session-id")
            or caller_user
            or str(uuid.uuid4())
        )
        session_id = await _validated_session(request, session_id, body, principal.tenant_id)
        tenant_id = request_tenant
        request_id = str(uuid.uuid4())

        # Multi-turn behavioral WAF check (Domain 5.1): accumulate per-session WAF
        # scores and detect escalation patterns (cumulative score / crescendo attack).
        # Runs only on requests that passed the per-turn WAF check above.
        session_waf = state.waf_session_tracker.record_and_check(
            # Keyed by tenant too: two organisations can send the same
            # caller-chosen session id, and one's score must not escalate the other.
            session_id=f"{tenant_id}:{session_id}",
            score=waf_result.score,
            allowed=waf_result.allowed,
            reason=waf_result.reason or "",
        )
        if session_waf.escalated:
            observability.WAF_BLOCKS.labels(layer="session").inc()
            evidence = await _commit_rejection_evidence(
                state,
                rejection_code=429,
                reason_category="waf_block_session",
                request_bytes=_rejection_evidence_bytes(body),
                tenant_id=principal.tenant_id,
                endpoint=request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Behavioral WAF: {session_waf.reason}",
                headers=evidence,
            )

        rate_decision, reservation = await _reserve_budget(principal, body)

        if not hasattr(state, "forwarder") or state.forwarder is None:
            await reservation.refund(0)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Proxy not ready: forwarder has not been initialized. "
                "Ensure the server lifespan completed before sending requests.",
            )
        try:
            forwarder = await _forwarder_for(principal)
        except HTTPException:
            await reservation.refund(0)
            raise
        if (
            cfg.force_logprobs
            and forwarder.provider.supports_logprobs
            and not body.get("logprobs", False)
        ):
            body["logprobs"] = True
            body["top_logprobs"] = cfg.top_logprobs

        if body.get("stream", False):
            stream = forwarder.stream_sse(
                "/v1/chat/completions", body, extra_headers=_outbound_trace_headers(request)
            )
            # T2.5/T7.11: the restorer runs ahead of the bounded proxy, so the
            # stream hash is that of the bytes the client receives, and the rest
            # of a split token is emitted before the terminal event.
            stream_digests: StreamDigestRecorder | None = None
            if pii_map is not None:
                stream_digests = StreamDigestRecorder()
                stream = restoring_delta_stream(stream, pii_map, stream_digests)

            async def _commit_stream_terminal(summary: StreamEvidenceSummary) -> None:
                audit_sid = (
                    hashlib.sha256(tenant_id.encode()).hexdigest()[:16]
                    if cfg.pii_redact_tenant_id
                    else tenant_id
                )
                commit_start = time.perf_counter()
                try:
                    await asyncio.to_thread(
                        _commit_stream_evidence,
                        state_id=request_id,
                        request_bytes=evidence_request_bytes,
                        response_hash=summary.response_hash,
                        response_size=summary.response_size,
                        response_preview=summary.response_preview,
                        terminal_outcome=summary.terminal_outcome,
                        final_marker_included=summary.final_marker_included,
                        token_count=summary.token_count,
                        elapsed_seconds=summary.elapsed_seconds,
                        redaction_hits=summary.redaction_hits,
                        tenant_id=audit_sid,
                        model=body.get("model", "unknown"),
                        endpoint="chat.completions",
                        phi_scrubbed=_phi_scrubbed or bool(summary.redaction_hits),
                        scrub_method=(
                            (_scrub_method + "+stream_window_regex").lstrip("+")
                            if summary.redaction_hits
                            else _scrub_method
                        ),
                        signer_name=_signer(principal),
                        signature_meaning="stream-terminal-evidence",
                        # T7.12: the provider saw tokens; the client received
                        # the restored values. `summary.response_hash` is the
                        # signed hash of the bytes delivered to the client.
                        response_upstream_sha256=(
                            stream_digests.snapshot().upstream_sha256
                            if stream_digests is not None
                            else None
                        ),
                        response_client_sha256=(
                            summary.response_hash if stream_digests is not None else None
                        ),
                        pii_restored=pii_map is not None and pii_map.restored > 0,
                    )
                    observability.STREAM_DURATION.labels(
                        provider="openai", outcome=summary.terminal_outcome
                    ).observe(summary.elapsed_seconds)
                    observability.STREAM_TOKENS.labels(provider="openai").inc(summary.token_count)
                    # Every committed stream is billed: input by size, tool calls counted.
                    # Output is the provider's usage total when it sends one, else one per delta.
                    _meter(
                        principal,
                        request_id,
                        model=body.get("model"),
                        provider="openai",
                        usage=(
                            usage_from_response("openai", None, raw_body)[0],
                            summary.token_count,
                            summary.tool_calls,
                        ),
                    )
                    for entity, count in summary.redaction_hits.items():
                        observability.STREAM_REDACTIONS.labels(
                            provider="openai", entity=entity
                        ).inc(count)
                    observability.AUDIT_COMMIT_DURATION.observe(time.perf_counter() - commit_start)
                    observability.AUDIT_CHAIN_NODES.set(len(state.ledger.chain))
                    observability.AUDIT_COMMIT_LAG.observe(time.perf_counter() - request_start)
                    await reservation.finalize(reservation.reserved)
                    _emit_security_event(
                        request_id,
                        outcome=(
                            EventOutcome.SUCCEEDED
                            if summary.terminal_outcome == "complete"
                            else EventOutcome.FAILED
                        ),
                        duration_seconds=summary.elapsed_seconds,
                    )
                except Exception:
                    observability.AUDIT_COMMIT_ERRORS.inc()
                    raise

            stream_replay = (
                TerminalReplayContext(
                    state_id=request_id,
                    request_hash=hashlib.sha256(evidence_request_bytes).hexdigest(),
                    request_size=len(evidence_request_bytes),
                    tenant_id=(
                        hashlib.sha256(tenant_id.encode()).hexdigest()[:16]
                        if cfg.pii_redact_tenant_id
                        else tenant_id
                    ),
                    model=body.get("model", "unknown"),
                    endpoint="chat.completions",
                    phi_scrubbed=_phi_scrubbed,
                    scrub_method=_scrub_method,
                    append_stream_window_method=True,
                    signer_name=_signer(principal),
                )
                if state.terminal_outbox is not None
                else None
            )
            bounded_stream = BoundedStreamProxy(
                stream,
                terminal_commit=_commit_stream_terminal,
                terminal_handoff=state.terminal_handoff.for_commit(
                    _commit_stream_terminal, replay=stream_replay
                ),
                max_response_bytes=cfg.max_stream_response_bytes,
                max_duration_seconds=cfg.max_stream_duration_seconds,
                max_event_bytes=cfg.max_stream_event_bytes,
                queue_max_items=cfg.stream_queue_max_items,
                queue_max_bytes=cfg.stream_queue_max_bytes,
                # With the vault on, the client stream carries restored values,
                # so no preview of it is persisted; the hashes still commit to it.
                preview_bytes=0 if pii_map is not None else cfg.max_forensic_bytes,
                deidentifier_window_chars=cfg.stream_deidentifier_window_chars,
                # The scrubbers stay on with the vault: the window sees the
                # restored stream, so it also masks identifiers the model
                # generated. A restored value that matches a scrubber pattern is
                # masked too (fail closed); the non-streaming path scrubs before
                # restoring and keeps it.
                enable_phi=state._phi_scrubber is not None,
                enable_pci=state._pci_scrubber is not None,
                streaming_engine=cfg.streaming_engine,
            )
            # Admission is taken here, immediately before ownership passes to
            # `guarded_stream`, so no statement can raise between the acquire and
            # the release path. The upstream call has still not happened:
            # `stream_sse` / `stream_native_anthropic` are async generator
            # functions, so calling them above built a generator and ran none of
            # its body. The request is issued on first iteration, inside the
            # guard.
            try:
                state.stream_gate.acquire()
            except StreamAdmissionFullError as exc:
                # Refuse before the upstream call, not after buffers exist: the
                # point of the ceiling is that the memory is never allocated.
                logger.warning("request_id=%s: stream admission refused: %s", request_id, exc)
                raise HTTPException(
                    status_code=429,
                    detail=(
                        "Too many concurrent streams on this gateway instance. "
                        "Retry, or raise AEGIS_MAX_CONCURRENT_STREAMS if the host "
                        "has memory for it."
                    ),
                ) from exc
            handoff_error = state.terminal_handoff.admission_error(
                active_streams=state.stream_gate.active - 1
            )
            if handoff_error:
                state.stream_gate.release()
                raise HTTPException(status_code=503, detail=handoff_error)
            return StreamingResponse(
                guarded_stream(bounded_stream, state.stream_gate),
                media_type="text/event-stream",
                headers={
                    "X-Aegis-Request-ID": request_id,
                    "X-Aegis-Session-ID": session_id,
                    "X-Aegis-Evidence-Status": "pending-terminal",
                    "X-Aegis-Analysis-Status": "not-sampled",
                    "X-Aegis-Proof-Status": "pending-terminal",
                    **_rate_headers(rate_decision),
                    "Link": (
                        f"</v1/audit/proofs/{request_id}>; "
                        'rel="aegis-inclusion-proof"; type="application/json"'
                    ),
                },
            )

        forward_timer = observability.StageTimer()
        try:
            with observability.record_span(
                "aegis.forward", provider=cfg.provider, endpoint="chat.completions"
            ):
                upstream = await forwarder.forward_json(
                    "/v1/chat/completions", body, extra_headers=_outbound_trace_headers(request)
                )
        except CircuitOpenError:
            observability.FORWARD_ERRORS.labels(stage="circuit_open").inc()
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body.get("model", "unknown"),
                request_start=request_start,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=b'{"detail":"Upstream temporarily unavailable (circuit breaker OPEN)"}',
                signer_name=_signer(principal),
            )
        except Exception:
            observability.FORWARD_ERRORS.labels(stage="network").inc()
            logger.exception("upstream forwarding failed")
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body.get("model", "unknown"),
                request_start=request_start,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=b'{"detail":"Upstream forwarding failed"}',
                signer_name=_signer(principal),
            )
        forward_timer.record("forward")

        if upstream.status_code != 200:
            observability.REQUEST_TOTAL.labels(
                method="POST",
                endpoint="chat_completions",
                status_class=f"{upstream.status_code // 100}xx",
            ).inc()
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body.get("model", "unknown"),
                request_start=request_start,
                status_code=upstream.status_code,
                content=upstream.content,
                client_content=_restored_error_body(upstream.content, pii_map),
                signer_name=_signer(principal),
            )

        resp_json = upstream.json()
        settled = await _settle_or_refuse(
            reservation,
            resp_json,
            provider="openai",
            request_id=request_id,
            session_id=session_id,
            raw_body=evidence_request_bytes,
            model=body.get("model", "unknown"),
            request_start=request_start,
            endpoint="chat.completions",
            tenant_id=tenant_id,
            signer_name=_signer(principal),
        )
        if isinstance(settled, Response):
            return settled
        response_rate_decision = settled or rate_decision
        # PHI de-identification on the hot response path: scrub before returning to client.
        # With the vault on, the scrub runs on the provider's tokenised response,
        # so identifiers the model generated are masked and the vault's tokens
        # survive to be restored afterwards.
        resp_json = _apply_phi_scrub_response(resp_json, state)
        # PCI-DSS cardholder-data scrubbing on the hot response path.
        resp_json = _apply_pci_scrub_response(resp_json, state)
        # Optional analysis never sees restored values: it gets the scrubbed,
        # still-tokenised response and the tokenised request.
        analysis_response_bytes: bytes | None = None
        if pii_map is not None:
            analysis_response_bytes = json.dumps(resp_json).encode()
            resp_json = restore_json(resp_json, pii_map)
        resp_content = (
            json.dumps(resp_json).encode()
            if (state._phi_scrubber or state._pci_scrubber or pii_map is not None)
            else upstream.content
        )
        evidence_node = await _commit_evidence(
            request_id,
            session_id,
            evidence_request_bytes,
            resp_content,
            body.get("model", "unknown"),
            request_start,
            response_complete=True,
            phi_scrubbed=_phi_scrubbed,
            scrub_method=_scrub_method,
            tenant_id=tenant_id,
            upstream_bytes=upstream.content,
            pii_restored=pii_map is not None and pii_map.restored > 0,
            signer_name=_signer(principal),
        )
        _meter(
            principal,
            request_id,
            model=body.get("model"),
            provider="openai",
            usage=usage_from_response("openai", resp_json, raw_body),
        )
        queued = _enqueue_analysis(
            request_id,
            session_id,
            body.get("model", "unknown"),
            _extract_logprobs(resp_json),
            {"temperature": body.get("temperature")},
            evidence_request_bytes,
            analysis_response_bytes or resp_content,
            _phi_scrubbed,
            _scrub_method,
        )

        observability.REQUEST_TOTAL.labels(
            method="POST", endpoint="chat_completions", status_class="2xx"
        ).inc()
        # Total end-to-end latency includes the mandatory evidence gate.
        observability.REQUEST_DURATION.labels(stage="total").observe(
            time.perf_counter() - request_start
        )

        trace_id = observability.current_trace_id()
        resp = Response(content=resp_content, status_code=200)
        resp.headers.update(
            {
                "X-Aegis-Request-ID": request_id,
                "X-Aegis-Session-ID": session_id,
                "X-Aegis-Alert-Count": "0",
                "X-Aegis-Evidence-Status": "durable",
                "X-Aegis-Analysis-Status": "queued" if queued else "not-sampled",
            }
        )
        resp.headers.update(_proof_headers(evidence_node))
        resp.headers.update(_rate_headers(response_rate_decision))
        _emit_security_event(
            request_id,
            outcome=EventOutcome.SUCCEEDED,
            duration_seconds=time.perf_counter() - request_start,
        )
        if trace_id:
            resp.headers["X-Trace-ID"] = trace_id
        return resp

    @app.post("/v1/messages")
    async def anthropic_messages(
        request: Request,
        principal: Annotated[Principal, Depends(validate_proxy_auth)],
    ) -> Response:
        _require_intact_ledger()
        request_start = time.perf_counter()
        raw_body = await request.body()
        body = await _parse_governed_body(
            state, raw_body, tenant_id=principal.tenant_id, endpoint=request.url.path
        )
        if not isinstance(body.get("model"), str) or not isinstance(body.get("messages"), list):
            raise HTTPException(status_code=422, detail="model and messages are required")
        max_tokens = body.get("max_tokens")
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens < 1:
            raise HTTPException(status_code=422, detail="max_tokens must be a positive integer")
        request_tenant = _request_tenant(request, principal)

        waf_result = state.waf.inspect_payload(body)
        if not waf_result.allowed:
            evidence = await _commit_rejection_evidence(
                state,
                rejection_code=403,
                reason_category="waf_block",
                request_bytes=_rejection_evidence_bytes(body),
                tenant_id=principal.tenant_id,
                endpoint=request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Payload rejected by WAF: {waf_result.reason}",
                headers=evidence,
            )

        # REG-010: retrieved content is scanned after the WAF and before the
        # forwarder, so a poisoned tool result is never dispatched upstream.
        await _guard_retrieved_content(
            state, body, tenant_id=principal.tenant_id, endpoint=request.url.path
        )
        _apply_request_entropy_guard(request, body, state)
        # T2.4/T7.11: reversible vault on `/v1/messages`, including `system`.
        # The vault runs first; the scrub then masks what the vault does not
        # recognise, on the tokenised body (as on /v1/chat/completions).
        body, pii_map = _apply_pii_vault_request(body, state, request_tenant)
        body, request_scrubbed, scrub_method = _scrub_anthropic_payload(body, state)
        scrub_method = _vault_scrub_method(pii_map, scrub_method)
        body = _with_vault_instruction(body, pii_map)

        # T2.4: with the vault, the evidence commits to the tokenised body.
        evidence_request_bytes = raw_body if pii_map is None else json.dumps(body).encode()

        session_id = (
            request.headers.get("x-aegis-session-id")
            or request.headers.get("x-session-id")
            or str(uuid.uuid4())
        )
        session_id = await _validated_session(request, session_id, body, principal.tenant_id)
        tenant_id = request_tenant
        request_id = str(uuid.uuid4())
        rate_decision, reservation = await _reserve_budget(principal, body)
        try:
            forwarder = await _forwarder_for(principal)
        except HTTPException:
            await reservation.refund(0)
            raise
        if forwarder.provider.name != "anthropic":
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body["model"],
                request_start=request_start,
                status_code=status.HTTP_409_CONFLICT,
                content=b'{"detail":"Native Anthropic ingress requires AEGIS_PROVIDER=anthropic"}',
                endpoint="anthropic.messages",
                tenant_id=tenant_id,
                signer_name=_signer(principal),
            )

        if body.get("stream") is True:
            upstream_stream = forwarder.stream_native_anthropic(
                body, extra_headers=_outbound_trace_headers(request)
            )
            terminal_marker = b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
            stream_digests: StreamDigestRecorder | None = None
            if pii_map is not None:
                stream_digests = StreamDigestRecorder()
                upstream_stream = restoring_delta_stream(upstream_stream, pii_map, stream_digests)

            async def _commit_anthropic_terminal(summary: StreamEvidenceSummary) -> None:
                audit_tenant = (
                    hashlib.sha256(tenant_id.encode()).hexdigest()[:16]
                    if cfg.pii_redact_tenant_id
                    else tenant_id
                )
                await asyncio.to_thread(
                    _commit_stream_evidence,
                    state_id=request_id,
                    request_bytes=evidence_request_bytes,
                    response_hash=summary.response_hash,
                    response_size=summary.response_size,
                    response_preview=summary.response_preview,
                    terminal_outcome=summary.terminal_outcome,
                    final_marker_included=summary.final_marker_included,
                    token_count=summary.token_count,
                    elapsed_seconds=summary.elapsed_seconds,
                    redaction_hits=summary.redaction_hits,
                    tenant_id=audit_tenant,
                    model=body["model"],
                    endpoint="anthropic.messages",
                    phi_scrubbed=request_scrubbed or bool(summary.redaction_hits),
                    scrub_method=scrub_method,
                    signer_name=_signer(principal),
                    signature_meaning="stream-terminal-evidence",
                    response_upstream_sha256=(
                        stream_digests.snapshot().upstream_sha256
                        if stream_digests is not None
                        else None
                    ),
                    response_client_sha256=(
                        summary.response_hash if stream_digests is not None else None
                    ),
                    pii_restored=pii_map is not None and pii_map.restored > 0,
                )
                observability.STREAM_DURATION.labels(
                    provider="anthropic", outcome=summary.terminal_outcome
                ).observe(summary.elapsed_seconds)
                observability.STREAM_TOKENS.labels(provider="anthropic").inc(summary.token_count)
                # Every committed stream is billed: input by size, tool calls counted.
                # Output is the provider's usage total when it sends one, else one per delta.
                _meter(
                    principal,
                    request_id,
                    model=body.get("model"),
                    provider="anthropic",
                    usage=(
                        usage_from_response("anthropic", None, raw_body)[0],
                        summary.token_count,
                        summary.tool_calls,
                    ),
                )
                for entity, count in summary.redaction_hits.items():
                    observability.STREAM_REDACTIONS.labels(provider="anthropic", entity=entity).inc(
                        count
                    )
                await reservation.finalize(reservation.reserved)
                _emit_security_event(
                    request_id,
                    outcome=(
                        EventOutcome.SUCCEEDED
                        if summary.terminal_outcome == "complete"
                        else EventOutcome.FAILED
                    ),
                    duration_seconds=summary.elapsed_seconds,
                )

            anthropic_replay = (
                TerminalReplayContext(
                    state_id=request_id,
                    request_hash=hashlib.sha256(evidence_request_bytes).hexdigest(),
                    request_size=len(evidence_request_bytes),
                    tenant_id=(
                        hashlib.sha256(tenant_id.encode()).hexdigest()[:16]
                        if cfg.pii_redact_tenant_id
                        else tenant_id
                    ),
                    model=body["model"],
                    endpoint="anthropic.messages",
                    phi_scrubbed=request_scrubbed,
                    scrub_method=scrub_method,
                    append_stream_window_method=False,
                    signer_name=_signer(principal),
                )
                if state.terminal_outbox is not None
                else None
            )
            bounded = BoundedStreamProxy(
                upstream_stream,
                terminal_commit=_commit_anthropic_terminal,
                terminal_handoff=state.terminal_handoff.for_commit(
                    _commit_anthropic_terminal, replay=anthropic_replay
                ),
                max_response_bytes=cfg.max_stream_response_bytes,
                max_duration_seconds=cfg.max_stream_duration_seconds,
                max_event_bytes=cfg.max_stream_event_bytes,
                queue_max_items=cfg.stream_queue_max_items,
                queue_max_bytes=cfg.stream_queue_max_bytes,
                # See /v1/chat/completions: no restored preview, scrubbers on.
                preview_bytes=0 if pii_map is not None else cfg.max_forensic_bytes,
                deidentifier_window_chars=cfg.stream_deidentifier_window_chars,
                enable_phi=state._phi_scrubber is not None,
                enable_pci=state._pci_scrubber is not None,
                streaming_engine=cfg.streaming_engine,
                protocol="anthropic",
                terminal_predicate=lambda _raw, event: (
                    isinstance(event, dict) and event.get("type") == "message_stop"
                ),
                terminal_marker=terminal_marker,
            )
            # Admission is taken here, immediately before ownership passes to
            # `guarded_stream`, so no statement can raise between the acquire and
            # the release path. The upstream call has still not happened:
            # `stream_sse` / `stream_native_anthropic` are async generator
            # functions, so calling them above built a generator and ran none of
            # its body. The request is issued on first iteration, inside the
            # guard.
            try:
                state.stream_gate.acquire()
            except StreamAdmissionFullError as exc:
                # Refuse before the upstream call, not after buffers exist: the
                # point of the ceiling is that the memory is never allocated.
                logger.warning("request_id=%s: stream admission refused: %s", request_id, exc)
                raise HTTPException(
                    status_code=429,
                    detail=(
                        "Too many concurrent streams on this gateway instance. "
                        "Retry, or raise AEGIS_MAX_CONCURRENT_STREAMS if the host "
                        "has memory for it."
                    ),
                ) from exc
            handoff_error = state.terminal_handoff.admission_error(
                active_streams=state.stream_gate.active - 1
            )
            if handoff_error:
                state.stream_gate.release()
                raise HTTPException(status_code=503, detail=handoff_error)
            return StreamingResponse(
                guarded_stream(bounded, state.stream_gate),
                media_type="text/event-stream",
                headers={
                    "X-Aegis-Request-ID": request_id,
                    "X-Aegis-Session-ID": session_id,
                    "X-Aegis-Evidence-Status": "pending-terminal",
                    "X-Aegis-Proof-Status": "pending-terminal",
                    **_rate_headers(rate_decision),
                    "Link": (
                        f"</v1/audit/proofs/{request_id}>; "
                        'rel="aegis-inclusion-proof"; type="application/json"'
                    ),
                },
            )

        try:
            upstream = await forwarder.forward_native_anthropic(
                body, extra_headers=_outbound_trace_headers(request)
            )
        except CircuitOpenError:
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body["model"],
                request_start=request_start,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=b'{"type":"error","error":{"type":"overloaded_error","message":"Upstream temporarily unavailable"}}',
                endpoint="anthropic.messages",
                tenant_id=tenant_id,
                signer_name=_signer(principal),
            )
        except Exception:
            logger.exception("native Anthropic forwarding failed")
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body["model"],
                request_start=request_start,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=b'{"type":"error","error":{"type":"api_error","message":"Upstream forwarding failed"}}',
                endpoint="anthropic.messages",
                tenant_id=tenant_id,
                signer_name=_signer(principal),
            )
        response_json = upstream.json()
        if upstream.status_code < 200 or upstream.status_code >= 300:
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body["model"],
                request_start=request_start,
                status_code=upstream.status_code,
                content=upstream.content,
                endpoint="anthropic.messages",
                tenant_id=tenant_id,
                client_content=_restored_error_body(upstream.content, pii_map),
                signer_name=_signer(principal),
            )
        settled = await _settle_or_refuse(
            reservation,
            response_json,
            provider="anthropic",
            request_id=request_id,
            session_id=session_id,
            raw_body=evidence_request_bytes,
            model=body["model"],
            request_start=request_start,
            endpoint="anthropic.messages",
            tenant_id=tenant_id,
            signer_name=_signer(principal),
        )
        if isinstance(settled, Response):
            return settled
        response_rate_decision = settled or rate_decision
        # Scrub the provider's (tokenised) response, then restore the tokens.
        response_json, response_scrubbed, response_scrub_method = _scrub_anthropic_payload(
            response_json, state
        )
        if pii_map is not None:
            response_json = restore_json(response_json, pii_map)
        response_content = json.dumps(
            response_json, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        evidence_node = await _commit_evidence(
            request_id,
            session_id,
            evidence_request_bytes,
            response_content,
            body["model"],
            request_start,
            response_complete=True,
            phi_scrubbed=request_scrubbed or response_scrubbed,
            scrub_method="+".join(part for part in (scrub_method, response_scrub_method) if part),
            endpoint="anthropic.messages",
            tenant_id=tenant_id,
            upstream_bytes=upstream.content,
            pii_restored=pii_map is not None and pii_map.restored > 0,
            signer_name=_signer(principal),
        )
        _meter(
            principal,
            request_id,
            model=body.get("model"),
            provider="anthropic",
            usage=usage_from_response("anthropic", response_json, raw_body),
        )
        response = Response(
            content=response_content,
            status_code=upstream.status_code,
            media_type="application/json",
            headers={
                "X-Aegis-Request-ID": request_id,
                "X-Aegis-Session-ID": session_id,
                "X-Aegis-Evidence-Status": "durable",
                "X-Aegis-Analysis-Status": "not-sampled",
            },
        )
        response.headers.update(_proof_headers(evidence_node))
        response.headers.update(_rate_headers(response_rate_decision))
        _emit_security_event(
            request_id,
            outcome=EventOutcome.SUCCEEDED,
            duration_seconds=time.perf_counter() - request_start,
        )
        return response

    @app.post("/v1/completions")
    async def completions(
        request: Request,
        principal: Annotated[Principal, Depends(validate_proxy_auth)],
    ) -> Response:
        _require_intact_ledger()
        raw_body = await request.body()
        body = await _parse_governed_body(
            state, raw_body, tenant_id=principal.tenant_id, endpoint=request.url.path
        )
        request_tenant = _request_tenant(request, principal)

        waf_result = state.waf.inspect_payload(body)
        if not waf_result.allowed:
            evidence = await _commit_rejection_evidence(
                state,
                rejection_code=403,
                reason_category="waf_block",
                request_bytes=_rejection_evidence_bytes(body),
                tenant_id=principal.tenant_id,
                endpoint=request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"WAF rejected: {waf_result.reason}",
                headers=evidence,
            )

        # REG-010: retrieved content is scanned after the WAF and before the
        # forwarder, so a poisoned tool result is never dispatched upstream.
        await _guard_retrieved_content(
            state, body, tenant_id=principal.tenant_id, endpoint=request.url.path
        )

        _apply_request_entropy_guard(request, body, state)

        # T2.4: the same reversible vault on the legacy completions endpoint.
        body, pii_map = _apply_pii_vault_request(body, state, request_tenant)
        evidence_request_bytes = raw_body if pii_map is None else json.dumps(body).encode()

        if not hasattr(state, "forwarder") or state.forwarder is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Proxy not ready: forwarder has not been initialized.",
            )
        forwarder = await _forwarder_for(principal)
        session_id = (
            request.headers.get("x-aegis-session-id")
            or request.headers.get("x-session-id")
            or str(uuid.uuid4())
        )
        session_id = await _validated_session(request, session_id, body, principal.tenant_id)
        tenant_id = request_tenant
        request_id = str(uuid.uuid4())

        session_waf = state.waf_session_tracker.record_and_check(
            # Keyed by tenant too: two organisations can send the same
            # caller-chosen session id, and one's score must not escalate the other.
            session_id=f"{tenant_id}:{session_id}",
            score=waf_result.score,
            allowed=waf_result.allowed,
            reason=waf_result.reason or "",
        )
        if session_waf.escalated:
            observability.WAF_BLOCKS.labels(layer="session").inc()
            evidence = await _commit_rejection_evidence(
                state,
                rejection_code=429,
                reason_category="waf_block_session",
                request_bytes=_rejection_evidence_bytes(body),
                tenant_id=principal.tenant_id,
                endpoint=request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Behavioral WAF: {session_waf.reason}",
                headers=evidence,
            )

        rate_decision, reservation = await _reserve_budget(principal, body)

        completions_start = time.perf_counter()
        try:
            upstream = await forwarder.forward_json(
                "/v1/completions", body, extra_headers=_outbound_trace_headers(request)
            )
        except CircuitOpenError:
            observability.FORWARD_ERRORS.labels(stage="circuit_open").inc()
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body.get("model", "unknown"),
                request_start=completions_start,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=b'{"detail":"Upstream temporarily unavailable (circuit breaker OPEN)"}',
                endpoint="completions",
                signer_name=_signer(principal),
            )
        except Exception:
            observability.FORWARD_ERRORS.labels(stage="network").inc()
            logger.exception("upstream completions forwarding failed")
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body.get("model", "unknown"),
                request_start=completions_start,
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=b'{"detail":"Upstream forwarding failed"}',
                endpoint="completions",
                signer_name=_signer(principal),
            )
        if upstream.status_code != 200:
            await reservation.refund(0)
            return await _durable_error_response(
                request_id=request_id,
                session_id=session_id,
                raw_body=evidence_request_bytes,
                model=body.get("model", "unknown"),
                request_start=completions_start,
                status_code=upstream.status_code,
                content=upstream.content,
                endpoint="completions",
                client_content=_restored_error_body(upstream.content, pii_map),
                signer_name=_signer(principal),
            )

        try:
            response_json = upstream.json()
        except Exception:
            response_json = None
        settled = await _settle_or_refuse(
            reservation,
            response_json,
            provider="openai",
            request_id=request_id,
            session_id=session_id,
            raw_body=evidence_request_bytes,
            model=body.get("model", "unknown"),
            request_start=completions_start,
            endpoint="completions",
            tenant_id=tenant_id,
            signer_name=_signer(principal),
        )
        if isinstance(settled, Response):
            return settled
        response_rate_decision = settled or rate_decision
        response_bytes = upstream.content
        if pii_map is not None and isinstance(response_json, dict):
            response_json = restore_json(response_json, pii_map)
            response_bytes = json.dumps(response_json).encode()
        evidence_node = await _commit_evidence(
            request_id,
            session_id,
            evidence_request_bytes,
            response_bytes,
            body.get("model", "unknown"),
            completions_start,
            response_complete=True,
            endpoint="completions",
            tenant_id=tenant_id,
            upstream_bytes=upstream.content,
            pii_restored=pii_map is not None and pii_map.restored > 0,
            signer_name=_signer(principal),
        )
        _meter(
            principal,
            request_id,
            model=body.get("model"),
            provider="openai",
            usage=usage_from_response("openai", response_json, raw_body),
        )
        queued = _enqueue_analysis(
            request_id,
            session_id,
            body.get("model", "unknown"),
            [],
            {"endpoint": "completions", "model": body.get("model")},
            evidence_request_bytes,
            # With the vault on, the analysis keeps the provider's tokenised bytes.
            upstream.content if pii_map is not None else response_bytes,
            False,
            "",
        )

        resp = Response(content=response_bytes, status_code=200)
        resp.headers["X-Aegis-Request-ID"] = request_id
        resp.headers["X-Aegis-Session-ID"] = session_id
        resp.headers["X-Aegis-Evidence-Status"] = "durable"
        resp.headers["X-Aegis-Analysis-Status"] = "queued" if queued else "not-sampled"
        resp.headers.update(_proof_headers(evidence_node))
        resp.headers.update(_rate_headers(response_rate_decision))
        _emit_security_event(
            request_id,
            outcome=EventOutcome.SUCCEEDED,
            duration_seconds=time.perf_counter() - completions_start,
        )
        return resp

    return app


def main() -> None:
    """CLI entry point: ``aegis`` / ``aegis-server``."""
    import uvicorn

    # REG-D67: libuv (under uvloop) creates an io_uring instance when the event
    # loop is built and later calls io_uring_enter, which the seccomp allowlist
    # does not permit — the process was killed with SIGSYS ~2 s after startup.
    # io_uring is deliberately not allowlisted (its operations run without
    # passing through the filter), so libuv must never create one. libuv reads
    # this once, when the loop is created — which uvicorn.run does below, so it
    # has to be set here. The image sets the same value (deploy/docker/Dockerfile);
    # an explicit operator value is respected, and SeccompGuard refuses to lock
    # down over a live ring rather than letting it kill the process.
    os.environ.setdefault("UV_USE_IO_URING", "0")

    cfg = get_settings()

    # Multi-replica (aegis.core.ha): take this chain's writer lease before the
    # app — and with it the WAL — exists. Until then this replica is a standby:
    # /health answers 200 so liveness probes leave it alone, everything else
    # answers 503 so no traffic is routed to it.
    from aegis.core import ha

    cfg.validate_ha()
    controller = ha.controller_from_settings(cfg)
    if controller is not None and controller.lease is not None:
        responder = ha.StandbyResponder(
            cfg.host,
            cfg.port,
            controller.chain_id,
            ssl_certfile=str(cfg.ssl_certfile) if cfg.ssl_certfile else None,
            ssl_keyfile=str(cfg.ssl_keyfile) if cfg.ssl_keyfile else None,
        )
        responder.start()
        try:
            ha.wait_for_lease(controller.lease, cfg.ha_standby_poll_seconds)
        finally:
            responder.stop()
        controller.start_keeper()
        ha.activate(controller)

    # FIX-BLOCKER-03 (server side): pass SSL/mTLS config to uvicorn.
    # ssl_certfile + ssl_keyfile: TLS for the Aegis server itself.
    # ssl_ca_certs + mtls_required: require and verify client certificates.
    uvicorn_kwargs: dict[str, Any] = {
        "host": cfg.host,
        "port": cfg.port,
        "workers": cfg.workers,
        "log_level": cfg.log_level.lower(),
    }

    if cfg.ssl_certfile is not None:
        uvicorn_kwargs["ssl_certfile"] = str(cfg.ssl_certfile)
    if cfg.ssl_keyfile is not None:
        uvicorn_kwargs["ssl_keyfile"] = str(cfg.ssl_keyfile)
    if cfg.ssl_ca_certs is not None:
        uvicorn_kwargs["ssl_ca_certs"] = str(cfg.ssl_ca_certs)
    if cfg.mtls_required:
        # ssl_cert_reqs=2 → ssl.CERT_REQUIRED: client certificate is mandatory.
        uvicorn_kwargs["ssl_cert_reqs"] = 2
        logger.info(
            "mTLS enforced: client certificate required (ssl_ca_certs=%s)",
            cfg.ssl_ca_certs,
        )

    uvicorn.run("aegis.proxy.app:app", **uvicorn_kwargs)


# ── the module-level ``app`` ────────────────────────────────────────────────
#
# This used to be ``app = create_app()`` at import. Constructing the app opens
# the WAL and takes its exclusive single-writer lock, so *importing this module
# for any reason at all* claimed the lock — and the documented factory,
# ``create_proxy_app()``, then failed with ``WalWriterConflictError`` against a
# writer that is the importing process itself. Anything that imports the module
# without wanting a running gateway paid the same price: a test collector, a
# CLI reading ``__version__``, a worker importing one helper, Sphinx.
#
# PEP 562 makes the attribute lazy. ``uvicorn.run("aegis.proxy.app:app")`` and
# ``from aegis.proxy.app import app`` both resolve through ``__getattr__``, so
# the ASGI entry point is unchanged; the app is built on first *access* rather
# than on import, and a module that is only imported holds no lock.
#
# The singleton is deliberate: repeated ``app`` access returns one app, as a
# module-level binding did. A caller wanting an independent instance calls
# ``create_app`` or ``create_proxy_app``, which is what those exist for.
_app_singleton: FastAPI | None = None


def __getattr__(name: str) -> Any:
    global _app_singleton
    if name == "app":
        if _app_singleton is None:
            _app_singleton = create_app()
        return _app_singleton
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    # ``__getattr__`` is invisible to dir() and to tab completion, so name the
    # attribute it serves explicitly.
    return sorted([*globals().keys(), "app"])
