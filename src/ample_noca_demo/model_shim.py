"""Seam 1: Out-of-sandbox host model shim behind NVIDIA NOCA's host model router.

NOCA's host model router (``http://host.openshell.internal:8090/v1``) accepts
any OpenAI-compatible upstream via::

    noca router provider create --name ample-demo --type local --base-url http://127.0.0.1:8095

This shim sits **outside the OpenShell sandbox** on the operator host and wraps
every forwarded ``/v1/chat/completions`` and ``/v1/responses`` request (blocking
or SSE streaming) with Ample's Apache-2.0 ``ample-receipts-client`` SDK
(:class:`~ample_receipts_client.AgentRun` + teed ``httpx.AsyncClient``).

Why this requires zero changes to Ample core:
- ``ample-receipts-client`` natively seals ``schema_version="2"`` call statements
  carrying ``agent_run`` and ``agent_step`` ledger labels plus ``tool_calls`` /
  ``tool_results`` parts, so ``python -m ample_replay.verify agent-run`` verifies
  step continuity and tool links out of the box.
- Optionally retains per-step request/response copies in memory (or in the SDK's
  encrypted AES-256-GCM vault) so ``write_run_reveal()`` can emit an offline
  ``manifest.json`` for ``agent-run`` and selective ``reveal-call``.

Security invariants:
- Upstream URL is pinned at startup (:func:`validate_upstream_url`); no SSRF.
- Inbound Bearer auth (optional ``--inbound-token-file``) uses constant-time
  NOCA ``sha256-v1`` verification; inbound ``Authorization`` is stripped and
  never forwarded upstream.
- Optional upstream provider API key (``--upstream-api-key-file``, mode 0600) is
  injected on the host side only — never exposed inside the OpenShell sandbox.
- Request body size is capped (default 16 MiB); hop-by-hop headers are stripped.
- TLS verification is strictly enforced (TLS 1.2+, explicit CA or system store).
"""

from __future__ import annotations

import contextlib
import json
import threading
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from ample_receipts_client import AgentRun, Receipts
from ample_noca_demo.plaintext_log import PlaintextAuditLog
from ample_noca_demo.security import (
    DEFAULT_MAX_BODY_BYTES,
    HOP_BY_HOP_HEADERS,
    NocaBearerAuth,
    SecurityError,
    build_client_ssl_context,
    join_upstream_url,
    read_secret_file,
    sanitize_label_value,
    validate_upstream_url,
)

__all__ = [
    "ModelShimConfig",
    "ModelShimRuntime",
    "build_model_shim_app",
]

_ALLOWED_MODEL_PATHS: Final[frozenset[str]] = frozenset(
    {
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/models",
        "/chat/completions",
        "/responses",
        "/models",
    }
)


@dataclass(frozen=True, slots=True)
class ModelShimConfig:
    upstream_url: str
    default_run_id: str = "noca-demo-run"
    inbound_auth: NocaBearerAuth | None = None
    upstream_api_key_file: Path | None = None
    upstream_ca_file: Path | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    upstream_timeout_s: float = 120.0
    retain_reveal_copies: bool = True

    def __post_init__(self) -> None:
        validate_upstream_url(self.upstream_url, require_https=False)
        if self.max_body_bytes < 1024 or self.max_body_bytes > 128 * 1024 * 1024:
            raise SecurityError("max_body_bytes must be between 1 KiB and 128 MiB")


class ModelShimRuntime:
    """Manages per-task :class:`AgentRun` scopes and teed upstream ``httpx.AsyncClient``."""

    def __init__(
        self,
        config: ModelShimConfig,
        receipts: Receipts,
        *,
        upstream_client: httpx.AsyncClient | None = None,
        plaintext_log: PlaintextAuditLog | None = None,
    ) -> None:
        self.config = config
        self.receipts = receipts
        self.plaintext_log = plaintext_log
        self._lock = threading.Lock()
        self._runs: dict[str, AgentRun] = {}
        self._copies: dict[str, dict[int, list[tuple[bytes, bytes]]]] = {}
        self._upstream_api_key: str | None = (
            read_secret_file(config.upstream_api_key_file)
            if config.upstream_api_key_file is not None
            else None
        )
        if upstream_client is not None:
            self.client = upstream_client
            self._owns_client = False
        else:
            ssl_ctx = build_client_ssl_context(config.upstream_ca_file)
            self.client = receipts.async_httpx_client(
                verify=ssl_ctx,
                timeout=httpx.Timeout(config.upstream_timeout_s),
                follow_redirects=False,
            )
            self._owns_client = True

    def get_run(self, run_id: str) -> AgentRun:
        clean = sanitize_label_value(run_id, fallback="noca-demo-run")
        with self._lock:
            run = self._runs.get(clean)
            if run is None:
                run = self.receipts.agent_run(run_id=clean)
                self._runs[clean] = run
                self._copies.setdefault(clean, {})
            return run

    def record_copy(
        self,
        run_id: str,
        step: int,
        req_body: bytes,
        resp_body: bytes,
        *,
        path: str = "",
        status_code: int | None = None,
    ) -> None:
        clean = sanitize_label_value(run_id, fallback="noca-demo-run")
        if self.config.retain_reveal_copies:
            with self._lock:
                self._copies.setdefault(clean, {}).setdefault(step, []).append(
                    (req_body, resp_body)
                )
        if self.plaintext_log is not None:
            req_obj: object = _decode_json_or_text(req_body)
            resp_obj: object = _decode_json_or_text(resp_body)
            self.plaintext_log.append(
                seam="model-shim",
                kind="model-turn",
                data={
                    "run_id": clean,
                    "step": step,
                    "path": path,
                    "status_code": status_code,
                    "request": req_obj,
                    "response": resp_obj,
                },
            )

    def reveal_copies(self, run_id: str) -> dict[int, list[tuple[bytes, bytes]]]:
        clean = sanitize_label_value(run_id, fallback="noca-demo-run")
        with self._lock:
            return {
                step: list(pairs)
                for step, pairs in self._copies.get(clean, {}).items()
            }

    async def aclose(self) -> None:
        if self._owns_client:
            await self.client.aclose()


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            cl_int = int(cl)
        except ValueError:
            raise SecurityError("invalid content-length header") from None
        if cl_int < 0:
            raise SecurityError("invalid content-length header")
        if cl_int > max_bytes:
            raise SecurityError("request body exceeds configured limit")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise SecurityError("request body exceeds configured limit")
        chunks.append(chunk)
    return b"".join(chunks)


async def _read_bounded_upstream_body(
    upstream_resp: httpx.Response, max_bytes: int
) -> bytes:
    cl = upstream_resp.headers.get("content-length")
    if cl is not None:
        try:
            cl_int = int(cl)
        except ValueError:
            raise SecurityError("invalid upstream content-length") from None
        if cl_int > max_bytes:
            raise SecurityError("upstream response exceeds configured limit")
    chunks: list[bytes] = []
    total = 0
    async for chunk in upstream_resp.aiter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise SecurityError("upstream response exceeds configured limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _decode_json_or_text(raw: bytes) -> object:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return raw.decode("utf-8", errors="replace")[:4096]


def _filter_outbound_headers(request: Request, upstream_api_key: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in request.headers.items():
        lk = k.lower()
        if lk in HOP_BY_HOP_HEADERS or lk in (
            "authorization",
            "x-api-key",
            "x-noca-task-id",
            "x-ample-run-id",
        ):
            continue
        out[k] = v
    if upstream_api_key:
        out["Authorization"] = f"Bearer {upstream_api_key}"
    return out


def _filter_response_headers(headers: httpx.Headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in HOP_BY_HOP_HEADERS:
            continue
        out[k] = v
    return out


def build_model_shim_app(runtime: ModelShimRuntime) -> Starlette:
    """Build the ASGI app for Seam 1 (host-side NOCA model router shim)."""

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "component": "noca-model-shim"})

    async def proxy_model(request: Request) -> Response:
        if runtime.config.inbound_auth is not None:
            if not runtime.config.inbound_auth.verify_header(
                request.headers.get("authorization")
            ):
                return JSONResponse({"error": "unauthorized"}, status_code=401)

        path = request.url.path
        if path not in _ALLOWED_MODEL_PATHS:
            return JSONResponse({"error": "endpoint_not_allowed"}, status_code=404)

        try:
            target_url = join_upstream_url(
                runtime.config.upstream_url,
                path,
                bytes(request.scope.get("query_string", b"")),
            )
            body = await _read_bounded_body(request, runtime.config.max_body_bytes)
        except SecurityError as exc:
            status = 413 if "exceeds" in str(exc) else 400
            return JSONResponse({"error": str(exc)}, status_code=status)

        raw_run = (
            request.headers.get("x-ample-run-id")
            or request.headers.get("x-noca-task-id")
            or runtime.config.default_run_id
        )
        run = runtime.get_run(raw_run)
        out_headers = _filter_outbound_headers(request, runtime._upstream_api_key)

        is_inference = request.method.upper() == "POST" and path.endswith(
            ("/chat/completions", "/responses")
        )

        if not is_inference:
            # Non-step metadata endpoints (e.g. GET /v1/models) stay inside run.scope()
            with run.scope():
                try:
                    resp = await runtime.client.request(
                        request.method,
                        target_url,
                        headers=out_headers,
                        content=body if body else None,
                    )
                except httpx.HTTPError as exc:
                    return JSONResponse(
                        {"error": f"upstream_error:{type(exc).__name__}"},
                        status_code=502,
                    )
            return Response(
                content=resp.content,
                status_code=resp.status_code,
                headers=_filter_response_headers(resp.headers),
            )

        # Inference call: open a numbered AgentRun step so schema_version="2"
        # statements carry agent_run + agent_step ledger labels automatically.
        with run.step() as step_num:
            try:
                req = runtime.client.build_request(
                    "POST", target_url, headers=out_headers, content=body
                )
                upstream_resp = await runtime.client.send(req, stream=True)
            except httpx.HTTPError as exc:
                return JSONResponse(
                    {"error": f"upstream_error:{type(exc).__name__}"},
                    status_code=502,
                )

            ctype = (upstream_resp.headers.get("content-type") or "").lower()
            resp_headers = _filter_response_headers(upstream_resp.headers)
            resp_headers["X-Ample-Noca-Run-Id"] = run.run_id
            resp_headers["X-Ample-Noca-Step"] = str(step_num)

            if "text/event-stream" in ctype:
                collected: list[bytes] = []

                async def _stream() -> AsyncIterator[bytes]:
                    total = 0
                    try:
                        async for chunk in upstream_resp.aiter_bytes():
                            total += len(chunk)
                            if total <= runtime.config.max_body_bytes:
                                collected.append(chunk)
                            yield chunk
                    finally:
                        with contextlib.suppress(Exception):
                            await upstream_resp.aclose()
                        if total <= runtime.config.max_body_bytes:
                            runtime.record_copy(
                                run.run_id,
                                step_num,
                                body,
                                b"".join(collected),
                                path=path,
                                status_code=upstream_resp.status_code,
                            )

                return StreamingResponse(
                    _stream(),
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                )

            try:
                raw_resp = await _read_bounded_upstream_body(
                    upstream_resp, runtime.config.max_body_bytes
                )
            except SecurityError:
                return JSONResponse(
                    {"error": "upstream_response_too_large"}, status_code=502
                )
            finally:
                with contextlib.suppress(Exception):
                    await upstream_resp.aclose()
            runtime.record_copy(
                run.run_id,
                step_num,
                body,
                raw_resp,
                path=path,
                status_code=upstream_resp.status_code,
            )
            return Response(
                content=raw_resp,
                status_code=upstream_resp.status_code,
                headers=resp_headers,
            )

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await runtime.aclose()

    return Starlette(
        lifespan=lifespan,
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/{path:path}", proxy_model, methods=["GET", "POST"]),
        ],
    )
