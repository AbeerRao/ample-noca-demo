"""Seam 2: Out-of-sandbox HTTPS/Bearer reverse-proxy shim for NOCA target controllers.

Sits in front of NVIDIA NOCA's three target HTTPS controllers:
- Computer controller (``:8000``)
- Browser controller  (``:8001``)
- Terminal controller (``:8002``)

Every caller driving a proxied controller — **NOCA Native, Codex, NOCA Lite mode,
or any third-party agent** — produces an external, tamper-evident, hash-chained
Ample action receipt (``ample-call-statement-v1``, ``wire_kind="OPAQUE"``) recorded
in real time **outside the OpenShell sandbox**, surviving sandbox teardown.

Why controller-boundary receipts are intentionally NOT marked ``tool_run=ample-tool-run-1``:
- Tool-run ``ample-tool-run-1`` records require exact message-level tool-result bytes
  matching the LLM's next ``request_body`` plus the LLM's ``tool_call_id``.
- Target controllers only see raw REST requests/responses (JSON, screenshots,
  observation IDs) without LLM ``tool_call_id``s, and NOCA's runtime formats
  controller outputs before sending them to the model.
- Recording each controller call via :meth:`ample_receipts_client.Recorder.record`
  with canonical JCS action/digest envelopes gives every controller caller
  tamper-evident C1–C4 receipts without causing false ``TOOL_RESULT_DIFFERS``
  failures in ``agent-run``.

Security invariants:
- Fail-closed inbound Bearer auth matching NVIDIA NOCA's ``credential-contract.json``
  (``sha256-v1`` lines + constant-time :func:`hmac.compare_digest`).
- Separate upstream Bearer token loaded from a ``0600`` non-symlink file and
  injected only on the outbound hop (sandbox never holds the real target token).
- Pinned upstream HTTPS URL validated at startup; path traversal & protocol-relative
  paths are refused (zero SSRF).
- Strict TLS 1.2+ certificate verification on both server and client sides (NEVER
  uses ``verify=False``).
- Bounded request/response sizes; raw ``Authorization`` headers are never placed
  in receipts or logs.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ample_receipts_client.capture import BodyForm, Terminal
from ample_receipts_client.record import (
    ReceivedResponse,
    Recorder,
    SentRequest,
)
from ample_noca_demo.plaintext_log import PlaintextAuditLog
from ample_noca_demo.security import (
    DEFAULT_MAX_BODY_BYTES,
    HOP_BY_HOP_HEADERS,
    NocaBearerAuth,
    SecurityError,
    build_client_ssl_context,
    canonical_json_bytes,
    join_upstream_url,
    read_secret_file,
    sanitize_label_value,
    validate_upstream_url,
)

__all__ = [
    "CONTROLLER_KINDS",
    "ControllerProxyConfig",
    "ControllerProxyRuntime",
    "build_controller_proxy_app",
    "extract_controller_evidence",
]

CONTROLLER_KINDS: Final[frozenset[str]] = frozenset({"computer", "browser", "terminal"})
_DOCS_PATHS: Final[frozenset[str]] = frozenset(
    {"/docs", "/docs/oauth2-redirect", "/openapi.json", "/redoc"}
)
_ARTIFACT_FIELDS: Final[tuple[str, ...]] = (
    "screenshot",
    "screenshot_b64",
    "image",
    "image_b64",
    "png_base64",
    "artifact_b64",
)


@dataclass(frozen=True, slots=True)
class ControllerProxyConfig:
    controller_kind: str
    target_name: str
    upstream_url: str
    inbound_auth: NocaBearerAuth
    upstream_token_file: Path
    upstream_ca_file: Path | None = None
    require_https_upstream: bool = True
    public_docs: bool = False
    default_caller_mode: str = "external"
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    upstream_timeout_s: float = 60.0

    def __post_init__(self) -> None:
        if self.controller_kind not in CONTROLLER_KINDS:
            raise SecurityError(
                f"controller_kind must be one of {sorted(CONTROLLER_KINDS)}"
            )
        validate_upstream_url(
            self.upstream_url, require_https=self.require_https_upstream
        )
        if self.max_body_bytes < 1024 or self.max_body_bytes > 128 * 1024 * 1024:
            raise SecurityError("max_body_bytes must be between 1 KiB and 128 MiB")


def _extract_observation_ids(obj: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(obj, dict):
        return out
    for key in ("observation_id", "state_id", "version", "state_version", "session_id"):
        val = obj.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool):
            out[key] = val
    header = obj.get("header")
    if isinstance(header, dict):
        for key in ("state_id", "observation_id", "version"):
            val = header.get(key)
            if isinstance(val, (str, int)) and not isinstance(val, bool):
                out.setdefault(key, val)
    return out


def _extract_artifact_hashes(obj: Any) -> dict[str, str]:
    """Compute SHA-256 digests of embedded base64 screenshots/artifacts without storing raw blobs."""
    digests: dict[str, str] = {}
    if not isinstance(obj, dict):
        return digests
    for field_name in _ARTIFACT_FIELDS:
        val = obj.get(field_name)
        if isinstance(val, str) and val:
            try:
                raw = base64.b64decode(val.encode("ascii"), validate=True)
                digests[field_name] = hashlib.sha256(raw).hexdigest()
            except Exception:
                digests[field_name] = hashlib.sha256(val.encode("utf-8")).hexdigest()
    return digests


def extract_controller_evidence(
    *,
    controller_kind: str,
    target_name: str,
    caller_mode: str,
    method: str,
    path: str,
    status_code: int | None,
    request_body: bytes,
    response_body: bytes | None,
    response_content_type: str | None = None,
) -> tuple[bytes, bytes]:
    """Build canonical JCS request & response evidence envelopes for one controller call."""
    req_json: Any = None
    if request_body:
        with contextlib.suppress(UnicodeDecodeError, ValueError):
            req_json = json.loads(request_body.decode("utf-8"))

    resp_json: Any = None
    if response_body:
        with contextlib.suppress(UnicodeDecodeError, ValueError):
            resp_json = json.loads(response_body.decode("utf-8"))

    req_envelope: dict[str, Any] = {
        "schema": "ample-noca-controller-request-v1",
        "controller": controller_kind,
        "target": target_name,
        "caller_mode": caller_mode,
        "method": method.upper(),
        "path": path,
        "request_body_sha256": hashlib.sha256(request_body).hexdigest(),
        "request_body_bytes": len(request_body),
        "observation_ref": _extract_observation_ids(req_json),
    }

    resp_envelope: dict[str, Any] = {
        "schema": "ample-noca-controller-response-v1",
        "controller": controller_kind,
        "target": target_name,
        "status_code": status_code,
        "response_content_type": response_content_type or "",
        "response_body_sha256": (
            hashlib.sha256(response_body).hexdigest()
            if response_body is not None
            else None
        ),
        "response_body_bytes": len(response_body) if response_body is not None else 0,
        "observation_out": _extract_observation_ids(resp_json),
        "artifact_sha256": _extract_artifact_hashes(resp_json),
    }
    if (
        response_body is not None
        and response_content_type
        and response_content_type.lower().startswith("image/")
    ):
        resp_envelope["artifact_sha256"]["raw_image"] = hashlib.sha256(
            response_body
        ).hexdigest()

    return canonical_json_bytes(req_envelope), canonical_json_bytes(resp_envelope)


class ControllerProxyRuntime:
    """Holds verified upstream client, NOCA auth verifier, and Ample ``Recorder``."""

    def __init__(
        self,
        config: ControllerProxyConfig,
        recorder: Recorder,
        *,
        upstream_client: httpx.AsyncClient | None = None,
        plaintext_log: PlaintextAuditLog | None = None,
    ) -> None:
        self.config = config
        self.recorder = recorder
        self.plaintext_log = plaintext_log
        self._upstream_token = read_secret_file(config.upstream_token_file)
        self.recorded_actions: list[dict[str, Any]] = []
        if upstream_client is not None:
            self.client = upstream_client
            self._owns_client = False
        else:
            ssl_ctx = build_client_ssl_context(config.upstream_ca_file)
            self.client = httpx.AsyncClient(
                verify=ssl_ctx,
                timeout=httpx.Timeout(config.upstream_timeout_s),
                follow_redirects=False,
            )
            self._owns_client = True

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


async def _read_bounded_upstream_response(
    upstream_resp: httpx.Response, max_bytes: int
) -> bytes:
    cl = upstream_resp.headers.get("content-length")
    if cl is not None:
        try:
            cl_int = int(cl)
        except ValueError:
            raise SecurityError("invalid upstream content-length") from None
        if cl_int > max_bytes:
            raise SecurityError("upstream response exceeds proxy size cap")
    chunks: list[bytes] = []
    total = 0
    async for chunk in upstream_resp.aiter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise SecurityError("upstream response exceeds proxy size cap")
        chunks.append(chunk)
    return b"".join(chunks)


def build_controller_proxy_app(runtime: ControllerProxyRuntime) -> Starlette:
    """Build the ASGI app for Seam 2 (NOCA HTTPS controller reverse-proxy shim)."""

    async def proxy_controller(request: Request) -> Response:
        path = request.url.path
        is_docs = path in _DOCS_PATHS and request.method.upper() == "GET"

        # Fail-closed NOCA sha256-v1 Bearer authentication on every non-docs call.
        if not (is_docs and runtime.config.public_docs):
            if not runtime.config.inbound_auth.verify_header(
                request.headers.get("authorization")
            ):
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)

        try:
            target_url = join_upstream_url(
                runtime.config.upstream_url,
                path,
                bytes(request.scope.get("query_string", b"")),
            )
            req_body = await _read_bounded_body(request, runtime.config.max_body_bytes)
        except SecurityError as exc:
            status = 413 if "exceeds" in str(exc) else 400
            return JSONResponse({"detail": str(exc)}, status_code=status)

        out_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP_HEADERS or lk in (
                "authorization",
                "x-noca-caller-mode",
                "x-noca-task-id",
            ):
                continue
            out_headers[k] = v
        out_headers["Authorization"] = f"Bearer {runtime._upstream_token}"

        caller_mode = sanitize_label_value(
            request.headers.get("x-noca-caller-mode") or runtime.config.default_caller_mode,
            fallback="external",
        )
        noca_task = request.headers.get("x-noca-task-id")

        t_req_us = time.time_ns() // 1000
        upstream_resp: httpx.Response | None = None
        transport_err: str | None = None
        oversized_upstream = False
        try:
            up_req = runtime.client.build_request(
                request.method,
                target_url,
                headers=out_headers,
                content=req_body if req_body else None,
            )
            upstream_resp = await runtime.client.send(up_req, stream=True)
            t_resp_us = time.time_ns() // 1000
            try:
                raw_resp = await _read_bounded_upstream_response(
                    upstream_resp, runtime.config.max_body_bytes
                )
            except SecurityError:
                oversized_upstream = True
                raw_resp = None
            finally:
                with contextlib.suppress(Exception):
                    await upstream_resp.aclose()
        except httpx.HTTPError as exc:
            t_resp_us = time.time_ns() // 1000
            raw_resp = None
            transport_err = type(exc).__name__

        if oversized_upstream:
            return JSONResponse(
                {"detail": "upstream response exceeds proxy size cap"},
                status_code=502,
            )

        t_end_us = time.time_ns() // 1000

        # Skip receipt recording only for unauthenticated OpenAPI/docs probes.
        if not is_docs:
            req_env, resp_env = extract_controller_evidence(
                controller_kind=runtime.config.controller_kind,
                target_name=runtime.config.target_name,
                caller_mode=caller_mode,
                method=request.method,
                path=path,
                status_code=(
                    upstream_resp.status_code if upstream_resp is not None else None
                ),
                request_body=req_body,
                response_body=raw_resp,
                response_content_type=(
                    upstream_resp.headers.get("content-type")
                    if upstream_resp is not None
                    else None
                ),
            )
            labels: dict[str, str] = {
                "noca_seam": "controller-proxy",
                "controller": runtime.config.controller_kind,
                "noca_target": sanitize_label_value(runtime.config.target_name),
                "caller_mode": caller_mode,
            }
            if noca_task:
                labels["noca_task"] = sanitize_label_value(noca_task)

            # Record via Ample's Recorder (OPAQUE, never carries raw Authorization header).
            sent = SentRequest(
                method=request.method.upper(),
                url=target_url,
                headers=[("content-type", "application/json")],
                body=req_env,
                body_form=BodyForm.DECODED,
            )
            if upstream_resp is None:
                rec_resp = None
                term = Terminal.TRANSPORT_FAILURE
            else:
                rec_resp = ReceivedResponse(
                    status=upstream_resp.status_code,
                    headers=[("content-type", "application/json")],
                    body=resp_env,
                    body_form=BodyForm.DECODED,
                )
                term = (
                    Terminal.HTTP_ERROR
                    if upstream_resp.status_code >= 400
                    else Terminal.COMPLETED
                )
            rec_res = runtime.recorder.record(
                sent,
                rec_resp,
                terminal=term,
                request_epoch_us=t_req_us,
                response_epoch_us=t_resp_us,
                end_epoch_us=t_end_us,
                labels=labels,
            )
            action_rec = {
                "attempt_id": rec_res.attempt_id,
                "controller": runtime.config.controller_kind,
                "method": request.method.upper(),
                "path": path,
                "status_code": (
                    upstream_resp.status_code if upstream_resp is not None else None
                ),
                "caller_mode": caller_mode,
                "noca_task": noca_task,
                "request_envelope": json.loads(req_env.decode("utf-8")),
                "response_envelope": json.loads(resp_env.decode("utf-8")),
            }
            runtime.recorded_actions.append(action_rec)
            if runtime.plaintext_log is not None:
                req_parsed: Any = None
                resp_parsed: Any = None
                if req_body:
                    with contextlib.suppress(UnicodeDecodeError, ValueError):
                        req_parsed = json.loads(req_body.decode("utf-8"))
                if raw_resp:
                    with contextlib.suppress(UnicodeDecodeError, ValueError):
                        resp_parsed = json.loads(raw_resp.decode("utf-8"))
                runtime.plaintext_log.append(
                    seam="controller-proxy",
                    kind="controller-action",
                    data={
                        "attempt_id": rec_res.attempt_id,
                        "controller": runtime.config.controller_kind,
                        "target": runtime.config.target_name,
                        "caller_mode": caller_mode,
                        "noca_task": noca_task,
                        "method": request.method.upper(),
                        "path": path,
                        "status_code": (
                            upstream_resp.status_code
                            if upstream_resp is not None
                            else None
                        ),
                        "request": req_parsed,
                        "response": resp_parsed,
                        "artifact_sha256": action_rec["response_envelope"].get(
                            "artifact_sha256", {}
                        ),
                    },
                )

        if upstream_resp is None:
            return JSONResponse(
                {"detail": f"upstream_unreachable:{transport_err}"},
                status_code=502,
            )

        resp_headers = {
            k: v
            for k, v in upstream_resp.headers.items()
            if k.lower() not in HOP_BY_HOP_HEADERS
        }
        return Response(
            content=raw_resp or b"",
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
            Route(
                "/{path:path}",
                proxy_controller,
                methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
            )
        ],
    )
