"""Reproducible end-to-end demo: real NVIDIA NOCA schemas + Ample offline verification.

Runs a completely self-contained, real-TLS scenario on loopback (127.0.0.1):
1. Starts a local Apache-2.0 ``DemoLedger`` (C1 + C2) and initializes a real
   ``ample-receipts-client`` folder (0600 keys).
2. Starts a mock OpenAI-compatible upstream (2-step tool-calling conversation)
   and Seam 1 (``model_shim``) using ``ample-receipts-client`` ``AgentRun``.
3. Generates a dev CA + leaf TLS certificate (TLS 1.2+), starts a real-TLS
   NOCA target controller mock enforcing NOCA ``sha256-v1`` Bearer auth, and
   starts Seam 2 (HTTPS ``controller_proxy``) with separate sandbox vs. target
   tokens.
4. Executes a realistic NOCA Native 2-step task:
   - Step 1 model call proposes a tool call (``call_noca_click_1``).
   - Seam 3a seals an operator-host human approval receipt.
   - Seam 2 proxies the HTTPS controller call, hashing the returned PNG
     screenshot and recording an out-of-sandbox action receipt.
   - Step 2 model call answers ``call_noca_click_1`` and cites the observation.
5. Writes a real NVIDIA NOCA ``tasks.sqlite3`` (exact ``PRAGMA user_version = 1``
   schema from ``noca_agent.store.Store``), exports it read-only via Seam 3b,
   and cross-checks untrusted sandbox claims against out-of-sandbox host
   approvals and controller receipts.
6. Destroys the simulated OpenShell sandbox directory (deleting ``tasks.sqlite3``).
7. Runs a second pass simulating **NOCA Lite / external agent** against the same
   HTTPS ``controller_proxy``, proving external receipts continue across callers
   and survive teardown.
8. Flushes receipts, exports ``ample-receipt-bundle-v1`` + out-of-band keys +
   ``reveal/`` manifest, runs real ``python -m ample_replay.verify`` (``bundle
   --report``, ``agent-run``, ``reveal-call``), and executes a 1-byte tamper drill
   confirming exit code 1 (``FINDINGS`` + ``REVEAL_MISMATCH``).

Security invariant: ZERO private keys, salt keys, or API tokens are written into
the exported ``out_dir`` — only public keys, the bundle, sanitized demo reveals,
the offline HTML report, and a JSON summary.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

import ample_receipts_client as ar
from ample_receipts_client.run_reveal import write_run_reveal
from ample_receipts_client.salts import load_salt_key_file
from ample_receipts_client.tool_run import ToolIdentity
from ample_noca_demo.approval_wrapper import record_host_approval
from ample_noca_demo.controller_proxy import (
    ControllerProxyConfig,
    ControllerProxyRuntime,
    build_controller_proxy_app,
)
from ample_noca_demo.local_ledger import DemoLedger, build_demo_ledger_app
from ample_noca_demo.model_shim import (
    ModelShimConfig,
    ModelShimRuntime,
    build_model_shim_app,
)
from ample_noca_demo.plaintext_log import PlaintextAuditLog
from ample_noca_demo.security import (
    NocaBearerAuth,
    SecurityError,
    build_client_ssl_context,
    generate_dev_tls_bundle,
    hash_token_sha256_v1,
    write_atomic_0600,
)
from ample_noca_demo.task_exporter import (
    cross_check_task,
    export_noca_tasks_sqlite,
)

__all__ = [
    "DemoResult",
    "TamperDrillResult",
    "create_real_noca_tasks_sqlite",
    "run_demo",
    "run_tamper_drill",
]

# Minimal valid 1x1 PNG bytes for realistic screenshot hashing in the demo.
_DEMO_PNG_BYTES: bytes = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


@dataclass(frozen=True, slots=True)
class TamperDrillResult:
    bundle_clean_rc: int
    bundle_tampered_rc: int
    reveal_clean_rc: int
    reveal_tampered_rc: int
    ok: bool


@dataclass(frozen=True, slots=True)
class DemoResult:
    out_dir: Path
    bundle_dir: Path
    ledger_keys_file: Path
    client_keys_file: Path
    reveal_manifest: Path
    report_html: Path
    plaintext_log_file: Path
    sample_receipt_f1: Path
    run_id: str
    cross_check_ok: bool
    bundle_verify_rc: int
    agent_run_verify_rc: int
    reveal_call_verify_rc: int
    tamper_drill: TamperDrillResult


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _BgServer:
    """Runs a Uvicorn ASGI app on 127.0.0.1 in a daemon thread with clean shutdown."""

    def __init__(
        self,
        app: Starlette,
        *,
        port: int,
        ssl_certfile: Path | None = None,
        ssl_keyfile: Path | None = None,
    ) -> None:
        self.port = port
        self.scheme = "https" if ssl_certfile is not None else "http"
        self.base_url = f"{self.scheme}://127.0.0.1:{port}"
        cfg = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            ssl_certfile=str(ssl_certfile) if ssl_certfile else None,
            ssl_keyfile=str(ssl_keyfile) if ssl_keyfile else None,
        )
        self._server = uvicorn.Server(cfg)
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def start(self, *, timeout_s: float = 10.0) -> None:
        self._thread.start()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self._server.started:
                return
            time.sleep(0.02)
        raise RuntimeError(f"server on {self.base_url} failed to start in time")

    def stop(self) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)


def _build_mock_openai_app() -> Starlette:
    """Deterministic OpenAI-compatible model upstream for the 2-step NOCA Native task."""

    async def chat_completions(request: Request) -> JSONResponse:
        body = await request.json()
        messages = body.get("messages") or []
        has_tool_result = any(
            isinstance(m, dict) and m.get("role") == "tool" for m in messages
        )
        if not has_tool_result:
            # Step 1: propose a tool call requiring human approval on the workstation.
            return JSONResponse(
                {
                    "id": "chatcmpl-noca-step-1",
                    "object": "chat.completion",
                    "created": 1797720001,
                    "model": "nvidia/nemotron-noca-demo",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_noca_click_1",
                                        "type": "function",
                                        "function": {
                                            "name": "computer_click_and_verify",
                                            "arguments": json.dumps(
                                                {
                                                    "x": 640,
                                                    "y": 360,
                                                    "observation_id": "obs-initial-001",
                                                },
                                                separators=(",", ":"),
                                            ),
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 82, "completion_tokens": 34, "total_tokens": 116},
                }
            )
        # Step 2: evidence-gated completion citing the verified observation ID.
        return JSONResponse(
            {
                "id": "chatcmpl-noca-step-2",
                "object": "chat.completion",
                "created": 1797720005,
                "model": "nvidia/nemotron-noca-demo",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": (
                                "Completed: clicked target button and verified confirmation "
                                "state via observation obs-after-click-002."
                            ),
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 144, "completion_tokens": 22, "total_tokens": 166},
            }
        )

    return Starlette(
        routes=[Route("/v1/chat/completions", chat_completions, methods=["POST"])]
    )


def _build_mock_noca_controller_app(auth: NocaBearerAuth) -> Starlette:
    """Mock NOCA target HTTPS controller enforcing real NOCA ``sha256-v1`` Bearer auth."""

    async def handle_click(request: Request) -> JSONResponse:
        if not auth.verify_header(request.headers.get("authorization")):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        payload = await request.json()
        return JSONResponse(
            {
                "status": "ok",
                "action": "click",
                "x": payload.get("x"),
                "y": payload.get("y"),
                "observation_id": "obs-after-click-002",
                "state_version": 2,
                "screenshot_b64": base64.b64encode(_DEMO_PNG_BYTES).decode("ascii"),
            }
        )

    async def handle_screenshot(request: Request) -> JSONResponse:
        if not auth.verify_header(request.headers.get("authorization")):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        return JSONResponse(
            {
                "status": "ok",
                "observation_id": "obs-lite-003",
                "state_version": 3,
                "screenshot_b64": base64.b64encode(_DEMO_PNG_BYTES).decode("ascii"),
            }
        )

    return Starlette(
        routes=[
            Route("/mouse/click", handle_click, methods=["POST"]),
            Route("/screenshot/screen", handle_screenshot, methods=["POST"]),
        ]
    )


def create_real_noca_tasks_sqlite(
    sandbox_dir: Path,
    *,
    task_id: str,
    approval_request_id: str,
    observation_id: str,
    approval_decision: str = "approve",
) -> tuple[Path, Path]:
    """Create a real NVIDIA NOCA ``tasks.sqlite3`` (exact ``Store`` schema, ``user_version=1``)."""
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = sandbox_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    shot_file = artifacts_dir / "after-click.png"
    shot_file.write_bytes(_DEMO_PNG_BYTES)

    db_path = sandbox_dir / "tasks.sqlite3"
    conn = sqlite3.connect(db_path)
    try:
        # Exact DDL copied from NVIDIA/NOCA agent/src/noca_agent/store.py (PRAGMA user_version = 1).
        for ddl in (
            "CREATE TABLE tasks (id TEXT PRIMARY KEY, query TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL, plan TEXT NOT NULL DEFAULT '[]', used_requests INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, final TEXT, owner TEXT)",
            "CREATE TABLE steps (task_id TEXT NOT NULL REFERENCES tasks(id), id TEXT NOT NULL, revision INTEGER NOT NULL, result TEXT NOT NULL, PRIMARY KEY(task_id,id,revision))",
            "CREATE TABLE requests (task_id TEXT NOT NULL REFERENCES tasks(id), id TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', response TEXT, PRIMARY KEY(task_id,id))",
            "CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL REFERENCES tasks(id), kind TEXT NOT NULL, payload TEXT NOT NULL)",
            "CREATE INDEX task_events ON events(task_id,seq)",
            "PRAGMA user_version=1",
        ):
            conn.execute(ddl)

        conn.execute(
            "INSERT INTO tasks (id, query, mode, status, plan, used_requests, revision, final, owner) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                task_id,
                "Click the deployment confirmation button and verify the status banner.",
                "native",
                "succeeded",
                json.dumps([{"id": "step-1", "goal": "click confirmation and capture observation"}]),
                2,
                1,
                json.dumps(
                    {
                        "status": "succeeded",
                        "summary": "Verified target button click via observation obs-after-click-002.",
                        "cited_observations": [observation_id],
                    }
                ),
                None,
            ),
        )
        conn.execute(
            "INSERT INTO steps (task_id, id, revision, result) VALUES (?, ?, ?, ?)",
            (
                task_id,
                "step-1",
                1,
                json.dumps(
                    {
                        "output": {"status": "done", "observation_id": observation_id},
                        "observations": [
                            {
                                "observation_id": observation_id,
                                "tool": "computer_click_and_verify",
                                "screenshot": "after-click.png",
                            }
                        ],
                    }
                ),
            ),
        )
        conn.execute(
            "INSERT INTO requests (task_id, id, kind, payload, status, response) VALUES (?, ?, ?, ?, ?, ?)",
            (
                task_id,
                approval_request_id,
                "approval",
                json.dumps(
                    {
                        "approvals": [
                            {
                                "tool": "computer_click_and_verify",
                                "arguments": {"x": 640, "y": 360, "observation_id": "obs-initial-001"},
                            }
                        ]
                    }
                ),
                "responded",
                json.dumps({"decision": approval_decision}),
            ),
        )
        for ev_kind, ev_payload in (
            ("created", {"mode": "native"}),
            ("request_queued", {"request_id": approval_request_id}),
            ("response_recorded", {"request_id": approval_request_id, "decision": approval_decision}),
            ("audit", {"observation_id": observation_id, "outcome": "verified"}),
        ):
            conn.execute(
                "INSERT INTO events (task_id, kind, payload) VALUES (?, ?, ?)",
                (task_id, ev_kind, json.dumps(ev_payload)),
            )
        conn.commit()
    finally:
        conn.close()
    return db_path, artifacts_dir


def _run_verifier(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    # Strict argv execution of current interpreter's ample_replay.verify (shell=False).
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "ample_replay.verify", *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        check=False,
        shell=False,
    )


def run_tamper_drill(
    *,
    bundle_dir: Path,
    ledger_keys_file: Path,
    client_keys_file: Path,
    reveal_dir: Path,
    run_id: str,
) -> TamperDrillResult:
    """Verify clean bundle + reveal, then flip 1 byte in copies and assert tamper detection."""
    clean_bundle = _run_verifier(
        [
            "bundle",
            "--keys",
            str(ledger_keys_file),
            "--client-keys",
            str(client_keys_file),
            str(bundle_dir),
        ]
    )
    clean_run = _run_verifier(
        [
            "agent-run",
            "--keys",
            str(ledger_keys_file),
            "--client-keys",
            str(client_keys_file),
            "--run",
            run_id,
            "--manifest",
            str(reveal_dir / "manifest.json"),
            str(bundle_dir),
        ]
    )

    with tempfile.TemporaryDirectory(prefix="ample-noca-tamper-") as tmp_str:
        tmp = Path(tmp_str)
        bad_bundle = tmp / "bundle-tampered"
        shutil.copytree(bundle_dir, bad_bundle)
        rfile = bad_bundle / "receipts.jsonl"
        raw = bytearray(rfile.read_bytes())
        # Flip 1 byte in the last receipt line (not the trailing newline).
        flip_idx = max(0, len(raw) - 5)
        raw[flip_idx] ^= 0x01
        rfile.write_bytes(bytes(raw))

        tampered_bundle = _run_verifier(
            [
                "bundle",
                "--keys",
                str(ledger_keys_file),
                "--client-keys",
                str(client_keys_file),
                str(bad_bundle),
            ]
        )

        bad_reveal = tmp / "reveal-tampered"
        shutil.copytree(reveal_dir, bad_reveal)
        manifest_doc = json.loads((bad_reveal / "manifest.json").read_text(encoding="utf-8"))
        # Tamper 1 byte inside the revealed request_body (byte part -> triggers REVEAL_MISMATCH, exit 1).
        step0_reveals = manifest_doc["steps"][0]["reveals"]
        part_entry = step0_reveals.get("request_body") or next(iter(step0_reveals.values()))
        data_path = bad_reveal / part_entry["data_file"]
        d_raw = bytearray(data_path.read_bytes())
        # Flip one ASCII letter deterministically so the file remains valid UTF-8.
        for idx, b in enumerate(d_raw):
            if 65 <= b <= 90 or 97 <= b <= 122:
                d_raw[idx] = b ^ 0x01
                break
        data_path.write_bytes(bytes(d_raw))

        tampered_run = _run_verifier(
            [
                "agent-run",
                "--keys",
                str(ledger_keys_file),
                "--client-keys",
                str(client_keys_file),
                "--run",
                run_id,
                "--manifest",
                str(bad_reveal / "manifest.json"),
                str(bundle_dir),
            ]
        )

    ok = (
        clean_bundle.returncode == 0
        and clean_run.returncode == 0
        and tampered_bundle.returncode == 1
        and tampered_run.returncode == 1
    )
    return TamperDrillResult(
        bundle_clean_rc=clean_bundle.returncode,
        bundle_tampered_rc=tampered_bundle.returncode,
        reveal_clean_rc=clean_run.returncode,
        reveal_tampered_rc=tampered_run.returncode,
        ok=ok,
    )


def _prepare_output_dir(out_dir: Path, *, force: bool) -> Path:
    resolved = out_dir.resolve()
    forbidden = {resolved.anchor, str(Path.home().resolve()), str(Path.cwd().resolve())}
    if str(resolved) in forbidden or resolved.parent == resolved:
        raise SecurityError(f"refusing to write demo output directly to protected path: {resolved}")
    if resolved.exists():
        if not resolved.is_dir():
            raise SecurityError(f"output path exists and is not a directory: {resolved}")
        if any(resolved.iterdir()):
            if not force:
                raise SecurityError(
                    f"output directory {resolved} is not empty (pass --force to overwrite)"
                )
            shutil.rmtree(resolved)
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def run_demo(out_dir: Path, *, run_id: str = "noca-task-001", force: bool = False) -> DemoResult:
    """Run the full end-to-end NOCA + Ample offline verification demo into ``out_dir``."""
    out_dir = _prepare_output_dir(out_dir, force=force)

    with tempfile.TemporaryDirectory(prefix="ample-noca-demo-work-") as work_str:
        work = Path(work_str)
        os.chmod(work, 0o700)

        # 1. Start DemoLedger + mock OpenAI upstream.
        ledger = DemoLedger(issuer="ample-noca-demo-local", tenant="noca-demo")
        ledger_srv = _BgServer(build_demo_ledger_app(ledger), port=_free_port())
        openai_srv = _BgServer(_build_mock_openai_app(), port=_free_port())
        ledger_srv.start()
        openai_srv.start()

        # 2. Generate real TLS 1.2+ certs (CA + target controller + proxy).
        tls_dir = work / "tls"
        ca_cert_path, srv_cert_path, srv_key_path = generate_dev_tls_bundle(
            tls_dir, dns_names=("localhost",), ip_addrs=("127.0.0.1",)
        )

        # Separate NOCA sha256-v1 tokens: sandbox token != real target controller token!
        sandbox_token = "noca_sandbox_" + secrets.token_urlsafe(24)
        target_token = "noca_target_" + secrets.token_urlsafe(24)
        sandbox_hashes = work / "sandbox-tokens.sha256"
        target_hashes = work / "target-tokens.sha256"
        target_token_file = work / "target-token.secret"
        write_atomic_0600(
            sandbox_hashes, (hash_token_sha256_v1(sandbox_token) + "\n").encode("ascii")
        )
        write_atomic_0600(
            target_hashes, (hash_token_sha256_v1(target_token) + "\n").encode("ascii")
        )
        write_atomic_0600(target_token_file, (target_token + "\n").encode("ascii"))

        target_auth = NocaBearerAuth.from_file(target_hashes)
        proxy_auth = NocaBearerAuth.from_file(sandbox_hashes)

        controller_srv = _BgServer(
            _build_mock_noca_controller_app(target_auth),
            port=_free_port(),
            ssl_certfile=srv_cert_path,
            ssl_keyfile=srv_key_path,
        )
        controller_srv.start()

        # 3. Initialize real ample-receipts-client folder (0600 secrets kept inside work dir only).
        receipts_dir = work / "receipts-folder"
        ledger.init_client_folder(receipts_dir, service_root_url=ledger_srv.base_url)
        receipts = ar.setup(
            dir=receipts_dir,
            statement_version=2,
            at_exit=False,
        )
        assert receipts.tool_recorder is not None

        # 4. Start Seam 1 (Model Shim) and Seam 2 (HTTPS Controller Proxy).
        # Host-side readable plaintext audit log (strictly outside bundle/, redacted).
        plaintext_log_file = out_dir / "plaintext-log.jsonl"
        plog = PlaintextAuditLog(
            plaintext_log_file,
            owner_only=False,
            extra_secrets=(sandbox_token, target_token, ledger.api_key),
        )

        model_runtime = ModelShimRuntime(
            ModelShimConfig(
                upstream_url=openai_srv.base_url,
                default_run_id=run_id,
                retain_reveal_copies=True,
            ),
            receipts,
            plaintext_log=plog,
        )
        model_srv = _BgServer(build_model_shim_app(model_runtime), port=_free_port())
        model_srv.start()

        ctrl_runtime = ControllerProxyRuntime(
            ControllerProxyConfig(
                controller_kind="computer",
                target_name="workstation-01",
                upstream_url=controller_srv.base_url,
                inbound_auth=proxy_auth,
                upstream_token_file=target_token_file,
                upstream_ca_file=ca_cert_path,
                require_https_upstream=True,
                default_caller_mode="native",
            ),
            receipts.tool_recorder,
            plaintext_log=plog,
        )
        proxy_srv = _BgServer(
            build_controller_proxy_app(ctrl_runtime),
            port=_free_port(),
            ssl_certfile=srv_cert_path,
            ssl_keyfile=srv_key_path,
        )
        proxy_srv.start()

        try:
            tls_client_ctx = build_client_ssl_context(ca_cert_path)
            with (
                httpx.Client(timeout=15.0) as http_client,
                httpx.Client(verify=tls_client_ctx, timeout=15.0) as https_client,
            ):
                # --- Scenario Step 1: NOCA Native model call 1 (proposes tool call) ---
                step1_req = {
                    "model": "nvidia/nemotron-noca-demo",
                    "messages": [
                        {
                            "role": "user",
                            "content": "Click the deployment confirmation button and verify the status banner.",
                        }
                    ],
                }
                r1 = http_client.post(
                    f"{model_srv.base_url}/v1/chat/completions",
                    headers={"X-Noca-Task-Id": run_id},
                    json=step1_req,
                )
                r1.raise_for_status()
                step1_body = r1.json()
                assistant_msg = step1_body["choices"][0]["message"]

                # --- Scenario Step 2: Operator-host human approval (Seam 3a) ---
                approval_req_id = "req-approve-001"
                approval = record_host_approval(
                    receipts.tool_recorder,
                    target="workstation-01",
                    task_id=run_id,
                    request_id=approval_req_id,
                    decision="approve",
                    operator="demo-sec-engineer",
                    pending_request_payload={
                        "approvals": [
                            {
                                "tool": "computer_click_and_verify",
                                "arguments": {
                                    "x": 640,
                                    "y": 360,
                                    "observation_id": "obs-initial-001",
                                },
                            }
                        ]
                    },
                    dry_run=True,
                    plaintext_log=plog,
                )

                # --- Scenario Step 3: HTTPS Controller execution via Seam 2 ---
                c1 = https_client.post(
                    f"{proxy_srv.base_url}/mouse/click",
                    headers={
                        "Authorization": f"Bearer {sandbox_token}",
                        "X-Noca-Caller-Mode": "native",
                        "X-Noca-Task-Id": run_id,
                    },
                    json={"x": 640, "y": 360, "observation_id": "obs-initial-001"},
                )
                c1.raise_for_status()
                click_out = c1.json()
                obs_id = str(click_out["observation_id"])

                # Record the tool execution bound to the AgentRun (manifest-2 verification).
                tool_result_content = json.dumps(
                    {
                        "status": "ok",
                        "observation_id": obs_id,
                        "state_version": 2,
                    },
                    separators=(",", ":"),
                )
                tool_rec = receipts.tool_run_recorder(
                    model_runtime.get_run(run_id), retain_copies=True
                )
                tool_rec.record(
                    1,
                    "call_noca_click_1",
                    tool_result_content,
                    tool=ToolIdentity(
                        module="ample_noca_demo.controller_proxy",
                        qualname="computer_click_and_verify",
                    ),
                    arguments=json.dumps(
                        {"x": 640, "y": 360, "observation_id": "obs-initial-001"},
                        separators=(",", ":"),
                    ),
                )

                # --- Scenario Step 4: NOCA Native model call 2 (answers tool call) ---
                step2_req = {
                    "model": "nvidia/nemotron-noca-demo",
                    "messages": [
                        step1_req["messages"][0],
                        assistant_msg,
                        {
                            "role": "tool",
                            "tool_call_id": "call_noca_click_1",
                            "content": tool_result_content,
                        },
                    ],
                }
                r2 = http_client.post(
                    f"{model_srv.base_url}/v1/chat/completions",
                    headers={"X-Noca-Task-Id": run_id},
                    json=step2_req,
                )
                r2.raise_for_status()

                # --- Scenario Step 5: Real NOCA tasks.sqlite3 export + cross-check (Seam 3b) ---
                sandbox_dir = work / "openshell-sandbox"
                tasks_db, artifacts_dir = create_real_noca_tasks_sqlite(
                    sandbox_dir,
                    task_id=run_id,
                    approval_request_id=approval_req_id,
                    observation_id=obs_id,
                )
                export_summary = export_noca_tasks_sqlite(
                    tasks_db,
                    receipts.tool_recorder,
                    task_id=run_id,
                    artifacts_root=artifacts_dir,
                    plaintext_log=plog,
                )
                xcheck = cross_check_task(
                    sandbox_summary=export_summary,
                    host_approvals=[approval.envelope],
                    controller_actions=ctrl_runtime.recorded_actions,
                )

                # --- Scenario Step 6: Destroy OpenShell sandbox (deletes tasks.sqlite3) ---
                shutil.rmtree(sandbox_dir)
                assert not tasks_db.exists()

                # --- Scenario Step 7: NOCA Lite / External agent pass via Seam 2 ---
                c2 = https_client.post(
                    f"{proxy_srv.base_url}/screenshot/screen",
                    headers={
                        "Authorization": f"Bearer {sandbox_token}",
                        "X-Noca-Caller-Mode": "lite",
                        "X-Noca-Task-Id": "noca-lite-session-001",
                    },
                    json={},
                )
                c2.raise_for_status()
        finally:
            proxy_srv.stop()
            model_srv.stop()
            controller_srv.stop()
            receipts.close()
            openai_srv.stop()
            ledger_srv.stop()

        # --- Export bundle + out-of-band public keys (NO private keys exported!) ---
        bundle_dir = out_dir / "bundle"
        _, exported_ledger_keys, exported_client_keys = ledger.export_bundle(bundle_dir)
        keys_out = out_dir / "keys"
        keys_out.mkdir(parents=True, exist_ok=True)
        ledger_keys_file = keys_out / "ledger-public-keys.json"
        client_keys_file = keys_out / "client-public-keys.json"
        held_acks_file = keys_out / "held-acks.jsonl"
        shutil.copyfile(exported_ledger_keys, ledger_keys_file)
        shutil.copyfile(exported_client_keys, client_keys_file)
        if receipts.held_acks_file.exists():
            shutil.copyfile(receipts.held_acks_file, held_acks_file)
        # Clean up sibling temp keys folder created by export_bundle
        shutil.rmtree(exported_ledger_keys.parent, ignore_errors=True)

        # --- Write offline reveal manifest (OUTSIDE bundle_dir, never contains salt.key) ---
        salt_key = load_salt_key_file(receipts_dir / "salt.key")
        reveal_dir = out_dir / "reveal"
        reveal_manifest = write_run_reveal(
            reveal_dir,
            receipts=ledger.receipt_payloads(),
            run_id=run_id,
            salt_key=salt_key,
            copies=model_runtime.reveal_copies(run_id),
            tool_copies=tool_rec.copies(),
        )

        # --- Write one sample receipt F1 payload for standalone `reveal-call` verification ---
        manifest_doc = json.loads(reveal_manifest.read_text(encoding="utf-8"))
        step1_sid = manifest_doc["steps"][0]["statement_id"]
        sample_receipt_f1 = out_dir / "sample-reveal-receipt.f1"
        matched_f1 = ""
        for f1_text in ledger.receipt_payloads():
            if step1_sid in f1_text or _receipt_has_statement_id(f1_text, step1_sid):
                matched_f1 = f1_text
                break
        if not matched_f1:
            raise RuntimeError(f"could not locate call receipt for statement_id={step1_sid}")
        sample_receipt_f1.write_text(matched_f1, encoding="utf-8")

        # --- Run real offline verifier checks (relative paths avoid local username leaks) ---
        report_html = out_dir / "audit-report.html"
        rel_base = out_dir.parent
        rel = lambda p: str(p.relative_to(rel_base))  # noqa: E731
        held_args = ["--held-acks", rel(held_acks_file)] if held_acks_file.exists() else []
        v_bundle = _run_verifier(
            [
                "bundle",
                "--keys",
                rel(ledger_keys_file),
                "--client-keys",
                rel(client_keys_file),
                *held_args,
                "--report",
                rel(report_html),
                rel(bundle_dir),
            ],
            cwd=rel_base,
        )
        v_run = _run_verifier(
            [
                "agent-run",
                "--keys",
                rel(ledger_keys_file),
                "--client-keys",
                rel(client_keys_file),
                *held_args,
                "--run",
                run_id,
                "--manifest",
                rel(reveal_manifest),
                rel(bundle_dir),
            ],
            cwd=rel_base,
        )
        step1_parsed = manifest_doc["steps"][0]["reveals"]["parsed_answer"]
        v_reveal = _run_verifier(
            [
                "reveal-call",
                "--receipt",
                rel(sample_receipt_f1),
                "--part",
                "parsed_answer",
                "--data-file",
                rel(reveal_dir / step1_parsed["data_file"]),
                "--salt-file",
                rel(reveal_dir / step1_parsed["salt_file"]),
            ],
            cwd=rel_base,
        )

        # --- Run 1-byte tamper drill ---
        drill = run_tamper_drill(
            bundle_dir=bundle_dir,
            ledger_keys_file=ledger_keys_file,
            client_keys_file=client_keys_file,
            reveal_dir=reveal_dir,
            run_id=run_id,
        )

        summary = {
            "run_id": run_id,
            "cross_check": {
                "ok": xcheck.ok,
                "findings": list(xcheck.findings),
                "sandbox_approvals": xcheck.sandbox_approvals,
                "host_approvals": xcheck.host_approvals,
                "controller_actions": xcheck.controller_actions,
            },
            "verifier": {
                "bundle_rc": v_bundle.returncode,
                "bundle_stdout": v_bundle.stdout.strip(),
                "agent_run_rc": v_run.returncode,
                "agent_run_stdout": v_run.stdout.strip(),
                "reveal_call_rc": v_reveal.returncode,
                "reveal_call_stdout": v_reveal.stdout.strip(),
            },
            "tamper_drill": {
                "ok": drill.ok,
                "bundle_clean_rc": drill.bundle_clean_rc,
                "bundle_tampered_rc": drill.bundle_tampered_rc,
                "reveal_clean_rc": drill.reveal_clean_rc,
                "reveal_tampered_rc": drill.reveal_tampered_rc,
            },
        }
        (out_dir / "demo-summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        return DemoResult(
            out_dir=out_dir,
            bundle_dir=bundle_dir,
            ledger_keys_file=ledger_keys_file,
            client_keys_file=client_keys_file,
            reveal_manifest=reveal_manifest,
            report_html=report_html,
            plaintext_log_file=plaintext_log_file,
            sample_receipt_f1=sample_receipt_f1,
            run_id=run_id,
            cross_check_ok=xcheck.ok,
            bundle_verify_rc=v_bundle.returncode,
            agent_run_verify_rc=v_run.returncode,
            reveal_call_verify_rc=v_reveal.returncode,
            tamper_drill=drill,
        )


def _receipt_has_statement_id(f1_text: str, statement_id: str) -> bool:
    from ample_receipts_client import f1
    from ample_receipts_client.ack import b64url_decode

    try:
        doc = f1.decode(f1_text)
        raw = b64url_decode(doc["statement"])
        if raw is None:
            return False
        stmt = json.loads(raw.decode("utf-8"))
        return stmt.get("statement_id") == statement_id
    except Exception:
        return False
