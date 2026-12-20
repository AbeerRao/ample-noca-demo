"""CLI entrypoint for the standalone Apache-2.0 Ample + NVIDIA NOCA demo."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn

import ample_receipts_client as ar
from ample_noca_demo.approval_wrapper import record_host_approval
from ample_noca_demo.controller_proxy import (
    ControllerProxyConfig,
    ControllerProxyRuntime,
    build_controller_proxy_app,
)
from ample_noca_demo.demo_runner import run_demo, run_tamper_drill
from ample_noca_demo.model_shim import (
    ModelShimConfig,
    ModelShimRuntime,
    build_model_shim_app,
)
from ample_noca_demo.plaintext_log import PlaintextAuditLog
from ample_noca_demo.security import (
    NocaBearerAuth,
    SecurityError,
    generate_dev_tls_bundle,
    hash_token_sha256_v1,
    write_atomic_0600,
)
from ample_noca_demo.task_exporter import (
    export_noca_lite_sqlite,
    export_noca_task_events_json,
    export_noca_tasks_sqlite,
)


def _cmd_init_tls(args: argparse.Namespace) -> int:
    ca_path, cert_path, key_path = generate_dev_tls_bundle(
        Path(args.out_dir), dns_names=(args.dns,), ip_addrs=(args.ip,)
    )
    print(
        json.dumps(
            {
                "ca_cert": str(ca_path),
                "server_cert": str(cert_path),
                "server_key": str(key_path),
            },
            indent=2,
        )
    )
    return 0


def _cmd_hash_token(args: argparse.Namespace) -> int:
    token = sys.stdin.read().strip()
    if not token:
        print("error: pipe a non-empty token on stdin", file=sys.stderr)
        return 2
    digest_line = hash_token_sha256_v1(token) + "\n"
    if args.out:
        write_atomic_0600(Path(args.out), digest_line.encode("ascii"))
    else:
        sys.stdout.write(digest_line)
    return 0


def _cmd_model_shim(args: argparse.Namespace) -> int:
    receipts = ar.setup(
        dir=Path(args.receipts_dir),
        statement_version=2,
    )
    inbound_auth = (
        NocaBearerAuth.from_file(Path(args.inbound_token_file))
        if args.inbound_token_file
        else None
    )
    plog = PlaintextAuditLog(Path(args.plaintext_log)) if args.plaintext_log else None
    runtime = ModelShimRuntime(
        ModelShimConfig(
            upstream_url=args.upstream_url,
            default_run_id=args.default_run_id,
            inbound_auth=inbound_auth,
            upstream_api_key_file=(
                Path(args.upstream_api_key_file) if args.upstream_api_key_file else None
            ),
            upstream_ca_file=(
                Path(args.upstream_ca_file) if args.upstream_ca_file else None
            ),
        ),
        receipts,
        plaintext_log=plog,
    )
    app = build_model_shim_app(runtime)
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        receipts.close()
    return 0


def _cmd_controller_proxy(args: argparse.Namespace) -> int:
    receipts = ar.setup(
        dir=Path(args.receipts_dir),
        statement_version=2,
    )
    if receipts.tool_recorder is None:
        print("error: receipts folder has no tool_recorder initialized", file=sys.stderr)
        return 2
    inbound_auth = NocaBearerAuth.from_file(Path(args.inbound_token_file))
    plog = PlaintextAuditLog(Path(args.plaintext_log)) if args.plaintext_log else None
    runtime = ControllerProxyRuntime(
        ControllerProxyConfig(
            controller_kind=args.controller,
            target_name=args.target,
            upstream_url=args.upstream_url,
            inbound_auth=inbound_auth,
            upstream_token_file=Path(args.upstream_token_file),
            upstream_ca_file=(
                Path(args.upstream_ca_file) if args.upstream_ca_file else None
            ),
            require_https_upstream=not bool(args.allow_http_upstream),
            public_docs=bool(args.public_docs),
            default_caller_mode=args.default_caller_mode,
        ),
        receipts.tool_recorder,
        plaintext_log=plog,
    )
    app = build_controller_proxy_app(runtime)
    try:
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            ssl_certfile=args.tls_cert,
            ssl_keyfile=args.tls_key,
            log_level="info",
        )
    finally:
        receipts.close()
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    receipts = ar.setup(
        dir=Path(args.receipts_dir),
        statement_version=2,
    )
    plog = PlaintextAuditLog(Path(args.plaintext_log)) if args.plaintext_log else None
    try:
        assert receipts.tool_recorder is not None
        outcome = record_host_approval(
            receipts.tool_recorder,
            target=args.target,
            task_id=args.task_id,
            request_id=args.request_id,
            decision=args.decision,
            operator=args.operator,
            noca_bin=args.noca_bin,
            dry_run=bool(args.dry_run),
            plaintext_log=plog,
        )
    finally:
        receipts.close()
    print(
        json.dumps(
            {
                "attempt_id": outcome.attempt_id,
                "decision": outcome.decision,
                "noca_returncode": outcome.noca_returncode,
                "request_digest_sha256": outcome.request_digest_sha256,
            },
            indent=2,
        )
    )
    return 0 if outcome.noca_returncode == 0 else 1


def _cmd_export_task(args: argparse.Namespace) -> int:
    receipts = ar.setup(
        dir=Path(args.receipts_dir),
        statement_version=2,
    )
    plog = PlaintextAuditLog(Path(args.plaintext_log)) if args.plaintext_log else None
    try:
        assert receipts.tool_recorder is not None
        if args.mode == "tasks-sqlite":
            summary = export_noca_tasks_sqlite(
                Path(args.source),
                receipts.tool_recorder,
                task_id=args.task_id,
                artifacts_root=(
                    Path(args.artifacts_root) if args.artifacts_root else None
                ),
                plaintext_log=plog,
            )
        elif args.mode == "events-json":
            events = json.loads(Path(args.source).read_text(encoding="utf-8"))
            summary = export_noca_task_events_json(
                events,
                receipts.tool_recorder,
                task_id=args.task_id,
                plaintext_log=plog,
            )
        else:
            summary = export_noca_lite_sqlite(
                Path(args.source),
                receipts.tool_recorder,
                session_id=args.task_id,
                plaintext_log=plog,
            )
    finally:
        receipts.close()
    print(
        json.dumps(
            {
                "task_id": summary.task_id,
                "mode": summary.mode,
                "status": summary.status,
                "receipts_recorded": len(summary.attempt_ids),
                "steps_exported": summary.steps_exported,
                "requests_exported": summary.requests_exported,
                "events_exported": summary.events_exported,
                "artifacts_hashed": summary.artifacts_hashed,
            },
            indent=2,
        )
    )
    return 0


def _cmd_run_demo(args: argparse.Namespace) -> int:
    res = run_demo(Path(args.out), run_id=args.run_id, force=bool(args.force))
    print(
        json.dumps(
            {
                "out_dir": str(res.out_dir),
                "bundle_dir": str(res.bundle_dir),
                "report_html": str(res.report_html),
                "plaintext_log": str(res.plaintext_log_file),
                "run_id": res.run_id,
                "cross_check_ok": res.cross_check_ok,
                "bundle_verify_rc": res.bundle_verify_rc,
                "agent_run_verify_rc": res.agent_run_verify_rc,
                "reveal_call_verify_rc": res.reveal_call_verify_rc,
                "tamper_drill_ok": res.tamper_drill.ok,
            },
            indent=2,
        )
    )
    ok = (
        res.cross_check_ok
        and res.bundle_verify_rc == 0
        and res.agent_run_verify_rc == 0
        and res.reveal_call_verify_rc == 0
        and res.tamper_drill.ok
    )
    return 0 if ok else 1


def _cmd_tamper_drill(args: argparse.Namespace) -> int:
    drill = run_tamper_drill(
        bundle_dir=Path(args.bundle),
        ledger_keys_file=Path(args.keys),
        client_keys_file=Path(args.client_keys),
        reveal_dir=Path(args.reveal_dir),
        run_id=args.run_id,
    )
    print(
        json.dumps(
            {
                "ok": drill.ok,
                "bundle_clean_rc": drill.bundle_clean_rc,
                "bundle_tampered_rc": drill.bundle_tampered_rc,
                "reveal_clean_rc": drill.reveal_clean_rc,
                "reveal_tampered_rc": drill.reveal_tampered_rc,
            },
            indent=2,
        )
    )
    return 0 if drill.ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ample-noca-demo",
        description="Standalone Apache-2.0 Ample + NVIDIA NOCA external receipts demo.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_tls = sub.add_parser("init-tls", help="Generate dev CA + TLS 1.2+ server certificate.")
    p_tls.add_argument("--out-dir", required=True)
    p_tls.add_argument("--dns", default="localhost")
    p_tls.add_argument("--ip", default="127.0.0.1")
    p_tls.set_defaults(func=_cmd_init_tls)

    p_hash = sub.add_parser(
        "hash-token", help="Read a bearer token from stdin and output a NOCA sha256-v1 line."
    )
    p_hash.add_argument("--out", default=None)
    p_hash.set_defaults(func=_cmd_hash_token)

    p_ms = sub.add_parser("model-shim", help="Run Seam 1 host model shim behind NOCA router.")
    p_ms.add_argument("--receipts-dir", required=True)
    p_ms.add_argument("--upstream-url", required=True)
    p_ms.add_argument("--host", default="127.0.0.1")
    p_ms.add_argument("--port", type=int, default=8095)
    p_ms.add_argument("--default-run-id", default="noca-demo-run")
    p_ms.add_argument("--inbound-token-file", default=None)
    p_ms.add_argument("--upstream-api-key-file", default=None)
    p_ms.add_argument("--upstream-ca-file", default=None)
    p_ms.add_argument("--plaintext-log", default=None)
    p_ms.set_defaults(func=_cmd_model_shim)

    p_cp = sub.add_parser(
        "controller-proxy", help="Run Seam 2 HTTPS/Bearer proxy for a NOCA target controller."
    )
    p_cp.add_argument("--receipts-dir", required=True)
    p_cp.add_argument("--controller", choices=["computer", "browser", "terminal"], required=True)
    p_cp.add_argument("--target", required=True)
    p_cp.add_argument("--upstream-url", required=True)
    p_cp.add_argument("--inbound-token-file", required=True)
    p_cp.add_argument("--upstream-token-file", required=True)
    p_cp.add_argument("--upstream-ca-file", default=None)
    p_cp.add_argument("--tls-cert", required=True)
    p_cp.add_argument("--tls-key", required=True)
    p_cp.add_argument("--host", default="127.0.0.1")
    p_cp.add_argument("--port", type=int, default=8443)
    p_cp.add_argument("--default-caller-mode", default="external")
    p_cp.add_argument("--public-docs", action="store_true")
    p_cp.add_argument("--allow-http-upstream", action="store_true")
    p_cp.add_argument("--plaintext-log", default=None)
    p_cp.set_defaults(func=_cmd_controller_proxy)

    p_app = sub.add_parser(
        "approve", help="Run Seam 3a host approval wrapper around `noca task respond`."
    )
    p_app.add_argument("--receipts-dir", required=True)
    p_app.add_argument("--target", required=True)
    p_app.add_argument("--task-id", required=True)
    p_app.add_argument("--request-id", required=True)
    p_app.add_argument("--decision", choices=["approve", "deny"], required=True)
    p_app.add_argument("--operator", default="host-operator")
    p_app.add_argument("--noca-bin", default="noca")
    p_app.add_argument("--dry-run", action="store_true")
    p_app.add_argument("--plaintext-log", default=None)
    p_app.set_defaults(func=_cmd_approve)

    p_exp = sub.add_parser(
        "export-task", help="Run Seam 3b read-only exporter for NOCA tasks.sqlite3 / Lite / events JSON."
    )
    p_exp.add_argument("--receipts-dir", required=True)
    p_exp.add_argument("--mode", choices=["tasks-sqlite", "events-json", "lite-sqlite"], required=True)
    p_exp.add_argument("--source", required=True)
    p_exp.add_argument("--task-id", required=True)
    p_exp.add_argument("--artifacts-root", default=None)
    p_exp.add_argument("--plaintext-log", default=None)
    p_exp.set_defaults(func=_cmd_export_task)

    p_demo = sub.add_parser(
        "run-demo",
        help="Run the complete self-contained NOCA + Ample offline verification & tamper drill.",
    )
    p_demo.add_argument("--out", required=True)
    p_demo.add_argument("--run-id", default="noca-task-001")
    p_demo.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing non-empty output directory.",
    )
    p_demo.set_defaults(func=_cmd_run_demo)

    p_drill = sub.add_parser(
        "tamper-drill", help="Run offline verification + 1-byte tamper drill on an exported demo dir."
    )
    p_drill.add_argument("--bundle", required=True)
    p_drill.add_argument("--keys", required=True)
    p_drill.add_argument("--client-keys", required=True)
    p_drill.add_argument("--reveal-dir", required=True)
    p_drill.add_argument("--run-id", required=True)
    p_drill.set_defaults(func=_cmd_tamper_drill)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except SecurityError as exc:
        print(f"security_error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
