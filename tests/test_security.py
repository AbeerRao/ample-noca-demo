"""Fail-closed security boundary tests for ample-noca-demo."""

from __future__ import annotations

import os
import secrets
import sqlite3
import ssl
from pathlib import Path

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

import ample_receipts_client as ar
from ample_receipts_client.sign import ClientKey
from ample_noca_demo.controller_proxy import (
    ControllerProxyConfig,
    ControllerProxyRuntime,
    build_controller_proxy_app,
)
from ample_noca_demo.demo_runner import (
    _BgServer,
    _free_port,
    create_real_noca_tasks_sqlite,
    run_demo,
)
from ample_noca_demo.local_ledger import DemoLedger, build_demo_ledger_app
from ample_noca_demo.model_shim import (
    ModelShimConfig,
    ModelShimRuntime,
    build_model_shim_app,
)
from ample_noca_demo.plaintext_log import PlaintextAuditLog, redact_plaintext
from ample_noca_demo.security import (
    NocaBearerAuth,
    SecurityError,
    build_client_ssl_context,
    canonical_json_bytes,
    generate_dev_tls_bundle,
    hash_token_sha256_v1,
    join_upstream_url,
    read_secret_file,
    sha256_file_nofollow,
    validate_noca_identifier,
    validate_upstream_url,
    write_atomic_0600,
)
from ample_noca_demo.task_exporter import export_noca_tasks_sqlite


def test_secret_file_refuses_world_readable_and_symlinks(tmp_path: Path) -> None:
    secret = tmp_path / "token.secret"
    secret.write_text("my-secret-token\n", encoding="utf-8")
    os.chmod(secret, 0o644)
    with pytest.raises(SecurityError, match="0600"):
        read_secret_file(secret)

    os.chmod(secret, 0o600)
    assert read_secret_file(secret) == "my-secret-token"

    link = tmp_path / "token.link"
    link.symlink_to(secret)
    with pytest.raises(SecurityError, match="symlink"):
        read_secret_file(link)


def test_noca_bearer_auth_strict_sha256_v1(tmp_path: Path) -> None:
    # Plaintext token in file must be refused (must use sha256:<64-hex>).
    bad = tmp_path / "bad.tokens"
    write_atomic_0600(bad, b"plaintext-token-not-allowed\n")
    with pytest.raises(SecurityError, match="sha256-v1"):
        NocaBearerAuth.from_file(bad)

    tok1 = "noca_tok_" + secrets.token_urlsafe(16)
    tok2 = "noca_tok_" + secrets.token_urlsafe(16)
    good = tmp_path / "good.tokens"
    write_atomic_0600(
        good,
        f"# NOCA rotated tokens\n{hash_token_sha256_v1(tok1)}\n{hash_token_sha256_v1(tok2)}\n".encode(
            "ascii"
        ),
    )
    auth = NocaBearerAuth.from_file(good)
    assert auth.verify_header(f"Bearer {tok1}") is True
    assert auth.verify_header(f"Bearer {tok2}") is True
    assert auth.verify_header(None) is False
    assert auth.verify_header("") is False
    assert auth.verify_header(f"Basic {tok1}") is False
    assert auth.verify_header("Bearer wrong-token") is False
    assert auth.verify_header(f"Bearer {tok1}\r\nX-Injected: 1") is False


@pytest.mark.parametrize(
    "bad_url,require_https",
    [
        ("file:///etc/passwd", False),
        ("ftp://example.com", False),
        ("http://127.0.0.1:8000", True),
        ("https://user:pass@127.0.0.1:8000", True),
        ("https://127.0.0.1:8000?a=1", True),
        ("https://127.0.0.1:8000#frag", True),
        ("https://127.0.0.1:8000\r\nX: 1", True),
    ],
)
def test_validate_upstream_url_blocks_ssrf_and_creds(
    bad_url: str, require_https: bool
) -> None:
    with pytest.raises(SecurityError):
        validate_upstream_url(bad_url, require_https=require_https)


@pytest.mark.parametrize(
    "bad_path",
    [
        "/../etc/passwd",
        "/v1/../../secret",
        "/%2e%2e/secret",
        "//evil.example/v1/click",
        "/v1\\evil",
        "/v1/click\r\nHost: evil",
        "relative-no-slash",
    ],
)
def test_join_upstream_url_blocks_traversal_and_host_override(bad_path: str) -> None:
    with pytest.raises(SecurityError):
        join_upstream_url("https://127.0.0.1:8000", bad_path)


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "--inject-flag",
        "-f",
        "task;rm -rf /",
        "../escape",
        "has space",
        "bad\nnewline",
    ],
)
def test_validate_noca_identifier_blocks_cli_injection(bad_id: str) -> None:
    with pytest.raises(SecurityError):
        validate_noca_identifier(bad_id, name="task_id")


def test_validate_noca_identifier_accepts_real_ids() -> None:
    assert validate_noca_identifier("workstation-01", name="target") == "workstation-01"
    assert (
        validate_noca_identifier("task_2026-12-20:abc.1", name="task_id")
        == "task_2026-12-20:abc.1"
    )


def test_demo_ledger_refuses_forged_key_possession_proof() -> None:
    ledger = DemoLedger(tenant="noca-demo")
    ck = ClientKey.generate()
    # Forge a bogus 64-byte hex proof instead of signing introduction_message
    status, doc = ledger.introduce_client_key(
        {
            "key": ck.public_key.member(),
            "possession_proof": "00" * 64,
            "tenant": "noca-demo",
        }
    )
    assert status == 200
    assert doc["outcome"] == "REFUSED"
    assert doc["reason"] == "INVALID_POSSESSION_PROOF"


def test_tls_verification_rejects_untrusted_ca(tmp_path: Path) -> None:
    ca1, cert1, key1 = generate_dev_tls_bundle(tmp_path / "tls1")
    ca2, _cert2, _key2 = generate_dev_tls_bundle(tmp_path / "tls2")

    async def ok(_req: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    srv = _BgServer(
        Starlette(routes=[Route("/ping", ok, methods=["GET"])]),
        port=_free_port(),
        ssl_certfile=cert1,
        ssl_keyfile=key1,
    )
    srv.start()
    try:
        # Trusted CA succeeds even under Python 3.13's OpenSSL VERIFY_X509_STRICT
        good_ctx = build_client_ssl_context(ca1)
        assert good_ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        if hasattr(ssl, "VERIFY_X509_STRICT"):
            good_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        with httpx.Client(verify=good_ctx, timeout=5.0) as c:
            assert c.get(f"{srv.base_url}/ping").status_code == 200

        # Different CA MUST fail TLS verification (never verify=False)
        wrong_ctx = build_client_ssl_context(ca2)
        with httpx.Client(verify=wrong_ctx, timeout=5.0) as c:
            with pytest.raises(httpx.ConnectError):
                c.get(f"{srv.base_url}/ping")
    finally:
        srv.stop()


def test_controller_proxy_token_isolation_body_cap_and_auth(tmp_path: Path) -> None:
    ledger = DemoLedger(tenant="noca-demo")
    ledger_srv = _BgServer(build_demo_ledger_app(ledger), port=_free_port())
    ledger_srv.start()

    ca_path, cert_path, key_path = generate_dev_tls_bundle(tmp_path / "tls")
    sandbox_tok = "sandbox_" + secrets.token_urlsafe(16)
    target_tok = "target_" + secrets.token_urlsafe(16)
    sandbox_hash_file = tmp_path / "sandbox.sha256"
    target_tok_file = tmp_path / "target.secret"
    write_atomic_0600(sandbox_hash_file, (hash_token_sha256_v1(sandbox_tok) + "\n").encode("ascii"))
    write_atomic_0600(target_tok_file, (target_tok + "\n").encode("ascii"))

    seen_auth_headers: list[str] = []

    async def upstream_click(request: Request) -> JSONResponse:
        seen_auth_headers.append(request.headers.get("authorization", ""))
        return JSONResponse({"status": "ok", "observation_id": "obs-sec-1"})

    upstream_srv = _BgServer(
        Starlette(routes=[Route("/v1/click", upstream_click, methods=["POST"])]),
        port=_free_port(),
        ssl_certfile=cert_path,
        ssl_keyfile=key_path,
    )
    upstream_srv.start()

    receipts_dir = tmp_path / "receipts"
    ledger.init_client_folder(receipts_dir, service_root_url=ledger_srv.base_url)
    receipts = ar.setup(dir=receipts_dir, statement_version=2, at_exit=False)
    assert receipts.tool_recorder is not None

    proxy_rt = ControllerProxyRuntime(
        ControllerProxyConfig(
            controller_kind="computer",
            target_name="sec-test",
            upstream_url=upstream_srv.base_url,
            inbound_auth=NocaBearerAuth.from_file(sandbox_hash_file),
            upstream_token_file=target_tok_file,
            upstream_ca_file=ca_path,
            max_body_bytes=2048,
        ),
        receipts.tool_recorder,
    )
    proxy_srv = _BgServer(
        build_controller_proxy_app(proxy_rt),
        port=_free_port(),
        ssl_certfile=cert_path,
        ssl_keyfile=key_path,
    )
    proxy_srv.start()

    try:
        ctx = build_client_ssl_context(ca_path)
        with httpx.Client(verify=ctx, timeout=5.0) as client:
            # 1. Missing auth -> 401
            r = client.post(f"{proxy_srv.base_url}/v1/click", json={"x": 1})
            assert r.status_code == 401

            # 2. Target token sent directly to proxy -> 401 (separate token boundary!)
            r = client.post(
                f"{proxy_srv.base_url}/v1/click",
                headers={"Authorization": f"Bearer {target_tok}"},
                json={"x": 1},
            )
            assert r.status_code == 401

            # 3. Oversized body -> 413
            r = client.post(
                f"{proxy_srv.base_url}/v1/click",
                headers={"Authorization": f"Bearer {sandbox_tok}"},
                content=b"A" * 4096,
            )
            assert r.status_code == 413

            # 4. Valid sandbox token -> 200, and upstream ONLY sees target_tok (never sandbox_tok!)
            r = client.post(
                f"{proxy_srv.base_url}/v1/click",
                headers={"Authorization": f"Bearer {sandbox_tok}"},
                json={"x": 10},
            )
            assert r.status_code == 200
            assert seen_auth_headers == [f"Bearer {target_tok}"]
    finally:
        proxy_srv.stop()
        receipts.close()
        upstream_srv.stop()
        ledger_srv.stop()


def test_model_shim_blocks_disallowed_paths_and_isolates_upstream_key(tmp_path: Path) -> None:
    ledger = DemoLedger(tenant="noca-demo")
    ledger_srv = _BgServer(build_demo_ledger_app(ledger), port=_free_port())
    ledger_srv.start()

    seen_auth: list[str] = []

    async def models(request: Request) -> JSONResponse:
        seen_auth.append(request.headers.get("authorization", ""))
        return JSONResponse({"data": [{"id": "demo-model"}]})

    upstream_srv = _BgServer(
        Starlette(routes=[Route("/v1/models", models, methods=["GET"])]),
        port=_free_port(),
    )
    upstream_srv.start()

    inbound_tok = "in_" + secrets.token_urlsafe(12)
    upstream_key = "sk_host_only_" + secrets.token_urlsafe(12)
    in_hash_file = tmp_path / "in.sha256"
    up_key_file = tmp_path / "up.secret"
    write_atomic_0600(in_hash_file, (hash_token_sha256_v1(inbound_tok) + "\n").encode("ascii"))
    write_atomic_0600(up_key_file, (upstream_key + "\n").encode("ascii"))

    receipts_dir = tmp_path / "receipts"
    ledger.init_client_folder(receipts_dir, service_root_url=ledger_srv.base_url)
    receipts = ar.setup(dir=receipts_dir, statement_version=2, at_exit=False)

    shim_rt = ModelShimRuntime(
        ModelShimConfig(
            upstream_url=upstream_srv.base_url,
            inbound_auth=NocaBearerAuth.from_file(in_hash_file),
            upstream_api_key_file=up_key_file,
        ),
        receipts,
    )
    shim_srv = _BgServer(build_model_shim_app(shim_rt), port=_free_port())
    shim_srv.start()

    try:
        with httpx.Client(timeout=5.0) as c:
            assert c.get(f"{shim_srv.base_url}/v1/models").status_code == 401
            assert (
                c.get(
                    f"{shim_srv.base_url}/admin/secret",
                    headers={"Authorization": f"Bearer {inbound_tok}"},
                ).status_code
                == 404
            )
            r = c.get(
                f"{shim_srv.base_url}/v1/models",
                headers={"Authorization": f"Bearer {inbound_tok}"},
            )
            assert r.status_code == 200
            assert seen_auth == [f"Bearer {upstream_key}"]
    finally:
        shim_srv.stop()
        receipts.close()
        upstream_srv.stop()
        ledger_srv.stop()


def test_task_exporter_refuses_symlink_sqlite_and_artifact_escape(tmp_path: Path) -> None:
    ledger = DemoLedger(tenant="noca-demo")
    ledger_srv = _BgServer(build_demo_ledger_app(ledger), port=_free_port())
    ledger_srv.start()
    receipts_dir = tmp_path / "receipts"
    ledger.init_client_folder(receipts_dir, service_root_url=ledger_srv.base_url)
    receipts = ar.setup(dir=receipts_dir, statement_version=2, at_exit=False)
    assert receipts.tool_recorder is not None

    try:
        # 1. Symlink SQLite store is refused
        sandbox = tmp_path / "sandbox"
        db_path, artifacts_dir = create_real_noca_tasks_sqlite(
            sandbox,
            task_id="task-escape",
            approval_request_id="req-1",
            observation_id="obs-1",
        )
        db_link = tmp_path / "tasks-link.sqlite3"
        db_link.symlink_to(db_path)
        with pytest.raises(SecurityError, match="symlink"):
            export_noca_tasks_sqlite(db_link, receipts.tool_recorder, task_id="task-escape")

        # 2. Crafted artifact paths escaping artifacts_root (.. and symlink) are NEVER hashed
        outside_secret = tmp_path / "outside-secret.txt"
        outside_secret.write_text("TOP SECRET", encoding="utf-8")
        sym_in_artifacts = artifacts_dir / "escape.png"
        sym_in_artifacts.symlink_to(outside_secret)
        with pytest.raises(SecurityError, match="symlink"):
            sha256_file_nofollow(sym_in_artifacts)

        conn = sqlite3.connect(db_path)
        conn.execute(
            "UPDATE steps SET result = ? WHERE task_id = ?",
            (
                '{"output": {}, "observations": ['
                '{"observation_id": "obs-1", "screenshot": "../../outside-secret.txt"}, '
                '{"observation_id": "obs-2", "screenshot": "escape.png"}'
                "]}",
                "task-escape",
            ),
        )
        conn.commit()
        conn.close()

        summary = export_noca_tasks_sqlite(
            db_path,
            receipts.tool_recorder,
            task_id="task-escape",
            artifacts_root=artifacts_dir,
        )
        assert summary.artifacts_hashed == 0
    finally:
        receipts.close()
        ledger_srv.stop()


def test_plaintext_audit_log_redacts_secrets_enforces_0600_and_refuses_symlinks(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "plaintext.jsonl"
    plog = PlaintextAuditLog(log_path, owner_only=True, extra_secrets=("super-secret-xyz",))
    mode = os.stat(log_path).st_mode & 0o777
    assert mode == 0o600

    entry = plog.append(
        seam="model-shim",
        kind="model-turn",
        data={
            "authorization": "Bearer should-never-appear",
            "api_key": "sk-12345",
            "screenshot_b64": "iVBORw0KGgo=",
            "message": "Call https://user:pass@example.com/v1?k=1 with Bearer abc.def and super-secret-xyz",
            "prompt": "Click the button",
        },
    )
    assert entry["data"]["authorization"] == "[redacted]"
    assert entry["data"]["api_key"] == "[redacted]"
    assert entry["data"]["screenshot_b64"] == "[redacted]"
    assert entry["data"]["prompt"] == "Click the button"
    raw_disk = log_path.read_text(encoding="utf-8")
    for forbidden in ("should-never-appear", "sk-12345", "iVBORw0KGgo=", "user:pass", "abc.def", "super-secret-xyz"):
        assert forbidden not in raw_disk

    # Symlink target must be refused fail-closed
    target = tmp_path / "real.txt"
    target.write_text("hi", encoding="utf-8")
    link = tmp_path / "log-link.jsonl"
    link.symlink_to(target)
    with pytest.raises(SecurityError, match="symlink"):
        PlaintextAuditLog(link)

    assert redact_plaintext(b"\x00\x01\x02") == "[binary omitted, 3 bytes]"


def test_run_demo_refuses_protected_or_nonempty_output_dir(tmp_path: Path) -> None:
    with pytest.raises(SecurityError, match="protected path"):
        run_demo(Path.home(), force=True)

    non_empty = tmp_path / "existing"
    non_empty.mkdir()
    (non_empty / "keep.txt").write_text("important", encoding="utf-8")
    with pytest.raises(SecurityError, match="not empty"):
        run_demo(non_empty, force=False)
    assert (non_empty / "keep.txt").exists()


def test_demo_ledger_rejects_malformed_json_and_oversized_body() -> None:
    ledger = DemoLedger(tenant="noca-demo")
    srv = _BgServer(build_demo_ledger_app(ledger, max_body_bytes=256), port=_free_port())
    srv.start()
    try:
        headers = {"Authorization": f"Bearer {ledger.api_key}"}
        with httpx.Client(timeout=5.0) as c:
            r_bad = c.post(
                f"{srv.base_url}/t/noca-demo/v1/statements",
                headers=headers,
                content=b"{not-valid-json",
            )
            assert r_bad.status_code == 422

            r_big = c.post(
                f"{srv.base_url}/t/noca-demo/v1/statements",
                headers=headers,
                content=b"{" + b"a" * 512 + b"}",
            )
            assert r_big.status_code == 413
    finally:
        srv.stop()


def test_controller_proxy_caps_oversized_upstream_response(tmp_path: Path) -> None:
    ledger = DemoLedger(tenant="noca-demo")
    ledger_srv = _BgServer(build_demo_ledger_app(ledger), port=_free_port())
    ledger_srv.start()

    ca_path, cert_path, key_path = generate_dev_tls_bundle(tmp_path / "tls")
    sandbox_tok = "sandbox_" + secrets.token_urlsafe(12)
    target_tok = "target_" + secrets.token_urlsafe(12)
    sandbox_hash = tmp_path / "sandbox.sha256"
    target_file = tmp_path / "target.secret"
    write_atomic_0600(sandbox_hash, (hash_token_sha256_v1(sandbox_tok) + "\n").encode("ascii"))
    write_atomic_0600(target_file, (target_tok + "\n").encode("ascii"))

    async def huge_reply(_req: Request) -> JSONResponse:
        return JSONResponse({"blob": "X" * 8192})

    up_srv = _BgServer(
        Starlette(routes=[Route("/v1/huge", huge_reply, methods=["POST"])]),
        port=_free_port(),
        ssl_certfile=cert_path,
        ssl_keyfile=key_path,
    )
    up_srv.start()

    rdir = tmp_path / "receipts"
    ledger.init_client_folder(rdir, service_root_url=ledger_srv.base_url)
    receipts = ar.setup(dir=rdir, statement_version=2, at_exit=False)
    assert receipts.tool_recorder is not None

    proxy_rt = ControllerProxyRuntime(
        ControllerProxyConfig(
            controller_kind="computer",
            target_name="cap-test",
            upstream_url=up_srv.base_url,
            inbound_auth=NocaBearerAuth.from_file(sandbox_hash),
            upstream_token_file=target_file,
            upstream_ca_file=ca_path,
            max_body_bytes=2048,
        ),
        receipts.tool_recorder,
    )
    proxy_srv = _BgServer(
        build_controller_proxy_app(proxy_rt),
        port=_free_port(),
        ssl_certfile=cert_path,
        ssl_keyfile=key_path,
    )
    proxy_srv.start()
    try:
        ctx = build_client_ssl_context(ca_path)
        with httpx.Client(verify=ctx, timeout=5.0) as c:
            r = c.post(
                f"{proxy_srv.base_url}/v1/huge",
                headers={"Authorization": f"Bearer {sandbox_tok}"},
                json={},
            )
            assert r.status_code == 502
    finally:
        proxy_srv.stop()
        receipts.close()
        up_srv.stop()
        ledger_srv.stop()


def test_canonical_json_bytes_enforces_jcs_fences() -> None:
    assert canonical_json_bytes({"b": 1, "a": [True, None, "café"]}) == (
        '{"a":[true,null,"café"],"b":1}'.encode("utf-8")
    )
    # Rejects floats, NaN, Infinity
    for bad_float in (1.5, 0.0, float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="floats"):
            canonical_json_bytes({"x": bad_float})
    # Rejects integers outside ±(2**53 - 1)
    assert canonical_json_bytes({"max": (1 << 53) - 1, "min": -((1 << 53) - 1)})
    with pytest.raises(ValueError, match="safe range"):
        canonical_json_bytes({"x": 1 << 53})
    with pytest.raises(ValueError, match="safe range"):
        canonical_json_bytes({"x": -(1 << 53)})
    # Rejects lone UTF-16 surrogates in values and keys
    with pytest.raises(ValueError, match="surrogates"):
        canonical_json_bytes({"x": "\ud800"})
    with pytest.raises(ValueError, match="surrogates"):
        canonical_json_bytes({"\udfff": 1})
    # Rejects UTF-16 vs Unicode code-point key-order clashes (U+E000 vs U+10000)
    with pytest.raises(ValueError, match="UTF-16"):
        canonical_json_bytes({"\ue000": 1, "\U00010000": 2})
