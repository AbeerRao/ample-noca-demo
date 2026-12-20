"""Full end-to-end verification, offline HTML report, tamper drill, and secret-leak audit."""

from __future__ import annotations

import json
from pathlib import Path

from ample_noca_demo.demo_runner import run_demo


def test_full_end_to_end_demo_verification_and_no_secret_leaks(tmp_path: Path) -> None:
    out_dir = tmp_path / "noca-demo-export"
    res = run_demo(out_dir, run_id="noca-task-e2e")

    assert res.cross_check_ok is True
    assert res.bundle_verify_rc == 0
    assert res.agent_run_verify_rc == 0
    assert res.reveal_call_verify_rc == 0
    assert res.tamper_drill.ok is True
    assert res.tamper_drill.bundle_clean_rc == 0
    assert res.tamper_drill.bundle_tampered_rc == 1
    assert res.tamper_drill.reveal_clean_rc == 0
    assert res.tamper_drill.reveal_tampered_rc == 1

    # Verify offline summary contents
    summary = json.loads((out_dir / "demo-summary.json").read_text(encoding="utf-8"))
    assert "verdict: INTACT" in summary["verifier"]["bundle_stdout"]
    assert "ACK_HELD" in summary["verifier"]["bundle_stdout"]
    assert "Tamper-evident, not tamper-proof." in summary["verifier"]["bundle_stdout"]
    assert "result: DEFECTS 0 NOTES 0" in summary["verifier"]["agent_run_stdout"]
    assert summary["verifier"]["reveal_call_stdout"] == "MATCH"
    manifest_doc = json.loads(res.reveal_manifest.read_text(encoding="utf-8"))
    assert manifest_doc["format"] == "ample-agent-run-manifest-2"

    # Verify self-contained zero-JS HTML report and zero local home-dir path leaks
    html = res.report_html.read_text(encoding="utf-8")
    assert "<script" not in html.lower()
    assert "Tamper-evident, not tamper-proof." in html
    assert "/Users/" not in html and "/home/" not in html
    assert "/Users/" not in summary["verifier"]["bundle_stdout"]
    assert "/home/" not in summary["verifier"]["bundle_stdout"]

    # Verify host-side readable plaintext audit log captures all seams & stays outside bundle/
    assert res.plaintext_log_file.parent == out_dir
    entries = [
        json.loads(line)
        for line in res.plaintext_log_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    seams_seen = {e["seam"] for e in entries}
    assert {"model-shim", "host-approval", "controller-proxy", "sandbox-export"} <= seams_seen
    # Raw base64 screenshot must be redacted in plaintext log while artifact_sha256 is preserved
    ctrl_entries = [e for e in entries if e["seam"] == "controller-proxy"]
    assert ctrl_entries
    assert ctrl_entries[0]["data"]["response"]["screenshot_b64"] == "[redacted]"
    digest = ctrl_entries[0]["data"]["artifact_sha256"]["screenshot_b64"]
    assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)

    # Strict secret-leak audit: ZERO private keys, salt keys, or API tokens in exported dir!
    forbidden_name_fragments = ("salt.key", "client.key", "api-key", "server.key", ".secret")
    forbidden_content_markers = (
        "PRIVATE KEY",
        "ample.call-client-signing-key",
        "ample.call-salt-key",
        "noca_sandbox_",
        "noca_target_",
        "ample_demo_apikey_",
    )
    for path in out_dir.rglob("*"):
        if not path.is_file():
            continue
        lname = path.name.lower()
        for frag in forbidden_name_fragments:
            assert frag not in lname, f"forbidden secret file leaked into export: {path}"
        if path.suffix not in (".bin", ".png"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for marker in forbidden_content_markers:
                # Allow "demo-local" or "noca-demo" issuer/tenant names, forbid raw demo_ API keys
                assert marker not in text, f"forbidden secret marker {marker!r} leaked in {path}"
