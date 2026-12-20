"""Real NVIDIA NOCA schema, CLI argv, Lite SQLite, and cross-check tests."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

import ample_receipts_client as ar
from ample_noca_demo.approval_wrapper import record_host_approval
from ample_noca_demo.demo_runner import _BgServer, _free_port, create_real_noca_tasks_sqlite
from ample_noca_demo.local_ledger import DemoLedger, build_demo_ledger_app
from ample_noca_demo.task_exporter import (
    cross_check_task,
    export_noca_lite_sqlite,
    export_noca_task_events_json,
    export_noca_tasks_sqlite,
)


def _make_receipts(tmp_path: Path):
    ledger = DemoLedger(tenant="noca-demo")
    srv = _BgServer(build_demo_ledger_app(ledger), port=_free_port())
    srv.start()
    rdir = tmp_path / "receipts"
    ledger.init_client_folder(rdir, service_root_url=srv.base_url)
    receipts = ar.setup(dir=rdir, statement_version=2, at_exit=False)
    return ledger, srv, receipts


def test_host_approval_wrapper_invokes_exact_noca_cli_argv(tmp_path: Path) -> None:
    _ledger, srv, receipts = _make_receipts(tmp_path)
    assert receipts.tool_recorder is not None
    invoked: list[list[str]] = []

    def fake_run(cmd, timeout=30.0):
        invoked.append(list(cmd))
        if cmd[1:4] == ["task", "feedback", "show"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps(
                    {
                        "request_id": "req-42",
                        "approvals": [{"tool": "terminal_exec", "arguments": {"cmd": "ls"}}],
                    }
                ),
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="approved\n", stderr="")

    try:
        out = record_host_approval(
            receipts.tool_recorder,
            target="workstation-01",
            task_id="task-99",
            request_id="req-42",
            decision="approve",
            operator="alice",
            noca_bin="/usr/local/bin/noca",
            run_cmd=fake_run,
        )
        assert out.noca_returncode == 0
        assert out.decision == "approve"
        assert out.on_disk is True
        assert invoked == [
            [
                "/usr/local/bin/noca",
                "task",
                "feedback",
                "show",
                "workstation-01",
                "--task-id",
                "task-99",
                "--request-id",
                "req-42",
            ],
            [
                "/usr/local/bin/noca",
                "task",
                "respond",
                "workstation-01",
                "--task-id",
                "task-99",
                "--request-id",
                "req-42",
                "--decision",
                "approve",
            ],
        ]
    finally:
        receipts.close()
        srv.stop()


def test_real_noca_tasks_sqlite_and_crosscheck_detects_forgery(tmp_path: Path) -> None:
    _ledger, srv, receipts = _make_receipts(tmp_path)
    assert receipts.tool_recorder is not None
    try:
        db_path, artifacts_dir = create_real_noca_tasks_sqlite(
            tmp_path / "sandbox",
            task_id="task-forge-test",
            approval_request_id="req-approve-7",
            observation_id="obs-claimed-99",
        )
        summary = export_noca_tasks_sqlite(
            db_path,
            receipts.tool_recorder,
            task_id="task-forge-test",
            artifacts_root=artifacts_dir,
        )
        assert summary.steps_exported == 1
        assert summary.requests_exported == 1
        assert summary.events_exported == 4
        assert summary.artifacts_hashed == 1
        assert summary.observation_ids == ("obs-claimed-99",)
        assert summary.approval_request_ids == ("req-approve-7",)

        # Case 1: Compromised sandbox fabricated approval AND never hit controller proxy!
        bad_report = cross_check_task(
            sandbox_summary=summary,
            host_approvals=[],
            controller_actions=[],
        )
        assert bad_report.ok is False
        assert any("APPROVAL_UNCORROBORATED" in f for f in bad_report.findings)
        assert any("OBSERVATION_UNCORROBORATED" in f for f in bad_report.findings)

        # Case 2: Both corroborated by out-of-sandbox host approval + controller receipt -> ok=True
        good_report = cross_check_task(
            sandbox_summary=summary,
            host_approvals=[
                {
                    "task_id": "task-forge-test",
                    "request_id": "req-approve-7",
                    "decision": "approve",
                }
            ],
            controller_actions=[
                {
                    "response_envelope": {
                        "observation_out": {"observation_id": "obs-claimed-99"}
                    }
                }
            ],
        )
        assert good_report.ok is True
        assert good_report.findings == ()
    finally:
        receipts.close()
        srv.stop()


def test_export_noca_lite_sqlite_and_events_json(tmp_path: Path) -> None:
    """Matches NVIDIA/NOCA agent/src/noca_agent/lite.py SQLite schema & events JSON."""
    _ledger, srv, receipts = _make_receipts(tmp_path)
    assert receipts.tool_recorder is not None
    try:
        lite_db = tmp_path / "lite.sqlite3"
        conn = sqlite3.connect(lite_db)
        conn.execute(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, status TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE requests ("
            "session_id TEXT NOT NULL, seq INTEGER NOT NULL, started_at TEXT, "
            "duration_ms INTEGER, service TEXT NOT NULL, method TEXT NOT NULL, "
            "path TEXT NOT NULL, status_code INTEGER, error TEXT, artifact TEXT)"
        )
        conn.execute("INSERT INTO sessions (id, status) VALUES ('lite-1', 'completed')")
        conn.execute(
            "INSERT INTO requests VALUES "
            "('lite-1', 1, '2026-12-20T10:00:00Z', 42, 'computer', 'POST', '/v1/click', 200, NULL, 'shot1.png')"
        )
        conn.commit()
        conn.close()

        lite_sum = export_noca_lite_sqlite(
            lite_db, receipts.tool_recorder, session_id="lite-1"
        )
        assert lite_sum.mode == "lite"
        assert lite_sum.requests_exported == 1
        assert len(lite_sum.attempt_ids) == 1

        ev_sum = export_noca_task_events_json(
            [
                {"seq": 1, "kind": "created", "payload": {"mode": "native"}},
                {"seq": 2, "kind": "audit", "payload": {"ok": True}},
            ],
            receipts.tool_recorder,
            task_id="task-events-1",
        )
        assert ev_sum.events_exported == 2
        assert len(ev_sum.attempt_ids) == 2
    finally:
        receipts.close()
        srv.stop()
