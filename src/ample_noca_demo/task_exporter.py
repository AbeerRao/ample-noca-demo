"""Seam 3b: Real NVIDIA NOCA ``tasks.sqlite3`` / Lite SQLite exporter & cross-checker.

Reads the exact SQLite schema created by NVIDIA NOCA's ``noca_agent.store.Store``
(``PRAGMA user_version = 1``: ``tasks``, ``steps``, ``requests``, ``events``)
as well as NOCA Lite's SQLite store (``sessions``, ``requests``) or JSON output
from ``noca task events <target> --task-id <id>``.

Security invariants:
- Opens SQLite databases strictly **read-only** (``file:...?mode=ro&immutable=0``)
  after verifying the path is a regular non-symlink file (``O_NOFOLLOW``).
- Artifact paths cited in ``observations`` are hashed with ``O_NOFOLLOW`` and
  bounded size ONLY when confined inside ``--artifacts-root`` (prevents arbitrary
  host file exfiltration via crafted SQLite artifact paths!).
- Explicit trust-boundary honesty: exported sandbox events are tagged
  ``noca_seam=sandbox-export`` and can be cross-checked against out-of-sandbox
  ``controller-proxy`` and ``host-approval`` records via :func:`cross_check_task`.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ample_receipts_client.capture import BodyForm, Terminal
from ample_receipts_client.record import (
    ReceivedResponse,
    Recorder,
    SentRequest,
)
from ample_noca_demo.plaintext_log import PlaintextAuditLog
from ample_noca_demo.security import (
    SecurityError,
    canonical_json_bytes,
    sanitize_label_value,
    sha256_file_nofollow,
)

__all__ = [
    "CrossCheckReport",
    "ExportSummary",
    "cross_check_task",
    "export_noca_lite_sqlite",
    "export_noca_task_events_json",
    "export_noca_tasks_sqlite",
]


@dataclass(frozen=True, slots=True)
class ExportSummary:
    task_id: str
    mode: str
    status: str
    attempt_ids: tuple[str, ...]
    steps_exported: int
    requests_exported: int
    events_exported: int
    artifacts_hashed: int
    observation_ids: tuple[str, ...] = ()
    approval_request_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CrossCheckReport:
    task_id: str
    ok: bool
    findings: tuple[str, ...] = field(default_factory=tuple)
    sandbox_approvals: int = 0
    host_approvals: int = 0
    controller_actions: int = 0


def _open_sqlite_readonly(db_path: Path) -> sqlite3.Connection:
    """Open a regular non-symlink SQLite database strictly read-only."""
    try:
        st = os.stat(db_path, follow_symlinks=False)
    except OSError as exc:
        raise SecurityError(f"cannot stat SQLite store {db_path}: {type(exc).__name__}") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SecurityError(f"refusing non-regular or symlink SQLite store: {db_path}")
    uri = db_path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _safe_artifact_digest(
    raw_path: str, *, artifacts_root: Path | None
) -> dict[str, Any] | None:
    """Hash an artifact file strictly confined inside ``artifacts_root`` (zero path escape)."""
    if artifacts_root is None or not raw_path or "\x00" in raw_path:
        return None
    root_real = artifacts_root.resolve()
    cand = Path(raw_path)
    if not cand.is_absolute():
        cand = root_real / cand
    try:
        resolved = cand.resolve(strict=True)
        resolved.relative_to(root_real)
    except (OSError, ValueError):
        return None
    try:
        digest, size = sha256_file_nofollow(resolved)
    except SecurityError:
        return None
    return {
        "path": resolved.relative_to(root_real).as_posix(),
        "sha256": digest,
        "bytes": size,
    }


def _emit_record(
    recorder: Recorder,
    *,
    kind: str,
    task_id: str,
    item_id: str,
    payload: dict[str, Any],
    seam: str = "sandbox-export",
) -> str | None:
    now_us = time.time_ns() // 1000
    body = canonical_json_bytes(payload)
    sent = SentRequest(
        method="POST",
        url=f"https://noca-export.local/{seam}/{sanitize_label_value(task_id)}/{sanitize_label_value(kind)}/{sanitize_label_value(item_id)}",
        headers=[("content-type", "application/json")],
        body=body,
        body_form=BodyForm.DECODED,
    )
    resp = ReceivedResponse(
        status=200,
        headers=[("content-type", "application/json")],
        body=canonical_json_bytes(
            {
                "exported_kind": kind,
                "payload_sha256": hashlib.sha256(body).hexdigest(),
            }
        ),
        body_form=BodyForm.DECODED,
    )
    res = recorder.record(
        sent,
        resp,
        terminal=Terminal.COMPLETED,
        request_epoch_us=now_us,
        response_epoch_us=now_us,
        end_epoch_us=now_us,
        labels={
            "noca_seam": seam,
            "noca_task": sanitize_label_value(task_id),
            "noca_kind": sanitize_label_value(kind),
        },
    )
    return res.attempt_id


def export_noca_tasks_sqlite(
    db_path: Path,
    recorder: Recorder,
    *,
    task_id: str,
    artifacts_root: Path | None = None,
    plaintext_log: PlaintextAuditLog | None = None,
) -> ExportSummary:
    """Export one real NVIDIA NOCA task from ``tasks.sqlite3`` into Ample receipts."""
    conn = _open_sqlite_readonly(db_path)
    try:
        ver = conn.execute("PRAGMA user_version").fetchone()[0]
        if ver != 1:
            raise SecurityError(
                f"unsupported NOCA tasks.sqlite3 PRAGMA user_version={ver} (expected 1)"
            )
        task = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task is None:
            raise SecurityError(f"task_id {task_id!r} not found in {db_path}")

        steps = conn.execute(
            "SELECT id, revision, result FROM steps WHERE task_id = ? ORDER BY revision, id",
            (task_id,),
        ).fetchall()
        requests = conn.execute(
            "SELECT id, kind, payload, status, response FROM requests WHERE task_id = ? ORDER BY id",
            (task_id,),
        ).fetchall()
        events = conn.execute(
            "SELECT seq, kind, payload FROM events WHERE task_id = ? ORDER BY seq",
            (task_id,),
        ).fetchall()
    finally:
        conn.close()

    attempt_ids: list[str] = []
    obs_ids: list[str] = []
    approval_req_ids: list[str] = []
    artifacts_hashed = 0

    # 1. Task summary & completion claim (evidence-gated completion record)
    final_obj = json.loads(task["final"]) if task["final"] else None
    plan_obj = json.loads(task["plan"]) if task["plan"] else []
    sid = _emit_record(
        recorder,
        kind="task-summary",
        task_id=task_id,
        item_id=f"rev-{task['revision']}",
        payload={
            "schema": "ample-noca-task-summary-v1",
            "task_id": task["id"],
            "mode": task["mode"],
            "status": task["status"],
            "revision": task["revision"],
            "used_requests": task["used_requests"],
            "query_sha256": hashlib.sha256(str(task["query"]).encode("utf-8")).hexdigest(),
            "plan_step_count": len(plan_obj) if isinstance(plan_obj, list) else 0,
            "final": final_obj,
        },
    )
    if sid:
        attempt_ids.append(sid)
    if plaintext_log is not None:
        plaintext_log.append(
            seam="sandbox-export",
            kind="noca-task-summary",
            data={
                "attempt_id": sid,
                "task_id": task["id"],
                "mode": task["mode"],
                "status": task["status"],
                "query": str(task["query"]),
                "plan": plan_obj,
                "final": final_obj,
            },
        )

    # 2. Step execution results + cited observation IDs + confined artifact SHA-256 digests
    for row in steps:
        res_doc = json.loads(row["result"])
        step_obs: list[dict[str, Any]] = []
        for obs in res_doc.get("observations") or []:
            if not isinstance(obs, dict):
                continue
            oid = obs.get("observation_id") or obs.get("id")
            if isinstance(oid, str) and oid:
                obs_ids.append(oid)
            art_digests: list[dict[str, Any]] = []
            for p_field in ("path", "screenshot", "artifact"):
                raw_p = obs.get(p_field)
                if isinstance(raw_p, str):
                    hashed = _safe_artifact_digest(raw_p, artifacts_root=artifacts_root)
                    if hashed is not None:
                        art_digests.append(hashed)
                        artifacts_hashed += 1
            for art in obs.get("artifacts") or []:
                raw_p = art.get("path") if isinstance(art, dict) else (art if isinstance(art, str) else None)
                if isinstance(raw_p, str):
                    hashed = _safe_artifact_digest(raw_p, artifacts_root=artifacts_root)
                    if hashed is not None:
                        art_digests.append(hashed)
                        artifacts_hashed += 1
            step_obs.append(
                {
                    "observation_id": oid,
                    "artifacts": art_digests,
                }
            )
        sid = _emit_record(
            recorder,
            kind="step-result",
            task_id=task_id,
            item_id=f"{row['id']}-r{row['revision']}",
            payload={
                "schema": "ample-noca-step-result-v1",
                "task_id": task_id,
                "step_id": row["id"],
                "revision": row["revision"],
                "output": res_doc.get("output"),
                "observations": step_obs,
                "result_sha256": hashlib.sha256(row["result"].encode("utf-8")).hexdigest(),
            },
        )
        if sid:
            attempt_ids.append(sid)
        if plaintext_log is not None:
            plaintext_log.append(
                seam="sandbox-export",
                kind="noca-step-result",
                data={
                    "attempt_id": sid,
                    "task_id": task_id,
                    "step_id": row["id"],
                    "revision": row["revision"],
                    "output": res_doc.get("output"),
                    "observations": step_obs,
                },
            )

    # 3. Persisted human approval / input requests
    for row in requests:
        req_payload = json.loads(row["payload"])
        resp_payload = json.loads(row["response"]) if row["response"] else None
        is_approval = bool(isinstance(req_payload, dict) and req_payload.get("approvals"))
        sandbox_claims_approved = is_approval and (
            row["status"] == "responded"
            and isinstance(resp_payload, dict)
            and str(resp_payload.get("decision", "")).strip().lower() == "approve"
        )
        if sandbox_claims_approved:
            approval_req_ids.append(str(row["id"]))
        sid = _emit_record(
            recorder,
            kind="approval-request" if is_approval else "control-request",
            task_id=task_id,
            item_id=str(row["id"]),
            payload={
                "schema": "ample-noca-request-v1",
                "task_id": task_id,
                "request_id": row["id"],
                "kind": row["kind"],
                "status": row["status"],
                "is_approval": is_approval,
                "payload": req_payload,
                "response": resp_payload,
            },
        )
        if sid:
            attempt_ids.append(sid)
        if plaintext_log is not None:
            plaintext_log.append(
                seam="sandbox-export",
                kind="noca-request",
                data={
                    "attempt_id": sid,
                    "task_id": task_id,
                    "request_id": row["id"],
                    "kind": row["kind"],
                    "status": row["status"],
                    "is_approval": is_approval,
                    "payload": req_payload,
                    "response": resp_payload,
                },
            )

    # 4. Lifecycle / audit events
    for row in events:
        ev_payload = json.loads(row["payload"])
        sid = _emit_record(
            recorder,
            kind=f"event-{row['kind']}",
            task_id=task_id,
            item_id=f"seq-{row['seq']}",
            payload={
                "schema": "ample-noca-event-v1",
                "task_id": task_id,
                "seq": row["seq"],
                "kind": row["kind"],
                "payload": ev_payload,
            },
        )
        if sid:
            attempt_ids.append(sid)
        if plaintext_log is not None:
            plaintext_log.append(
                seam="sandbox-export",
                kind=f"noca-event-{row['kind']}",
                data={
                    "attempt_id": sid,
                    "task_id": task_id,
                    "seq": row["seq"],
                    "kind": row["kind"],
                    "payload": ev_payload,
                },
            )

    return ExportSummary(
        task_id=task_id,
        mode=str(task["mode"]),
        status=str(task["status"]),
        attempt_ids=tuple(attempt_ids),
        steps_exported=len(steps),
        requests_exported=len(requests),
        events_exported=len(events),
        artifacts_hashed=artifacts_hashed,
        observation_ids=tuple(dict.fromkeys(obs_ids)),
        approval_request_ids=tuple(approval_req_ids),
    )


def export_noca_task_events_json(
    events_json: list[dict[str, Any]],
    recorder: Recorder,
    *,
    task_id: str,
    plaintext_log: PlaintextAuditLog | None = None,
) -> ExportSummary:
    """Export JSON array emitted by ``noca task events <target> --task-id <id>``."""
    attempt_ids: list[str] = []
    for idx, ev in enumerate(events_json, start=1):
        if not isinstance(ev, dict):
            continue
        kind = str(ev.get("kind") or "event")
        seq = ev.get("seq", idx)
        sid = _emit_record(
            recorder,
            kind=f"event-{kind}",
            task_id=task_id,
            item_id=f"seq-{seq}",
            payload={
                "schema": "ample-noca-event-v1",
                "task_id": task_id,
                "seq": seq,
                "kind": kind,
                "payload": ev.get("payload", ev),
            },
        )
        if sid:
            attempt_ids.append(sid)
        if plaintext_log is not None:
            plaintext_log.append(
                seam="sandbox-export",
                kind=f"noca-event-{kind}",
                data={
                    "attempt_id": sid,
                    "task_id": task_id,
                    "seq": seq,
                    "kind": kind,
                    "payload": ev.get("payload", ev),
                },
            )
    return ExportSummary(
        task_id=task_id,
        mode="events-json",
        status="exported",
        attempt_ids=tuple(attempt_ids),
        steps_exported=0,
        requests_exported=0,
        events_exported=len(attempt_ids),
        artifacts_hashed=0,
    )


def export_noca_lite_sqlite(
    db_path: Path,
    recorder: Recorder,
    *,
    session_id: str,
    plaintext_log: PlaintextAuditLog | None = None,
) -> ExportSummary:
    """Export one NOCA Lite session from NOCA's ``lite.py`` SQLite store."""
    conn = _open_sqlite_readonly(db_path)
    try:
        sess = conn.execute(
            "SELECT * FROM sessions WHERE id = ?", (session_id,)
        ).fetchone()
        if sess is None:
            raise SecurityError(f"lite session_id {session_id!r} not found in {db_path}")
        reqs = conn.execute(
            "SELECT seq, started_at, duration_ms, service, method, path, status_code, error, artifact "
            "FROM requests WHERE session_id = ? ORDER BY seq",
            (session_id,),
        ).fetchall()
    finally:
        conn.close()

    attempt_ids: list[str] = []
    for row in reqs:
        sid = _emit_record(
            recorder,
            kind=f"lite-{row['service']}",
            task_id=session_id,
            item_id=f"seq-{row['seq']}",
            seam="lite-export",
            payload={
                "schema": "ample-noca-lite-request-v1",
                "session_id": session_id,
                "seq": row["seq"],
                "started_at": row["started_at"],
                "duration_ms": row["duration_ms"],
                "service": row["service"],
                "method": row["method"],
                "path": row["path"],
                "status_code": row["status_code"],
                "error": row["error"],
                "artifact": row["artifact"],
            },
        )
        if sid:
            attempt_ids.append(sid)
        if plaintext_log is not None:
            plaintext_log.append(
                seam="lite-export",
                kind=f"noca-lite-{row['service']}",
                data={
                    "attempt_id": sid,
                    "session_id": session_id,
                    "seq": row["seq"],
                    "service": row["service"],
                    "method": row["method"],
                    "path": row["path"],
                    "status_code": row["status_code"],
                    "error": row["error"],
                },
            )

    return ExportSummary(
        task_id=session_id,
        mode="lite",
        status=str(sess["status"]),
        attempt_ids=tuple(attempt_ids),
        steps_exported=0,
        requests_exported=len(reqs),
        events_exported=0,
        artifacts_hashed=0,
    )


def cross_check_task(
    *,
    sandbox_summary: ExportSummary,
    host_approvals: list[dict[str, Any]],
    controller_actions: list[dict[str, Any]],
) -> CrossCheckReport:
    """Cross-check untrusted sandbox SQLite claims against out-of-sandbox receipts.

    Detects:
    - Sandbox claiming an approval request that was NEVER approved on the operator host.
    - Sandbox citing an ``observation_id`` that never appeared in out-of-sandbox
      controller receipts.
    """
    findings: list[str] = []

    host_approved_ids = {
        str(a.get("request_id"))
        for a in host_approvals
        if a.get("task_id") == sandbox_summary.task_id and a.get("decision") == "approve"
    }
    for req_id in sandbox_summary.approval_request_ids:
        if req_id not in host_approved_ids:
            findings.append(
                f"APPROVAL_UNCORROBORATED: sandbox SQLite claims approval request {req_id!r}, "
                "but no matching host-side approval receipt exists"
            )

    seen_controller_obs: set[str] = set()
    for act in controller_actions:
        for env_key in ("request_envelope", "response_envelope"):
            env = act.get(env_key)
            if not isinstance(env, dict):
                continue
            for ref_key in ("observation_ref", "observation_out"):
                ref = env.get(ref_key)
                if isinstance(ref, dict):
                    for k in ("observation_id", "state_id"):
                        v = ref.get(k)
                        if isinstance(v, str) and v:
                            seen_controller_obs.add(v)

    for obs_id in sandbox_summary.observation_ids:
        if obs_id not in seen_controller_obs:
            findings.append(
                f"OBSERVATION_UNCORROBORATED: sandbox SQLite cites observation_id {obs_id!r} "
                "absent from out-of-sandbox controller-proxy receipts"
            )

    return CrossCheckReport(
        task_id=sandbox_summary.task_id,
        ok=len(findings) == 0,
        findings=tuple(findings),
        sandbox_approvals=len(sandbox_summary.approval_request_ids),
        host_approvals=len(host_approved_ids),
        controller_actions=len(controller_actions),
    )
