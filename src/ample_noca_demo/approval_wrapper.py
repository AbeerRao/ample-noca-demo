"""Seam 3a: Operator-host approval recorder wrapping real ``noca task respond``.

Security boundary:
NOCA's ``tasks.sqlite3`` lives inside the OpenShell sandbox, so reading approval
decisions back out of SQLite after execution trusts the sandbox to report them
honestly. This wrapper runs on the **operator host** right where the human runs::

    noca task respond <target> --task-id <id> --request-id <id> --decision approve|deny

It optionally queries ``noca task feedback show <target> --task-id <id> --request-id <id>``
first to bind the pending tool arguments and observation IDs, executes the real
``noca task respond`` with strict argv (zero ``shell=True``), and seals a tamper-evident
Ample receipt from the operator host recording the exact approval decision and
request digest.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from ample_receipts_client.capture import BodyForm, Terminal
from ample_receipts_client.record import (
    ReceivedResponse,
    Recorder,
    RecordResult,
    SentRequest,
)
from ample_noca_demo.plaintext_log import PlaintextAuditLog
from ample_noca_demo.security import (
    SecurityError,
    canonical_json_bytes,
    sanitize_label_value,
    validate_noca_identifier,
)

__all__ = [
    "ApprovalOutcome",
    "record_host_approval",
]


@dataclass(frozen=True, slots=True)
class ApprovalOutcome:
    attempt_id: str
    on_disk: bool
    noca_returncode: int
    decision: str
    request_digest_sha256: str
    envelope: dict[str, Any]


def _default_runner(cmd: Sequence[str], timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    # Strict argv execution (shell=False); callers validate every identifier first.
    return subprocess.run(  # noqa: S603
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def record_host_approval(
    recorder: Recorder,
    *,
    target: str,
    task_id: str,
    request_id: str,
    decision: str,
    operator: str = "host-operator",
    noca_bin: str = "noca",
    pending_request_payload: dict[str, Any] | None = None,
    dry_run: bool = False,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]] = _default_runner,
    plaintext_log: PlaintextAuditLog | None = None,
) -> ApprovalOutcome:
    """Seal an operator-host approval decision and forward to real ``noca task respond``."""
    clean_target = validate_noca_identifier(target, name="target")
    clean_task = validate_noca_identifier(task_id, name="task_id")
    clean_req = validate_noca_identifier(request_id, name="request_id")
    clean_decision = decision.strip().lower()
    if clean_decision not in ("approve", "deny"):
        raise SecurityError("decision must be 'approve' or 'deny'")

    # 1. Inspect pending request from NOCA if caller did not pass it explicitly.
    bound_payload: dict[str, Any] | None = pending_request_payload
    if bound_payload is None and not dry_run:
        show_proc = run_cmd(
            [
                noca_bin,
                "task",
                "feedback",
                "show",
                clean_target,
                "--task-id",
                clean_task,
                "--request-id",
                clean_req,
            ]
        )
        if show_proc.returncode == 0 and show_proc.stdout.strip():
            try:
                parsed = json.loads(show_proc.stdout)
                if isinstance(parsed, dict):
                    bound_payload = parsed
            except ValueError:
                bound_payload = {"raw_show_sha256": hashlib.sha256(show_proc.stdout.encode("utf-8")).hexdigest()}

    canonical_pending = canonical_json_bytes(
        bound_payload if bound_payload is not None else {}
    )
    req_digest = hashlib.sha256(canonical_pending).hexdigest()

    # 2. Execute real `noca task respond` on the operator host (strict argv, shell=False).
    t_req_us = time.time_ns() // 1000
    if dry_run:
        noca_rc = 0
        stdout_sha = hashlib.sha256(b"").hexdigest()
    else:
        proc = run_cmd(
            [
                noca_bin,
                "task",
                "respond",
                clean_target,
                "--task-id",
                clean_task,
                "--request-id",
                clean_req,
                "--decision",
                clean_decision,
            ]
        )
        noca_rc = proc.returncode
        stdout_sha = hashlib.sha256((proc.stdout or "").encode("utf-8")).hexdigest()
    t_end_us = time.time_ns() // 1000

    # 3. Record tamper-evident approval receipt from the operator host.
    req_envelope: dict[str, Any] = {
        "schema": "ample-noca-host-approval-v1",
        "target": clean_target,
        "task_id": clean_task,
        "request_id": clean_req,
        "decision": clean_decision,
        "operator": operator.strip() or "host-operator",
        "pending_request_sha256": req_digest,
        "approvals": (
            bound_payload.get("approvals")
            if isinstance(bound_payload, dict) and "approvals" in bound_payload
            else None
        ),
    }
    resp_envelope: dict[str, Any] = {
        "schema": "ample-noca-host-approval-outcome-v1",
        "noca_returncode": noca_rc,
        "stdout_sha256": stdout_sha,
        "decision_applied": noca_rc == 0,
    }
    sent = SentRequest(
        method="POST",
        url=f"https://noca-host.local/task/respond/{clean_task}/{clean_req}",
        headers=[("content-type", "application/json")],
        body=canonical_json_bytes(req_envelope),
        body_form=BodyForm.DECODED,
    )
    resp = ReceivedResponse(
        status=200 if noca_rc == 0 else 500,
        headers=[("content-type", "application/json")],
        body=canonical_json_bytes(resp_envelope),
        body_form=BodyForm.DECODED,
    )
    rec: RecordResult = recorder.record(
        sent,
        resp,
        terminal=Terminal.COMPLETED if noca_rc == 0 else Terminal.HTTP_ERROR,
        request_epoch_us=t_req_us,
        response_epoch_us=t_end_us,
        end_epoch_us=t_end_us,
        labels={
            "noca_seam": "host-approval",
            "noca_target": sanitize_label_value(clean_target),
            "noca_task": sanitize_label_value(clean_task),
            "approval": clean_decision,
        },
    )
    if plaintext_log is not None:
        plaintext_log.append(
            seam="host-approval",
            kind="human-approval",
            data={
                "attempt_id": rec.attempt_id,
                "target": clean_target,
                "task_id": clean_task,
                "request_id": clean_req,
                "operator": req_envelope["operator"],
                "decision": clean_decision,
                "noca_returncode": noca_rc,
                "pending_request": bound_payload,
            },
        )
    return ApprovalOutcome(
        attempt_id=rec.attempt_id,
        on_disk=rec.on_disk,
        noca_returncode=noca_rc,
        decision=clean_decision,
        request_digest_sha256=req_digest,
        envelope=req_envelope,
    )
