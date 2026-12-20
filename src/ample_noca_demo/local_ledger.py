"""Ephemeral in-memory loopback test fixture for local C1+C2 verification demos.

IMPORTANT TRUST BOUNDARY:
This in-memory loopback fixture exists strictly so anyone can clone
``ample-noca-demo`` and run the self-contained NOCA capture -> bundle export ->
offline ``ample_replay.verify`` (C1 + C2) + 1-byte tamper drill on ``127.0.0.1``
with zero external infrastructure. All state lives only in process memory and is
discarded on exit; it is NOT a durable ledger and does NOT provide C3/C4 anchoring.

For production deployments requiring durable storage, C3 (RFC 3161 TSA), and
write-once object storage (C4) anchoring, point ``ample_receipts_client`` directly
at the Ample receipts service URL instead — zero code changes required.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ample_receipts_client import f1
from ample_receipts_client.ack import (
    ACK_RULE,
    CALL_RECEIPT_SCHEMA,
    LEDGER_PUBLIC_KEYS_SCHEMA,
    b64url_decode,
    chain_hash,
    ledger_signature_message,
)
from ample_receipts_client.folder import make_folder
from ample_receipts_client.notices import (
    KEY_NOTICE_SCHEMA,
    KeyRequest,
    NoticeKind,
    verify_request,
)
from ample_receipts_client.sign import (
    CLIENT_SIGNATURE_RULE,
    PublicKey,
    client_keys_file_text,
    client_signature_message,
)
from ample_noca_demo.security import canonical_json_bytes, write_atomic_0600

__all__ = [
    "DemoLedger",
    "build_demo_ledger_app",
]

LEDGER_NOTICE_SCHEMA: Final = "ample-ledger-notice-v1"
LEDGER_SIGNATURE_RULE: Final = "ample-ledger-signature-v1"
BUNDLE_RULE: Final = "ample-receipt-bundle-v1"


def _jcs_str(obj: Any) -> str:
    return canonical_json_bytes(obj).decode("utf-8")


@dataclass
class _LedgerRow:
    link: dict[str, Any]
    receipt: dict[str, Any]
    signature: dict[str, Any]


@dataclass
class DemoLedger:
    """In-memory + exportable Ed25519 hash-chained demo ledger (C1 + C2)."""

    issuer: str = "ample-noca-demo-local"
    tenant: str = "noca-demo"
    api_key: str = field(
        default_factory=lambda: "ample_demo_apikey_" + secrets.token_urlsafe(24)
    )
    _priv: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _rows: list[_LedgerRow] = field(default_factory=list)
    _by_statement_sha: dict[str, str] = field(default_factory=dict)
    _by_client_key_id: dict[str, str] = field(default_factory=dict)
    _client_pubkeys: dict[str, PublicKey] = field(default_factory=dict)
    _instance_last: dict[str, tuple[int, str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        raw_pub = self._priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key: PublicKey = PublicKey(raw_pub)
        self.key_id: str = self.public_key.key_id
        self.public_hex: str = raw_pub.hex()
        # Seq 1: introduce the ledger signing key (required by ample_replay.verify bundle).
        notice = {
            "issuer": self.issuer,
            "key": {
                "algorithm": "ed25519",
                "key_id": self.key_id,
                "public_key": self.public_hex,
            },
            "kind": "KEY_INTRODUCED",
            "schema_id": LEDGER_NOTICE_SCHEMA,
            "schema_version": "1",
        }
        self._append_locked(
            schema_id=LEDGER_NOTICE_SCHEMA,
            schema_version="1",
            payload_obj=notice,
        )

    def ledger_public_keys_bytes(self) -> bytes:
        doc = {
            "keys": [
                {
                    "algorithm": "ed25519",
                    "key_id": self.key_id,
                    "public_key": self.public_hex,
                }
            ],
            "schema": LEDGER_PUBLIC_KEYS_SCHEMA,
        }
        return canonical_json_bytes(doc) + b"\n"

    def client_public_keys_bytes(self) -> bytes:
        with self._lock:
            keys = sorted(self._client_pubkeys.values(), key=lambda item: item.key_id)
        return client_keys_file_text(keys).encode("utf-8")

    def _append_locked(
        self,
        *,
        schema_id: str,
        schema_version: str,
        payload_obj: dict[str, Any],
    ) -> str:
        seq = len(self._rows) + 1
        prev_hash: str | None = self._rows[-1].link["chain_hash"] if self._rows else None
        receipt_id = str(uuid.uuid4())
        created_us = time.time_ns() // 1000
        # Call-receipt canonical payload uses F1 canonical text.
        canonical_payload = f1.encode(payload_obj)
        payload_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
        ch = chain_hash(
            seq=seq,
            prev_hash=prev_hash,
            receipt_id=receipt_id,
            payload_hash=payload_hash,
            created_at_epoch_us=created_us,
        )
        msg = ledger_signature_message(self.key_id, ch)
        sig_hex = self._priv.sign(msg).hex()

        link = {
            "chain_hash": ch,
            "created_at_epoch_us": created_us,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
            "receipt_id": receipt_id,
            "seq": seq,
        }
        receipt = {
            "canonical_payload": canonical_payload,
            "id": receipt_id,
            "payload_hash": payload_hash,
            "schema_id": schema_id,
            "schema_version": schema_version,
        }
        # Bundle signatures.jsonl member set (no seq field).
        signature = {
            "algorithm": "ed25519",
            "chain_hash": ch,
            "key_id": self.key_id,
            "signature": sig_hex,
            "signed_at_epoch_us": created_us,
        }
        self._rows.append(_LedgerRow(link=link, receipt=receipt, signature=signature))
        ack_obj = {
            "ack_rule": ACK_RULE,
            "link": link,
            "row": {
                "canonical_payload": canonical_payload,
                "schema_id": schema_id,
                "schema_version": schema_version,
            },
            "signature": {
                "algorithm": "ed25519",
                "key_id": self.key_id,
                "signature": sig_hex,
            },
        }
        return _jcs_str(ack_obj)

    def introduce_client_key(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Handle ``POST /v1/client-keys/introductions`` with proof verification."""
        if not isinstance(body, dict):
            return 422, {"error": "MALFORMED_REQUEST"}
        if body.get("tenant") != self.tenant:
            return 200, {"outcome": "REFUSED", "reason": "TENANT_MISMATCH"}

        req = KeyRequest(NoticeKind.CLIENT_KEY_INTRODUCED, body)
        if not verify_request(req):
            return 200, {"outcome": "REFUSED", "reason": "INVALID_POSSESSION_PROOF"}

        pub = PublicKey.from_member(body["key"])
        key_id = pub.key_id
        proof_hex = str(body["possession_proof"])

        with self._lock:
            if key_id in self._by_client_key_id:
                return 200, {"outcome": "ACKED", "ack": self._by_client_key_id[key_id]}
            notice_payload = {
                "issuer": self.issuer,
                "key": pub.member(),
                "kind": "CLIENT_KEY_INTRODUCED",
                "possession_proof": proof_hex,
                "schema_id": KEY_NOTICE_SCHEMA,
                "schema_version": "1",
                "tenant": self.tenant,
            }
            ack_str = self._append_locked(
                schema_id=KEY_NOTICE_SCHEMA,
                schema_version="1",
                payload_obj=notice_payload,
            )
            self._client_pubkeys[key_id] = pub
            self._by_client_key_id[key_id] = ack_str
            return 200, {"outcome": "ACKED", "ack": ack_str}

    def submit_statements(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Handle ``POST /v1/statements`` with Ed25519 signature verification."""
        if not isinstance(body, dict):
            return 422, {"error": "MALFORMED_REQUEST"}
        items = body.get("statements")
        if not isinstance(items, list) or not items:
            return 422, {"error": "MALFORMED_REQUEST"}

        results: list[dict[str, Any]] = []
        with self._lock:
            for entry in items:
                if not isinstance(entry, dict):
                    return 422, {"error": "MALFORMED_REQUEST"}
                raw_b64 = entry.get("statement")
                sig_hex = entry.get("client_signature")
                if not isinstance(raw_b64, str) or not isinstance(sig_hex, str):
                    return 422, {"error": "MALFORMED_REQUEST"}
                stmt_bytes = b64url_decode(raw_b64)
                if stmt_bytes is None:
                    return 422, {"error": "MALFORMED_REQUEST"}
                stmt_sha = hashlib.sha256(stmt_bytes).hexdigest()

                if stmt_sha in self._by_statement_sha:
                    results.append(
                        {
                            "outcome": "ACKED",
                            "statement_sha256": stmt_sha,
                            "ack": self._by_statement_sha[stmt_sha],
                        }
                    )
                    continue

                try:
                    stmt_doc = json.loads(stmt_bytes.decode("utf-8"))
                except Exception:
                    results.append(
                        {
                            "outcome": "REFUSED",
                            "statement_sha256": stmt_sha,
                            "reason": "MALFORMED_STATEMENT",
                        }
                    )
                    continue
                if not isinstance(stmt_doc, dict):
                    results.append(
                        {
                            "outcome": "REFUSED",
                            "statement_sha256": stmt_sha,
                            "reason": "MALFORMED_STATEMENT",
                        }
                    )
                    continue

                ckid = str(stmt_doc.get("client_key_id") or "")
                pub = self._client_pubkeys.get(ckid)
                if pub is None:
                    results.append(
                        {
                            "outcome": "REFUSED",
                            "statement_sha256": stmt_sha,
                            "reason": "CLIENT_KEY_NOT_INTRODUCED",
                        }
                    )
                    continue

                sig_ok = False
                try:
                    sig_bytes = bytes.fromhex(sig_hex)
                    sig_msg = client_signature_message(ckid, stmt_sha)
                    sig_ok = pub.verify(sig_bytes, sig_msg)
                except Exception:
                    sig_ok = False
                if not sig_ok:
                    results.append(
                        {
                            "outcome": "REFUSED",
                            "statement_sha256": stmt_sha,
                            "reason": "CLIENT_SIGNATURE_INVALID",
                        }
                    )
                    continue

                inst_id = str(stmt_doc.get("instance_id") or "")
                seq_num = int(stmt_doc.get("seq", 0))
                prev_sha = stmt_doc.get("prev_statement_sha256")
                prev_state = self._instance_last.get(inst_id)
                if prev_state is None:
                    seq_verdict = "FIRST"
                elif seq_num == prev_state[0] + 1 and prev_sha == prev_state[1]:
                    seq_verdict = "CONTIGUOUS"
                elif seq_num > prev_state[0] + 1:
                    seq_verdict = "GAP"
                else:
                    seq_verdict = "CHAIN_BREAK"
                self._instance_last[inst_id] = (seq_num, stmt_sha)

                receipt_payload = {
                    "checks": {
                        "client_key": "CURRENT",
                        "sequence": seq_verdict,
                    },
                    "client_signature": {
                        "algorithm": "ed25519",
                        "key_id": ckid,
                        "rule": CLIENT_SIGNATURE_RULE,
                        "signature": sig_hex,
                    },
                    "producer": {
                        "issuer": self.issuer,
                        "signing": {
                            "algorithm": "ed25519",
                            "key_id": self.key_id,
                            "rule": LEDGER_SIGNATURE_RULE,
                        },
                    },
                    "schema_id": CALL_RECEIPT_SCHEMA,
                    "schema_version": "1",
                    "statement": raw_b64,
                    "statement_sha256": stmt_sha,
                    "tenant": self.tenant,
                }
                ack_str = self._append_locked(
                    schema_id=CALL_RECEIPT_SCHEMA,
                    schema_version="1",
                    payload_obj=receipt_payload,
                )
                self._by_statement_sha[stmt_sha] = ack_str
                results.append(
                    {
                        "outcome": "ACKED",
                        "statement_sha256": stmt_sha,
                        "ack": ack_str,
                    }
                )
        return 200, {"results": results}

    def export_bundle(self, out_dir: Path) -> tuple[Path, Path, Path]:
        """Write a spec-conformant ``ample-receipt-bundle-v1`` + out-of-band key files."""
        out_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            ledger_lines = [f"{_jcs_str(r.link)}\n" for r in self._rows]
            receipt_lines = [f"{_jcs_str(r.receipt)}\n" for r in self._rows]
            sig_lines = [f"{_jcs_str(r.signature)}\n" for r in self._rows]

        (out_dir / "ledger.jsonl").write_text("".join(ledger_lines), encoding="utf-8")
        (out_dir / "receipts.jsonl").write_text("".join(receipt_lines), encoding="utf-8")
        (out_dir / "signatures.jsonl").write_text("".join(sig_lines), encoding="utf-8")
        ledger_keys = self.ledger_public_keys_bytes()
        (out_dir / "keys.json").write_bytes(ledger_keys)

        files = {
            name: hashlib.sha256((out_dir / name).read_bytes()).hexdigest()
            for name in ("keys.json", "ledger.jsonl", "receipts.jsonl", "signatures.jsonl")
        }
        manifest = {
            "bundle_rule": BUNDLE_RULE,
            "files": files,
            "issuer": self.issuer,
        }
        (out_dir / "manifest.json").write_text(_jcs_str(manifest) + "\n", encoding="utf-8")

        keys_dir = out_dir.parent / f"{out_dir.name}-keys"
        keys_dir.mkdir(parents=True, exist_ok=True)
        ledger_keys_path = keys_dir / "ledger-public-keys.json"
        client_keys_path = keys_dir / "client-public-keys.json"
        ledger_keys_path.write_bytes(ledger_keys)
        client_keys_path.write_bytes(self.client_public_keys_bytes())
        return out_dir, ledger_keys_path, client_keys_path

    def receipt_payloads(self) -> list[str]:
        """Return canonical F1 payloads of all call receipts (for ``write_run_reveal``)."""
        with self._lock:
            return [
                r.receipt["canonical_payload"]
                for r in self._rows
                if r.receipt["schema_id"] == CALL_RECEIPT_SCHEMA
            ]

    def init_client_folder(
        self, folder: Path, *, service_root_url: str, ca_file: Path | None = None
    ) -> Path:
        """Create a real ``ample.receipts-folder.v1`` folder pointed at this demo ledger."""
        creds_dir = folder.parent / f"{folder.name}-operator-creds"
        creds_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(creds_dir, 0o700)
        api_key_file = creds_dir / "api-key.txt"
        ledger_keys_file = creds_dir / "ledger-public-keys.json"
        write_atomic_0600(api_key_file, (self.api_key + "\n").encode("utf-8"))
        ledger_keys_file.write_bytes(self.ledger_public_keys_bytes())
        os.chmod(ledger_keys_file, 0o644)

        make_folder(
            folder,
            tenant=self.tenant,
            service_url=f"{service_root_url.rstrip('/')}/t/{self.tenant}",
            api_key_file=api_key_file,
            ledger_keys_file=ledger_keys_file,
            ca_file=ca_file,
        )
        return folder


def build_demo_ledger_app(
    ledger: DemoLedger, *, max_body_bytes: int = 4 * 1024 * 1024
) -> Starlette:
    """Expose ``DemoLedger`` over HTTP matching ``ample-receipts-client`` endpoints."""

    def _authorized(request: Request) -> bool:
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return False
        return hmac.compare_digest(auth[7:].strip(), ledger.api_key)

    async def _read_json(request: Request) -> tuple[int | None, Any]:
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                cl_int = int(cl)
            except ValueError:
                return 422, {"error": "MALFORMED_REQUEST"}
            if cl_int < 0:
                return 422, {"error": "MALFORMED_REQUEST"}
            if cl_int > max_body_bytes:
                return 413, {"error": "REQUEST_TOO_LARGE"}
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > max_body_bytes:
                return 413, {"error": "REQUEST_TOO_LARGE"}
            chunks.append(chunk)
        try:
            return None, json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return 422, {"error": "MALFORMED_REQUEST"}

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "mode": "demo-local-ledger", "levels": ["C1", "C2"]})

    async def get_keys(request: Request) -> JSONResponse:
        if not _authorized(request):
            return JSONResponse({"error": "UNAUTHENTICATED"}, status_code=401)
        if request.path_params.get("tenant") != ledger.tenant:
            return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
        return JSONResponse(json.loads(ledger.ledger_public_keys_bytes().decode("utf-8")))

    async def post_client_key_intro(request: Request) -> JSONResponse:
        if not _authorized(request):
            return JSONResponse({"error": "UNAUTHENTICATED"}, status_code=401)
        if request.path_params.get("tenant") != ledger.tenant:
            return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
        err_status, body = await _read_json(request)
        if err_status is not None:
            return JSONResponse(body, status_code=err_status)
        status, doc = ledger.introduce_client_key(body)
        return JSONResponse(doc, status_code=status)

    async def post_statements(request: Request) -> JSONResponse:
        if not _authorized(request):
            return JSONResponse({"error": "UNAUTHENTICATED"}, status_code=401)
        if request.path_params.get("tenant") != ledger.tenant:
            return JSONResponse({"error": "NOT_FOUND"}, status_code=404)
        err_status, body = await _read_json(request)
        if err_status is not None:
            return JSONResponse(body, status_code=err_status)
        status, doc = ledger.submit_statements(body)
        return JSONResponse(doc, status_code=status)

    return Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/t/{tenant}/v1/keys", get_keys, methods=["GET"]),
            Route(
                "/t/{tenant}/v1/client-keys/introductions",
                post_client_key_intro,
                methods=["POST"],
            ),
            Route("/t/{tenant}/v1/statements", post_statements, methods=["POST"]),
        ]
    )
