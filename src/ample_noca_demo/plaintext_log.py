"""Host-side readable plaintext audit log (kept strictly outside the Ample bundle).

Mirrors NVIDIA NOCA's readable ``audit.py`` log — capturing prompts, model replies,
tool calls, human approvals, controller actions, and exported task events in
human-readable JSONL on the **operator host** so it survives OpenShell sandbox
teardown, while keeping the Ample ledger strictly zero-plaintext (commitments only).

Security invariants:
- Secret redaction modeled directly on NVIDIA NOCA's ``noca_agent/audit.py``:
  strips Bearer tokens, API keys, passwords, cookies, URL credentials, and raw
  base64 images before anything hits disk.
- Opens the log file with ``O_NOFOLLOW`` and strict ``0600`` permissions when
  created so symlinks are refused and other local users cannot read chat text.
- Never placed inside an ``ample-receipt-bundle-v1`` directory.
"""

from __future__ import annotations

import datetime as dt
import errno
import json
import os
import re
import stat
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Final

from ample_noca_demo.security import SecurityError

__all__ = [
    "PlaintextAuditLog",
    "redact_plaintext",
]

_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC: Final = getattr(os, "O_CLOEXEC", 0)

_SENSITIVE_KEY_WORDS: Final[tuple[str, ...]] = (
    "api_key",
    "auth_token",
    "password",
    "authorization",
    "signature",
    "encrypted_content",
    "secret",
)
_SENSITIVE_EXACT_KEYS: Final[frozenset[str]] = frozenset(
    {
        "screenshot",
        "screenshot_b64",
        "image",
        "image_b64",
        "png_base64",
        "artifact_b64",
        "headers",
        "token",
        "cookie",
        "set-cookie",
        "salt",
    }
)
_BEARER_RE: Final = re.compile(r"(?i)Bearer\s+[A-Za-z0-9._~+/=-]+")
_DATA_IMAGE_RE: Final = re.compile(r"data:image/[^\s\"']+")
_URL_RE: Final = re.compile(r"https?://[^\s\"'<>]+")


def _safe_url_match(match: re.Match[str]) -> str:
    try:
        parsed = urllib.parse.urlsplit(match.group())
        host = parsed.netloc.rsplit("@", 1)[-1]
        return urllib.parse.urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    except ValueError:
        return "[URL omitted]"


def redact_plaintext(value: Any, *, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Redact credentials, Bearer tokens, and raw image blobs while keeping readable text."""
    if isinstance(value, bytes):
        return f"[binary omitted, {len(value)} bytes]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            kl = ks.lower()
            if ks == "artifact_sha256" and isinstance(v, dict):
                out[ks] = {
                    str(ak): str(av)
                    for ak, av in v.items()
                    if isinstance(av, str) and len(av) == 64
                }
            elif (
                any(word in kl for word in _SENSITIVE_KEY_WORDS)
                or kl in _SENSITIVE_EXACT_KEYS
                or kl.endswith("_token")
            ):
                out[ks] = "[redacted]"
            else:
                out[ks] = redact_plaintext(v, extra_secrets=extra_secrets)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_plaintext(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, str):
        text = value
        for secret in sorted(set(extra_secrets), key=len, reverse=True):
            if secret:
                text = text.replace(secret, "[redacted]")
        text = _BEARER_RE.sub("Bearer [redacted]", text)
        text = _DATA_IMAGE_RE.sub("[image omitted]", text)
        text = _URL_RE.sub(_safe_url_match, text)
        return text
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return f"[{type(value).__name__}]"


class PlaintextAuditLog:
    """Thread-safe append-only JSONL plaintext log stored outside the bundle."""

    def __init__(
        self,
        path: Path,
        *,
        owner_only: bool = True,
        extra_secrets: tuple[str, ...] = (),
    ) -> None:
        self.path = Path(path)
        self.owner_only = owner_only
        self._extra_secrets = tuple(s for s in extra_secrets if s)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Validate target is not a symlink and create with strict permissions.
        self._open_and_write(b"")

    def _open_and_write(self, data: bytes) -> None:
        mode = 0o600 if self.owner_only else 0o644
        try:
            fd = os.open(
                os.fsencode(self.path),
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _CLOEXEC,
                mode,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SecurityError(f"refusing symlink plaintext log: {self.path}") from None
            raise SecurityError(
                f"cannot open plaintext log {self.path}: {type(exc).__name__}"
            ) from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SecurityError(f"refusing non-regular plaintext log: {self.path}")
            if self.owner_only:
                os.fchmod(fd, 0o600)
            if data:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
        finally:
            os.close(fd)

    def append(self, *, seam: str, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        """Redact and append one JSONL event with UTC timestamp."""
        entry: dict[str, Any] = {
            "ts_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "seam": seam,
            "kind": kind,
            "data": redact_plaintext(data, extra_secrets=self._extra_secrets),
        }
        line = (json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            self._open_and_write(line)
        return entry
