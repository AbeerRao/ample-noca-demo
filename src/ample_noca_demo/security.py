"""Hardened security primitives shared across all NOCA <-> Ample demo components.

Security invariants enforced fail-closed:
- Secret / token / key files must be regular non-symlink files (``O_NOFOLLOW``)
  with owner-only POSIX permissions (``mode & 0o077 == 0``).
- Bearer tokens match NVIDIA NOCA's ``credential-contract.json`` (``sha256-v1``:
  ``sha256:<64-hex>``) using constant-time :func:`hmac.compare_digest`.
- Upstream URLs are strictly validated and pinned at startup (no SSRF / open
  proxy; request paths cannot override host, scheme, or escape via ``..``).
- TLS contexts enforce TLS 1.2+ and NEVER disable certificate verification.
- File digests open regular files with ``O_NOFOLLOW`` and bounded streaming.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import ssl
import stat
import urllib.parse
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "HOP_BY_HOP_HEADERS",
    "NocaBearerAuth",
    "SecurityError",
    "build_client_ssl_context",
    "build_server_ssl_context",
    "canonical_json_bytes",
    "generate_dev_tls_bundle",
    "hash_token_sha256_v1",
    "join_upstream_url",
    "read_regular_file_nofollow",
    "read_secret_file",
    "sanitize_label_value",
    "sha256_file_nofollow",
    "validate_noca_identifier",
    "validate_upstream_url",
    "write_atomic_0600",
]

DEFAULT_MAX_BODY_BYTES: Final = 16 * 1024 * 1024  # 16 MiB cap
_MAX_SAFE_JSON_INT: Final = (1 << 53) - 1
_SHA256_V1_RE: Final = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_LABEL_SAFE_RE: Final = re.compile(r"[^A-Za-z0-9._:/-]+")
_NOCA_ID_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}\Z")
_NOFOLLOW: Final = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC: Final = getattr(os, "O_CLOEXEC", 0)

# RFC 9110 §7.6.1 hop-by-hop headers stripped on proxy boundaries.
HOP_BY_HOP_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)


class SecurityError(ValueError):
    """Fail-closed security boundary violation."""


def _validate_canonical_json_value(value: Any) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < -_MAX_SAFE_JSON_INT or value > _MAX_SAFE_JSON_INT:
            raise ValueError(
                f"integer {value} outside RFC 8785 safe range ±(2**53 - 1)"
            )
        return
    if isinstance(value, float):
        raise ValueError("floats (including NaN/Infinity) are rejected in canonical JSON")
    if isinstance(value, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError("lone UTF-16 surrogates are rejected in canonical JSON")
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_canonical_json_value(item)
        return
    if isinstance(value, dict):
        keys: list[str] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("canonical JSON object keys must be strings")
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in k):
                raise ValueError("lone UTF-16 surrogates are rejected in canonical JSON keys")
            keys.append(k)
            _validate_canonical_json_value(v)
        if len(keys) > 1 and sorted(keys) != sorted(keys, key=lambda s: s.encode("utf-16-be")):
            raise ValueError(
                "object keys have conflicting Unicode code-point vs. UTF-16 ordering"
            )
        return
    raise TypeError(f"unsupported value type for canonical JSON: {type(value).__name__}")


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize ``value`` as deterministic UTF-8 canonical JSON (RFC 8785 JCS fences).

    Rejects floats/NaN/Infinity, lone surrogates, integers outside ``±(2**53 - 1)``,
    and object key sets whose Unicode code-point sort order differs from UTF-16 order.
    """
    _validate_canonical_json_value(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def read_regular_file_nofollow(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_BODY_BYTES,
    require_owner_only: bool = False,
) -> bytes:
    """Read a regular non-symlink file with ``O_NOFOLLOW`` and size cap."""
    try:
        fd = os.open(os.fsencode(path), os.O_RDONLY | _NOFOLLOW | _CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecurityError(f"refusing symlink: {path}") from None
        raise SecurityError(f"cannot open {path}: {type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"refusing non-regular file: {path}")
        if require_owner_only and (st.st_mode & 0o077) != 0:
            raise SecurityError(
                f"refusing secret file {path} with mode {oct(st.st_mode & 0o777)} "
                "(must be 0600 or 0400)"
            )
        if st.st_size > max_bytes:
            raise SecurityError(f"file {path} exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SecurityError(f"file {path} exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_secret_file(path: Path, *, max_bytes: int = 65536) -> str:
    """Read an owner-only (0600/0400) non-symlink secret/token file."""
    raw = read_regular_file_nofollow(
        path, max_bytes=max_bytes, require_owner_only=True
    )
    text = raw.decode("utf-8").strip()
    if not text:
        raise SecurityError(f"secret file is empty: {path}")
    return text


def write_atomic_0600(path: Path, data: bytes) -> Path:
    """Write ``data`` atomically to ``path`` with strict ``0600`` mode."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    fd = os.open(
        os.fsencode(tmp),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC,
        0o600,
    )
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def sha256_file_nofollow(path: Path, *, max_bytes: int = 128 * 1024 * 1024) -> tuple[str, int]:
    """Stream SHA-256 of a regular non-symlink file (``O_NOFOLLOW``)."""
    try:
        fd = os.open(os.fsencode(path), os.O_RDONLY | _NOFOLLOW | _CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SecurityError(f"refusing symlink artifact: {path}") from None
        raise SecurityError(f"cannot open artifact {path}: {type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"refusing non-regular artifact: {path}")
        if st.st_size > max_bytes:
            raise SecurityError(f"artifact {path} exceeds {max_bytes} byte limit")
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(fd, 262_144):
            total += len(chunk)
            if total > max_bytes:
                raise SecurityError(f"artifact {path} exceeds {max_bytes} byte limit")
            digest.update(chunk)
        return digest.hexdigest(), total
    finally:
        os.close(fd)


def hash_token_sha256_v1(raw_token: str) -> str:
    """Format a Bearer token per NVIDIA NOCA's ``credential-contract.json`` (``sha256-v1``)."""
    cleaned = raw_token.strip()
    if not cleaned:
        raise SecurityError("token must not be empty")
    return "sha256:" + hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


class NocaBearerAuth:
    """Constant-time Bearer token verifier matching NOCA's ``sha256-v1`` middleware."""

    def __init__(self, hashed_tokens: tuple[str, ...]) -> None:
        if not hashed_tokens:
            raise SecurityError(
                "at least one sha256:<64-hex> token is required (fail-closed)"
            )
        for tok in hashed_tokens:
            if _SHA256_V1_RE.fullmatch(tok) is None:
                raise SecurityError(
                    "inbound token file must use strict NOCA sha256-v1 format "
                    "(lines of 'sha256:<64 lowercase hex>')"
                )
        self._digests: tuple[str, ...] = tuple(tok[7:] for tok in hashed_tokens)

    @classmethod
    def from_file(cls, path: Path) -> NocaBearerAuth:
        raw = read_secret_file(path)
        lines = tuple(
            line.strip()
            for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
        return cls(lines)

    def verify_header(self, authorization: str | None) -> bool:
        if not authorization or not authorization.startswith("Bearer "):
            return False
        candidate = authorization[7:].strip()
        if not candidate or "\r" in candidate or "\n" in candidate:
            return False
        cand_hex = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        matched = False
        for expected_hex in self._digests:
            if hmac.compare_digest(cand_hex, expected_hex):
                matched = True
        return matched


def validate_upstream_url(url: str, *, require_https: bool = False) -> str:
    """Validate and normalize a pinned upstream base URL (prevents SSRF/open-proxy)."""
    raw = url.strip()
    if not raw or any(c in raw for c in ("\r", "\n", "\x00")):
        raise SecurityError("upstream URL contains forbidden control characters")
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    allowed = ("https",) if require_https else ("http", "https")
    if scheme not in allowed:
        raise SecurityError(
            f"upstream URL scheme {scheme!r} refused (allowed: {', '.join(allowed)})"
        )
    if not parsed.hostname:
        raise SecurityError("upstream URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise SecurityError("upstream URL must not embed credentials in userinfo")
    if parsed.query or parsed.fragment:
        raise SecurityError("upstream base URL must not include query or fragment")
    return raw.rstrip("/")


def join_upstream_url(base_url: str, path: str, query_string: bytes = b"") -> str:
    """Safely join a pinned ``base_url`` with an incoming request path and query."""
    if not path.startswith("/") or "\x00" in path or "\r" in path or "\n" in path:
        raise SecurityError("invalid request path")
    # Refuse protocol-relative or path-traversal segments before forwarding.
    if path.startswith("//") or "\\" in path:
        raise SecurityError("refusing protocol-relative or backslash path")
    decoded = urllib.parse.unquote(path)
    segments = [seg for seg in decoded.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        raise SecurityError("refusing path traversal segment")

    base = urllib.parse.urlsplit(base_url.rstrip("/"))
    base_path = base.path.rstrip("/")
    rel_path = path
    if base_path.endswith("/v1") and rel_path.startswith("/v1/"):
        rel_path = rel_path[3:]
    target = f"{base.scheme}://{base.netloc}{base_path}{rel_path}"
    if query_string:
        q_text = query_string.decode("latin-1")
        if "\r" in q_text or "\n" in q_text or "\x00" in q_text:
            raise SecurityError("invalid query string")
        target = f"{target}?{q_text}"
    return target


def sanitize_label_value(raw: str, *, fallback: str = "unknown") -> str:
    """Sanitize a string into Ample's strict label value charset ``[A-Za-z0-9._:/-]{1,64}``."""
    cleaned = _LABEL_SAFE_RE.sub("-", raw.strip()).strip("-")
    if not cleaned:
        return fallback
    return cleaned[:64]


def validate_noca_identifier(value: str, *, name: str) -> str:
    """Validate a NOCA target/task/request ID before passing to subprocess argv."""
    cleaned = value.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned
        or _NOCA_ID_RE.fullmatch(cleaned) is None
    ):
        raise SecurityError(f"invalid {name}: {value!r}")
    return cleaned


def build_server_ssl_context(cert_file: Path, key_file: Path) -> ssl.SSLContext:
    """Build a hardened TLS 1.2+ server SSLContext (verifies 0600 non-symlink key)."""
    # Validate files before handing paths to OpenSSL.
    read_regular_file_nofollow(cert_file, max_bytes=262_144)
    read_regular_file_nofollow(key_file, max_bytes=65_536, require_owner_only=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return ctx


def build_client_ssl_context(ca_file: Path | None = None) -> ssl.SSLContext:
    """Build a strict verifying TLS 1.2+ client SSLContext (never disables verification)."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if ca_file is not None:
        ca_bytes = read_regular_file_nofollow(ca_file, max_bytes=512_000)
        ctx.load_verify_locations(cadata=ca_bytes.decode("ascii"))
    return ctx


def generate_dev_tls_bundle(
    out_dir: Path,
    *,
    dns_names: tuple[str, ...] = ("localhost", "host.openshell.internal"),
    ip_addrs: tuple[str, ...] = ("127.0.0.1", "::1"),
    valid_days: int = 30,
) -> tuple[Path, Path, Path]:
    """Generate a local CA + server leaf certificate/key (mode 0600) for OpenShell/NOCA testing."""
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    now = dt.datetime.now(dt.UTC)

    # 1. Local CA (includes SKI + AKI for Python 3.13 / OpenSSL VERIFY_X509_STRICT)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "ample-noca-demo-local-ca")]
    )
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Server leaf signed by local CA (SKI + AKI + KeyUsage for VERIFY_X509_STRICT)
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0] if dns_names else "localhost")]
    )
    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_names]
    for ip in ip_addrs:
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip)))
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    srv_pem = srv_cert.public_bytes(serialization.Encoding.PEM)
    srv_key_pem = srv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    ca_path = out_dir / "ca.pem"
    cert_path = out_dir / "server.pem"
    key_path = out_dir / "server.key"
    ca_path.write_bytes(ca_pem)
    os.chmod(ca_path, 0o644)
    cert_path.write_bytes(srv_pem)
    os.chmod(cert_path, 0o644)
    write_atomic_0600(key_path, srv_key_pem)
    return ca_path, cert_path, key_path
