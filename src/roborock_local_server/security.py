"""Admin password and session helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path

if TYPE_CHECKING:
    from .config import AppPaths

_LOGGER = logging.getLogger(__name__)


def _urlsafe_b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _urlsafe_b64decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def hash_password(password: str, *, iterations: int = 600_000) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{_urlsafe_b64encode(salt)}$"
        f"{_urlsafe_b64encode(digest)}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, raw_iterations, raw_salt, raw_digest = stored_hash.split("$", 3)
    except ValueError:
        return False
    if scheme != "pbkdf2_sha256":
        return False
    try:
        iterations = int(raw_iterations)
        salt = _urlsafe_b64decode(raw_salt)
        expected = _urlsafe_b64decode(raw_digest)
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


@dataclass(frozen=True)
class SessionClaims:
    issued_at: int
    expires_at: int


class AdminSessionManager:
    """Stateless HMAC-signed admin session tokens."""

    def __init__(self, *, secret: str, ttl_seconds: int, cookie_name: str = "rrls_admin") -> None:
        self._secret = secret.encode("utf-8")
        self.ttl_seconds = ttl_seconds
        self.cookie_name = cookie_name

    def issue(self) -> str:
        now = int(time.time())
        payload = {
            "iat": now,
            "exp": now + self.ttl_seconds,
            "nonce": secrets.token_urlsafe(16),
        }
        raw_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        signature = hmac.new(self._secret, raw_payload, hashlib.sha256).digest()
        return f"{_urlsafe_b64encode(raw_payload)}.{_urlsafe_b64encode(signature)}"

    def verify(self, token: str | None) -> SessionClaims | None:
        if not token or "." not in token:
            return None
        raw_payload, raw_sig = token.split(".", 1)
        try:
            payload_bytes = _urlsafe_b64decode(raw_payload)
            signature = _urlsafe_b64decode(raw_sig)
        except Exception:
            return None
        expected = hmac.new(self._secret, payload_bytes, hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            return None
        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            return None
        issued_at = int(payload.get("iat"))
        expires_at = int(payload.get("exp"))
        now = int(time.time())
        if expires_at <= now or issued_at > now:
            return None
        return SessionClaims(issued_at=issued_at, expires_at=expires_at)



def restrict_runtime_file_modes() -> None:
    """Create the server's state, credential, and trace files readable only by this user.

    Mirrors the onboarding wizard's ``umask 077`` (roborock_onboard.sh) so files the
    server writes while running -- runtime_credentials.json, protocol_auth_sessions.json,
    device_key_state.json and the decompiled_*.jsonl traces -- stay private however the
    process was launched.  On Windows the POSIX mode has no meaning, so it is skipped.
    """
    import os

    if os.name != "nt":
        os.umask(0o077)


def _harden_mode(path: Path, mode: int, *, root: Path) -> None:
    """chmod ``path`` only when it resolves inside ``root``; log and carry on on errors."""
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError):
        # Not ours: a symlink out of the data directory or a user-supplied path.
        return
    try:
        os.chmod(path, mode)
    except FileNotFoundError:
        return
    except OSError as exc:
        _LOGGER.warning("Could not restrict permissions on %s: %s", path, exc)


def harden_existing_runtime_files(paths: "AppPaths") -> None:
    """Tighten modes on sensitive files and directories left by earlier installs.

    ``restrict_runtime_file_modes`` covers everything this process creates from
    here on, but files written by an older version keep their old mode across an
    upgrade: ``Path.write_text`` truncates in place, so ``runtime_credentials.json``
    and friends stay world-readable forever. This walks the known locations once
    at startup and chmods what exists. On Windows the POSIX mode has no meaning,
    so it is skipped.

    Only paths that resolve inside ``paths.data_dir`` are touched: certificates,
    keys and secrets the user supplies (``key_file``, ``cloudflare_token_file``,
    the ACME EAB files) often live on read-only mounts or belong to another
    service, and a failure to chmod them must never stop the server from starting.
    """
    if os.name == "nt":
        return

    try:
        root = paths.data_dir.resolve()
    except OSError as exc:
        _LOGGER.warning("Could not resolve %s, skipping permission hardening: %s", paths.data_dir, exc)
        return

    for directory in (paths.runtime_dir, paths.state_dir, paths.acme_dir):
        _harden_mode(directory, 0o700, root=root)

    sensitive_files = [
        paths.runtime_credentials_path,
        paths.protocol_auth_sessions_path,
        paths.device_key_state_path,
        paths.inventory_path,
        paths.cloud_snapshot_path,
    ]
    # The decompiled traces rotate and grow backups next to the live files.
    for jsonl in (paths.http_jsonl_path, paths.mqtt_jsonl_path):
        try:
            sensitive_files.extend(jsonl.parent.glob(jsonl.name + "*"))
        except OSError:
            continue

    for path in sensitive_files:
        _harden_mode(path, 0o600, root=root)
