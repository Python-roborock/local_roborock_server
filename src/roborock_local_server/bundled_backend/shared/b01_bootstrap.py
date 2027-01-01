"""Bootstrap crypto for B01 robots (Q7 / roborock.vacuum.sc05), from firmware 03.01.74.

V1 robots get their /region and /nc answers RSA-encrypted to a key the server
recovers. B01 robots instead expect AES-128-CBC with a key taken from the
per-device ``secret`` in the robot's ``device.json``. The server cannot derive
that secret, so it is imported into ``state/b01_devices.json``:

    {"devices": {"<did>": {"secret": "<32 chars>", "duid": "<cloud duid, optional>"}}}

A DID listed there is answered the B01 way; every other DID keeps the V1 path.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def load_device(state_file: Path | None, did: str) -> dict[str, str] | None:
    """Return the imported {"secret", "duid"} entry for a DID, or None."""
    if state_file is None or not did:
        return None
    try:
        devices = json.loads(state_file.read_text(encoding="utf-8")).get("devices") or {}
    except (OSError, ValueError, AttributeError):
        return None
    entry = devices.get(str(did)) if isinstance(devices, dict) else None
    if not isinstance(entry, dict) or not isinstance(entry.get("secret"), str):
        return None
    return {"secret": entry["secret"], "duid": str(entry.get("duid") or "")}


def encrypt_result(secret: str, nonce: str, payload: dict[str, Any]) -> dict[str, Any]:
    """AES-128-CBC, key = secret[8:24], IV = md5(nonce).hex()[12:28], both as ASCII bytes."""
    secret_bytes = secret.encode("ascii")
    if len(secret_bytes) < 24:
        raise ValueError("B01 device secret must be at least 24 ASCII characters")
    iv = hashlib.md5(nonce.encode("ascii")).hexdigest()[12:28].encode("ascii")
    plaintext = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(secret_bytes[8:24]), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return {"code": 200, "result": base64.b64encode(ciphertext).decode("ascii")}


def mqtt_credentials(duid: str, localkey: str, session: str, token: str) -> dict[str, str]:
    """The MQTT login the robot derives after /nc (differs from the V1 derivation)."""
    digest = hashlib.sha256(f"{duid}:{session[1:5]}:{localkey[3:11]}".encode("ascii")).hexdigest()
    # The firmware copies six bytes at token+3 even for an eight-byte token.
    token_slice = (token.encode("ascii") + b"\0")[3:9]
    pass_digest = hashlib.sha256(
        session[2:6].encode("ascii") + b":" + token_slice + b":" + localkey[9:15].encode("ascii")
    ).hexdigest()
    return {
        "client_id": digest[11:27],
        "username": digest[27:43],
        "password": hashlib.md5(pass_digest[21:53].encode("ascii")).hexdigest(),
    }
