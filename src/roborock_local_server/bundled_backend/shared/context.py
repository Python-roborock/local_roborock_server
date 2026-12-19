"""Shared runtime context for server packages."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
from pathlib import Path
import secrets
from typing import Any
from urllib.parse import urlsplit

from . import b01_bootstrap
from .bootstrap_crypto import BootstrapEncryptor
from .device_key_recovery import DeviceKeyCache
from .http_helpers import pick_first
from .runtime_credentials import RuntimeCredentialsStore
from .runtime_state import RuntimeState
from .device_snapshot_store import DeviceSnapshotStore
from .zone_ranges_store import ZoneRangesStore

_DEVICE_ID_KEYS = ("did", "d", "duid", "device_id", "deviceId", "device_did", "deviceDid")


def split_host_port(value: str) -> tuple[str, int | None]:
    raw = str(value or "").strip()
    if not raw:
        return "", None
    try:
        parsed = urlsplit(raw if "://" in raw else f"//{raw}")
        host = (parsed.hostname or parsed.path.split("/", 1)[0]).strip().strip("/")
        port = parsed.port
    except ValueError:
        candidate = raw.split("/", 1)[0].strip()
        host, _sep, port_text = candidate.partition(":")
        host = host.strip().strip("[]")
        port = int(port_text) if port_text.isdigit() else None
    return host, port


def format_authority(host: str, *, port: int | None = None, default_port: int | None = None) -> str:
    normalized_host, embedded_port = split_host_port(host)
    resolved_port = port if port is not None else embedded_port
    if not normalized_host:
        return ""
    if resolved_port is None:
        return normalized_host
    if default_port is not None and resolved_port == default_port:
        return normalized_host
    return f"{normalized_host}:{resolved_port}"


@dataclass
class ServerContext:
    api_host: str
    mqtt_host: str
    wood_host: str
    region: str
    protocol_login_email: str
    localkey: str
    duid: str
    mqtt_usr: str
    mqtt_passwd: str
    mqtt_clientid: str
    https_port: int
    mqtt_tls_port: int
    http_jsonl: Path
    mqtt_jsonl: Path
    loggers: dict[str, logging.Logger]
    key_state_file: Path | None = None
    # Imported B01 (Q7) bootstrap secrets; see shared/b01_bootstrap.py.
    b01_devices_file: Path | None = None
    bootstrap_encryption_enabled: bool = True
    runtime_state: RuntimeState | None = None
    runtime_credentials: RuntimeCredentialsStore | None = None
    zone_ranges_store: ZoneRangesStore | None = None
    snapshot_store: DeviceSnapshotStore | None = None
    timezone: str | None = None
    # TURN/STUN advertised to the robot for camera sessions (see routes/fw/createca.py).
    turn_enabled: bool = False
    turn_host: str = ""
    turn_port: int = 3478
    turn_username: str = ""
    turn_password: str = ""
    turn_realm: str = ""
    turn_ttl: int = 86400
    _bootstrap_encryptor: BootstrapEncryptor | None = field(init=False, default=None, repr=False)
    _device_key_cache: DeviceKeyCache | None = field(init=False, default=None, repr=False)

    def __post_init__(self) -> None:
        if self.key_state_file is not None:
            self._device_key_cache = DeviceKeyCache(self.key_state_file)
        if self.bootstrap_encryption_enabled:
            self._bootstrap_encryptor = BootstrapEncryptor(self.key_state_file)
        if self.runtime_credentials is not None:
            self.runtime_credentials.sync_inventory()

    def api_url(self, *, host: str | None = None, port: int | None = None) -> str:
        return (
            f"https://"
            f"{format_authority(host or self.api_host, port=self.https_port if port is None else port, default_port=443)}"
        )

    def wood_url(self, *, host: str | None = None, port: int | None = None) -> str:
        return (
            f"https://"
            f"{format_authority(host or self.wood_host, port=self.https_port if port is None else port, default_port=443)}"
        )

    def mqtt_url(self, *, host: str | None = None, port: int | None = None) -> str:
        return f"ssl://{format_authority(host or self.mqtt_host, port=self.mqtt_tls_port if port is None else port)}"

    def region_payload(self) -> dict[str, Any]:
        api_url = self.api_url()
        mqtt_url = self.mqtt_url()
        wood_url = self.wood_url()
        return {
            "apiUrl": api_url,
            "mqttUrl": mqtt_url,
            "api_url": api_url,
            "mqtt_url": mqtt_url,
            "woodUrl": wood_url,
            "regionCode": self.region.upper(),
            "region": self.region,
            "a": api_url,
            "m": mqtt_url,
            "l": wood_url,
            "r": self.region.upper(),
        }

    def extract_did(self, query_params: dict[str, list[str]], body_params: dict[str, list[str]]) -> str:
        values: list[str] = []
        for key in _DEVICE_ID_KEYS:
            values.extend(query_params.get(key) or [])
        for key in _DEVICE_ID_KEYS:
            values.extend(body_params.get(key) or [])
        values.append(self.duid)
        return pick_first(values)

    def extract_explicit_did(self, query_params: dict[str, list[str]], body_params: dict[str, list[str]]) -> str:
        values: list[str] = []
        for key in _DEVICE_ID_KEYS:
            values.extend(query_params.get(key) or [])
        for key in _DEVICE_ID_KEYS:
            values.extend(body_params.get(key) or [])
        return pick_first(values)

    def extract_pid(self, query_params: dict[str, list[str]], body_params: dict[str, list[str]]) -> str:
        return pick_first(
            (query_params.get("pid") or [])
            + (query_params.get("m") or [])
            + (query_params.get("model") or [])
            + (body_params.get("pid") or [])
            + (body_params.get("m") or [])
            + (body_params.get("model") or [])
        )

    def encrypt_bootstrap_result(self, did: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        if not self.bootstrap_encryption_enabled:
            return None
        if not did:
            return None
        if self._device_key_cache is not None:
            encrypted = self._device_key_cache.encrypt_for_did(did, payload)
            if encrypted:
                return {"code": 200, "result": encrypted}
        if self._bootstrap_encryptor is None:
            return None
        encrypted = self._bootstrap_encryptor.encrypt_for_did(did, payload)
        if not encrypted:
            return None
        return {"code": 200, "result": encrypted}

    def b01_device(self, did: str) -> dict[str, str] | None:
        return b01_bootstrap.load_device(self.b01_devices_file, did)

    def known_bootstrap_dids(self) -> list[str]:
        if self._device_key_cache is not None:
            return self._device_key_cache.get_known_dids()
        if self._bootstrap_encryptor is None:
            return []
        return self._bootstrap_encryptor.known_dids()

    def device_key_cache(self) -> DeviceKeyCache | None:
        return self._device_key_cache

    def device_public_key(self, did: str) -> Any | None:
        """Return the device's recovered RSA public key, or None if unknown.

        This is the same key used to encrypt the /region bootstrap response, so a
        device that onboarded through this server always has one available.
        """
        if not did:
            return None
        if self._device_key_cache is not None:
            pub = self._device_key_cache.get_pubkey(did)
            if pub is not None:
                return pub
        if self._bootstrap_encryptor is not None:
            return self._bootstrap_encryptor.get_pubkey(did)
        return None

    def resolve_device_localkey(
        self,
        *,
        did: str = "",
        duid: str = "",
        model: str = "",
        name: str = "",
        product_id: str = "",
        source: str = "",
        assign_if_missing: bool = True,
    ) -> str:
        if self.runtime_credentials is None:
            return self.localkey
        return self.runtime_credentials.resolve_device_localkey(
            did=did,
            duid=duid,
            model=model,
            name=name,
            product_id=product_id,
            source=source,
            assign_if_missing=assign_if_missing,
        )

    def nc_payload(
        self,
        query_params: dict[str, list[str]],
        body_params: dict[str, list[str]],
    ) -> dict[str, Any]:
        did = self.extract_did(query_params, body_params)
        session = pick_first(
            (query_params.get("session") or [])
            + (query_params.get("s") or [])
            + (body_params.get("session") or [])
            + (body_params.get("s") or [])
        ) or f"s_{secrets.token_hex(8)}"
        token = pick_first(
            (query_params.get("token") or [])
            + (query_params.get("t") or [])
            + (body_params.get("token") or [])
            + (body_params.get("t") or [])
        ) or f"t_{secrets.token_hex(8)}"
        model = self.extract_pid(query_params, body_params)
        device_localkey = self.resolve_device_localkey(
            did=did,
            model=model,
            source="onboarding_nc",
            assign_if_missing=True,
        )
        api_url = self.api_url()
        mqtt_url = self.mqtt_url()
        if self.runtime_credentials is not None:
            self.runtime_credentials.ensure_device(
                did=did,
                model=model,
                localkey=device_localkey,
                local_key_source="onboarding_nc",
                last_nc_at=datetime.now(timezone.utc).isoformat(),
            )
        return {
            "k": device_localkey,
            "d": did,
            "localkey": device_localkey,
            "mqtt_usr": self.mqtt_usr,
            "mqtt_passwd": self.mqtt_passwd,
            "mqtt_clientid": self.mqtt_clientid,
            "apiUrl": api_url,
            "mqttUrl": mqtt_url,
            "s": session,
            "t": token,
            "rriot": {
                "u": self.mqtt_usr,
                "s": self.mqtt_passwd,
                "h": secrets.token_hex(5),
                "k": device_localkey,
                "r": {
                    "r": self.region.upper(),
                    "a": api_url,
                    "m": mqtt_url,
                    "l": self.wood_url(),
                },
            },
        }
