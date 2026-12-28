"""Config-driven release supervisor and admin/API server."""

from __future__ import annotations

import argparse
import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import re
from pathlib import Path
import secrets
import signal
import socket
import threading
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from python_multipart.exceptions import MultipartParseError
import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from .activity_log import activity_raw_enabled, read_recent_activity
from . import __version__
from .certs import CertificateManager, certificate_expiry_unix_seconds
from .metrics import (
    MetricsDeviceRow,
    MetricsSnapshot,
    bearer_token_valid,
    parse_authorization_bearer,
    render_prometheus,
)
from .bundled_backend.shared.constants import DEFAULT_PRODUCT_SCHEMA, region_country
from .bundled_backend.shared.data_helpers import utcnow_iso
from .product_registry import resolve_product_metadata
from .bundled_backend.shared.runtime_state import ONBOARDING_STEP_LABELS, REQUIRED_ONBOARDING_STEPS
from .cloud import CloudImportManager
from . import firmware_versions
from .config import METRICS_BEARER_TOKEN_MIN_LENGTH, AppConfig, AppPaths, load_config, resolve_paths
from .log_retention import configure_jsonl_logging
from .ota_dry_run import OtaDryRun
from .ota_install import OtaInstaller
from . import matter_proxy
from .management_app import bootstrap_port_from_env, create_management_app
from .turn_relay import EmbeddedTurnRelay
from .standalone_admin import register_standalone_admin_routes
from .backend import (
    MqttTlsProxy,
    MqttTopicBridge,
    RuntimeCredentialsStore,
    RuntimeState,
    ServerContext,
    _extract_inventory_vacuums,
    _load_inventory,
    _merge_vacuum_state,
    append_jsonl,
    classify_host,
    dispatch_plugin_zip_request,
    default_endpoint_rules,
    PluginZipDispatchError,
    resolve_route,
    setup_file_logger,
    start_broker,
    strip_roborock_prefix,
)
from shared.http_helpers import with_route_headers
from shared.inventory_io import atomic_write_inventory, inventory_transaction
from shared.protocol_auth import ProtocolAuthStore
from shared.schedule_runner import ScheduleRunner
from shared.native_schedule_sync import NativeScheduleSync
from shared.timer_rpc import TimerRpcInterceptor
from https_server.routes.user.devices import jobs as schedule_jobs
from https_server.routes.user.scene import validity as scene_validity
from https_server.routes.auth.service import (
    build_login_data_response,
    cloud_login_data_required_response,
    load_cloud_full_snapshot,
    with_current_server_urls,
)
from .bundled_backend.shared.device_snapshot_store import DeviceSnapshotStore, is_mower_model
from .bundled_backend.shared.zone_ranges_store import ZoneRangesStore
from .security import AdminSessionManager, verify_password


ALL_HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS")
PROTOCOL_AUTH_SYNC_PATH = "/internal/protocol/user-data"
PROTOCOL_AUTH_SYNC_SECRET_HEADER = "x-local-sync-secret"
MITM_ACTIVITY_SYNC_PATH = "/internal/protocol/mitm-activity"
PROJECT_SUPPORT = {
    "title": "Support This Project",
    "text": (
        "If this project helps you keep your Roborock stack local, you can support ongoing research "
        "and maintenance here, or use the Roborock discount and affiliate links below:"
    ),
    "links": [
        {"label": "Buy Me a Coffee", "url": "https://buymeacoffee.com/lashl"},
        {"label": "PayPal", "url": "https://paypal.me/LLashley304"},
        {
            "label": "5% Off Roborock Store",
            "url": "https://us.roborock.com/discount/RRSAP202602071713342D18X?redirect=%2Fpages%2Froborock-store%3Fuuid%3DEQe6p1jdZczHEN4Q0nbsG9sZRm0RK1gW5eSM%252FCzcW4Q%253D",
        },
        {"label": "Roborock Affiliate", "url": "https://roborock.pxf.io/B0VYV9"},
        {"label": "Amazon Affiliate", "url": "https://amzn.to/4cx8zg3"},
    ],
}


def _request_query_params(request: Request) -> dict[str, list[str]]:
    return parse_qs(request.url.query, keep_blank_values=True)


async def _request_body_params(request: Request, raw_body: bytes) -> tuple[str, dict[str, list[str]]]:
    body_text = raw_body.decode("utf-8", errors="replace")
    content_type = str(request.headers.get("content-type") or "")
    if content_type.partition(";")[0].strip().lower() == "multipart/form-data":
        # The V2 request builder sends NC fields as multipart text parts. Keep
        # the original body intact for capture/signature metadata.
        body_params: dict[str, list[str]] = {}
        try:
            async with request.form(max_files=0) as form:
                for name, value in form.multi_items():
                    if isinstance(value, str):
                        body_params.setdefault(name, []).append(value)
        except MultipartParseError as exc:
            raise HTTPException(status_code=400, detail="Invalid multipart form data") from exc
        return body_text, body_params
    if not body_text:
        return "", {}
    body_params = parse_qs(body_text, keep_blank_values=True)
    stripped = body_text.lstrip()
    if "json" in content_type.lower() or stripped.startswith(("{", "[")):
        body_params = dict(body_params)
        body_params.setdefault("__json", [body_text])
    return body_text, body_params


def _pick_first_header(headers: dict[str, str], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = str(headers.get(key, "")).strip()
        if value:
            return value
    return ""


def _request_json_object(body_params: dict[str, list[str]]) -> dict[str, Any]:
    for raw in body_params.get("__json") or []:
        try:
            parsed = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(parsed, dict):
            return parsed
    return {}


def _request_value(
    query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
    *keys: str,
) -> str:
    json_body = _request_json_object(body_params)
    for key in keys:
        for value in query_params.get(key, []):
            candidate = str(value).strip()
            if candidate:
                return candidate
        for value in body_params.get(key, []):
            candidate = str(value).strip()
            if candidate:
                return candidate
        json_value = json_body.get(key)
        candidate = str(json_value).strip() if json_value is not None else ""
        if candidate:
            return candidate
    return ""


_REDACTED_LOG_HEADERS = frozenset({PROTOCOL_AUTH_SYNC_SECRET_HEADER, "authorization"})


def _headers_for_log(headers: dict[str, str]) -> dict[str, str]:
    normalized = dict(headers)
    for key in list(normalized):
        if str(key).strip().lower() in _REDACTED_LOG_HEADERS:
            normalized[key] = "<redacted>"
    return normalized


def _extract_explicit_pid(
    query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
) -> str:
    for key in ("pid", "m", "model"):
        for value in query_params.get(key, []) + body_params.get(key, []):
            candidate = str(value).strip()
            if candidate:
                return candidate
    return ""


def _extract_explicit_model(
    query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
) -> str:
    for key in ("m", "model"):
        for value in query_params.get(key, []) + body_params.get(key, []):
            candidate = str(value).strip()
            if candidate:
                return candidate
    return ""


def _connectivity_check(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=3):
        return


class ManagedFastApiServer:
    """Owns FastAPI/uvicorn lifecycle."""

    def __init__(
        self,
        *,
        app: FastAPI,
        bind_host: str,
        port: int,
        tls_enabled: bool,
        cert_file: Path | None = None,
        key_file: Path | None = None,
    ) -> None:
        self._app = app
        self._bind_host = bind_host
        self._port = port
        self._tls_enabled = tls_enabled
        self._cert_file = cert_file
        self._key_file = key_file
        self._server: uvicorn.Server | None = None
        self._serve_task: asyncio.Task[bool] | None = None

    async def start(self) -> None:
        config_kwargs: dict[str, Any] = {
            "app": self._app,
            "host": self._bind_host,
            "port": self._port,
            "log_level": "warning",
            "access_log": False,
            # X-Forwarded-For is applied by the app's own middleware, scoped to network.trusted_proxies.
            "proxy_headers": False,
        }
        if self._tls_enabled:
            if self._cert_file is None or self._key_file is None:
                raise RuntimeError("TLS-enabled HTTP server requires cert_file and key_file")
            config_kwargs.update(
                ssl_certfile=str(self._cert_file),
                ssl_keyfile=str(self._key_file),
                ssl_ciphers="DEFAULT:@SECLEVEL=0",
            )
        config = uvicorn.Config(**config_kwargs)
        self._server = uvicorn.Server(config)
        self._serve_task = asyncio.create_task(self._server.serve(), name="release-https-server")
        await self._wait_started()

    async def _wait_started(self) -> None:
        if self._server is None:
            raise RuntimeError("HTTP server was not initialized")
        for _ in range(120):
            if self._server.started:
                return
            await asyncio.sleep(0.05)
        raise RuntimeError("Timed out waiting for HTTPS server startup")

    def reload_certificate(self, cert_file: Path, key_file: Path) -> None:
        """Serve a new certificate to new connections without restarting the listener.

        uvicorn hands its SSLContext to the asyncio server, which uses it for every new
        handshake, so loading the new chain into that context takes effect at once.
        Callers must pass a pair already checked with validate_certificate_pair: a failure
        part-way through load_cert_chain can leave the context with a mismatched pair.
        """
        if not self._tls_enabled:
            return
        ssl_context = self._server.config.ssl if self._server is not None else None
        if ssl_context is None:
            raise RuntimeError("HTTPS server is not running")
        ssl_context.load_cert_chain(str(cert_file), str(key_file))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._serve_task is not None:
            await self._serve_task


def _seed_runtime_vacuums_from_inventory(
    *,
    runtime_state: RuntimeState,
    runtime_credentials: RuntimeCredentialsStore,
    inventory_path: Path,
) -> int:
    try:
        parsed = json.loads(inventory_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    if not isinstance(parsed, dict):
        return 0

    seen: set[str] = set()
    seeded = 0
    for source_key in ("devices", "received_devices", "receivedDevices"):
        items = parsed.get(source_key)
        if not isinstance(items, list):
            continue
        for raw in items:
            if not isinstance(raw, dict):
                continue
            duid = str(raw.get("duid") or raw.get("did") or raw.get("device_id") or "").strip()
            if not duid or duid in seen:
                continue
            seen.add(duid)
            model = str(raw.get("model") or "").strip()
            runtime_state.upsert_vacuum(
                duid,
                name=str(raw.get("name") or raw.get("device_name") or "").strip() or None,
                local_key=runtime_credentials.resolve_device_localkey(
                    duid=duid,
                    model=model,
                    name=str(raw.get("name") or raw.get("device_name") or "").strip(),
                    product_id=str(raw.get("product_id") or raw.get("productId") or "").strip(),
                    source="inventory_seed",
                    assign_if_missing=True,
                )
                or None,
                source=source_key,
            )
            seeded += 1
    return seeded


def _seed_runtime_vacuums_from_credentials(
    *,
    runtime_state: RuntimeState,
    runtime_credentials: RuntimeCredentialsStore,
) -> int:
    seeded = 0
    for raw in runtime_credentials.devices():
        if not isinstance(raw, dict):
            continue
        did = str(raw.get("did") or "").strip()
        duid = str(raw.get("duid") or "").strip()
        identifier = duid or did
        if not identifier:
            continue
        runtime_state.upsert_vacuum(
            identifier,
            did=did or None,
            id_kind="duid" if duid else "did",
            name=str(raw.get("name") or "").strip() or None,
            local_key=str(raw.get("localkey") or "").strip() or None,
            source="runtime_credentials",
            last_mqtt_at=str(raw.get("last_mqtt_seen_at") or "").strip() or None,
            last_nc_at=str(raw.get("last_nc_at") or "").strip() or None,
            restored_activity=bool(str(raw.get("last_mqtt_seen_at") or "").strip()),
        )
        seeded += 1
    return seeded


class ReleaseSupervisor:
    """Owns the release stack lifecycle."""

    def __init__(
        self,
        *,
        config: AppConfig,
        paths: AppPaths,
        enable_standalone_admin: bool = True,
    ) -> None:
        self.config = config
        self.paths = paths
        self.enable_standalone_admin = bool(enable_standalone_admin)
        self._validate_metrics_bearer_token()
        self._metrics_token_problem_logged: str | None = None
        self._matter_limiter = matter_proxy.RateLimiter()

        self.root_logger = logging.getLogger("roborock_local_server")
        self.root_logger.setLevel(logging.INFO)
        if not self.root_logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            self.root_logger.addHandler(handler)

        self._broker: Any | None = None
        self._turn_relay = EmbeddedTurnRelay(config.turn, paths.state_dir / "turn_relay")
        self._topic_bridge: MqttTopicBridge | None = None
        self._mqtt_proxy: MqttTlsProxy | None = None
        self._http_server: ManagedFastApiServer | None = None
        self._renew_task: asyncio.Task[None] | None = None
        self._schedule_task: asyncio.Task[None] | None = None
        self._schedule_sync_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

        self.certificate_manager = CertificateManager(config=config, paths=paths)
        self.session_manager = AdminSessionManager(
            secret=config.admin.session_secret,
            ttl_seconds=config.admin.session_ttl_seconds,
        )
        self.cloud_manager = CloudImportManager(
            inventory_path=self.paths.inventory_path,
            snapshot_path=self.paths.cloud_snapshot_path,
        )
        self.ota_dry_run = OtaDryRun()
        self.ota_installer = OtaInstaller(self)
        self.protocol_auth = ProtocolAuthStore(
            self.paths.cloud_snapshot_path,
            session_store_path=self.paths.protocol_auth_sessions_path,
        )

        if not self.paths.device_key_state_path.exists():
            self.paths.device_key_state_path.parent.mkdir(parents=True, exist_ok=True)
            self.paths.device_key_state_path.write_text('{"devices":{}}\n', encoding="utf-8")
        self._onboarded_device_persist_lock = threading.Lock()
        self.runtime_credentials = RuntimeCredentialsStore(
            self.paths.runtime_credentials_path,
            inventory_path=self.paths.inventory_path,
            key_state_file=self.paths.device_key_state_path,
        )
        self.runtime_state = RuntimeState(
            log_dir=self.paths.runtime_dir,
            key_state_file=self.paths.device_key_state_path,
            runtime_credentials=self.runtime_credentials,
            trusted_proxies=self.config.network.trusted_proxies,
        )
        self.runtime_state.set_service(
            "https_server",
            running=False,
            required=True,
            enabled=True,
            detail=f"tls:{self.config.network.bind_host}:{self.config.network.https_port}",
        )
        self.runtime_state.set_service(
            "mqtt_tls_proxy",
            running=False,
            required=True,
            enabled=True,
            detail=f"tls:{self.config.network.bind_host}:{self.config.network.mqtt_tls_port}",
        )
        self.runtime_state.set_service(
            "mqtt_backend_broker",
            running=False,
            required=True,
            enabled=True,
            detail=f"{self.config.broker.mode}:{self.config.broker.host}:{self.config.broker.port}",
        )
        self.runtime_state.set_service(
            "mqtt_topic_bridge",
            running=False,
            required=False,
            enabled=self.config.broker.enable_topic_bridge,
            detail="rr/m <-> rr/d",
        )

        self._bootstrap_credentials = self._derive_bootstrap_credentials()
        self.runtime_credentials.update_base(
            api_host=self.config.network.stack_fqdn,
            mqtt_host=self.config.network.stack_fqdn,
            wood_host=self.config.network.stack_fqdn,
            region=self.config.network.region,
            localkey=self._bootstrap_credentials["localkey"],
            duid=self._bootstrap_credentials["duid"],
            mqtt_usr=self._bootstrap_credentials["mqtt_usr"],
            mqtt_passwd=self._bootstrap_credentials["mqtt_passwd"],
            mqtt_clientid=self._bootstrap_credentials["mqtt_clientid"],
            https_port=self.config.network.advertised_https_port,
            mqtt_tls_port=self.config.network.advertised_mqtt_tls_port,
            mqtt_backend_port=self.config.broker.port,
        )
        self.runtime_credentials.sync_inventory()

        # Recover legacy state before retention trims oversized files or removes
        # backups, including when the user lowers the configured limits.
        zone_ranges_store = self._init_zone_ranges_store()
        self.loggers = self._setup_loggers()
        for path in (
            self.paths.http_jsonl_path,
            self.paths.mqtt_jsonl_path,
            self.paths.mitm_activity_jsonl_path,
        ):
            configure_jsonl_logging(
                path, max_bytes=self.config.logging.max_bytes,
                backup_count=self.config.logging.backup_count,
            )

        snapshot_store = DeviceSnapshotStore(self.paths.http_jsonl_path.parent)
        self.context = ServerContext(
            api_host=self.config.network.stack_fqdn,
            mqtt_host=self.config.network.stack_fqdn,
            wood_host=self.config.network.stack_fqdn,
            region=self.config.network.region,
            protocol_login_email=self.config.admin.protocol_login_email,
            localkey=self._bootstrap_credentials["localkey"],
            duid=self._bootstrap_credentials["duid"],
            mqtt_usr=self._bootstrap_credentials["mqtt_usr"],
            mqtt_passwd=self._bootstrap_credentials["mqtt_passwd"],
            mqtt_clientid=self._bootstrap_credentials["mqtt_clientid"],
            https_port=self.config.network.advertised_https_port,
            mqtt_tls_port=self.config.network.advertised_mqtt_tls_port,
            http_jsonl=self.paths.http_jsonl_path,
            mqtt_jsonl=self.paths.mqtt_jsonl_path,
            loggers=self.loggers,
            key_state_file=self.paths.device_key_state_path,
            b01_devices_file=self.paths.state_dir / "b01_devices.json",
            bootstrap_encryption_enabled=True,
            runtime_state=self.runtime_state,
            runtime_credentials=self.runtime_credentials,
            zone_ranges_store=zone_ranges_store,
            snapshot_store=snapshot_store,
            timezone=self.config.network.timezone or None,
            turn_enabled=self.config.turn.mode != "disabled",
            turn_host=self.config.turn.host or self.config.network.stack_fqdn,
            turn_port=self.config.turn.port,
            turn_username=self.config.turn.username,
            turn_password=self.config.turn.password,
            turn_realm=self.config.turn.realm or self.config.turn.host or self.config.network.stack_fqdn,
            turn_ttl=self.config.turn.ttl,
        )
        # A robot that went quiet before this store existed still has its last words in the MQTT log.
        threading.Thread(
            target=self._seed_snapshots, args=(snapshot_store,), daemon=True, name="snapshot-seed",
        ).start()
        self.endpoint_rules = default_endpoint_rules()
        self.schedule_sync = NativeScheduleSync(self.context)
        self.app = self._create_app()

    def _seed_snapshots(self, store: DeviceSnapshotStore) -> None:
        def resolve_duid(did: str) -> str:
            device = self.runtime_credentials.resolve_device(did=did)
            return str(device.get("duid") or "") if device else ""

        def is_mower(duid: str) -> bool:
            device = self.runtime_credentials.resolve_device(duid=duid)
            return is_mower_model(device.get("model") if device else "")

        def is_own_topic(topic: str) -> bool:
            # rr/d/i/<did>/<username>: the username must be the one the device with that did logs in with.
            parts = topic.split("/")
            device = self.runtime_credentials.resolve_device_by_mqtt_username(parts[4]) if len(parts) >= 5 else None
            return device is not None and str(device.get("did") or "") == parts[3]

        try:
            added = store.seed_from_mqtt_jsonl(self.paths.mqtt_jsonl_path, resolve_duid, is_mower, is_own_topic)
        except Exception:
            self.root_logger.exception("Could not seed last-known device state from the MQTT log")
            return
        if added:
            self.root_logger.info("Seeded last-known state for %d device(s) from the MQTT log", added)

    def _init_zone_ranges_store(self) -> ZoneRangesStore:
        store = ZoneRangesStore(self.paths.http_jsonl_path.parent)
        if not store._data:
            added = store.seed_from_mqtt_jsonl(self.paths.mqtt_jsonl_path)
            if added:
                self.root_logger.info("Seeded zone ranges store with %d entries from MQTT log", added)
        return store

    def _setup_loggers(self) -> dict[str, logging.Logger]:
        self.paths.runtime_dir.mkdir(parents=True, exist_ok=True)
        return {
            name: setup_file_logger(
                name, self.paths.runtime_dir / f"{name}_server.log",
                max_bytes=self.config.logging.max_bytes,
                backup_count=self.config.logging.backup_count,
            )
            for name in ("api", "iot", "wood", "https", "mqtt", "unknown")
        }

    def _derive_bootstrap_credentials(self) -> dict[str, str]:
        persisted_duid = str(self.runtime_credentials.bootstrap_value("duid", "") or "").strip()
        localkey = (
            self.config.network.localkey
            or str(self.runtime_credentials.bootstrap_value("localkey", "") or "").strip()
            or secrets.token_hex(8)
        )
        duid = self.config.network.duid or persisted_duid or f"rr_{secrets.token_hex(8)}"
        mqtt_usr = (
            self.config.network.mqtt_username
            or str(self.runtime_credentials.bootstrap_value("mqtt_usr", "") or "").strip()
            or hashlib.md5(duid.encode("utf-8")).hexdigest()[:16]
        )
        mqtt_passwd = (
            self.config.network.mqtt_password
            or str(self.runtime_credentials.bootstrap_value("mqtt_passwd", "") or "").strip()
            or secrets.token_hex(6)
        )
        mqtt_clientid = (
            self.config.network.mqtt_client_id
            or str(self.runtime_credentials.bootstrap_value("mqtt_clientid", "") or "").strip()
            or duid
        )
        return {
            "localkey": localkey,
            "duid": duid,
            "mqtt_usr": mqtt_usr,
            "mqtt_passwd": mqtt_passwd,
            "mqtt_clientid": mqtt_clientid,
        }

    def _authenticated(self, request: Request) -> bool:
        return self.session_manager.verify(request.cookies.get(self.session_manager.cookie_name)) is not None

    def _require_admin(self, request: Request) -> None:
        if not self._authenticated(request):
            raise HTTPException(status_code=401, detail="Authentication required")

    def cookie_secure(self, request: Request) -> bool:
        # In external_tls the backend speaks plain HTTP behind a TLS-terminating
        # proxy, so the request scheme is "http" even though clients use HTTPS.
        if self.config.network.listener_mode == "external_tls":
            return True
        return request.url.scheme == "https"

    def protocol_auth_enabled(self) -> bool:
        return bool(self.config.admin.protocol_auth_enabled)

    def new_connections_enabled(self) -> bool:
        return bool(self.config.admin.new_connections_enabled)

    def _protocol_login_email(self) -> str:
        return str(self.config.admin.protocol_login_email or "").strip()

    @staticmethod
    def _protocol_login_pin_valid(pin: str) -> bool:
        normalized = str(pin or "").strip()
        return len(normalized) == 6 and normalized.isdigit()

    def _protocol_login_email_matches(self, email: str) -> bool:
        configured_email = self._protocol_login_email()
        normalized_email = str(email or "").strip()
        return bool(
            configured_email
            and normalized_email
            and configured_email.casefold() == normalized_email.casefold()
        )

    def _protocol_login_pin_matches(self, pin: str) -> bool:
        normalized_pin = str(pin or "").strip()
        return self._protocol_login_pin_valid(normalized_pin) and verify_password(
            normalized_pin,
            self.config.admin.protocol_login_pin_hash,
        )

    def _local_protocol_identity(self) -> dict[str, Any]:
        email = self._protocol_login_email()
        normalized_email = email.casefold()
        digest = hashlib.sha256(normalized_email.encode("utf-8")).hexdigest()
        uid = (int(digest[:12], 16) % 900_000_000) + 100_000_000
        region = self.config.network.region.lower()
        region_upper = region.upper()
        country, countrycode = region_country(region)
        return {
            "uid": uid,
            "rruid": f"rrls-{digest[:20]}",
            "email": email,
            # The app keeps "region" as RRUser.region. The device plugin needs
            # it in fetchCountryInfo and retries forever without it.
            "region": region,
            "country": country,
            "countrycode": countrycode,
            "nickname": "Local User",
            "hasPassword": True,
            "rriot": {
                "r": {
                    "r": region_upper,
                }
            },
        }

    def _protocol_login_identity(self) -> dict[str, Any]:
        snapshot = load_cloud_full_snapshot(self.context)
        if isinstance(snapshot, dict):
            user_data_value = snapshot.get("user_data")
            candidate_user_data = user_data_value if isinstance(user_data_value, dict) else {}
            patched_user_data = with_current_server_urls(self.context, candidate_user_data)
            if (
                str(patched_user_data.get("rruid") or "").strip()
                and patched_user_data.get("uid") is not None
            ):
                # Preserve the imported rruid so Home Assistant reauth updates
                # the existing config entry while still using the local login.
                configured_email = self._protocol_login_email()
                if configured_email:
                    patched_user_data["email"] = configured_email
                return patched_user_data
        return self._local_protocol_identity()

    # The app asks with the duid as a query value; older clients put it in the path.
    _OTA_CHECK = re.compile(r"^/ota/firmware/([^/]+)/updatev2/?$")
    _OTA_CHECK_QUERY = re.compile(r"^/ota/firmware/updatev2/?$")
    _OTA_STATUS = re.compile(r"^/ota/firmware/upgrade/status/?$")
    _OTA_STATUS_PATH = re.compile(r"^/ota/firmware/([^/]+)/upgrade/status/?$")
    _OTA_UPGRADE = re.compile(r"^/ota/device/([^/]+)/upgrade(/latest-stable)?/?$")
    # LocalRock's install of another catalog version (?version=, else the previous one); not a cloud route.
    _OTA_UPGRADE_VERSION = re.compile(r"^/ota/device/([^/]+)/upgrade/version/?$")

    def _is_firmware_read(self, clean_path: str) -> bool:
        return bool(
            self._OTA_CHECK.match(clean_path)
            or self._OTA_CHECK_QUERY.match(clean_path)
            or self._OTA_STATUS.match(clean_path)
            or self._OTA_STATUS_PATH.match(clean_path)
        )

    def _local_ota_status(self, clean_path: str, duids: str) -> Any:
        """The status of an install this server is running, in the shape the app reads, or None to ask the cloud."""
        by_path = self._OTA_STATUS_PATH.match(clean_path)
        if by_path is not None:
            return self.ota_installer.live_status(by_path.group(1))
        if self._OTA_STATUS.match(clean_path):
            rows = []
            for duid in [part for part in duids.split(",") if part]:
                status = self.ota_installer.live_status(duid)
                if status is not None:
                    rows.append({"duid": duid, **status})
            return rows or None
        return None

    async def _firmware_ota_response(
        self, clean_path: str, method: str, query_params: dict[str, list[str]], body: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, Any]] | None:
        """Answers the app's firmware calls: the check and its progress are read from the cloud, the upgrade is refused."""
        def first(name: str, default: str = "") -> str:
            return ((query_params.get(name) or [default])[0] or default).strip()

        route_name = "ota_firmware_check"
        read: tuple[str, dict[str, str]] | None = None
        if method == "GET":
            local = self._local_ota_status(clean_path, first("duids"))
            if local is not None:
                return "ota_firmware_status_local", {"success": True, "code": 200, "msg": "success", "data": local, "result": local}
            if (check := self._OTA_CHECK.match(clean_path)) is not None:
                read = (f"/ota/firmware/{check.group(1)}/updatev2", {"lang": first("lang", "en")})
            elif self._OTA_CHECK_QUERY.match(clean_path):
                read = ("/ota/firmware/updatev2", {"duids": first("duids"), "lang": first("lang", "en")})
            elif self._OTA_STATUS.match(clean_path):
                route_name = "ota_firmware_status"
                read = ("/ota/firmware/upgrade/status", {"duids": first("duids")})
            elif (by_path := self._OTA_STATUS_PATH.match(clean_path)) is not None:
                route_name = "ota_firmware_status"
                read = (f"/ota/firmware/{by_path.group(1)}/upgrade/status", {})
        if read is not None:
            try:
                result = await self.cloud_manager.iot_get(read[0], read[1])
                if route_name == "ota_firmware_check":
                    path_duid = check.group(1) if (check := self._OTA_CHECK.match(clean_path)) else ""
                    self.ota_installer.learn_offers(result, path_duid)
                    result = firmware_versions.reconcile_result(result, path_duid, self.context.snapshot_store)
                    if path_duid and isinstance(result, dict):
                        # Extra fields for LocalRock's firmware screen; the cloud's own fields stay as they were.
                        result = {**result, **self.ota_installer.version_info(path_duid)}
            except Exception as exc:  # noqa: BLE001
                logging.getLogger("real_stack").warning("Firmware request %s failed: %s", clean_path, exc)
                return route_name, {
                    "success": False, "code": 502, "msg": "firmware_check_unavailable", "data": {"error": str(exc)},
                }
            return route_name, {"success": True, "code": 200, "msg": "success", "data": result, "result": result}
        other = self._OTA_UPGRADE_VERSION.match(clean_path)
        if other and method == "POST":
            if not self.ota_installer.owns(other.group(1)):
                return "ota_upgrade_version_unknown", self._unknown_device_response(other.group(1))
            body = body or {}
            named = str(body.get("version") or "").strip()
            started = await self.ota_installer.start_version(
                other.group(1), named or first("version"), body.get("confirm_downgrade") is True, named,
            )
            if started["started"]:
                return "ota_upgrade_version_started", {"success": True, "code": 200, "msg": "success", "data": started, "result": started}
            return "ota_upgrade_version_refused", {"success": False, "code": 409, "msg": "firmware_upgrade_refused", "data": started}
        upgrade = self._OTA_UPGRADE.match(clean_path)
        if upgrade and method == "POST" and not upgrade.group(2) and self.config.ota.enable_install:
            if not self.ota_installer.owns(upgrade.group(1)):
                return "ota_upgrade_unknown", self._unknown_device_response(upgrade.group(1))
            started = await self.ota_installer.start(upgrade.group(1))
            if started["started"]:
                return "ota_upgrade_started", {"success": True, "code": 200, "msg": "success", "data": started, "result": started}
            return "ota_upgrade_refused", {"success": False, "code": 409, "msg": "firmware_upgrade_refused", "data": started}
        if upgrade and method == "POST":
            return "ota_upgrade_unsupported", {
                "success": False,
                "code": 501,
                "msg": "firmware_upgrade_not_supported",
                "data": {"error": "Installing firmware is not supported by the local server yet."},
            }
        return None

    @staticmethod
    def _unknown_device_response(duid: str) -> dict[str, Any]:
        return {"success": False, "code": 404, "msg": "firmware_device_unknown", "data": {"started": False, "reason": f"Unknown device {duid!r}"}}

    @staticmethod
    def _normalized_path(path: str) -> str:
        normalized = str(path or "").rstrip("/")
        return normalized or "/"

    @classmethod
    def _is_public_protocol_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/",
            "/region",
            "/time",
            "/location",
            "/nc/prepare",
            "/api/v1/getUrlByEmail",
            "/api/v1/ml/c",
            "/api/v1/sendEmailCode",
            "/api/v1/sendSmsCode",
            "/api/v1/validateEmailCode",
            "/api/v1/validateSmsCode",
            "/api/v1/loginWithCode",
            "/api/v3/key/sign",
            "/api/v3/sms/sendCode",
            "/api/v4/key/captcha",
            "/api/v4/email/code/send",
            "/api/v4/sms/code/send",
            "/api/v4/email/code/validate",
            "/api/v4/sms/code/validate",
            "/api/v4/auth/email/login/code",
            "/api/v4/auth/phone/login/code",
            "/api/v4/auth/mobile/login/code",
            "/api/v5/email/code/send",
            "/api/v5/sms/code/send",
            "/api/v5/email/code/validate",
            "/api/v5/sms/code/validate",
            "/api/v5/auth/email/login/code",
            "/api/v5/auth/phone/login/code",
            "/api/v5/auth/mobile/login/code",
            "/api/v1/country/version",
            "/api/v1/country/list",
            "/api/v1/appconfig",
            "/api/v2/appconfig",
            "/api/v1/appfeatureplugin",
            "/api/v1/appplugin",
            "/api/v1/plugins",
            "/api/v4/agreement/latest",
            "/api/v4/app/agreement/latest",
        }

    @classmethod
    def _is_code_send_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/api/v1/sendEmailCode",
            "/api/v1/sendSmsCode",
            "/api/v3/sms/sendCode",
            "/api/v4/email/code/send",
            "/api/v4/sms/code/send",
            "/api/v5/email/code/send",
            "/api/v5/sms/code/send",
        }

    @classmethod
    def _is_code_validate_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/api/v1/validateEmailCode",
            "/api/v1/validateSmsCode",
            "/api/v4/email/code/validate",
            "/api/v4/sms/code/validate",
            "/api/v5/email/code/validate",
            "/api/v5/sms/code/validate",
        }

    @classmethod
    def _is_code_submit_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/api/v1/loginWithCode",
            "/api/v4/auth/email/login/code",
            "/api/v4/auth/phone/login/code",
            "/api/v4/auth/mobile/login/code",
            "/api/v5/auth/email/login/code",
            "/api/v5/auth/phone/login/code",
            "/api/v5/auth/mobile/login/code",
        }

    @classmethod
    def _is_password_login_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/api/v1/login",
            "/api/v3/auth/email/login",
            "/api/v3/auth/phone/login",
            "/api/v3/auth/mobile/login",
            "/api/v5/auth/email/login/pwd",
            "/api/v5/auth/phone/login/pwd",
            "/api/v5/auth/mobile/login/pwd",
        }

    @classmethod
    def _is_password_reset_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/api/v5/user/password/mobile/reset",
            "/api/v5/user/password/email/reset",
        }

    @classmethod
    def _is_login_flow_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized in {
            "/api/v1/getUrlByEmail",
            "/api/v1/ml/c",
            "/api/v3/key/sign",
            "/api/v4/key/captcha",
        } or any(
            checker(normalized)
            for checker in (
                cls._is_code_send_path,
                cls._is_code_validate_path,
                cls._is_code_submit_path,
                cls._is_password_login_path,
                cls._is_password_reset_path,
            )
        )

    @classmethod
    def _is_onboarding_region_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return normalized.rstrip("/") in ("", "/region", "/api/region", "/b/region", "/api/b/region")

    @classmethod
    def _is_onboarding_nc_prepare_path(cls, clean_path: str) -> bool:
        normalized = cls._normalized_path(clean_path)
        return "nc" in normalized and ("prepare" in normalized or normalized.endswith("/nc"))

    @classmethod
    def _allows_onboarding_key_capture_fallback(cls, clean_path: str, query: str) -> bool:
        if "signature=" not in str(query or ""):
            return False
        normalized = cls._normalized_path(clean_path)
        return cls._is_onboarding_region_path(normalized) or cls._is_onboarding_nc_prepare_path(normalized)

    @classmethod
    def _new_connection_flow_for_path(cls, clean_path: str) -> str | None:
        normalized = cls._normalized_path(clean_path)
        if (
            cls._is_onboarding_region_path(normalized)
            or cls._is_onboarding_nc_prepare_path(normalized)
            or normalized == "/user/devices/newadd"
        ):
            return "onboarding"
        if cls._is_protocol_sync_path(normalized):
            return "protocol_sync"
        if cls._is_login_flow_path(normalized):
            return "login"
        return None

    @classmethod
    def _required_protocol_auth(cls, clean_path: str) -> str | None:
        normalized = cls._normalized_path(clean_path)
        if cls._is_public_protocol_path(normalized):
            return None
        if normalized.startswith(("/user/", "/v2/user/", "/v3/user/", "/v4/user/")):
            return "hawk"
        # The firmware routes answer from the stored cloud login, so they are app-only like /user/.
        if normalized.startswith(("/ota/firmware/", "/ota/device/")):
            return "hawk"
        if normalized.startswith("/api/"):
            return "token"
        return None

    def _required_protocol_auth_for_request(self, clean_path: str) -> str | None:
        if not self.protocol_auth_enabled():
            return None
        return self._required_protocol_auth(clean_path)

    def _login_send_success_payload(self) -> dict[str, Any]:
        return {"code": 200, "msg": "success", "data": {"sent": True, "validForSec": 300}}

    def _login_validate_success_payload(self) -> dict[str, Any]:
        return {"code": 200, "msg": "success", "data": {"valid": True}}

    @staticmethod
    def _invalid_login_credentials_payload(reason: str) -> tuple[int, dict[str, Any]]:
        return 401, {
            "code": 2010,
            "msg": "invalid_credentials",
            "data": {"reason": reason, "auth": "code"},
        }

    @staticmethod
    def _unsupported_password_login_payload() -> dict[str, Any]:
        return {
            "code": 40031,
            "msg": "password_login_not_supported",
            "data": {"reason": "code_login_only"},
        }

    @staticmethod
    def _protocol_auth_failure_response(reason: str, auth_kind: str) -> tuple[int, dict[str, Any]]:
        if auth_kind == "token":
            # Home Assistant's python-roborock client only starts reauth when
            # Roborock's web API returns the invalid-credentials code it
            # already maps to RoborockInvalidCredentials.
            return 401, {
                "code": 2010,
                "msg": "invalid_credentials",
                "data": {"reason": reason, "auth": auth_kind},
            }
        return 401, {
            "code": 40101,
            "msg": "authentication_required",
            "data": {"reason": reason, "auth": auth_kind},
        }

    def _protocol_auth_not_ready_payload(self) -> tuple[int, dict[str, Any]]:
        availability = self.protocol_auth.availability()
        payload = cloud_login_data_required_response(
            self.context,
            reason=availability.reason,
            missing_fields=list(availability.missing_fields) or None,
        )
        return 412, payload

    @staticmethod
    def _new_connections_disabled_payload(flow: str) -> tuple[int, dict[str, Any]]:
        return 403, {
            "code": 40301,
            "msg": "new_connections_disabled",
            "data": {"reason": "new_connections_disabled", "flow": flow},
        }

    @classmethod
    def _is_protocol_sync_path(cls, clean_path: str) -> bool:
        return cls._normalized_path(clean_path) == PROTOCOL_AUTH_SYNC_PATH

    @classmethod
    def _is_mitm_activity_sync_path(cls, clean_path: str) -> bool:
        return cls._normalized_path(clean_path) == MITM_ACTIVITY_SYNC_PATH

    @staticmethod
    def _protocol_sync_success_payload(*, source: str) -> dict[str, Any]:
        return {
            "code": 200,
            "msg": "success",
            "data": {"stored": True, "source": source},
        }

    @staticmethod
    def _protocol_sync_failure_payload(*, reason: str, detail: str = "") -> dict[str, Any]:
        payload: dict[str, Any] = {"reason": reason}
        if detail:
            payload["detail"] = detail
        return {"code": 40041, "msg": "protocol_sync_failed", "data": payload}

    def _sync_secret_matches(self, headers: dict[str, str]) -> bool:
        provided = _pick_first_header(headers, ("x-local-sync-secret", "X-Local-Sync-Secret"))
        expected = str(self.config.admin.session_secret or "").strip()
        return bool(expected) and secrets.compare_digest(provided, expected)

    async def _handle_protocol_sync_route(
        self,
        *,
        method: str,
        clean_path: str,
        headers: dict[str, str],
        body_params: dict[str, list[str]],
    ) -> tuple[str, int, dict[str, Any]] | None:
        if not self._is_protocol_sync_path(clean_path):
            return None
        if method.upper() != "POST":
            return "protocol_auth_sync_method_not_allowed", 405, self._protocol_sync_failure_payload(
                reason="method_not_allowed"
            )
        if not self._sync_secret_matches(headers):
            return "protocol_auth_sync_unauthorized", 401, self._protocol_sync_failure_payload(
                reason="invalid_sync_secret"
            )

        payload = _request_json_object(body_params)
        user_data = payload.get("user_data")
        if not isinstance(user_data, dict):
            return "protocol_auth_sync_invalid_payload", 400, self._protocol_sync_failure_payload(
                reason="missing_user_data"
            )

        source = str(payload.get("source") or "mitm_cloud_login").strip() or "mitm_cloud_login"
        try:
            self.protocol_auth.upsert_user_data(user_data, source=source)
        except ValueError as exc:
            return "protocol_auth_sync_invalid_payload", 400, self._protocol_sync_failure_payload(
                reason="invalid_user_data",
                detail=str(exc),
            )

        return "protocol_auth_sync", 200, self._protocol_sync_success_payload(source=source)

    async def _handle_mitm_activity_sync_route(
        self,
        *,
        method: str,
        clean_path: str,
        headers: dict[str, str],
        body_params: dict[str, list[str]],
    ) -> tuple[str, int, dict[str, Any]] | None:
        """Accepts activity entries from mitm_redirect.py's optional --activity-sync.

        Reuses the same admin.session_secret-based auth as the existing
        protocol auth sync (_sync_secret_matches) - no new trust mechanism.
        Entries are appended as-is (mitm_redirect.py sends full detail, same
        as it already does for login-credential sync); activity_log.py is
        what decides whether to redact them for display.
        """
        if not self._is_mitm_activity_sync_path(clean_path):
            return None
        if method.upper() != "POST":
            return "mitm_activity_sync_method_not_allowed", 405, self._protocol_sync_failure_payload(
                reason="method_not_allowed"
            )
        if not self._sync_secret_matches(headers):
            return "mitm_activity_sync_unauthorized", 401, self._protocol_sync_failure_payload(
                reason="invalid_sync_secret"
            )

        payload = _request_json_object(body_params)
        entries = payload.get("entries")
        if not isinstance(entries, list) or not entries:
            return "mitm_activity_sync_invalid_payload", 400, self._protocol_sync_failure_payload(
                reason="missing_entries"
            )

        stored = 0
        for candidate in entries:
            if not isinstance(candidate, dict):
                continue
            record = dict(candidate)
            record.setdefault("time", utcnow_iso())
            record["source"] = "mitm"
            append_jsonl(self.paths.mitm_activity_jsonl_path, record)
            stored += 1
        if stored == 0:
            return "mitm_activity_sync_invalid_payload", 400, self._protocol_sync_failure_payload(
                reason="missing_entries"
            )

        return "mitm_activity_sync", 200, {"code": 200, "msg": "success", "data": {"stored": stored}}

    async def _handle_protocol_login_route(
        self,
        *,
        clean_path: str,
        query_params: dict[str, list[str]],
        body_params: dict[str, list[str]],
    ) -> tuple[str, int, dict[str, Any]] | None:
        normalized = self._normalized_path(clean_path)
        if self._is_code_send_path(normalized):
            return "protocol_login_request_code", 200, self._login_send_success_payload()

        if self._is_code_validate_path(normalized):
            return "protocol_login_validate_code", 200, self._login_validate_success_payload()

        if self._is_code_submit_path(normalized):
            account = _request_value(
                query_params,
                body_params,
                "email",
                "username",
                "account",
                "mobile",
                "phone",
            )
            code = _request_value(
                query_params,
                body_params,
                "code",
                "verifyCode",
                "verifycode",
                "emailCode",
                "smsCode",
            )
            if not self._protocol_login_email_matches(account):
                status_code, payload = self._invalid_login_credentials_payload("invalid_login_email")
                return "protocol_login_submit_code", status_code, payload
            if not self._protocol_login_pin_matches(code):
                status_code, payload = self._invalid_login_credentials_payload("invalid_login_pin")
                return "protocol_login_submit_code", status_code, payload
            try:
                issued_user_data = self.protocol_auth.issue_local_session(
                    self._protocol_login_identity(),
                    source="protocol_code_login",
                )
            except ValueError as exc:
                return "protocol_login_submit_code", 400, {
                    "code": 40023,
                    "msg": "local_session_issue_failed",
                    "data": {"error": str(exc)},
                }
            return "protocol_login_submit_code", 200, build_login_data_response(self.context, issued_user_data)

        if self._is_password_login_path(normalized) or self._is_password_reset_path(normalized):
            return "protocol_login_password_unsupported", 400, self._unsupported_password_login_payload()

        return None

    async def _handle_roborock_request(self, request: Request) -> Response:
        host = (request.headers.get("host") or "").strip()
        group = classify_host(host)
        logger = self.context.loggers.get(group, self.context.loggers["unknown"])
        raw_body = await request.body()
        clean_path = strip_roborock_prefix(request.url.path)
        query_params = _request_query_params(request)
        body_text, body_params = await _request_body_params(request, raw_body)
        body_sha256 = hashlib.sha256(raw_body).hexdigest()
        is_protocol_sync_request = self._is_protocol_sync_path(clean_path) or self._is_mitm_activity_sync_path(
            clean_path
        )

        if host:
            host_authority = host.strip()
            if host_authority:
                query_params = {key: list(values) for key, values in query_params.items()}
                query_params.setdefault("__host", [host_authority])

        explicit_did = self.context.extract_explicit_did(query_params, body_params)
        explicit_pid = _extract_explicit_pid(query_params, body_params)
        explicit_model = _extract_explicit_model(query_params, body_params) or (
            explicit_pid if explicit_pid.startswith("roborock.") else ""
        )
        key_capture_did = explicit_did
        if not key_capture_did and self._allows_onboarding_key_capture_fallback(clean_path, request.url.query):
            key_capture_did = self.runtime_state.active_onboarding_target_did()
        key_cache = self.context.device_key_cache()
        request_headers = dict(request.headers)
        region_version = _pick_first_header(
            request_headers,
            ("v", "version", "x-version", "x_roborock_version", "x-roborock-version"),
        )

        query_sample_added = False
        header_sample_added = False
        if key_cache is not None and key_capture_did:
            if request.url.query:
                try:
                    query_sample_added = key_cache.add_signed_query(key_capture_did, request.url.query)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("key_cache add_signed_query failed did=%s: %s", key_capture_did, exc)
            sign = _pick_first_header(
                request_headers,
                ("sign", "s", "x-sign", "x_roborock_sign", "x-roborock-sign"),
            )
            if sign:
                nonce = _pick_first_header(
                    request_headers,
                    ("nonce", "n", "x-nonce", "x_roborock_nonce", "x-roborock-nonce"),
                )
                ts = _pick_first_header(
                    request_headers,
                    ("ts", "t", "timestamp", "x-timestamp", "x_roborock_ts", "x-roborock-ts"),
                )
                try:
                    header_sample_added = key_cache.add_header_signature(
                        key_capture_did,
                        method=request.method,
                        path=request.url.path,
                        query=request.url.query,
                        nonce=nonce,
                        ts=ts,
                        signature_b64=sign,
                        body_sha256=body_sha256,
                        version=region_version,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("key_cache add_header_signature failed did=%s: %s", key_capture_did, exc)

        raw_path = request.url.path
        if request.url.query:
            raw_path += f"?{request.url.query}"
        client_host = request.client.host if request.client else "-"
        client_port = request.client.port if request.client else 0
        if ":" in client_host:
            client_host = f"[{client_host}]"
        entry: dict[str, object] = {
            "time": utcnow_iso(),
            "server": group,
            "host": host,
            "method": request.method,
            "raw_path": raw_path,
            "clean_path": clean_path,
            "query": {key: value for key, value in query_params.items()},
            "headers": _headers_for_log(request_headers),
            "body_len": len(raw_body),
            "body_sha256": body_sha256,
            "remote": f"{client_host}:{client_port}",
        }
        if matter_proxy.matches(clean_path, request.method):
            matter_proxy.redact_log_entry(entry)
            raw_path = clean_path
        if explicit_did:
            entry["did"] = explicit_did
        if explicit_pid:
            entry["pid"] = explicit_pid
        if is_protocol_sync_request:
            entry["body_redacted"] = True
        else:
            entry["body_b64"] = base64.b64encode(raw_body).decode("ascii")
        if body_text and not is_protocol_sync_request:
            entry["body_text"] = body_text
            try:
                entry["body_json"] = json.loads(body_text)
            except json.JSONDecodeError:
                pass
            if body_params:
                entry["body_form"] = {key: value for key, value in body_params.items()}
        if query_sample_added or header_sample_added:
            entry["key_state_capture"] = {
                "did": key_capture_did,
                "query_sample_added": query_sample_added,
                "header_sample_added": header_sample_added,
            }

        blocked_flow = None if self.new_connections_enabled() else self._new_connection_flow_for_path(clean_path)
        if blocked_flow is not None:
            route_name = f"new_connections_disabled_{blocked_flow}"
            status_code, response_payload = self._new_connections_disabled_payload(blocked_flow)
            entry["route"] = route_name
            entry["response_json"] = response_payload
            try:
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name=route_name,
                    clean_path=clean_path,
                    raw_path=raw_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=explicit_did or None,
                    pid=explicit_pid or None,
                    model=explicit_model or None,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", exc)
            append_jsonl(self.context.http_jsonl, entry)
            logger.info(
                "%s %s host=%s route=%s status=%d body_sha256=%s",
                request.method,
                clean_path,
                host or "-",
                route_name,
                status_code,
                body_sha256[:16],
            )
            return JSONResponse(response_payload, status_code=status_code)

        custom_sync = await self._handle_protocol_sync_route(
            method=request.method,
            clean_path=clean_path,
            headers=dict(request.headers),
            body_params=body_params,
        )
        if custom_sync is not None:
            route_name, status_code, response_payload = custom_sync
            entry["route"] = route_name
            entry["response_json"] = response_payload
            try:
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name=route_name,
                    clean_path=clean_path,
                    raw_path=raw_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=explicit_did or None,
                    pid=explicit_pid or None,
                    model=explicit_model or None,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", exc)
            append_jsonl(self.context.http_jsonl, entry)
            logger.info(
                "%s %s host=%s route=%s status=%d body_sha256=%s",
                request.method,
                clean_path,
                host or "-",
                route_name,
                status_code,
                body_sha256[:16],
            )
            return JSONResponse(response_payload, status_code=status_code)

        custom_mitm_activity = await self._handle_mitm_activity_sync_route(
            method=request.method,
            clean_path=clean_path,
            headers=dict(request.headers),
            body_params=body_params,
        )
        if custom_mitm_activity is not None:
            route_name, status_code, response_payload = custom_mitm_activity
            entry["route"] = route_name
            entry["response_json"] = response_payload
            try:
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name=route_name,
                    clean_path=clean_path,
                    raw_path=raw_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=explicit_did or None,
                    pid=explicit_pid or None,
                    model=explicit_model or None,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", exc)
            append_jsonl(self.context.http_jsonl, entry)
            logger.info(
                "%s %s host=%s route=%s status=%d body_sha256=%s",
                request.method,
                clean_path,
                host or "-",
                route_name,
                status_code,
                body_sha256[:16],
            )
            return JSONResponse(response_payload, status_code=status_code)

        custom_login = await self._handle_protocol_login_route(
            clean_path=clean_path,
            query_params=query_params,
            body_params=body_params,
        )
        if custom_login is not None:
            route_name, status_code, response_payload = custom_login
            entry["route"] = route_name
            entry["response_json"] = response_payload
            try:
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name=route_name,
                    clean_path=clean_path,
                    raw_path=raw_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=explicit_did or None,
                    pid=explicit_pid or None,
                    model=explicit_model or None,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", exc)
            append_jsonl(self.context.http_jsonl, entry)
            logger.info(
                "%s %s host=%s route=%s status=%d body_sha256=%s",
                request.method,
                clean_path,
                host or "-",
                route_name,
                status_code,
                body_sha256[:16],
            )
            return JSONResponse(response_payload, status_code=status_code)

        required_auth = self._required_protocol_auth_for_request(clean_path)
        if required_auth is not None:
            availability = self.protocol_auth.availability()
            if availability.user is None:
                status_code, response_payload = self._protocol_auth_not_ready_payload()
                route_name = f"{required_auth}_auth_not_ready"
                entry["route"] = route_name
                entry["response_json"] = response_payload
                try:
                    self.runtime_state.record_http_event(
                        event_time=str(entry["time"]),
                        route_name=route_name,
                        clean_path=clean_path,
                        raw_path=raw_path,
                        method=request.method,
                        host=host,
                        remote=str(entry["remote"]),
                        did=explicit_did or None,
                        pid=explicit_pid or None,
                        model=explicit_model or None,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("runtime_state record_http_event failed: %s", exc)
                append_jsonl(self.context.http_jsonl, entry)
                logger.info(
                    "%s %s host=%s route=%s status=%d body_sha256=%s",
                    request.method,
                    clean_path,
                    host or "-",
                    route_name,
                    status_code,
                    body_sha256[:16],
                )
                return JSONResponse(response_payload, status_code=status_code)

            if required_auth == "token":
                authenticated, auth_reason = self.protocol_auth.verify_token(request.headers)
            else:
                authenticated, auth_reason = self.protocol_auth.verify_hawk(
                    path=self._normalized_path(clean_path),
                    query_params=query_params,
                    body_params=body_params,
                    headers=request.headers,
                    raw_body=raw_body,
                    # Only the four read-only firmware GETs: the app resends them with one signature within milliseconds.
                    allow_replay=request.method == "GET" and self._is_firmware_read(clean_path),
                )
            if not authenticated:
                route_name = f"{required_auth}_auth_failed"
                status_code, response_payload = self._protocol_auth_failure_response(auth_reason, required_auth)
                if scene_validity.match(clean_path, request.method):
                    response_payload = scene_validity.error_response(unauthorized=True)
                entry["route"] = route_name
                entry["auth_reason"] = auth_reason
                entry["response_json"] = response_payload
                try:
                    self.runtime_state.record_http_event(
                        event_time=str(entry["time"]),
                        route_name=route_name,
                        clean_path=clean_path,
                        raw_path=raw_path,
                        method=request.method,
                        host=host,
                        remote=str(entry["remote"]),
                        did=explicit_did or None,
                        pid=explicit_pid or None,
                        model=explicit_model or None,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("runtime_state record_http_event failed: %s", exc)
                append_jsonl(self.context.http_jsonl, entry)
                logger.info(
                    "%s %s host=%s route=%s reason=%s status=%d body_sha256=%s",
                    request.method,
                    clean_path,
                    host or "-",
                    route_name,
                    auth_reason,
                    status_code,
                    body_sha256[:16],
                )
                return JSONResponse(response_payload, status_code=status_code)

        dry_run_file = self.ota_dry_run.file_response(
            clean_path, request.method, request.headers, str(entry["remote"]),
        )
        if dry_run_file is not None:
            entry["route"] = "ota_dry_run_file"
            entry["response_meta"] = {"status_code": dry_run_file.status_code}
            append_jsonl(self.context.http_jsonl, entry)
            logger.info("%s %s host=%s route=ota_dry_run_file status=%d", request.method, clean_path, host or "-", dry_run_file.status_code)
            return dry_run_file

        if self.config.matter.key_proxy and matter_proxy.matches(clean_path, request.method):
            matter_query = matter_proxy.parse_query(request.url.query)
            client_ip = request.client.host if request.client else ""
            matched_id: str | None = None
            if not self._matter_limiter.allow(client_ip):
                proxied: Response = Response(content=b"", status_code=429)
            elif not matter_proxy.query_is_acceptable(request.url.query):
                proxied = Response(content=b"", status_code=400)
            else:
                matched_id = matter_proxy.known_device(self.runtime_state.vacuum_snapshot(), matter_query, client_ip)
                if matched_id is None:
                    proxied = Response(content=b"", status_code=403)
                else:
                    proxied = await matter_proxy.forward(request, self.config.network.region)
            entry["route"] = "matter_key_proxy"
            entry["response_meta"] = {"status_code": proxied.status_code, "bytes": len(proxied.body)}
            try:
                # Only the id the gate matched is recorded: other id keys in the query are unverified and must not create a robot.
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name="matter_key_proxy",
                    clean_path=clean_path,
                    raw_path=clean_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=matched_id,
                    pid=(explicit_pid or None) if matched_id else None,
                    model=(explicit_model or None) if matched_id else None,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", exc)
            append_jsonl(self.context.http_jsonl, entry)
            return proxied

        try:
            plugin_dispatch = await dispatch_plugin_zip_request(
                clean_path=clean_path,
                query_params=query_params,
                runtime_dir=self.paths.runtime_dir,
                context=self.context,
                headers=request_headers,
            )
        except PluginZipDispatchError as exc:
            route_name = exc.route_name
            plugin_source = exc.source_url
            error_payload = {
                "success": False,
                "code": 502,
                "msg": "voice_pkg_proxy_failed" if route_name == "voice_pkg_proxy" else "plugin_proxy_failed",
                "data": {"source": plugin_source, "error": str(exc)},
            }
            entry["route"] = route_name
            entry["plugin_source"] = plugin_source
            entry["response_json"] = error_payload
            try:
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name=route_name,
                    clean_path=clean_path,
                    raw_path=raw_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=explicit_did or None,
                    pid=explicit_pid or None,
                    model=explicit_model or None,
                )
            except Exception as record_exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", record_exc)
            append_jsonl(self.context.http_jsonl, entry)
            logger.warning(
                "%s %s host=%s route=%s plugin_source=%s error=%s",
                request.method,
                clean_path,
                host or "-",
                route_name,
                plugin_source,
                exc,
            )
            return JSONResponse(error_payload, status_code=502)

        if plugin_dispatch is not None:
            route_name, plugin_source, response = plugin_dispatch
            entry["route"] = route_name
            entry["plugin_source"] = plugin_source
            entry["response_meta"] = {
                "status_code": response.status_code,
                "content_type": response.headers.get("content-type", ""),
                "cache": response.headers.get("X-RR-Plugin-Cache", ""),
            }
            try:
                self.runtime_state.record_http_event(
                    event_time=str(entry["time"]),
                    route_name=route_name,
                    clean_path=clean_path,
                    raw_path=raw_path,
                    method=request.method,
                    host=host,
                    remote=str(entry["remote"]),
                    did=explicit_did or None,
                    pid=explicit_pid or None,
                    model=explicit_model or None,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("runtime_state record_http_event failed: %s", exc)
            append_jsonl(self.context.http_jsonl, entry)
            logger.info(
                "%s %s host=%s route=%s plugin_source=%s cache=%s",
                request.method,
                clean_path,
                host or "-",
                route_name,
                plugin_source,
                response.headers.get("X-RR-Plugin-Cache", ""),
            )
            return response

        ota_response = await self._firmware_ota_response(
            clean_path, request.method, query_params, _request_json_object(body_params),
        )
        if ota_response is not None:
            route_name, response_payload = ota_response
        elif schedule_jobs.match_update(clean_path, request.method):
            route_name = "update_schedule"
            response_payload = await schedule_jobs.build_update_synced(
                self.context, query_params, body_params, clean_path, self.schedule_sync,
            )
        else:
            route_name, response_payload = resolve_route(
                rules=self.endpoint_rules,
                context=self.context,
                clean_path=clean_path,
                query_params=with_route_headers(query_params, request_headers),
                body_params=body_params,
                method=request.method,
            )
        entry["route"] = route_name
        if route_name == "fw_createca":
            # Persist metadata, but retain the exact credential response sent to firmware.
            entry["response_json"] = {
                key: ({field: "<redacted>" if field in {"pwd", "credential"} else value
                       for field, value in part.items()} if isinstance(part, dict) else part)
                for key, part in response_payload.items()
            }
        else:
            entry["response_json"] = response_payload
        try:
            self.runtime_state.record_http_event(
                event_time=str(entry["time"]),
                route_name=route_name,
                clean_path=clean_path,
                raw_path=raw_path,
                method=request.method,
                host=host,
                remote=str(entry["remote"]),
                did=explicit_did or None,
                pid=explicit_pid or None,
                model=explicit_model or None,
                region_version=region_version if route_name == "region" else None,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("runtime_state record_http_event failed: %s", exc)
        if route_name == "nc_prepare":
            # /nc just handed the vacuum its localKey; persist now instead of relying on an
            # onboarding client still polling the session (it may have timed out or exited).
            self.persist_active_onboarding_device()
        # Catchall (unmatched) requests stay in the log: they show which app routes newer
        # models need. The Activity reader filters them out of its feed instead.
        append_jsonl(self.context.http_jsonl, entry)
        if key_cache is not None and key_capture_did:
            try:
                key_cache.maybe_recover_async(key_capture_did)
            except Exception as exc:  # noqa: BLE001
                logger.warning("key_cache maybe_recover_async failed did=%s: %s", key_capture_did, exc)

        logger.info(
            "%s %s host=%s route=%s body_sha256=%s",
            request.method,
            clean_path,
            host or "-",
            route_name,
            body_sha256[:16],
        )
        status_code = 400 if route_name == "put_scene_validity" and response_payload.get("status") == "BAD_REQUEST" else 200
        return JSONResponse(response_payload, status_code=status_code)

    def _refresh_turn_health(self) -> None:
        if self.config.turn.mode != "provided":
            return
        self.runtime_state.set_service(
            "turn_relay", running=self._turn_relay.running,
            required=self.config.turn.mode == "provided", enabled=self.config.turn.mode == "provided",
            detail=f"udp:{self.config.turn.host}:{self.config.turn.port}",
        )

    def _status_payload(self) -> dict[str, Any]:
        self._refresh_turn_health()
        health = self.runtime_state.health_snapshot()
        merged_vacuums = self._vacuums_payload()["vacuums"]
        health["all_vacuums"] = merged_vacuums
        health["connected_vacuums"] = [vac for vac in merged_vacuums if vac.get("connected")]
        return {
            "health": health,
            "turn": {"mode": self.config.turn.mode, "host": self.config.turn.host, "port": self.config.turn.port},
            "auth": self._auth_payload(),
            "pairing": self.runtime_state.pairing_snapshot(),
            "support": PROJECT_SUPPORT,
            "inventory_path": str(self.paths.inventory_path),
            "cloud_snapshot_path": str(self.paths.cloud_snapshot_path),
            "advertised_https_port": self.config.network.advertised_https_port,
            "advertised_mqtt_tls_port": self.config.network.advertised_mqtt_tls_port,
        }

    def _vacuums_payload(self) -> dict[str, Any]:
        inventory = _load_inventory(self.paths.inventory_path)
        inventory_vacuums = _extract_inventory_vacuums(self.context, inventory)
        vacuums = _merge_vacuum_state(context=self.context, inventory_vacuums=inventory_vacuums)
        for vacuum in vacuums:
            device = self.runtime_credentials.resolve_device(duid=str(vacuum.get("duid") or ""))
            if device is None:
                continue
            saved = bool(device.get("device_mqtt_usr") or device.get("device_mqtt_pass"))
            vacuum["mqtt_credentials"] = {
                "saved": saved,
                "cleared_at": device.get("device_mqtt_reset_at", ""),
            }
            if device.get("device_mqtt_reset_at") and not saved:
                vacuum["connected"] = False
        return {
            "inventory_path": str(self.paths.inventory_path),
            "vacuums": vacuums,
        }

    def _onboarding_devices_payload(self) -> dict[str, Any]:
        devices: list[dict[str, Any]] = []
        for vac in self._vacuums_payload()["vacuums"]:
            inventory_source = str(vac.get("inventory_source") or "").strip()
            if not inventory_source:
                continue
            onboarding = dict(vac.get("onboarding") or {})
            key_state = dict(onboarding.get("key_state") or {})
            devices.append(
                {
                    "duid": str(vac.get("duid") or "").strip(),
                    "did": str(vac.get("did") or "").strip(),
                    "name": str(vac.get("name") or vac.get("duid") or "").strip(),
                    "model": str(vac.get("model") or "").strip(),
                    "connected": bool(vac.get("connected")),
                    "onboarding": {
                        "has_public_key": bool(onboarding.get("has_public_key")),
                        "status": str(onboarding.get("status") or "").strip(),
                        "guidance": str(onboarding.get("guidance") or "").strip(),
                        "unsupported": bool(onboarding.get("unsupported")),
                        "unsupported_reason": str(onboarding.get("unsupported_reason") or "").strip(),
                        "key_state": {
                            "query_samples": int(key_state.get("query_samples") or 0),
                        },
                    },
                }
            )
        return {
            "devices": devices,
            "generated_at": utcnow_iso(),
        }

    @staticmethod
    def _redacted_protocol_session(record: dict[str, Any]) -> dict[str, str]:
        user_data = record.get("user_data") if isinstance(record.get("user_data"), dict) else record
        if not isinstance(user_data, dict):
            return {}
        rriot = user_data.get("rriot") if isinstance(user_data.get("rriot"), dict) else {}
        return {
            "rruid": str(user_data.get("rruid") or "").strip(),
            "hawk_id": str(rriot.get("u") or "").strip(),
            "hawk_session": str(rriot.get("s") or "").strip(),
            "source": str(record.get("source") or user_data.get("source") or "").strip(),
            "updated_at_utc": str(record.get("updated_at_utc") or user_data.get("updated_at_utc") or "").strip(),
        }

    def _pending_device_mqtt_recovery_payload(self) -> list[dict[str, str]]:
        devices: list[dict[str, str]] = []
        for device in self.runtime_credentials.recovery_pending_devices():
            devices.append(
                {
                    "did": str(device.get("did") or "").strip(),
                    "duid": str(device.get("duid") or "").strip(),
                    "name": str(device.get("name") or device.get("duid") or device.get("did") or "").strip(),
                    "model": str(device.get("model") or "").strip(),
                    "device_mqtt_usr": str(device.get("device_mqtt_usr") or "").strip(),
                }
            )
        return devices

    def _vacuum_identifiers(self, device_ref: str) -> set[str] | None:
        """Every id traffic for this vacuum can carry (duid, did, MQTT user), or None if unknown."""
        reference = device_ref.strip()
        if not reference:
            return None
        for vacuum in self._vacuums_payload()["vacuums"]:
            candidates = {
                str(vacuum.get(key) or "").strip()
                for key in ("duid", "did", "runtime_did", "linked_inventory_duid")
            }
            candidates.discard("")
            if reference not in candidates:
                continue
            record = self.runtime_credentials.resolve_device(
                did=str(vacuum.get("did") or ""),
                duid=str(vacuum.get("duid") or ""),
            )
            if record:
                candidates.update(
                    str(record.get(key) or "").strip() for key in ("did", "duid", "device_mqtt_usr")
                )
                candidates.discard("")
            return candidates
        return None

    def _activity_payload(self, *, limit: int, device: str = "") -> dict[str, Any]:
        raw = activity_raw_enabled(os.environ)
        device_ids = self._vacuum_identifiers(device) if device.strip() else None
        entries = read_recent_activity(
            http_jsonl_path=self.paths.http_jsonl_path,
            mqtt_jsonl_path=self.paths.mqtt_jsonl_path,
            mitm_jsonl_path=self.paths.mitm_activity_jsonl_path,
            limit=limit,
            raw=raw,
            device_ids=device_ids if device.strip() else None,
        )
        return {"raw": raw, "entries": entries, "device": device.strip(), "device_known": device_ids is not None or not device.strip()}

    def _auth_payload(self) -> dict[str, Any]:
        sessions = [
            session
            for session in (
                self._redacted_protocol_session(record)
                for record in self.protocol_auth.persisted_sessions()
            )
            if session.get("hawk_id") and session.get("hawk_session")
        ]
        return {
            "protocol_auth_enabled": self.protocol_auth_enabled(),
            "new_connections_enabled": self.new_connections_enabled(),
            "admin_session_secret": self.config.admin.session_secret,
            "protocol_sessions": sessions,
            "protocol_session_count": len(sessions),
            "pending_device_mqtt_recovery": self._pending_device_mqtt_recovery_payload(),
        }

    def _rewrite_admin_bool_setting(self, *, key: str, value: bool) -> None:
        config_path = self.paths.config_file
        lines = config_path.read_text(encoding="utf-8").splitlines()
        rendered_value = "true" if value else "false"
        output: list[str] = []
        in_admin_section = False
        admin_section_found = False
        updated = False

        for line in lines:
            stripped = line.strip()
            is_section = stripped.startswith("[") and stripped.endswith("]")
            if is_section and in_admin_section and not updated:
                output.append(f"{key} = {rendered_value}")
                updated = True
            if stripped == "[admin]":
                admin_section_found = True
                in_admin_section = True
            elif is_section:
                in_admin_section = False
            if in_admin_section:
                is_comment = stripped.startswith(("#", ";"))
                if not is_comment and "=" in line:
                    existing_key, _existing_value = line.split("=", 1)
                    if existing_key.strip() == key:
                        indent = line[: len(line) - len(line.lstrip())]
                        output.append(f"{indent}{key} = {rendered_value}")
                        updated = True
                        continue
            output.append(line)

        if admin_section_found and in_admin_section and not updated:
            output.append(f"{key} = {rendered_value}")
            updated = True

        if not admin_section_found:
            if output and output[-1].strip():
                output.append("")
            output.extend(["[admin]", f"{key} = {rendered_value}"])

        config_path.write_text("\n".join(output) + "\n", encoding="utf-8")

    def set_protocol_auth_enabled(self, enabled: bool) -> dict[str, Any]:
        normalized_enabled = bool(enabled)
        self._rewrite_admin_bool_setting(key="protocol_auth_enabled", value=normalized_enabled)
        self.config = load_config(self.paths.config_file)
        return self._auth_payload()

    def set_new_connections_enabled(self, enabled: bool) -> dict[str, Any]:
        normalized_enabled = bool(enabled)
        self._rewrite_admin_bool_setting(key="new_connections_enabled", value=normalized_enabled)
        self.config = load_config(self.paths.config_file)
        return self._auth_payload()

    def remove_protocol_session(self, *, hawk_id: str, hawk_session: str) -> bool:
        return self.protocol_auth.remove_session(hawk_id=hawk_id, hawk_session=hawk_session)

    def clear_device_mqtt_credentials(self, *, duid: str) -> dict[str, Any]:
        if self._mqtt_proxy is not None:
            device = self._mqtt_proxy.clear_device_mqtt_credentials(duid=duid)
        else:
            device = self.runtime_credentials.clear_device_mqtt_credentials(duid=duid)
            self.runtime_state.clear_device_mqtt_state(did=device.get("did", ""), duid=duid)
        return {
            "ok": True,
            "duid": device["duid"],
            "name": device.get("name") or device["duid"],
            "mqtt_credentials": {"saved": False, "cleared_at": device["device_mqtt_reset_at"]},
        }

    def start_onboarding_session(
        self,
        *,
        duid: str = "",
        new_vacuum: bool = False,
        name: str = "",
        model: str = "",
    ) -> dict[str, Any]:
        if not self.new_connections_enabled():
            raise ValueError("New connections are disabled.")
        if new_vacuum:
            # Blind session for a vacuum that has never been on the cloud and therefore
            # has no inventory entry to select. The session adopts the did/duid from the
            # vacuum's own /region + /nc traffic, and the device is auto-persisted to
            # inventory once it registers (see _maybe_persist_onboarded_device).
            return self.runtime_state.start_onboarding_session(
                target_name=name,
                target_model=model,
            )
        normalized_duid = str(duid or "").strip()
        if not normalized_duid:
            raise ValueError("duid is required")
        devices = self._onboarding_devices_payload()["devices"]
        matched = next((item for item in devices if item["duid"] == normalized_duid), None)
        if matched is None:
            raise KeyError(normalized_duid)
        target_name = name or str(matched.get("name") or normalized_duid).strip()
        target_model = model or str(matched.get("model") or "").strip()
        return self.runtime_state.start_onboarding_session(
            target_duid=normalized_duid,
            target_name=target_name,
            target_did=str(matched.get("did") or ""),
            target_model=target_model,
        )

    def onboarding_session_snapshot(self, *, session_id: str) -> dict[str, Any]:
        snapshot = self.runtime_state.onboarding_session_snapshot()
        normalized_session_id = str(session_id or "").strip()
        if not snapshot.get("active"):
            raise KeyError(normalized_session_id)
        if normalized_session_id and snapshot.get("session_id") != normalized_session_id:
            raise KeyError(normalized_session_id)
        self._maybe_persist_onboarded_device(snapshot)
        return snapshot

    def persist_active_onboarding_device(self) -> None:
        """Persist the active session's blind-onboarded vacuum, driven by server-side events."""
        try:
            self._maybe_persist_onboarded_device(self.runtime_state.onboarding_session_snapshot())
        except Exception as exc:  # noqa: BLE001
            self.root_logger.warning("auto-persist onboarded device failed: %s", exc)

    def _maybe_persist_onboarded_device(self, snapshot: dict[str, Any]) -> None:
        # Called from HTTP handlers, admin polling and the MQTT proxy thread.
        with self._onboarded_device_persist_lock:
            self._maybe_persist_onboarded_device_locked(snapshot)

    def _maybe_persist_onboarded_device_locked(self, snapshot: dict[str, Any]) -> None:
        """Auto-persist a blind-onboarded ("new vacuum") device into inventory.

        A vacuum that was never on the cloud has no inventory entry, so Home
        Assistant's home_data would never list it. Once the device has reached
        /nc (and therefore has a server-minted localKey in runtime_credentials),
        write a matching inventory entry so HA can see and control it. Idempotent.
        """
        if not isinstance(snapshot, dict) or not snapshot.get("active"):
            return
        if str(snapshot.get("identity_conflict") or "").strip() or bool(snapshot.get("unsupported")):
            return
        target = snapshot.get("target") if isinstance(snapshot.get("target"), dict) else {}
        did = str(target.get("did") or "").strip()
        duid = str(target.get("duid") or "").strip()
        if not (did or duid):
            return
        record = self.runtime_credentials.resolve_device(did=did, duid=duid)
        if not record:
            return
        local_key = str(record.get("localkey") or "").strip()
        if not local_key:
            # No minted key yet means the device has not reached /nc; nothing durable to persist.
            return
        model = str(
            target.get("model")
            or record.get("model")
            or self.runtime_state.key_models_by_did().get(did)
            or ""
        ).strip()
        name = str(record.get("name") or target.get("name") or "").strip()
        if name == duid or name == did:
            name = ""
        try:
            self._persist_discovered_device_to_inventory(
                did=did or str(record.get("did") or "").strip(),
                duid=duid or str(record.get("duid") or "").strip(),
                name=name,
                model=model,
                product_id=str(record.get("product_id") or target.get("product_id") or "").strip(),
                local_key=local_key,
            )
        except Exception as exc:  # noqa: BLE001
            self.root_logger.warning("auto-persist onboarded device failed: %s", exc)

    def _persist_discovered_device_to_inventory(
        self,
        *,
        did: str,
        duid: str,
        name: str,
        model: str,
        product_id: str,
        local_key: str,
    ) -> bool:
        with inventory_transaction(self.paths.inventory_path):
            inventory_id = (duid or did).strip()
            if not inventory_id:
                return False
            inventory = _load_inventory(self.paths.inventory_path)
            devices = inventory.get("devices")
            if not isinstance(devices, list):
                devices = []
            identifiers = {value for value in (inventory_id, did, duid) if value}
            meta = resolve_product_metadata(
                model=model,
                custom_name=name,
                custom_registry_path=self.paths.runtime_dir / "product_registry.custom.json",
            )
            resolved_name = meta["product_name"]
            resolved_model = meta["model"]
            resolved_category = meta["category"]
            resolved_product_id = product_id or meta["product_id"]
            resolved_schema = meta["schema"]

            for existing in devices:
                if not isinstance(existing, dict):
                    continue
                existing_ids = {
                    str(existing.get(key) or "").strip()
                    for key in ("duid", "did", "device_id", "deviceId")
                }
                if identifiers & existing_ids:
                    if existing.get("source") != "onboarding":
                        # Cloud-imported records are authoritative; never rewrite them here.
                        return False
                    changed = False
                    if name and (not existing.get("name") or existing.get("name") in identifiers):
                        existing["name"] = resolved_name
                        changed = True
                    if not existing.get("product_name"):
                        existing["product_name"] = resolved_name
                        changed = True
                    if model and not existing.get("model"):
                        existing["model"] = resolved_model
                        changed = True
                    if not existing.get("schema"):
                        existing["schema"] = resolved_schema
                        changed = True
                    if not existing.get("category"):
                        existing["category"] = resolved_category
                        changed = True
                    if changed:
                        atomic_write_inventory(self.paths.inventory_path, inventory)
                    return False
            # Unify the runtime-credentials record so its duid matches the inventory id while
            # keeping the already-minted localKey. sync_inventory matches on duid only, so an
            # unset duid would otherwise make it create a duplicate device with a fresh key.
            self.runtime_credentials.ensure_device(
                did=did,
                duid=inventory_id,
                name=resolved_name,
                model=resolved_model,
                product_id=resolved_product_id,
                assign_localkey=False,
            )
            devices.append(
                {
                    "duid": inventory_id,
                    "did": did,
                    "name": resolved_name,
                    "product_name": resolved_name,
                    "model": resolved_model,
                    "category": resolved_category,
                    "product_id": resolved_product_id,
                    "local_key": local_key,
                    "source": "onboarding",
                    "schema": resolved_schema,
                }
            )
            inventory["devices"] = devices
            if not isinstance(inventory.get("home"), dict):
                inventory["home"] = {"name": "Local Home", "rooms": [{"id": 1, "name": "Living Room"}]}
            atomic_write_inventory(self.paths.inventory_path, inventory)
            self.root_logger.info(
                "persisted onboarded 'new vacuum' to inventory: id=%s did=%s model=%s",
                inventory_id,
                did or "-",
                model or "unknown",
            )
            return True

    def record_reported_firmware(self, device_id: str, firmware_version: str) -> bool:
        """Store the firmware version a blind-onboarded vacuum reports over MQTT.

        Onboarded records have no cloud ``fv``, so home data would otherwise fall back to a
        placeholder. Cloud-imported records stay authoritative and are never rewritten here.
        """
        normalized_id = str(device_id or "").strip()
        normalized_version = str(firmware_version or "").strip()
        if not normalized_id or not normalized_version:
            return False
        with inventory_transaction(self.paths.inventory_path):
            inventory = _load_inventory(self.paths.inventory_path)
            devices = inventory.get("devices")
            if not isinstance(devices, list):
                return False
            for existing in devices:
                if not isinstance(existing, dict):
                    continue
                existing_ids = {
                    str(existing.get(key) or "").strip()
                    for key in ("duid", "did", "device_id", "deviceId")
                }
                if normalized_id not in existing_ids:
                    continue
                if existing.get("source") != "onboarding":
                    return False
                if str(existing.get("fv") or "").strip() == normalized_version:
                    return False
                existing["fv"] = normalized_version
                atomic_write_inventory(self.paths.inventory_path, inventory)
                self.root_logger.info(
                    "recorded firmware %s reported by onboarded device id=%s",
                    normalized_version,
                    normalized_id,
                )
                return True
        return False

    def clear_onboarding_session(self, *, session_id: str) -> dict[str, Any]:
        snapshot = self.runtime_state.onboarding_session_snapshot()
        normalized_session_id = str(session_id or "").strip()
        if not snapshot.get("active"):
            raise KeyError(normalized_session_id)
        if normalized_session_id and snapshot.get("session_id") != normalized_session_id:
            raise KeyError(normalized_session_id)
        cleared = self.runtime_state.clear_onboarding_session()
        return {"ok": True, "session": cleared}

    def _ui_health_payload(self) -> dict[str, Any]:
        runtime_state = self.runtime_state
        if runtime_state is None:
            return {
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "overall_ok": False,
                "services": [],
                "connected_vacuums": [],
                "all_vacuums": [],
                "active_mqtt_connections": 0,
                "pending_onboarding_ips": [],
                "last_cloud_request": None,
                "note": "Runtime state tracking is disabled.",
            }
        self._refresh_turn_health()
        return runtime_state.health_snapshot()

    def _ui_vacuums_payload(self) -> dict[str, Any]:
        payload = self._vacuums_payload()
        payload["required_onboarding_steps"] = list(REQUIRED_ONBOARDING_STEPS)
        payload["step_labels"] = dict(ONBOARDING_STEP_LABELS)
        return payload

    def refresh_inventory_state(self) -> None:
        self.runtime_credentials.sync_inventory()
        _seed_runtime_vacuums_from_inventory(
            runtime_state=self.runtime_state,
            runtime_credentials=self.runtime_credentials,
            inventory_path=self.paths.inventory_path,
        )
        _seed_runtime_vacuums_from_credentials(
            runtime_state=self.runtime_state,
            runtime_credentials=self.runtime_credentials,
        )

    @staticmethod
    def _is_standalone_route_path(path: str) -> bool:
        normalized = str(path or "").rstrip("/")
        return normalized == "/admin" or normalized.startswith("/admin/")

    def _read_metrics_bearer_token_file(self) -> str:
        path = self.paths.metrics_bearer_token_file
        if not path.exists():
            return ""
        return path.read_text(encoding="utf-8").strip()

    def _resolve_metrics_bearer_token(self) -> str:
        inline = str(self.config.metrics.bearer_token or "").strip()
        if inline:
            return inline
        return self._read_metrics_bearer_token_file()

    def _validate_metrics_bearer_token(self) -> None:
        # A token that is missing, empty, unreadable, or newline-bearing can
        # never match an Authorization header, so the endpoint would 401 on
        # every scrape; fail at startup instead so the misconfiguration is
        # obvious. The file is still re-read per scrape so rotation keeps
        # working without a restart.
        if not self.config.metrics.enabled:
            return
        try:
            token = self._resolve_metrics_bearer_token()
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(
                f"metrics.bearer_token_file '{self.paths.metrics_bearer_token_file}' is unreadable ({exc})"
            ) from exc
        if not token:
            raise ValueError(
                f"metrics.bearer_token_file '{self.paths.metrics_bearer_token_file}' is missing or empty; "
                "create it with a non-empty token, or set metrics.bearer_token"
            )
        if "\n" in token or "\r" in token:
            raise ValueError(
                "metrics bearer token must not contain newlines; such a token can never match an "
                f"Authorization header — check metrics.bearer_token or '{self.paths.metrics_bearer_token_file}'"
            )
        if len(token) < METRICS_BEARER_TOKEN_MIN_LENGTH:
            raise ValueError(
                f"metrics bearer token must be at least {METRICS_BEARER_TOKEN_MIN_LENGTH} characters "
                f"— check metrics.bearer_token or '{self.paths.metrics_bearer_token_file}'"
            )

    def _metrics_bearer_token_for_scrape(self) -> str:
        """Return the token to check a scrape against, or "" to reject it.

        Startup validation guarantees a usable token, but the file is re-read per
        scrape and can break later (permissions changed, secret mount replaced).
        Fail closed with a 401 rather than a 500, and log each distinct problem
        once instead of on every scrape.
        """
        try:
            token = self._resolve_metrics_bearer_token()
        except (OSError, UnicodeDecodeError) as exc:
            problem = f"is unreadable ({exc.__class__.__name__}: {exc})"
        else:
            if not token:
                problem = "is missing or empty"
            elif "\n" in token or "\r" in token:
                problem = "contains newlines"
            elif len(token) < METRICS_BEARER_TOKEN_MIN_LENGTH:
                problem = f"is shorter than {METRICS_BEARER_TOKEN_MIN_LENGTH} characters"
            else:
                self._metrics_token_problem_logged = None
                return token
        if problem != self._metrics_token_problem_logged:
            self._metrics_token_problem_logged = problem
            self.root_logger.warning(
                "metrics bearer token file '%s' %s; rejecting /metrics scrapes until fixed",
                self.paths.metrics_bearer_token_file,
                problem,
            )
        return ""

    def _build_metrics_snapshot(self) -> MetricsSnapshot:
        self._refresh_turn_health()
        health = self.runtime_state.health_snapshot()
        vacuums = self._vacuums_payload()["vacuums"]
        devices: list[MetricsDeviceRow] = []
        for vac in vacuums:
            onboarding = dict(vac.get("onboarding") or {})
            devices.append(
                MetricsDeviceRow(
                    duid=str(vac.get("duid") or "").strip(),
                    did=str(vac.get("did") or "").strip(),
                    name=str(vac.get("name") or "").strip(),
                    model=str(vac.get("model") or "").strip(),
                    connected=bool(vac.get("connected")),
                    public_key_ready=bool(onboarding.get("has_public_key")),
                    last_mqtt_at=str(vac.get("last_mqtt_at") or "").strip(),
                    last_disconnect_at=str(vac.get("last_disconnect_at") or "").strip(),
                    last_http_at=str(vac.get("last_http_at") or "").strip(),
                )
            )
        tls_expiry: float | None = None
        if self.config.network.listener_mode == "local_tls":
            tls_expiry = certificate_expiry_unix_seconds(self.paths.cert_file)
        return MetricsSnapshot(
            version=__version__,
            services=[dict(item) for item in (health.get("services") or []) if isinstance(item, dict)],
            active_mqtt_connections=int(health.get("active_mqtt_connections") or 0),
            new_connections_enabled=bool(self.config.admin.new_connections_enabled),
            protocol_auth_enabled=bool(self.config.admin.protocol_auth_enabled),
            devices_pending_mqtt_recovery=len(self.runtime_credentials.recovery_pending_devices()),
            tls_certificate_expiry_timestamp_seconds=tls_expiry,
            devices=devices,
        )

    def _register_protocol_routes(self, app: FastAPI) -> None:
        if self.config.metrics.enabled:

            @app.get("/metrics")
            async def metrics_endpoint(request: Request) -> Response:
                expected = self._metrics_bearer_token_for_scrape()
                provided = parse_authorization_bearer(request.headers.get("authorization"))
                if not bearer_token_valid(provided, expected):
                    return Response(
                        status_code=401,
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                # The snapshot reads the inventory and TLS certificate from disk;
                # keep that off the event loop that serves vacuum and app traffic.
                snapshot = await asyncio.to_thread(self._build_metrics_snapshot)
                body = render_prometheus(snapshot)
                return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")

        @app.get("/ui/api/health")
        async def ui_health(request: Request) -> JSONResponse:
            if not self.enable_standalone_admin:
                return JSONResponse({"error": "Not Found"}, status_code=404)
            self._require_admin(request)
            return JSONResponse(self._ui_health_payload())

        @app.get("/ui/api/vacuums")
        async def ui_vacuums(request: Request) -> JSONResponse:
            if not self.enable_standalone_admin:
                return JSONResponse({"error": "Not Found"}, status_code=404)
            self._require_admin(request)
            return JSONResponse(self._ui_vacuums_payload())

        @app.api_route("/", methods=list(ALL_HTTP_METHODS))
        async def root_handler(request: Request) -> Response:
            if self._is_standalone_route_path(request.url.path):
                return JSONResponse({"error": "Not Found"}, status_code=404)
            return await self._handle_roborock_request(request)

        @app.api_route("/{full_path:path}", methods=list(ALL_HTTP_METHODS))
        async def catchall_handler(request: Request, full_path: str) -> Response:
            _ = full_path
            if self._is_standalone_route_path(request.url.path):
                return JSONResponse({"error": "Not Found"}, status_code=404)
            return await self._handle_roborock_request(request)

    def _create_app(self) -> FastAPI:
        app = FastAPI(title="Roborock Local Server", docs_url=None, redoc_url=None, openapi_url=None)
        app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=list(self.config.network.trusted_proxies))
        if self.enable_standalone_admin:
            register_standalone_admin_routes(
                app=app,
                supervisor=self,
                project_support=PROJECT_SUPPORT,
            )
        self._register_protocol_routes(app)
        return app

    def _uses_local_tls(self) -> bool:
        return self.config.network.listener_mode == "local_tls"

    async def _start_http_server(self) -> None:
        local_tls = self._uses_local_tls()
        cert_paths = self.certificate_manager.certificate_paths
        self._http_server = ManagedFastApiServer(
            app=self.app,
            bind_host=self.config.network.bind_host,
            port=self.config.network.https_port,
            tls_enabled=local_tls,
            cert_file=cert_paths.cert_file if local_tls else None,
            key_file=cert_paths.key_file if local_tls else None,
        )
        await self._http_server.start()
        self.runtime_state.set_service("https_server", running=True, required=True, enabled=True)

    def _start_mqtt_proxy(self) -> None:
        cert_paths = self.certificate_manager.certificate_paths
        self._mqtt_proxy = MqttTlsProxy(
            cert_file=cert_paths.cert_file,
            key_file=cert_paths.key_file,
            listen_host=self.config.network.bind_host,
            listen_port=self.config.network.mqtt_tls_port,
            backend_host=self.config.broker.host,
            backend_port=self.config.broker.port,
            localkey=self.context.localkey,
            logger=self.loggers["mqtt"],
            decoded_jsonl=self.context.mqtt_jsonl,
            cloud_snapshot_path=self.paths.cloud_snapshot_path,
            protocol_auth_sessions_path=self.paths.protocol_auth_sessions_path,
            protocol_auth_enabled=self.protocol_auth_enabled,
            new_connections_enabled=self.new_connections_enabled,
            runtime_state=self.runtime_state,
            runtime_credentials=self.runtime_credentials,
            zone_ranges_store=self.context.zone_ranges_store,
            snapshot_store=self.context.snapshot_store,
            tls_enabled=self._uses_local_tls(),
            on_onboarding_credentials_learned=self.persist_active_onboarding_device,
            on_device_firmware_reported=self.record_reported_firmware,
        )
        self._mqtt_proxy.start()
        self.runtime_state.set_service("mqtt_tls_proxy", running=True, required=True, enabled=True)

    async def reload_tls_services(self) -> None:
        """Load the current certificate into the running HTTPS and MQTT TLS listeners.

        The listeners keep running and keep their established connections (vacuums
        reconnect slowly); only new handshakes get the new certificate. The cert/key pair
        is validated first, so an invalid or half-written pair leaves the old one in place
        and the change is retried on the next check.
        """
        with self.certificate_manager.certificate_snapshot() as snapshot:
            if self._http_server is not None:
                self._http_server.reload_certificate(snapshot.cert_file, snapshot.key_file)
            if self._mqtt_proxy is not None:
                self._mqtt_proxy.reload_certificate(snapshot.cert_file, snapshot.key_file)
        self.certificate_manager.mark_certificate_applied()
        self.root_logger.info("Reloaded TLS certificate for HTTPS and MQTT listeners")

    async def _check_certificate(self) -> None:
        try:
            if self.certificate_manager.ensure_certificate():
                await self.reload_tls_services()
        except Exception as exc:  # noqa: BLE001
            self.root_logger.warning("TLS certificate check failed; keeping the current certificate: %s", exc)

    async def _renew_loop(self) -> None:
        interval = max(3600, self.config.tls.renew_check_seconds)
        while not self._stop_event.is_set():
            await asyncio.sleep(interval)
            await self._check_certificate()

    async def start(self) -> None:
        for path in (self.paths.data_dir, self.paths.runtime_dir, self.paths.state_dir, self.paths.certs_dir, self.paths.acme_dir):
            path.mkdir(parents=True, exist_ok=True)

        if self._uses_local_tls():
            self.certificate_manager.ensure_certificate()
        self.refresh_inventory_state()

        if self.config.turn.mode == "provided":
            try:
                self._turn_relay.start()
                self.root_logger.info("Embedded TURN relay listening on UDP %d", self.config.turn.port)
            except Exception as exc:
                self._turn_relay.stop()
                self.root_logger.warning("Embedded TURN relay failed for %s:%d: %s; HTTPS and MQTT will continue", self.config.turn.host, self.config.turn.port, exc)
        self._refresh_turn_health()

        if self.config.broker.mode == "embedded":
            self._broker = await start_broker(
                self.config.broker.port,
                state_dir=self.paths.state_dir / "mqtt_broker",
                mosquitto_binary=self.config.broker.mosquitto_binary,
                logger=self.loggers["mqtt"],
            )
            self.runtime_state.set_service("mqtt_backend_broker", running=True, required=True, enabled=True)
        else:
            _connectivity_check(self.config.broker.host, self.config.broker.port)
            self.runtime_state.set_service("mqtt_backend_broker", running=True, required=True, enabled=True)

        if self.config.broker.enable_topic_bridge:
            timer_rpc = TimerRpcInterceptor(self.context, default_timezone=self.config.network.timezone)
            self._topic_bridge = MqttTopicBridge(
                host=self.config.broker.host,
                port=self.config.broker.port,
                logger=self.loggers["mqtt"],
                runtime_state=self.runtime_state,
                inventory_path=self.paths.inventory_path,
                request_observer=self.schedule_sync.observe_request,
                request_interceptor=timer_rpc,
                response_rewriter=timer_rpc.merge_response,
                request_fallback=timer_rpc.request_fallback,
            )
            await self._topic_bridge.start()
            self.runtime_state.set_service("mqtt_topic_bridge", running=True, required=False, enabled=True)
        else:
            self.runtime_state.set_service("mqtt_topic_bridge", running=False, required=False, enabled=False)

        await self._start_http_server()
        self._start_mqtt_proxy()

        self.root_logger.info(
            "HTTPS server listening on %s:%d",
            self.config.network.bind_host,
            self.config.network.https_port,
        )
        self.root_logger.info(
            "MQTT TLS proxy listening on %s:%d",
            self.config.network.bind_host,
            self.config.network.mqtt_tls_port,
        )
        self.root_logger.info(
            "MQTT backend %s on %s:%d",
            self.config.broker.mode,
            self.config.broker.host,
            self.config.broker.port,
        )

        if self._uses_local_tls() and self.config.tls.mode in ("cloudflare_acme", "provided"):
            self._renew_task = asyncio.create_task(self._renew_loop(), name="tls-renew-loop")

        schedule_runner = ScheduleRunner(self.context, default_timezone=self.config.network.timezone)
        self._schedule_sync_task = asyncio.create_task(
            self.schedule_sync.run(self._stop_event), name="native-schedule-sync",
        )
        self._schedule_task = asyncio.create_task(
            schedule_runner.run(self._stop_event),
            name="schedule-runner",
        )

    async def stop(self) -> None:
        self._stop_event.set()
        self._turn_relay.stop()
        self._refresh_turn_health()
        if self._schedule_sync_task is not None:
            self._schedule_sync_task.cancel()
            try:
                await self._schedule_sync_task
            except asyncio.CancelledError:
                pass
            self._schedule_sync_task = None
        if self._schedule_task is not None:
            self._schedule_task.cancel()
            try:
                await self._schedule_task
            except asyncio.CancelledError:
                pass
        if self._renew_task is not None:
            self._renew_task.cancel()
            try:
                await self._renew_task
            except asyncio.CancelledError:
                pass
        if self._mqtt_proxy is not None:
            self.runtime_state.set_service("mqtt_tls_proxy", running=False, required=True, enabled=True)
            self._mqtt_proxy.stop()
            self._mqtt_proxy = None
        if self.context.snapshot_store is not None:
            self.context.snapshot_store.flush()
        if self._topic_bridge is not None:
            self.runtime_state.set_service(
                "mqtt_topic_bridge",
                running=False,
                required=False,
                enabled=self.config.broker.enable_topic_bridge,
            )
            await self._topic_bridge.stop()
            self._topic_bridge = None
        if self._http_server is not None:
            self.runtime_state.set_service("https_server", running=False, required=True, enabled=True)
            await self._http_server.stop()
            self._http_server = None
        self.runtime_state.set_service("mqtt_backend_broker", running=False, required=True, enabled=True)
        if self._broker is not None:
            await self._broker.shutdown()
            self._broker = None

    async def serve_forever(self) -> int:
        def request_shutdown() -> None:
            if not self._stop_event.is_set():
                self._stop_event.set()

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, request_shutdown)
            except NotImplementedError:
                pass

        try:
            await self.start()
            await self._stop_event.wait()
        finally:
            await self.stop()
        return 0


async def _run_setup_wizard_only(*, config_file: Path) -> int:
    """Serve only /admin's setup wizard, in plain HTTP, until config.toml exists.

    Listens on the same https_port the real stack will use once configured
    (ROBOROCK_SERVER_HTTPS_PORT, same env var as the compose port mapping).
    Exits (0) once the wizard writes a config, or on SIGINT/SIGTERM. Either
    way, Docker's restart policy is what brings the full stack - and its own
    TLS'd /admin - up on the next boot, once load_config() succeeds.
    """
    logger = logging.getLogger(__name__)
    port = bootstrap_port_from_env(os.environ)
    stop_event = asyncio.Event()
    configured_event = asyncio.Event()

    app = create_management_app(config_file=config_file, on_configured=configured_event.set)
    bootstrap_server = ManagedFastApiServer(
        app=app,
        bind_host="0.0.0.0",
        port=port,
        tls_enabled=False,
    )
    await bootstrap_server.start()
    logger.warning(
        "%s not found. Open http://<this host>:%d/admin to finish setup.",
        config_file,
        port,
    )
    logger.warning("Setup token: %s (paste it into the setup wizard)", app.state.setup_token)

    def request_shutdown() -> None:
        stop_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, request_shutdown)
        except NotImplementedError:
            pass

    await asyncio.wait(
        {asyncio.create_task(stop_event.wait()), asyncio.create_task(configured_event.wait())},
        return_when=asyncio.FIRST_COMPLETED,
    )
    await bootstrap_server.stop()
    return 0


async def run_server(*, config_file: Path, enable_standalone_admin: bool = True) -> int:
    try:
        config = load_config(config_file)
    except (OSError, ValueError) as exc:
        logging.getLogger(__name__).warning("Could not load %s: %s", config_file, exc)
        return await _run_setup_wizard_only(config_file=config_file)

    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(
        config=config,
        paths=paths,
        enable_standalone_admin=enable_standalone_admin,
    )
    return await supervisor.serve_forever()


def repair_runtime_identities(*, config_file: Path, links: list[str]) -> int:
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    runtime_credentials = RuntimeCredentialsStore(
        paths.runtime_credentials_path,
        inventory_path=paths.inventory_path,
        key_state_file=paths.device_key_state_path,
    )
    runtime_credentials.sync_inventory()

    inventory = _load_inventory(paths.inventory_path)
    inventory_vacuums = _extract_inventory_vacuums(
        ServerContext(
            api_host=config.network.stack_fqdn,
            mqtt_host=config.network.stack_fqdn,
            wood_host=config.network.stack_fqdn,
            region=config.network.region,
            protocol_login_email=config.admin.protocol_login_email,
            localkey=str(runtime_credentials.bootstrap_value("localkey", "") or ""),
            duid=str(runtime_credentials.bootstrap_value("duid", "") or ""),
            mqtt_usr=str(runtime_credentials.bootstrap_value("mqtt_usr", "") or ""),
            mqtt_passwd=str(runtime_credentials.bootstrap_value("mqtt_passwd", "") or ""),
            mqtt_clientid=str(runtime_credentials.bootstrap_value("mqtt_clientid", "") or ""),
            https_port=config.network.advertised_https_port,
            mqtt_tls_port=config.network.advertised_mqtt_tls_port,
            http_jsonl=paths.http_jsonl_path,
            mqtt_jsonl=paths.mqtt_jsonl_path,
            loggers={},
            key_state_file=paths.device_key_state_path,
            bootstrap_encryption_enabled=False,
            runtime_state=None,
            runtime_credentials=runtime_credentials,
            timezone=config.network.timezone or None,
        ),
        inventory,
    )
    inventory_by_duid = {str(item.get("duid") or "").strip(): item for item in inventory_vacuums}

    if not links:
        orphan_dids = [
            device
            for device in runtime_credentials.devices()
            if str(device.get("did") or "").strip() and not str(device.get("duid") or "").strip()
        ]
        unmapped_cloud = [
            item
            for item in inventory_vacuums
            if not str(item.get("did") or "").strip()
        ]
        print("Orphan runtime DIDs:")
        for device in orphan_dids:
            print(
                f"  did={device.get('did','')} mqtt_usr={device.get('device_mqtt_usr','')} "
                f"last_mqtt_seen_at={device.get('last_mqtt_seen_at','')}"
            )
        print("Cloud DUIDs without a DID:")
        for item in unmapped_cloud:
            print(f"  duid={item.get('duid','')} name={item.get('name','')} model={item.get('model','')}")
        return 0

    repaired: list[tuple[str, str, str]] = []
    for link in links:
        normalized = str(link or "").strip()
        if "=" not in normalized:
            raise SystemExit(f"Invalid --link '{normalized}'. Expected DID=DUID.")
        did, duid = (part.strip() for part in normalized.split("=", 1))
        if not did or not duid:
            raise SystemExit(f"Invalid --link '{normalized}'. Expected DID=DUID.")
        inventory_match = inventory_by_duid.get(duid)
        if inventory_match is None:
            raise SystemExit(f"DUID '{duid}' was not found in {paths.inventory_path}")
        merged = runtime_credentials.ensure_device(
            did=did,
            duid=duid,
            name=str(inventory_match.get("name") or ""),
            model=str(inventory_match.get("model") or ""),
            product_id=str(inventory_match.get("product_id") or ""),
            localkey=str(inventory_match.get("local_key") or ""),
            assign_localkey=False,
        )
        repaired.append((did, duid, str(merged.get("name") or duid)))

    print(f"Repaired {len(repaired)} device identity link(s) in {paths.runtime_credentials_path}")
    for did, duid, name in repaired:
        print(f"  did={did} -> duid={duid} ({name})")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Roborock local server release runtime")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="Run the release stack")
    serve.add_argument("--config", default="config.toml")
    serve.add_argument(
        "--core-only",
        action="store_true",
        help="Run protocol runtime without standalone admin/dashboard routes.",
    )

    hash_password = subparsers.add_parser("hash-password", help="Generate an admin password hash")
    hash_password.add_argument("--password", default="")

    generate_secret = subparsers.add_parser("generate-secret", help="Generate a random admin session secret")
    generate_secret.add_argument("--bytes", type=int, default=32)

    configure = subparsers.add_parser("configure", help="Interactively write a small config.toml")
    configure.add_argument("--config", default="config.toml")
    configure.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing config.toml and any generated ACME secret files.",
    )

    repair_identities = subparsers.add_parser(
        "repair-identities",
        help="Manually adopt existing runtime DIDs into known cloud DUIDs",
    )
    repair_identities.add_argument("--config", default="config.toml")
    repair_identities.add_argument(
        "--link",
        action="append",
        default=[],
        help="Explicit DID=DUID mapping to repair existing state; can be supplied multiple times",
    )
    return parser
