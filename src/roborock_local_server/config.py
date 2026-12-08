"""Configuration loader for the release stack."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import re
import tomllib
from urllib.parse import urlsplit


@dataclass(frozen=True)
class NetworkConfig:
    stack_fqdn: str
    listener_mode: str
    bind_host: str
    https_port: int
    mqtt_tls_port: int
    advertised_https_port: int
    advertised_mqtt_tls_port: int
    region: str
    localkey: str
    duid: str
    mqtt_username: str
    mqtt_password: str
    mqtt_client_id: str
    trusted_proxies: tuple[str, ...] = ("127.0.0.1", "::1")
    timezone: str = ""


@dataclass(frozen=True)
class BrokerConfig:
    mode: str
    host: str
    port: int
    mosquitto_binary: str
    enable_topic_bridge: bool


@dataclass(frozen=True)
class StorageConfig:
    data_dir: str


@dataclass(frozen=True)
class LoggingConfig:
    max_size_mb: int = 10
    backup_count: int = 3

    def __post_init__(self) -> None:
        for name, minimum, maximum in (("max_size_mb", 1, 1024), ("backup_count", 0, 20)):
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"logging.{name} must be an integer between {minimum} and {maximum}")

    @property
    def max_bytes(self) -> int:
        return self.max_size_mb * 1024 * 1024


@dataclass(frozen=True)
class ExtraCertificateConfig:
    """A certificate served only to clients that ask for one of its names (SNI)."""

    cert_file: str
    key_file: str


@dataclass(frozen=True)
class TlsConfig:
    mode: str
    base_domain: str
    email: str
    cloudflare_token_file: str
    renew_days_before: int
    renew_check_seconds: int
    acme_server: str
    acme_eab_kid: str
    acme_eab_hmac_key: str
    acme_eab_kid_file: str
    acme_eab_hmac_key_file: str
    cert_file: str
    key_file: str
    extra_certs: tuple[ExtraCertificateConfig, ...] = ()


@dataclass(frozen=True)
class AdminConfig:
    password_hash: str
    session_secret: str
    session_ttl_seconds: int
    protocol_auth_enabled: bool
    new_connections_enabled: bool
    protocol_login_email: str
    protocol_login_pin_hash: str


@dataclass(frozen=True)
class TurnConfig:
    """TURN/STUN server advertised to the robot for camera (live video) sessions.

    ``provided`` starts coturn in the container; ``external`` advertises an
    existing relay. ``disabled`` leaves the camera route on its catchall.
    """

    mode: str = "disabled"
    host: str = ""
    port: int = 3478
    username: str = ""
    password: str = ""
    realm: str = ""
    ttl: int = 86400


@dataclass(frozen=True)
class MatterConfig:
    """Matter setup for robots: the key a robot downloads comes from Roborock's cloud."""

    key_proxy: bool = False


# /metrics shares the protocol listener, which may be internet-facing, and failed
# attempts are not throttled; use the same floor as admin.session_secret.
METRICS_BEARER_TOKEN_MIN_LENGTH = 24


@dataclass(frozen=True)
class MetricsConfig:
    """Optional Prometheus text exposition on GET /metrics."""

    enabled: bool = False
    bearer_token: str = ""
    bearer_token_file: str = ""


@dataclass(frozen=True)
class OtaConfig:
    """Firmware installs from the official app's Update button; off until the owner opts in."""

    enable_install: bool = False
    # Installing a catalog version other than the cloud's offer, older ones included; proven on one model only.
    allow_downgrade: bool = False
    # Keeps the package files of the versions before and after an install in the cache, for a quick reinstall.
    keep_previous_package: bool = False


@dataclass(frozen=True)
class AppConfig:
    network: NetworkConfig
    broker: BrokerConfig
    storage: StorageConfig
    tls: TlsConfig
    admin: AdminConfig
    turn: TurnConfig = TurnConfig()
    logging: LoggingConfig = LoggingConfig()
    matter: MatterConfig = MatterConfig()
    ota: OtaConfig = OtaConfig()
    metrics: MetricsConfig = MetricsConfig()


@dataclass(frozen=True)
class AppPaths:
    config_file: Path
    data_dir: Path
    runtime_dir: Path
    state_dir: Path
    certs_dir: Path
    acme_dir: Path
    inventory_path: Path
    cloud_snapshot_path: Path
    protocol_auth_sessions_path: Path
    runtime_credentials_path: Path
    device_key_state_path: Path
    http_jsonl_path: Path
    mqtt_jsonl_path: Path
    cloudflare_token_file: Path
    acme_eab_kid_file: Path
    acme_eab_hmac_key_file: Path
    metrics_bearer_token_file: Path
    cert_file: Path
    key_file: Path
    # (cert_file, key_file) pairs from tls.extra_certs, resolved like cert_file/key_file.
    extra_cert_files: tuple[tuple[Path, Path], ...] = ()


def _get_section(parsed: dict[str, object], key: str) -> dict[str, object]:
    section = parsed.get(key)
    return section if isinstance(section, dict) else {}


def _require_non_empty(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{field_name} is required")
    return text


_HOST_RE = re.compile(r"^[a-z0-9.-]+$")


def _normalize_hostname(value: object, field_name: str, *, require_api_prefix: bool = False) -> str:
    text = _require_non_empty(value, field_name)
    if "://" in text:
        parsed = urlsplit(text)
        candidate = parsed.hostname or ""
    else:
        candidate = text.split("/", 1)[0].strip()
        if ":" in candidate:
            candidate = candidate.split(":", 1)[0].strip()
    normalized = candidate.strip().strip(".").lower()
    if normalized.startswith("*."):
        normalized = normalized[2:].strip()
    if not normalized:
        raise ValueError(f"{field_name} is required")
    if " " in normalized or not _HOST_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} must be a hostname without a scheme or path")
    if "." not in normalized:
        raise ValueError(f"{field_name} must be a fully qualified domain name")
    if require_api_prefix and not normalized.startswith("api-"):
        raise ValueError(f"{field_name} must start with api-")
    return normalized


def _normalize_acme_server(value: object, field_name: str) -> str:
    normalized = str(value or "").strip().lower() or "zerossl"
    if normalized not in {"zerossl", "actalis"}:
        raise ValueError(f"{field_name} must be 'zerossl' or 'actalis'")
    return normalized


def _require_stack_fqdn(value: object, field_name: str) -> str:
    return _normalize_hostname(value, field_name, require_api_prefix=True)


def _as_int(value: object, field_name: str, default: int) -> int:
    if value in (None, ""):
        return default
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc


def _as_port(value: object, field_name: str, default: int) -> int:
    candidate = _as_int(value, field_name, default)
    if not (1 <= candidate <= 65535):
        raise ValueError(f"{field_name} must be between 1 and 65535")
    return candidate


def _as_trusted_proxies(value: object, field_name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field_name} must be a list of IP addresses or CIDR networks")
    entries: list[str] = []
    for item in value:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ValueError(f"{field_name} entry {text!r} is not a valid IP address or CIDR network") from exc
        entries.append(text)
    return tuple(entries)


def _as_timezone(value: object, field_name: str) -> str:
    if value is None:
        return ""
    tz = str(value).strip()
    if not tz:
        return ""
    if "/" not in tz and tz not in ("UTC", "GMT"):
        raise ValueError(
            f"{field_name} must be a valid timezone name such as 'Europe/Berlin' or 'America/New_York'"
        )
    return tz


def _as_bool(value: object, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True
        if lowered in {"0", "false", "no", "off"}:
            return False
    return bool(value)


def _matter_key_proxy_enabled(from_file: bool) -> bool:
    """The env var wins when set, so the proxy can also be switched on for a config.toml that already exists."""
    override = os.environ.get("ROBOROCK_SERVER_MATTER_KEY_PROXY", "").strip().lower()
    if override in {"1", "true", "yes", "on"}:
        return True
    if override in {"0", "false", "no", "off"}:
        return False
    return from_file


def _ota_install_enabled(from_file: bool) -> bool:
    """The env var wins when set, so installs can also be switched on for a config.toml that already exists."""
    override = os.environ.get("ROBOROCK_SERVER_OTA_ENABLE_INSTALL", "").strip().lower()
    if override in {"1", "true", "yes", "on"}:
        return True
    if override in {"0", "false", "no", "off"}:
        return False
    return from_file


def _parse_extra_certs(value: object) -> tuple[ExtraCertificateConfig, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValueError("tls.extra_certs must be a list of {cert_file, key_file} tables")
    extra_certs: list[ExtraCertificateConfig] = []
    for index, entry in enumerate(value):
        field_name = f"tls.extra_certs[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{field_name} must be a table with cert_file and key_file")
        extra_certs.append(
            ExtraCertificateConfig(
                cert_file=_require_non_empty(entry.get("cert_file"), f"{field_name}.cert_file"),
                key_file=_require_non_empty(entry.get("key_file"), f"{field_name}.key_file"),
            )
        )
    return tuple(extra_certs)


def load_config(path: str | Path) -> AppConfig:
    config_path = Path(path).resolve()
    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))

    network = _get_section(parsed, "network")
    broker = _get_section(parsed, "broker")
    storage = _get_section(parsed, "storage")
    logging = _get_section(parsed, "logging")
    tls = _get_section(parsed, "tls")
    admin = _get_section(parsed, "admin")
    turn = _get_section(parsed, "turn")
    matter = _get_section(parsed, "matter")
    ota = _get_section(parsed, "ota")
    metrics = _get_section(parsed, "metrics")
    turn_mode = str(turn.get("mode", "external" if _as_bool(turn.get("enabled"), False) else "disabled")).strip().lower()
    broker_mode = str(broker.get("mode", "embedded")).strip().lower()
    if broker_mode not in {"embedded", "external"}:
        raise ValueError("broker.mode must be 'embedded' or 'external'")

    tls_mode = str(tls.get("mode", "cloudflare_acme")).strip().lower()
    if tls_mode not in {"cloudflare_acme", "provided"}:
        raise ValueError("tls.mode must be 'cloudflare_acme' or 'provided'")
    listener_mode = str(network.get("listener_mode", "local_tls")).strip().lower() or "local_tls"
    if listener_mode not in {"local_tls", "external_tls"}:
        raise ValueError("network.listener_mode must be 'local_tls' or 'external_tls'")

    raw_broker_host = broker.get("host")
    broker_host = str(raw_broker_host).strip() if raw_broker_host is not None else "127.0.0.1"
    if broker_mode == "embedded" and not broker_host:
        broker_host = "127.0.0.1"
    broker_port_default = 18830 if broker_mode == "embedded" else 1883

    https_port = _as_port(network.get("https_port"), "network.https_port", 555)
    mqtt_tls_port = _as_port(network.get("mqtt_tls_port"), "network.mqtt_tls_port", 8881)

    config = AppConfig(
        network=NetworkConfig(
            stack_fqdn=_require_stack_fqdn(network.get("stack_fqdn"), "network.stack_fqdn"),
            listener_mode=listener_mode,
            bind_host=str(network.get("bind_host", "0.0.0.0")).strip() or "0.0.0.0",
            https_port=https_port,
            mqtt_tls_port=mqtt_tls_port,
            advertised_https_port=_as_port(
                network.get("advertised_https_port"),
                "network.advertised_https_port",
                https_port,
            ),
            advertised_mqtt_tls_port=_as_port(
                network.get("advertised_mqtt_tls_port"),
                "network.advertised_mqtt_tls_port",
                mqtt_tls_port,
            ),
            region=str(network.get("region", "us")).strip().lower() or "us",
            localkey=str(network.get("localkey", "")).strip(),
            duid=str(network.get("duid", "")).strip(),
            mqtt_username=str(network.get("mqtt_username", "")).strip(),
            mqtt_password=str(network.get("mqtt_password", "")).strip(),
            mqtt_client_id=str(network.get("mqtt_client_id", "")).strip(),
            trusted_proxies=_as_trusted_proxies(
                network.get("trusted_proxies"),
                "network.trusted_proxies",
                NetworkConfig.trusted_proxies,
            ),
            timezone=_as_timezone(
                network.get("timezone", "") or parsed.get("timezone", ""),
                "network.timezone",
            ),
        ),
        broker=BrokerConfig(
            mode=broker_mode,
            host=broker_host,
            port=_as_port(broker.get("port"), "broker.port", broker_port_default),
            mosquitto_binary=str(broker.get("mosquitto_binary", "mosquitto")).strip() or "mosquitto",
            enable_topic_bridge=_as_bool(broker.get("enable_topic_bridge"), True),
        ),
        storage=StorageConfig(
            data_dir=str(storage.get("data_dir", "/data")).strip() or "/data",
        ),
        logging=LoggingConfig(
            max_size_mb=logging.get("max_size_mb", LoggingConfig.max_size_mb),
            backup_count=logging.get("backup_count", LoggingConfig.backup_count),
        ),
        tls=TlsConfig(
            mode=tls_mode,
            base_domain=(
                _normalize_hostname(tls.get("base_domain"), "tls.base_domain")
                if str(tls.get("base_domain", "")).strip()
                else ""
            ),
            email=str(tls.get("email", "")).strip(),
            cloudflare_token_file=str(tls.get("cloudflare_token_file", "")).strip(),
            renew_days_before=_as_int(tls.get("renew_days_before"), "tls.renew_days_before", 30),
            renew_check_seconds=_as_int(tls.get("renew_check_seconds"), "tls.renew_check_seconds", 43200),
            acme_server=_normalize_acme_server(tls.get("acme_server", "zerossl"), "tls.acme_server"),
            acme_eab_kid=str(tls.get("acme_eab_kid", "")).strip(),
            acme_eab_hmac_key=str(tls.get("acme_eab_hmac_key", "")).strip(),
            acme_eab_kid_file=str(tls.get("acme_eab_kid_file", "")).strip(),
            acme_eab_hmac_key_file=str(tls.get("acme_eab_hmac_key_file", "")).strip(),
            cert_file=str(tls.get("cert_file", "")).strip(),
            key_file=str(tls.get("key_file", "")).strip(),
            extra_certs=_parse_extra_certs(tls.get("extra_certs")),
        ),
        matter=MatterConfig(key_proxy=_matter_key_proxy_enabled(_as_bool(matter.get("key_proxy"), False))),
        ota=OtaConfig(
            enable_install=_ota_install_enabled(_as_bool(ota.get("enable_install"), False)),
            allow_downgrade=_as_bool(ota.get("allow_downgrade"), False),
            keep_previous_package=_as_bool(ota.get("keep_previous_package"), False),
        ),
        admin=AdminConfig(
            password_hash=_require_non_empty(admin.get("password_hash"), "admin.password_hash"),
            session_secret=_require_non_empty(admin.get("session_secret"), "admin.session_secret"),
            session_ttl_seconds=_as_int(admin.get("session_ttl_seconds"), "admin.session_ttl_seconds", 86400),
            protocol_auth_enabled=_as_bool(admin.get("protocol_auth_enabled"), True),
            new_connections_enabled=_as_bool(admin.get("new_connections_enabled"), True),
            protocol_login_email=_require_non_empty(admin.get("protocol_login_email"), "admin.protocol_login_email"),
            protocol_login_pin_hash=_require_non_empty(
                admin.get("protocol_login_pin_hash"),
                "admin.protocol_login_pin_hash",
            ),
        ),
        turn=TurnConfig(
            mode=turn_mode,
            host=str(turn.get("host", "")).strip(),
            port=_as_port(turn.get("port"), "turn.port", 3478),
            username=str(turn.get("username", "") or ("roborock" if turn_mode == "provided" else "")).strip(),
            password=str(turn.get("password", "")).strip(),
            realm=str(turn.get("realm", "") or turn.get("host", "")).strip(),
            ttl=_as_int(turn.get("ttl"), "turn.ttl", 86400),
        ),
        metrics=MetricsConfig(
            enabled=_as_bool(metrics.get("enabled"), False),
            bearer_token=str(metrics.get("bearer_token", "")).strip(),
            bearer_token_file=str(metrics.get("bearer_token_file", "")).strip(),
        ),
    )

    if config.metrics.enabled and not (
        config.metrics.bearer_token or config.metrics.bearer_token_file
    ):
        raise ValueError(
            "metrics.enabled requires metrics.bearer_token or metrics.bearer_token_file"
        )
    if (
        config.metrics.enabled
        and config.metrics.bearer_token
        and len(config.metrics.bearer_token) < METRICS_BEARER_TOKEN_MIN_LENGTH
    ):
        raise ValueError(
            f"metrics.bearer_token must be at least {METRICS_BEARER_TOKEN_MIN_LENGTH} characters"
        )

    if len(config.admin.session_secret) < 24:
        raise ValueError("admin.session_secret must be at least 24 characters")
    if "@" not in config.admin.protocol_login_email:
        raise ValueError("admin.protocol_login_email must be an email address")

    if config.broker.mode == "external":
        _require_non_empty(config.broker.host, "broker.host")

    if config.turn.mode not in {"disabled", "provided", "external"}:
        raise ValueError("turn.mode must be 'disabled', 'provided', or 'external'")
    if config.turn.mode != "disabled":
        _require_non_empty(config.turn.host, "turn.host")
        _require_non_empty(config.turn.username, "turn.username")
        _require_non_empty(config.turn.password, "turn.password")
        _require_non_empty(config.turn.realm, "turn.realm")
        if config.turn.ttl <= 0:
            raise ValueError("turn.ttl must be greater than 0")
    if config.turn.mode == "provided":
        for name in ("username", "password", "realm"):
            if any(character in getattr(config.turn, name) for character in "\r\n:="):
                raise ValueError(f"turn.{name} cannot contain newlines, colons, or equals signs in provided mode")

    # In external_tls the proxy terminates TLS and presents the cert to clients,
    # so the server itself needs no certificate material.
    if config.network.listener_mode == "local_tls":
        if config.tls.mode == "cloudflare_acme":
            _normalize_hostname(config.tls.base_domain, "tls.base_domain")
            _require_non_empty(config.tls.email, "tls.email")
            _require_non_empty(config.tls.cloudflare_token_file, "tls.cloudflare_token_file")
            has_kid = bool(config.tls.acme_eab_kid or config.tls.acme_eab_kid_file)
            has_hmac = bool(config.tls.acme_eab_hmac_key or config.tls.acme_eab_hmac_key_file)
            if has_kid != has_hmac:
                raise ValueError(
                    "tls.acme_eab_kid/tls.acme_eab_kid_file and "
                    "tls.acme_eab_hmac_key/tls.acme_eab_hmac_key_file must be set together"
                )
            if config.tls.acme_server == "actalis":
                if not has_kid:
                    raise ValueError(
                        "Actalis requires tls.acme_eab_kid or tls.acme_eab_kid_file, "
                        "and tls.acme_eab_hmac_key or tls.acme_eab_hmac_key_file"
                    )
        else:
            _require_non_empty(config.tls.cert_file, "tls.cert_file")
            _require_non_empty(config.tls.key_file, "tls.key_file")
    elif config.tls.mode == "cloudflare_acme":
        # external_tls never issues or renews certificates, so cloudflare_acme
        # would be a silent no-op. Require the proxy-managed 'provided' mode.
        raise ValueError(
            "network.listener_mode='external_tls' requires tls.mode='provided' "
            "(the proxy terminates TLS; the server does not issue certificates)"
        )
    if config.tls.extra_certs and config.network.listener_mode != "local_tls":
        raise ValueError(
            "tls.extra_certs needs network.listener_mode='local_tls' "
            "(in external_tls the proxy presents the certificates)"
        )
    return config


def _resolve_config_path(config_root: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (config_root / path).resolve()


def resolve_paths(config_file: str | Path, config: AppConfig) -> AppPaths:
    config_path = Path(config_file).resolve()
    config_root = config_path.parent
    data_dir = Path(config.storage.data_dir)
    if not data_dir.is_absolute():
        data_dir = (config_root / data_dir).resolve()

    runtime_dir = data_dir / "runtime"
    state_dir = data_dir / "state"
    certs_dir = data_dir / "certs"
    acme_dir = data_dir / "acme"

    cert_file = Path(config.tls.cert_file) if config.tls.cert_file else certs_dir / "fullchain.pem"
    key_file = Path(config.tls.key_file) if config.tls.key_file else certs_dir / "privkey.pem"
    if not cert_file.is_absolute():
        cert_file = (config_root / cert_file).resolve()
    if not key_file.is_absolute():
        key_file = (config_root / key_file).resolve()
    extra_cert_files = tuple(
        (_resolve_config_path(config_root, extra.cert_file), _resolve_config_path(config_root, extra.key_file))
        for extra in config.tls.extra_certs
    )

    cloudflare_token_file = Path(config.tls.cloudflare_token_file or state_dir / "cloudflare_token")
    if not cloudflare_token_file.is_absolute():
        cloudflare_token_file = (config_root / cloudflare_token_file).resolve()
    acme_eab_kid_file = Path(config.tls.acme_eab_kid_file or state_dir / "acme_eab_kid")
    if not acme_eab_kid_file.is_absolute():
        acme_eab_kid_file = (config_root / acme_eab_kid_file).resolve()
    acme_eab_hmac_key_file = Path(config.tls.acme_eab_hmac_key_file or state_dir / "acme_eab_hmac_key")
    if not acme_eab_hmac_key_file.is_absolute():
        acme_eab_hmac_key_file = (config_root / acme_eab_hmac_key_file).resolve()
    metrics_bearer_token_file = Path(config.metrics.bearer_token_file or state_dir / "metrics_token")
    if not metrics_bearer_token_file.is_absolute():
        metrics_bearer_token_file = (config_root / metrics_bearer_token_file).resolve()

    return AppPaths(
        config_file=config_path,
        data_dir=data_dir,
        runtime_dir=runtime_dir,
        state_dir=state_dir,
        certs_dir=certs_dir,
        acme_dir=acme_dir,
        inventory_path=runtime_dir / "web_api_inventory.json",
        cloud_snapshot_path=runtime_dir / "web_api_inventory_full_snapshot.json",
        protocol_auth_sessions_path=state_dir / "protocol_auth_sessions.json",
        runtime_credentials_path=runtime_dir / "runtime_credentials.json",
        device_key_state_path=state_dir / "device_key_state.json",
        http_jsonl_path=runtime_dir / "decompiled_http.jsonl",
        mqtt_jsonl_path=runtime_dir / "decompiled_mqtt.jsonl",
        cloudflare_token_file=cloudflare_token_file,
        acme_eab_kid_file=acme_eab_kid_file,
        acme_eab_hmac_key_file=acme_eab_hmac_key_file,
        metrics_bearer_token_file=metrics_bearer_token_file,
        cert_file=cert_file,
        key_file=key_file,
        extra_cert_files=extra_cert_files,
    )
