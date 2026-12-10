"""Prometheus text exposition for stack health and device state."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import secrets


def _iso_to_unix(value: str | None) -> float | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc).timestamp()


def _escape_label(value: str) -> str:
    escaped: list[str] = []
    for character in str(value or ""):
        if character == "\\":
            escaped.append("\\\\")
        elif character == '"':
            escaped.append('\\"')
        elif character == "\n":
            escaped.append("\\n")
        else:
            escaped.append(character)
    return "".join(escaped)


def _label_set(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    parts = [f'{key}="{_escape_label(val)}"' for key, val in sorted(labels.items())]
    return "{" + ",".join(parts) + "}"


def parse_authorization_bearer(header_value: str | None) -> str | None:
    raw = str(header_value or "").strip()
    if not raw:
        return None
    parts = raw.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def bearer_token_valid(provided: str | None, expected: str) -> bool:
    expected_clean = str(expected or "").strip()
    if not expected_clean:
        return False
    if provided is None:
        return False
    provided_clean = provided.strip()
    return secrets.compare_digest(
        provided_clean.encode("utf-8"),
        expected_clean.encode("utf-8"),
    )


@dataclass(frozen=True)
class MetricsDeviceRow:
    duid: str
    did: str
    name: str
    model: str
    connected: bool
    public_key_ready: bool
    last_mqtt_at: str = ""
    last_disconnect_at: str = ""
    last_http_at: str = ""


@dataclass
class MetricsSnapshot:
    version: str
    services: list[dict[str, object]] = field(default_factory=list)
    active_mqtt_connections: int = 0
    new_connections_enabled: bool = True
    protocol_auth_enabled: bool = True
    devices_pending_mqtt_recovery: int = 0
    tls_certificate_expiry_timestamp_seconds: float | None = None
    devices: list[MetricsDeviceRow] = field(default_factory=list)


def _line(metric: str, value: int | float, labels: dict[str, str] | None = None) -> str:
    suffix = _label_set(labels or {})
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return f"{metric}{suffix} {value}"


def render_prometheus(snap: MetricsSnapshot) -> str:
    lines: list[str] = []

    def add_family(help_text: str, metric_type: str, metric_name: str) -> None:
        lines.append(f"# HELP {metric_name} {help_text}")
        lines.append(f"# TYPE {metric_name} {metric_type}")

    add_family("Build version", "gauge", "roborock_build_info")
    lines.append(_line("roborock_build_info", 1, {"version": snap.version}))

    add_family("Whether a stack service is running (enabled services only)", "gauge", "roborock_service_up")
    for service in snap.services:
        if not service.get("enabled"):
            continue
        name = str(service.get("name") or "").strip()
        if not name:
            continue
        running = 1 if service.get("running") else 0
        lines.append(_line("roborock_service_up", running, {"service": name}))

    add_family("Active MQTT TLS proxy connections", "gauge", "roborock_mqtt_active_connections")
    lines.append(_line("roborock_mqtt_active_connections", snap.active_mqtt_connections))

    add_family("Whether new vacuum connections are allowed", "gauge", "roborock_new_connections_enabled")
    lines.append(_line("roborock_new_connections_enabled", 1 if snap.new_connections_enabled else 0))

    add_family("Whether protocol login auth is required", "gauge", "roborock_protocol_auth_enabled")
    lines.append(_line("roborock_protocol_auth_enabled", 1 if snap.protocol_auth_enabled else 0))

    add_family("Devices with known MQTT username but no stored password", "gauge", "roborock_devices_pending_mqtt_recovery")
    lines.append(_line("roborock_devices_pending_mqtt_recovery", snap.devices_pending_mqtt_recovery))

    if snap.tls_certificate_expiry_timestamp_seconds is not None:
        add_family("TLS certificate notAfter (local TLS listener only)", "gauge", "roborock_tls_certificate_expiry_timestamp_seconds")
        lines.append(
            _line(
                "roborock_tls_certificate_expiry_timestamp_seconds",
                snap.tls_certificate_expiry_timestamp_seconds,
            )
        )

    # The text exposition format expects all lines of a metric family to be
    # grouped together (# HELP/# TYPE immediately followed by that family's
    # samples), so emit one family at a time and loop over devices within it.
    devices = [device for device in snap.devices if str(device.duid or "").strip()]

    def _duid(device: MetricsDeviceRow) -> str:
        return str(device.duid or "").strip()

    add_family("Device identity labels", "gauge", "roborock_device_info")
    for device in devices:
        info_labels = {
            "duid": _duid(device),
            "did": str(device.did or "").strip(),
            "name": str(device.name or "").strip(),
            "model": str(device.model or "").strip(),
        }
        lines.append(_line("roborock_device_info", 1, info_labels))

    add_family("MQTT session or recent MQTT activity", "gauge", "roborock_device_connected")
    for device in devices:
        lines.append(_line("roborock_device_connected", 1 if device.connected else 0, {"duid": _duid(device)}))

    add_family("Last MQTT message time", "gauge", "roborock_device_last_mqtt_timestamp_seconds")
    for device in devices:
        last_mqtt = _iso_to_unix(device.last_mqtt_at)
        if last_mqtt is not None:
            lines.append(_line("roborock_device_last_mqtt_timestamp_seconds", last_mqtt, {"duid": _duid(device)}))

    add_family("Last MQTT disconnect time", "gauge", "roborock_device_last_mqtt_disconnect_timestamp_seconds")
    for device in devices:
        last_disconnect = _iso_to_unix(device.last_disconnect_at)
        if last_disconnect is not None:
            lines.append(
                _line("roborock_device_last_mqtt_disconnect_timestamp_seconds", last_disconnect, {"duid": _duid(device)})
            )

    add_family("Last HTTP request time", "gauge", "roborock_device_last_http_timestamp_seconds")
    for device in devices:
        last_http = _iso_to_unix(device.last_http_at)
        if last_http is not None:
            lines.append(_line("roborock_device_last_http_timestamp_seconds", last_http, {"duid": _duid(device)}))

    add_family("Device public key captured (persisted across restarts)", "gauge", "roborock_device_public_key_ready")
    for device in devices:
        lines.append(_line("roborock_device_public_key_ready", 1 if device.public_key_ready else 0, {"duid": _duid(device)}))

    return "\n".join(lines) + "\n"
