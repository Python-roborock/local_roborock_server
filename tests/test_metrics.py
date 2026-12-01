from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from conftest import write_release_config
from roborock_local_server import __version__
from roborock_local_server.config import load_config, resolve_paths
from roborock_local_server.metrics import (
    MetricsDeviceRow,
    MetricsSnapshot,
    bearer_token_valid,
    render_prometheus,
)
from roborock_local_server.server import ReleaseSupervisor
from test_certs import _write_certificate


METRICS_TOKEN = "metrics-test-bearer-token-0123456789"


def test_bearer_token_valid_non_ascii_does_not_raise() -> None:
    assert bearer_token_valid("wrông", METRICS_TOKEN) is False


def _append_metrics_config(config_path: Path, *, token: str = METRICS_TOKEN) -> None:
    config_path.write_text(
        config_path.read_text()
        + f'\n[metrics]\nenabled = true\nbearer_token = "{token}"\n',
        encoding="utf-8",
    )


def _seed_inventory(supervisor: ReleaseSupervisor, *, local_key: str = "super-secret-local-key") -> None:
    paths = supervisor.paths
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "inventory-s7-duid",
                        "did": "1103811971559",
                        "name": "S7",
                        "model": "roborock.vacuum.a15",
                        "local_key": local_key,
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    paths.runtime_credentials_path.parent.mkdir(parents=True, exist_ok=True)
    paths.runtime_credentials_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "devices": [
                    {
                        "did": "1103811971559",
                        "duid": "inventory-s7-duid",
                        "name": "S7",
                        "model": "roborock.vacuum.a15",
                        "device_mqtt_usr": "dd211305e2d4873b",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor.refresh_inventory_state()
    supervisor.runtime_state.record_mqtt_connection(
        conn_id="metrics-conn",
        client_ip="192.168.1.50",
        client_port=1883,
    )
    supervisor.runtime_state.record_mqtt_message(
        conn_id="metrics-conn",
        direction="c2b",
        topic="rr/d/i/1103811971559/dd211305e2d4873b",
        payload_preview="{}",
    )


def test_metrics_disabled_uses_catchall(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    supervisor = ReleaseSupervisor(config=load_config(config_file), paths=resolve_paths(config_file, load_config(config_file)))
    client = TestClient(supervisor.app)

    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.json()["data"] == {"ok": True, "route": "/metrics"}
    assert "# TYPE" not in response.text


def test_metrics_auth_and_success(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    supervisor = ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))
    _seed_inventory(supervisor, local_key="do-not-leak-this-key")
    client = TestClient(supervisor.app)

    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401

    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    body = response.text
    assert f'roborock_build_info{{version="{__version__}"}} 1' in body
    assert "do-not-leak-this-key" not in body
    assert config.admin.session_secret not in body
    assert 'duid="inventory-s7-duid"' in body
    assert "roborock_device_last_mqtt_timestamp_seconds" in body


def test_metrics_works_in_core_only_mode(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths, enable_standalone_admin=False)
    client = TestClient(supervisor.app)

    assert client.get("/ui/api/health").status_code == 404
    assert client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"}).status_code == 200


def test_render_prometheus_escapes_labels_and_skips_empty_timestamps() -> None:
    snap = MetricsSnapshot(
        version="1.0.0",
        devices=[
            MetricsDeviceRow(
                duid="duid-1",
                did='did"1',
                name="Room\nA",
                model="roborock.vacuum.test",
                connected=True,
                public_key_ready=False,
                last_mqtt_at="",
                last_disconnect_at="",
                last_http_at="2026-01-15T12:00:00+00:00",
            )
        ],
    )
    body = render_prometheus(snap)
    assert 'name="Room\\nA"' in body
    assert 'did="did\\"1"' in body
    assert "roborock_device_last_mqtt_timestamp_seconds{duid=" not in body
    assert "roborock_device_last_http_timestamp_seconds{duid=" in body


def test_tls_expiry_metric_local_tls(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    _write_certificate(paths.cert_file, common_name="metrics.example", san_names=["metrics.example"])
    expected_expiry = datetime.now(timezone.utc) + timedelta(days=30)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)
    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert response.status_code == 200
    line = next(
        line
        for line in response.text.splitlines()
        if line.startswith("roborock_tls_certificate_expiry_timestamp_seconds ")
    )
    exported = float(line.rsplit(" ", 1)[-1])
    assert abs(exported - expected_expiry.timestamp()) < 3600


def test_tls_expiry_metric_omitted_for_external_tls(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path, listener_mode="external_tls")
    _append_metrics_config(config_file)
    config = load_config(config_file)
    supervisor = ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))
    client = TestClient(supervisor.app)
    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert "roborock_tls_certificate_expiry_timestamp_seconds" not in response.text


def test_recovery_pending_gauge(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.runtime_credentials_path.parent.mkdir(parents=True, exist_ok=True)
    paths.runtime_credentials_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "devices": [
                    {
                        "did": "1103811971559",
                        "duid": "inventory-s7-duid",
                        "device_mqtt_usr": "mqtt-user",
                        "device_mqtt_pass": "",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)
    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert "roborock_devices_pending_mqtt_recovery 1" in response.text