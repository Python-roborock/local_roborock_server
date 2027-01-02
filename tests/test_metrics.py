from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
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
FILE_TOKEN = "metrics-file-bearer-token-0123456789"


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

    unauthorized = client.get("/metrics")
    assert unauthorized.status_code == 401
    assert unauthorized.headers["WWW-Authenticate"] == "Bearer"
    wrong_token = client.get("/metrics", headers={"Authorization": "Bearer wrong"})
    assert wrong_token.status_code == 401
    assert wrong_token.headers["WWW-Authenticate"] == "Bearer"

    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    body = response.text
    assert f'roborock_build_info{{version="{__version__}"}} 1' in body
    assert "do-not-leak-this-key" not in body
    assert config.admin.session_secret not in body
    assert 'duid="inventory-s7-duid"' in body
    assert "roborock_device_last_mqtt_timestamp_seconds" in body


def test_toggle_gauges_follow_dashboard_changes_across_restart(tmp_path: Path) -> None:
    # The dashboard keeps its toggles in state/admin_settings.json, not in
    # config.toml, so the gauges must report the effective values.
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    headers = {"Authorization": f"Bearer {METRICS_TOKEN}"}

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    body = TestClient(supervisor.app).get("/metrics", headers=headers).text
    assert "roborock_new_connections_enabled 1" in body
    assert "roborock_protocol_auth_enabled 1" in body

    supervisor.set_new_connections_enabled(False)
    body = TestClient(supervisor.app).get("/metrics", headers=headers).text
    assert "roborock_new_connections_enabled 0" in body
    assert "roborock_protocol_auth_enabled 1" in body

    supervisor.set_protocol_auth_enabled(False)
    body = TestClient(supervisor.app).get("/metrics", headers=headers).text
    assert "roborock_new_connections_enabled 0" in body
    assert "roborock_protocol_auth_enabled 0" in body

    restarted = ReleaseSupervisor(config=load_config(config_file), paths=paths)
    body = TestClient(restarted.app).get("/metrics", headers=headers).text
    assert "roborock_new_connections_enabled 0" in body
    assert "roborock_protocol_auth_enabled 0" in body


def test_public_key_metric_survives_restart_without_onboarding_steps(tmp_path: Path) -> None:
    # After a restart the persisted key state is reloaded, but the in-memory
    # onboarding steps (region, nc_prepare) are not — the metric must still be 1.
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.device_key_state_path.parent.mkdir(parents=True, exist_ok=True)
    paths.device_key_state_path.write_text(
        json.dumps({"devices": {"1103811971559": {"modulus_hex": "c0ffee"}}}) + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    _seed_inventory(supervisor)
    client = TestClient(supervisor.app)

    response = client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"})
    assert response.status_code == 200
    assert 'roborock_device_public_key_ready{duid="inventory-s7-duid"} 1' in response.text


def test_metrics_works_in_core_only_mode(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    _append_metrics_config(config_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths, enable_standalone_admin=False)
    client = TestClient(supervisor.app)

    assert client.get("/ui/api/health").status_code == 404
    assert client.get("/metrics", headers={"Authorization": f"Bearer {METRICS_TOKEN}"}).status_code == 200


def _append_metrics_file_config(config_path: Path, token_file: Path) -> None:
    token_file_toml = str(token_file).replace("\\", "\\\\")
    config_path.write_text(
        config_path.read_text()
        + f'\n[metrics]\nenabled = true\nbearer_token_file = "{token_file_toml}"\n',
        encoding="utf-8",
    )


def test_metrics_startup_rejects_unusable_file_tokens(tmp_path: Path) -> None:
    token_file = tmp_path / "metrics_token"
    config_file = write_release_config(tmp_path)
    _append_metrics_file_config(config_file, token_file)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)

    # Missing file.
    with pytest.raises(ValueError, match="missing or empty"):
        ReleaseSupervisor(config=config, paths=paths)

    # Whitespace-only file.
    token_file.write_text("   \n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing or empty"):
        ReleaseSupervisor(config=config, paths=paths)

    # Newline-bearing file (token plus a trailing comment line) can never match
    # an Authorization header, so starting with it would 401 every scrape.
    token_file.write_text(f"{FILE_TOKEN}\n# comment\n", encoding="utf-8")
    with pytest.raises(ValueError, match="newlines"):
        ReleaseSupervisor(config=config, paths=paths)

    # A directory at the token path is unreadable, not merely missing.
    token_file.unlink()
    token_file.mkdir()
    with pytest.raises(ValueError, match="unreadable"):
        ReleaseSupervisor(config=config, paths=paths)
    token_file.rmdir()

    # A usable file starts the server and authenticates scrapes.
    token_file.write_text(f"{FILE_TOKEN}\n", encoding="utf-8")
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)
    response = client.get("/metrics", headers={"Authorization": f"Bearer {FILE_TOKEN}"})
    assert response.status_code == 200


def test_metrics_startup_rejects_multiline_inline_token(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config_file.write_text(
        config_file.read_text() + f'\n[metrics]\nenabled = true\nbearer_token = "{METRICS_TOKEN}\\ncomment"\n',
        encoding="utf-8",
    )
    config = load_config(config_file)
    with pytest.raises(ValueError, match="newlines"):
        ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))


def test_metrics_token_file_rotation_takes_effect_per_scrape(tmp_path: Path) -> None:
    token_file = tmp_path / "metrics_token"
    token_file.write_text("metrics-first-token-0123456789\n", encoding="utf-8")
    config_file = write_release_config(tmp_path)
    _append_metrics_file_config(config_file, token_file)
    config = load_config(config_file)
    supervisor = ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))
    client = TestClient(supervisor.app)

    assert client.get("/metrics", headers={"Authorization": "Bearer metrics-first-token-0123456789"}).status_code == 200
    assert client.get("/metrics", headers={"Authorization": "Bearer metrics-second-token-0123456789"}).status_code == 401

    # The token file is re-read on every scrape, so rotation needs no restart.
    token_file.write_text("metrics-second-token-0123456789\n", encoding="utf-8")
    assert client.get("/metrics", headers={"Authorization": "Bearer metrics-first-token-0123456789"}).status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer metrics-second-token-0123456789"}).status_code == 200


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
            ),
            MetricsDeviceRow(
                duid="  ",
                did="did-2",
                name="No Duid",
                model="roborock.vacuum.test",
                connected=True,
                public_key_ready=False,
            ),
        ],
    )
    body = render_prometheus(snap)
    assert 'name="Room\\nA"' in body
    assert 'did="did\\"1"' in body
    assert 'name="No Duid"' not in body
    assert 'duid=""' not in body
    assert body.count("roborock_device_info{") == 1
    assert "roborock_device_last_mqtt_timestamp_seconds{duid=" not in body
    assert "roborock_device_last_http_timestamp_seconds{duid=" in body


def test_render_prometheus_groups_each_family_with_its_samples() -> None:
    snap = MetricsSnapshot(
        version="1.0.0",
        devices=[
            MetricsDeviceRow(
                duid="duid-1",
                did="did-1",
                name="Vac One",
                model="roborock.vacuum.a15",
                connected=True,
                public_key_ready=True,
                last_mqtt_at="2026-01-01T00:00:00+00:00",
                last_disconnect_at="",
                last_http_at="",
            ),
            MetricsDeviceRow(
                duid="duid-2",
                did="did-2",
                name="Vac Two",
                model="roborock.vacuum.a187",
                connected=False,
                public_key_ready=False,
                last_mqtt_at="",
                last_disconnect_at="2026-01-02T00:00:00+00:00",
                last_http_at="2026-01-03T00:00:00+00:00",
            ),
        ],
    )
    body = render_prometheus(snap)

    # Split the exposition into families; each block starts at a "# HELP" line
    # and every sample line in it must belong to that family's metric.
    blocks: list[tuple[str, list[str]]] = []
    current_name = ""
    current_samples: list[str] = []
    for line in body.splitlines():
        if line.startswith("# HELP "):
            if current_name:
                blocks.append((current_name, current_samples))
            current_name = line[len("# HELP ") :].split(" ", 1)[0]
            current_samples = []
        elif line.startswith("#"):
            continue
        elif line.strip():
            current_samples.append(line)
    if current_name:
        blocks.append((current_name, current_samples))

    assert len(blocks) == len({name for name, _ in blocks})
    for name, samples in blocks:
        for sample in samples:
            # A sample belongs to the family only if the metric name is followed
            # by a label set or a space — not merely a string prefix of it.
            assert sample.startswith(name) and sample[len(name)] in "{ ", (
                f"sample '{sample}' interleaved into family '{name}' — "
                "the text exposition format requires each family's lines to be grouped"
            )

    # The device families exist and cover both devices.
    names = {name for name, _ in blocks}
    assert "roborock_device_info" in names
    assert "roborock_device_connected" in names
    assert "roborock_device_last_mqtt_timestamp_seconds" in names
    assert "roborock_device_last_http_timestamp_seconds" in names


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

def test_metrics_startup_rejects_short_file_token(tmp_path: Path) -> None:
    token_file = tmp_path / "metrics_token"
    token_file.write_text("x\n", encoding="utf-8")
    config_file = write_release_config(tmp_path)
    _append_metrics_file_config(config_file, token_file)
    config = load_config(config_file)
    with pytest.raises(ValueError, match="at least 24 characters"):
        ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))


def test_metrics_token_file_broken_after_startup_returns_401(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    token_file = tmp_path / "metrics_token"
    token_file.write_text(f"{FILE_TOKEN}\n", encoding="utf-8")
    config_file = write_release_config(tmp_path)
    _append_metrics_file_config(config_file, token_file)
    config = load_config(config_file)
    supervisor = ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))
    client = TestClient(supervisor.app, raise_server_exceptions=True)
    auth = {"Authorization": f"Bearer {FILE_TOKEN}"}
    assert client.get("/metrics", headers=auth).status_code == 200

    # A secret mount replaced with a directory: reading raises OSError.
    token_file.unlink()
    token_file.mkdir()
    with caplog.at_level("WARNING", logger="roborock_local_server"):
        first = client.get("/metrics", headers=auth)
        second = client.get("/metrics", headers=auth)
    assert first.status_code == 401
    assert first.headers["WWW-Authenticate"] == "Bearer"
    assert second.status_code == 401
    unreadable_logs = [r for r in caplog.records if "is unreadable" in r.getMessage()]
    assert len(unreadable_logs) == 1

    # Recovers once the file is usable again.
    token_file.rmdir()
    token_file.write_text(f"{FILE_TOKEN}\n", encoding="utf-8")
    assert client.get("/metrics", headers=auth).status_code == 200


def test_headers_for_log_redacts_authorization() -> None:
    from roborock_local_server.server import _headers_for_log

    redacted = _headers_for_log(
        {"Authorization": "Bearer secret", "x-local-sync-secret": "s", "accept": "*/*"}
    )
    assert redacted == {
        "Authorization": "<redacted>",
        "x-local-sync-secret": "<redacted>",
        "accept": "*/*",
    }
