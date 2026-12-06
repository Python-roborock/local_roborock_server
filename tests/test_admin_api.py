import json
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from roborock.data import HomeData

from conftest import write_release_config
from roborock_local_server.config import load_config, resolve_paths
from roborock_local_server.config import TurnConfig
from roborock_local_server.server import ReleaseSupervisor, resolve_route
from shared.constants import DEFAULT_PRODUCT_SCHEMA
from shared.protocol_auth import ProtocolAuthStore, build_hawk_authorization


def test_camera_bootstrap_preserves_firmware_contract_and_redacts_persisted_password(tmp_path):
    config_file = write_release_config(tmp_path)
    config = replace(load_config(config_file), turn=TurnConfig(mode="external", host="turn.example.com",
        username="viewer", password="camera-test-secret", realm="turn.example.com"))
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)
    response = client.post("/iot.roborock.com/fwapi/createca", json={})
    assert response.status_code == 200
    payload = response.json()
    assert payload["data"] == payload["result"]
    assert payload["data"]["pwd"] == payload["data"]["credential"] == "camera-test-secret"
    log = supervisor.context.http_jsonl.read_text()
    assert "camera-test-secret" not in log
    entry = json.loads(log.splitlines()[-1])
    assert entry["response_json"]["data"]["pwd"] == "<redacted>"
    assert entry["response_json"]["data"]["credential"] == "<redacted>"
    assert entry["response_json"]["result"]["pwd"] == "<redacted>"
    assert entry["response_json"]["result"]["credential"] == "<redacted>"


def _scene_zone_step(
    *,
    step_id: int,
    device_id: str,
    tid: str,
    zid: int,
    repeat: int,
    fan_power: int,
    water_box_mode: int,
    range_coords: list[int] | None = None,
) -> dict[str, object]:
    zone_payload: dict[str, object] = {"zid": zid, "repeat": repeat}
    if range_coords is not None:
        zone_payload["range"] = list(range_coords)
    return {
        "id": step_id,
        "name": "",
        "type": "CMD",
        "entityId": device_id,
        "param": json.dumps(
            {
                "id": step_id,
                "method": "do_scenes_zones",
                "params": {
                    "data": [
                        {
                            "tid": tid,
                            "zones": [zone_payload],
                            "map_flag": 0,
                            "fan_power": fan_power,
                            "water_box_mode": water_box_mode,
                            "repeat": repeat,
                        }
                    ],
                    "source": 101,
                },
            },
            separators=(",", ":"),
        ),
        "finishDpIds": [130],
    }


def _after_dinner_param_payload(device_id: str, *, include_ranges: bool) -> dict[str, object]:
    return {
        "triggers": [],
        "action": {
            "type": "S",
            "items": [
                _scene_zone_step(
                    step_id=1,
                    device_id=device_id,
                    tid="1773791700088",
                    zid=8,
                    repeat=1,
                    fan_power=108,
                    water_box_mode=200,
                    range_coords=[32800, 22750, 34550, 25350] if include_ranges else None,
                ),
                _scene_zone_step(
                    step_id=2,
                    device_id=device_id,
                    tid="1773791720547",
                    zid=9,
                    repeat=2,
                    fan_power=104,
                    water_box_mode=202,
                    range_coords=[32550, 22650, 34550, 25200] if include_ranges else None,
                ),
            ],
        },
        "matchType": "NONE",
    }


def _write_scene_zone_trace(mqtt_jsonl_path: Path) -> None:
    mqtt_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    entries = [
        {
            "decoded_messages": [
                {
                    "response_to": {
                        "request_method": "set_scenes_zones",
                        "request_params": {
                            "data": [
                                {
                                    "zones": [
                                        {
                                            "range": [32800, 22750, 34550, 25350],
                                        }
                                    ]
                                }
                            ]
                        },
                        "result": [
                            {
                                "tid": "1773791700088",
                                "zones": [{"zid": 8}],
                            }
                        ],
                    }
                }
            ]
        },
        {
            "decoded_messages": [
                {
                    "response_to": {
                        "request_method": "set_scenes_zones",
                        "request_params": {
                            "data": [
                                {
                                    "zones": [
                                        {
                                            "range": [32550, 22650, 34550, 25200],
                                        }
                                    ]
                                }
                            ]
                        },
                        "result": [
                            {
                                "tid": "1773791720547",
                                "zones": [{"zid": 9}],
                            }
                        ],
                    }
                }
            ]
        },
    ]
    mqtt_jsonl_path.write_text(
        "\n".join(json.dumps(entry, separators=(",", ":")) for entry in entries) + "\n",
        encoding="utf-8",
    )


def _seed_protocol_snapshot(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "user_data": {
                    "uid": 1001,
                    "token": "local-token-123",
                    "rruid": "local-rruid-123",
                    "rriot": {
                        "u": "hawk-user-123",
                        "s": "hawk-session-123",
                        "h": "hawk-secret-123",
                        "k": "hawk-mqtt-key-123",
                        "r": {
                            "r": "US",
                            "a": "https://api-us.roborock.com",
                            "m": "ssl://mqtt-us.roborock.com:8883",
                            "l": "https://wood-us.roborock.com",
                        },
                    },
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )


def _hawk_headers(
    snapshot_path: Path,
    path: str,
    *,
    form_values: dict[str, object] | None = None,
    json_values: dict[str, object] | None = None,
    json_body: str | None = None,
) -> dict[str, str]:
    user = ProtocolAuthStore(snapshot_path).availability().user
    assert user is not None
    if json_body is None and json_values is not None:
        json_body = json.dumps(json_values, separators=(",", ":"))
    return {
        "Authorization": build_hawk_authorization(
            user=user,
            path=path,
            form_values=form_values,
            json_body=json_body,
            nonce=f"nonce-{path.replace('/', '-')}",
        )
    }


def test_admin_login_cookie_secure_in_external_tls(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path, listener_mode="external_tls")
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    # The backend speaks plain HTTP behind the TLS-terminating proxy.
    client = TestClient(supervisor.app, base_url="http://api-roborock.example.com")

    response = client.post(
        "/admin/api/login",
        json={"password": "correct horse battery staple"},
    )

    assert response.status_code == 200
    assert "secure" in response.headers["set-cookie"].lower()


def test_admin_login_and_status_flow(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)

    client = TestClient(supervisor.app)

    login_page = client.get("/admin")
    assert login_page.status_code == 200
    assert "Sign in to manage the stack." in login_page.text

    unauthenticated_status = client.get("/admin/api/status")
    assert unauthenticated_status.status_code == 401

    bad_login = client.post("/admin/api/login", json={"password": "wrong"})
    assert bad_login.status_code == 401

    good_login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert good_login.status_code == 200
    assert supervisor.session_manager.cookie_name in good_login.cookies

    status = client.get("/admin/api/status")
    assert status.status_code == 200
    payload = status.json()
    support_urls = [item["url"] for item in payload["support"]["links"]]
    assert support_urls == [
        "https://buymeacoffee.com/lashl",
        "https://paypal.me/LLashley304",
        "https://us.roborock.com/discount/RRSAP202602071713342D18X?redirect=%2Fpages%2Froborock-store%3Fuuid%3DEQe6p1jdZczHEN4Q0nbsG9sZRm0RK1gW5eSM%252FCzcW4Q%253D",
        "https://roborock.pxf.io/B0VYV9",
        "https://amzn.to/4cx8zg3",
    ]
    assert payload["health"]["services"]
    assert payload["pairing"]["active"] is False

    vacuums = client.get("/admin/api/vacuums")
    assert vacuums.status_code == 200
    assert vacuums.json()["vacuums"] == []

    dashboard_page = client.get("/admin")
    assert dashboard_page.status_code == 200
    assert "Cloud Import" in dashboard_page.text
    assert "New Connections" in dashboard_page.text
    assert "Allow new app logins, onboarding, and first-time vacuum connections" in dashboard_page.text
    assert "Protocol Sync Secret" in dashboard_page.text

    assert "Num query samples" in dashboard_page.text
    assert "Public Key determined" in dashboard_page.text
    assert "Mqtt connected" in dashboard_page.text
    assert "Buy Me a Coffee" in dashboard_page.text
    assert "PayPal" in dashboard_page.text
    assert "5% Off Roborock Store" in dashboard_page.text
    assert "Roborock Affiliate" in dashboard_page.text
    assert "Amazon Affiliate" in dashboard_page.text

    logout = client.post("/admin/api/logout")
    assert logout.status_code == 200

    status_after_logout = client.get("/admin/api/status")
    assert status_after_logout.status_code == 401


def test_admin_auth_endpoints_toggle_new_connections_and_manage_sessions(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    _seed_protocol_snapshot(paths.cloud_snapshot_path)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    issued = supervisor.protocol_auth.issue_local_session(
        json.loads(paths.cloud_snapshot_path.read_text(encoding="utf-8"))["user_data"],
        source="admin_test_session",
    )

    client = TestClient(supervisor.app)

    assert client.get("/admin/api/auth").status_code == 401

    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    auth_payload = client.get("/admin/api/auth")
    assert auth_payload.status_code == 200
    auth_json = auth_payload.json()
    assert auth_json["protocol_auth_enabled"] is True
    assert auth_json["new_connections_enabled"] is True
    assert auth_json["admin_session_secret"] == config.admin.session_secret
    assert auth_json["protocol_session_count"] >= 1
    session = next(item for item in auth_json["protocol_sessions"] if item["hawk_id"] == issued["rriot"]["u"])

    toggled = client.post("/admin/api/auth", json={"new_connections_enabled": False})
    assert toggled.status_code == 200
    assert toggled.json()["new_connections_enabled"] is False
    assert 'new_connections_enabled = false' in paths.config_file.read_text(encoding="utf-8")

    blocked_login = client.post(
        "/api/v5/auth/email/login/code",
        json={"email": "user@example.com", "code": "123456"},
    )
    assert blocked_login.status_code == 403
    assert blocked_login.json()["msg"] == "new_connections_disabled"

    deleted = client.delete(f"/admin/api/auth/sessions/{session['hawk_id']}/{session['hawk_session']}")
    assert deleted.status_code == 200
    assert deleted.json()["ok"] is True
    assert deleted.json()["auth"]["protocol_session_count"] == 0

    missing = client.delete(f"/admin/api/auth/sessions/{session['hawk_id']}/{session['hawk_session']}")
    assert missing.status_code == 404


def test_admin_auth_update_rejects_invalid_payload_types(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)

    client = TestClient(supervisor.app)
    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    invalid_string = client.post("/admin/api/auth", json={"new_connections_enabled": "false"})
    assert invalid_string.status_code == 400
    assert invalid_string.json()["error"] == "new_connections_enabled must be a boolean"

    invalid_container = client.post("/admin/api/auth", json=["not-an-object"])
    assert invalid_container.status_code == 400
    assert invalid_container.json()["error"] == "JSON body must be an object"

    invalid_json = client.post(
        "/admin/api/auth",
        content="{",
        headers={"Content-Type": "application/json"},
    )
    assert invalid_json.status_code == 400
    assert invalid_json.json()["error"] == "Invalid JSON body"

    missing_toggle = client.post("/admin/api/auth", json={})
    assert missing_toggle.status_code == 400
    assert missing_toggle.json()["error"] == "new_connections_enabled or protocol_auth_enabled is required"


def test_set_protocol_auth_enabled_rewrites_only_exact_admin_key(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    original = config_file.read_text(encoding="utf-8")
    modified = original.replace(
        "protocol_auth_enabled = true",
        "# protocol_auth_enabled = true\nprotocol_auth_enabled_backup = true",
    )
    config_file.write_text(modified, encoding="utf-8")

    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)

    payload = supervisor.set_protocol_auth_enabled(False)

    rendered = config_file.read_text(encoding="utf-8")
    assert payload["protocol_auth_enabled"] is False
    assert "# protocol_auth_enabled = true" in rendered
    assert "protocol_auth_enabled_backup = true" in rendered
    assert "protocol_auth_enabled = false" in rendered
    assert rendered.count("protocol_auth_enabled = false") == 1


def test_set_new_connections_enabled_rewrites_only_exact_admin_key(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    original = config_file.read_text(encoding="utf-8")
    modified = original.replace(
        "new_connections_enabled = true",
        "# new_connections_enabled = true\nnew_connections_enabled_backup = true",
    )
    config_file.write_text(modified, encoding="utf-8")

    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)

    payload = supervisor.set_new_connections_enabled(False)

    rendered = config_file.read_text(encoding="utf-8")
    assert payload["new_connections_enabled"] is False
    assert "# new_connections_enabled = true" in rendered
    assert "new_connections_enabled_backup = true" in rendered
    assert "new_connections_enabled = false" in rendered
    assert rendered.count("new_connections_enabled = false") == 1


def test_admin_onboarding_endpoints_require_auth_and_manage_session(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-q7-a",
                        "did": "1103821560705",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    paths.runtime_credentials_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "devices": [
                    {
                        "did": "1103821560705",
                        "duid": "cloud-q7-a",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                        "localkey": "local-key-a",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    paths.device_key_state_path.parent.mkdir(parents=True, exist_ok=True)
    paths.device_key_state_path.write_text(
        json.dumps(
            {
                "devices": {
                    "1103821560705": {
                        "pid": "roborock.vacuum.sc05",
                        "modulus_hex": "aa",
                        "samples": [
                            {"canonical": "a=1", "signature_b64": "AQ=="},
                            {"canonical": "a=2", "signature_b64": "Ag=="},
                        ],
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.refresh_inventory_state()
    client = TestClient(supervisor.app)

    assert client.get("/admin/api/onboarding/devices").status_code == 401
    assert client.post("/admin/api/onboarding/sessions", json={"duid": "cloud-q7-a"}).status_code == 401

    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    devices = client.get("/admin/api/onboarding/devices")
    assert devices.status_code == 200
    devices_payload = devices.json()
    assert [item["duid"] for item in devices_payload["devices"]] == ["cloud-q7-a"]
    assert devices_payload["devices"][0]["name"] == "Q7 Upstairs"
    assert devices_payload["devices"][0]["model"] == "roborock.vacuum.sc05"
    assert devices_payload["devices"][0]["onboarding"]["has_public_key"] is True
    assert devices_payload["devices"][0]["onboarding"]["key_state"]["query_samples"] == 2

    started = client.post("/admin/api/onboarding/sessions", json={"duid": "cloud-q7-a"})
    assert started.status_code == 200
    session_payload = started.json()
    session_id = session_payload["session_id"]
    assert session_payload["target"]["duid"] == "cloud-q7-a"
    assert session_payload["target"]["did"] == "1103821560705"
    assert session_payload["has_public_key"] is True
    assert session_payload["public_key_state"] == "ready"

    fetched = client.get(f"/admin/api/onboarding/sessions/{session_id}")
    assert fetched.status_code == 200
    assert fetched.json()["session_id"] == session_id

    missing = client.get("/admin/api/onboarding/sessions/not-the-session")
    assert missing.status_code == 404

    deleted = client.delete(f"/admin/api/onboarding/sessions/{session_id}")
    assert deleted.status_code == 200
    assert deleted.json()["ok"] is True

    deleted_missing = client.get(f"/admin/api/onboarding/sessions/{session_id}")
    assert deleted_missing.status_code == 404


def test_admin_onboarding_start_is_blocked_when_new_connections_disabled(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path, new_connections_enabled=False)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-q7-a",
                        "did": "1103821560705",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.refresh_inventory_state()
    client = TestClient(supervisor.app)

    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    started = client.post("/admin/api/onboarding/sessions", json={"duid": "cloud-q7-a"})
    assert started.status_code == 400
    assert started.json()["error"] == "New connections are disabled."


def test_onboarding_signed_query_fallback_uses_active_target_and_triggers_recovery(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-q7-a",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                        "local_key": "local-key-a",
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
                        "did": "1103821560705",
                        "duid": "cloud-q7-a",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                        "localkey": "local-key-a",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.runtime_state.start_onboarding_session(
        target_duid="cloud-q7-a",
        target_name="Q7 Upstairs",
        target_did="1103821560705",
    )
    key_cache = supervisor.context.device_key_cache()
    assert key_cache is not None
    recovery_calls: list[str] = []
    monkeypatch.setattr(key_cache, "maybe_recover_async", lambda did: recovery_calls.append(did))

    client = TestClient(supervisor.app)
    region = client.get("/region?a=1&signature=QUJD")
    assert region.status_code == 200

    key_state = json.loads(paths.device_key_state_path.read_text(encoding="utf-8"))
    samples = key_state["devices"]["1103821560705"]["samples"]
    assert samples == [{"canonical": "a=1", "signature_b64": "QUJD"}]
    assert recovery_calls == ["1103821560705"]

    login_sign = client.post("/api/v3/key/sign?s=abc&signature=REVG")
    assert login_sign.status_code == 200

    key_state = json.loads(paths.device_key_state_path.read_text(encoding="utf-8"))
    samples = key_state["devices"]["1103821560705"]["samples"]
    assert samples == [{"canonical": "a=1", "signature_b64": "QUJD"}]
    assert recovery_calls == ["1103821560705"]


def test_region_v2_request_keeps_onboarding_in_progress(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-saros-a",
                        "name": "Saros",
                        "model": "roborock.vacuum.a279",
                        "product_id": "product-saros-a",
                        "local_key": "local-key-a",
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
                        "did": "1103821560705",
                        "duid": "cloud-saros-a",
                        "name": "Saros",
                        "model": "roborock.vacuum.a279",
                        "product_id": "product-saros-a",
                        "localkey": "local-key-a",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    started = supervisor.runtime_state.start_onboarding_session(
        target_duid="cloud-saros-a",
        target_name="Saros",
        target_did="1103821560705",
    )

    client = TestClient(supervisor.app)
    region = client.get(
        "/region?did=1103821560705&pid=roborock.vacuum.a279",
        headers={"v": "v2", "s": "QUJD", "n": "nonce-a", "t": "1234567890"},
    )
    assert region.status_code == 200

    key_state = json.loads(paths.device_key_state_path.read_text(encoding="utf-8"))
    header_samples = key_state["devices"]["1103821560705"]["header_samples"]
    assert header_samples == [
        {
            "method": "GET",
            "path": "/region",
            "query": "did=1103821560705&pid=roborock.vacuum.a279",
            "nonce": "nonce-a",
            "ts": "1234567890",
            "signature_b64": "QUJD",
            "body_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "signature_len": "3",
            "version": "v2",
        }
    ]

    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200
    devices = client.get("/admin/api/onboarding/devices")
    assert devices.status_code == 200
    [device] = devices.json()["devices"]
    assert device["onboarding"]["status"] == "collecting_messages"
    assert device["onboarding"]["unsupported"] is False
    assert device["onboarding"]["unsupported_reason"] == ""
    assert "NC Prepare" in device["onboarding"]["guidance"]

    session = client.get(f"/admin/api/onboarding/sessions/{started['session_id']}")
    assert session.status_code == 200
    assert session.json()["status"] == "in_progress"
    assert session.json()["unsupported"] is False
    assert session.json()["complete"] is False


def test_new_vacuum_blind_session_autopersists_to_inventory(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    # Never-on-cloud scenario: empty inventory, no runtime credentials seeded.
    paths.inventory_path.write_text(json.dumps({"devices": []}) + "\n", encoding="utf-8")

    supervisor = ReleaseSupervisor(config=config, paths=paths)

    # Start a blind "new vacuum" session with no known target.
    session = supervisor.start_onboarding_session(new_vacuum=True)
    session_id = session["session_id"]
    assert session["active"] is True
    assert session["target"]["did"] == ""

    client = TestClient(supervisor.app)
    # The vacuum presents its own did and walks the supported (v1) bootstrap: /region then /nc.
    assert client.get("/region?did=1103835404427&pid=roborock.vacuum.a117").status_code == 200
    assert client.get("/nc?did=1103835404427&pid=roborock.vacuum.a117").status_code == 200

    # Polling the session adopts the did and auto-persists the device to inventory.
    snapshot = supervisor.onboarding_session_snapshot(session_id=session_id)
    assert snapshot["target"]["did"] == "1103835404427"
    assert snapshot["target"]["model"] == "roborock.vacuum.a117"

    inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    [persisted] = inventory["devices"]
    assert persisted["duid"] == "1103835404427"
    assert persisted["did"] == "1103835404427"
    assert persisted["model"] == "roborock.vacuum.a117"
    assert persisted["name"] == "Roborock Qrevo Master"
    assert persisted["product_id"] == "3hVxBJoGbDP2kv93Pcc1pb"
    assert persisted["source"] == "onboarding"
    assert persisted["local_key"]
    assert persisted.get("schema") is not None
    codes = {item["code"] for item in persisted["schema"]}
    assert {"battery", "state", "fan_power", "water_box_mode", "charge_status", "drying_status", "rpc_request"}.issubset(codes)

    # The persisted localKey is the server-minted one handed to the vacuum via /nc.
    record = supervisor.runtime_credentials.resolve_device(did="1103835404427")
    assert record is not None
    assert persisted["local_key"] == record["localkey"]

    # Idempotent: polling again must not add a duplicate inventory entry.
    supervisor.onboarding_session_snapshot(session_id=session_id)
    inventory_again = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    assert len(inventory_again["devices"]) == 1


def test_new_vacuum_persists_at_nc_without_session_polling(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(json.dumps({"devices": []}) + "\n", encoding="utf-8")

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.start_onboarding_session(new_vacuum=True)

    client = TestClient(supervisor.app)
    assert client.get("/region?did=1103821560705&m=roborock.vacuum.a87").status_code == 200
    # Nothing has polled the session yet (the onboarding client may have timed out or exited).
    assert json.loads(paths.inventory_path.read_text(encoding="utf-8"))["devices"] == []
    assert client.get("/nc?did=1103821560705&m=roborock.vacuum.a87").status_code == 200

    inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    [persisted] = inventory["devices"]
    assert persisted["duid"] == "1103821560705"
    assert persisted["name"] == "Roborock Qrevo MaxV"
    assert persisted["product_id"] == "5gUei3OIJIXVD3eD85Balg"
    record = supervisor.runtime_credentials.resolve_device(did="1103821560705")
    assert record is not None
    assert persisted["local_key"] == record["localkey"]

    # Later server-side triggers (e.g. the vacuum's first MQTT connect) stay idempotent.
    supervisor.persist_active_onboarding_device()
    assert len(json.loads(paths.inventory_path.read_text(encoding="utf-8"))["devices"]) == 1


def test_onboarding_cloud_imported_vacuum_leaves_inventory_record_untouched(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    # Older cloud imports carry no product_name/schema/category on the device record.
    cloud_device = {
        "duid": "6HL2zfniaoYYV01CkVuhkO",
        "did": "1103821560705",
        "name": "Roborock Qrevo MaxV 2",
        "model": "roborock.vacuum.a87",
        "product_id": "5gUei3OIJIXVD3eD85Balg",
        "local_key": "xPd5Dr8CGGqtdDlH",
    }
    paths.inventory_path.write_text(json.dumps({"devices": [cloud_device]}, indent=2) + "\n", encoding="utf-8")
    before = paths.inventory_path.read_text(encoding="utf-8")

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    session = supervisor.start_onboarding_session(duid="6HL2zfniaoYYV01CkVuhkO")

    client = TestClient(supervisor.app)
    assert client.get("/region?did=1103821560705&m=roborock.vacuum.a87").status_code == 200
    assert client.get("/nc?did=1103821560705&m=roborock.vacuum.a87").status_code == 200
    supervisor.persist_active_onboarding_device()
    supervisor.onboarding_session_snapshot(session_id=session["session_id"])

    assert paths.inventory_path.read_text(encoding="utf-8") == before


def test_new_vacuum_admin_api_custom_name_and_home_data_schema(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(json.dumps({"devices": []}) + "\n", encoding="utf-8")

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    # Login to admin API
    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    # Start a blind "new vacuum" session via admin API with custom name
    started = client.post(
        "/admin/api/onboarding/sessions",
        json={"new_vacuum": True, "name": "Living Room Bot"},
    )
    assert started.status_code == 200
    session_payload = started.json()
    session_id = session_payload["session_id"]
    assert session_payload["target"]["name"] == "Living Room Bot"

    # Vacuum connects and sends its did + model via query params (d and m)
    assert client.get("/region?d=1103821560705&m=roborock.vacuum.a72").status_code == 200
    assert client.get("/nc?d=1103821560705&m=roborock.vacuum.a72").status_code == 200

    # Polling session adopts did and auto-persists to inventory with custom name and captured model
    fetched = client.get(f"/admin/api/onboarding/sessions/{session_id}")
    assert fetched.status_code == 200
    snapshot = fetched.json()
    assert snapshot["target"]["did"] == "1103821560705"
    assert snapshot["target"]["model"] == "roborock.vacuum.a72"
    assert snapshot["target"]["name"] == "Living Room Bot"

    # Check inventory
    inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    [persisted] = inventory["devices"]
    assert persisted["duid"] == "1103821560705"
    assert persisted["did"] == "1103821560705"
    assert persisted["name"] == "Living Room Bot"
    assert persisted["model"] == "roborock.vacuum.a72"
    assert persisted["source"] == "onboarding"

    # Verify default schema is present in inventory with correct Roborock DP IDs
    schema = persisted.get("schema")
    assert isinstance(schema, list)
    dps_map = {item["code"]: item["id"] for item in schema}
    assert {"battery", "state", "fan_power", "water_box_mode", "charge_status", "drying_status", "rpc_request", "main_brush_life", "side_brush_life", "filter_life"}.issubset(dps_map.keys())
    assert dps_map["main_brush_life"] == 125
    assert dps_map["side_brush_life"] == 126
    assert dps_map["filter_life"] == 127
    assert dps_map["charge_status"] == 133
    assert dps_map["drying_status"] == 134

    # Refresh supervisor inventory and test Home Assistant login and home data endpoint
    supervisor.refresh_inventory_state()

    # Home Assistant performs native local PIN login
    code_send = client.post(
        "/api/v5/email/code/send",
        json={"email": "user@example.com", "baseUrl": supervisor.context.api_url()},
    )
    assert code_send.status_code == 200

    code_login = client.post(
        "/api/v5/auth/email/login/code",
        json={"email": "user@example.com", "code": "123456", "baseUrl": supervisor.context.api_url()},
    )
    assert code_login.status_code == 200
    auth_data = code_login.json()["data"]

    # Home Assistant queries getHomeDetail using token to resolve the home ID
    home_res = client.get(
        "/api/v1/getHomeDetail",
        headers={
            "Authorization": str(auth_data["token"]),
            "header_username": str(auth_data["rruid"]),
        },
    )
    assert home_res.status_code == 200
    home_id = home_res.json()["data"]["rrHomeId"]

    # Home Assistant then queries /v3/user/homes/{home_id} using Hawk auth to retrieve products and devices
    homes_path = f"/v3/user/homes/{home_id}"
    user = supervisor.protocol_auth.availability().user
    assert user is not None
    hawk_headers = {
        "Authorization": build_hawk_authorization(
            user=user,
            path=homes_path,
            nonce="nonce-test-homes",
        )
    }
    homes_res = client.get(homes_path, headers=hawk_headers)
    assert homes_res.status_code == 200
    home_payload = homes_res.json()["result"]
    parsed_home = HomeData.from_dict(home_payload)
    assert parsed_home is not None
    assert len(parsed_home.products) >= 1
    product = next(p for p in parsed_home.products if p.model == "roborock.vacuum.a72")
    assert product.model == "roborock.vacuum.a72"
    assert "battery" in product.supported_schema_codes
    assert "state" in product.supported_schema_codes
    assert "fan_power" in product.supported_schema_codes
    assert "water_box_mode" in product.supported_schema_codes
    assert "charge_status" in product.supported_schema_codes
    assert "drying_status" in product.supported_schema_codes
    assert "main_brush_life" in product.supported_schema_codes
    assert "side_brush_life" in product.supported_schema_codes
    assert "filter_life" in product.supported_schema_codes


def test_product_registry_resolution_for_new_vacuum(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(json.dumps({"devices": []}) + "\n", encoding="utf-8")

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    # Start a blind onboarding session for a never-on-cloud vacuum
    started = client.post(
        "/admin/api/onboarding/sessions",
        json={"new_vacuum": True},
    )
    assert started.status_code == 200
    session_id = started.json()["session_id"]

    # Robot sends /region and /nc with m=roborock.vacuum.a87
    assert client.get("/region?d=2203821560999&m=roborock.vacuum.a87").status_code == 200
    assert client.get("/nc?d=2203821560999&m=roborock.vacuum.a87").status_code == 200

    # Polling session adopts and persists from product registry
    fetched = client.get(f"/admin/api/onboarding/sessions/{session_id}")
    assert fetched.status_code == 200
    snapshot = fetched.json()
    assert snapshot["target"]["model"] == "roborock.vacuum.a87"

    inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    [persisted] = inventory["devices"]
    assert persisted["model"] == "roborock.vacuum.a87"
    assert persisted["name"] == "Roborock Qrevo MaxV"
    assert persisted["product_id"] == "5gUei3OIJIXVD3eD85Balg"
    assert len(persisted["schema"]) == len(DEFAULT_PRODUCT_SCHEMA)


def test_core_only_mode_disables_standalone_admin_routes(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths, enable_standalone_admin=False)

    client = TestClient(supervisor.app)

    admin_page = client.get("/admin")
    assert admin_page.status_code == 404

    ui_health = client.get("/ui/api/health")
    assert ui_health.status_code == 404

    region_response = client.get("/region")
    assert region_response.status_code == 200


def test_ui_api_health_and_vacuums_require_admin_auth(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "inventory-s7-duid",
                        "name": "S7",
                        "model": "roborock.vacuum.a15",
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
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.refresh_inventory_state()
    supervisor.runtime_state.record_mqtt_connection(
        conn_id="ui-conn-1",
        client_ip="192.168.1.50",
        client_port=1883,
    )
    supervisor.runtime_state.record_mqtt_message(
        conn_id="ui-conn-1",
        direction="c2b",
        topic="rr/d/i/1103811971559/dd211305e2d4873b",
        payload_preview="{}",
    )

    client = TestClient(supervisor.app)

    assert client.get("/ui/api/health").status_code == 401
    assert client.get("/ui/api/vacuums").status_code == 401

    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    health = client.get("/ui/api/health")
    assert health.status_code == 200
    health_payload = health.json()
    assert health_payload["active_mqtt_connections"] == 1
    # Raw runtime health keys the robot by the DID from its own rr/d topic.
    assert [vac["did"] for vac in health_payload["connected_vacuums"]] == ["1103811971559"]

    vacuums = client.get("/ui/api/vacuums")
    assert vacuums.status_code == 200
    vacuums_payload = vacuums.json()
    assert vacuums_payload["required_onboarding_steps"] == ["region", "nc_prepare"]
    assert vacuums_payload["step_labels"]["region"] == "Region"
    s7 = next(vac for vac in vacuums_payload["vacuums"] if vac["duid"] == "inventory-s7-duid")
    assert s7["name"] == "S7"
    assert s7["connected"] is True



def test_admin_status_health_deduplicates_split_runtime_and_inventory_entries(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)

    paths.runtime_dir.mkdir(parents=True, exist_ok=True)
    paths.state_dir.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "inventory-s7-duid",
                        "name": "S7",
                        "model": "roborock.vacuum.a15",
                        "product_id": "product-s7",
                        "local_key": "inventory-local-key",
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    paths.runtime_credentials_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "devices": [
                    {
                        "did": "1103811971559",
                        "duid": "",
                        "name": "",
                        "model": "",
                        "product_id": "",
                        "localkey": "",
                        "local_key_source": "",
                        "device_mqtt_usr": "mqtt-user",
                        "updated_at": "2026-03-15T15:40:20.630821+00:00",
                        "last_nc_at": "",
                        "last_mqtt_seen_at": "2026-03-15T15:40:20.630800+00:00",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    paths.device_key_state_path.write_text(
        json.dumps(
            {
                "devices": {
                    "1103811971559": {
                        "pid": "roborock.vacuum.a15",
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.refresh_inventory_state()

    client = TestClient(supervisor.app)
    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    raw_runtime_health = supervisor.runtime_state.health_snapshot()
    assert len(raw_runtime_health["all_vacuums"]) == 2

    status_payload = client.get("/admin/api/status").json()
    health_vacuums = status_payload["health"]["all_vacuums"]
    assert len(health_vacuums) == 1
    assert health_vacuums[0]["name"] == "S7"
    assert health_vacuums[0]["did"] == "1103811971559"
    assert health_vacuums[0]["duid"] == "inventory-s7-duid"


def test_admin_status_health_deduplicates_split_same_model_entries_via_persisted_did_mapping(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)

    paths.runtime_dir.mkdir(parents=True, exist_ok=True)
    paths.state_dir.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-q7-a",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                        "local_key": "local-key-a",
                    },
                    {
                        "duid": "cloud-q7-b",
                        "name": "Q7 Downstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-b",
                        "local_key": "local-key-b",
                    },
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    paths.runtime_credentials_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "devices": [
                    {
                        "did": "1103821560705",
                        "duid": "cloud-q7-a",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                        "localkey": "local-key-a",
                        "local_key_source": "inventory",
                        "device_mqtt_usr": "mqtt-user-a",
                        "updated_at": "2026-03-16T00:22:31.225097+00:00",
                        "last_nc_at": "",
                        "last_mqtt_seen_at": "",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.refresh_inventory_state()
    supervisor.runtime_state.record_mqtt_connection(conn_id="dup-1", client_ip="testclient", client_port=1883)
    supervisor.runtime_state.record_mqtt_message(
        conn_id="dup-1",
        direction="c2b",
        topic="rr/d/i/1103821560705/mqtt-user-a",
        payload_preview="{}",
    )

    client = TestClient(supervisor.app)
    login = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert login.status_code == 200

    raw_runtime_health = supervisor.runtime_state.health_snapshot()
    assert len(raw_runtime_health["all_vacuums"]) == 3

    status_payload = client.get("/admin/api/status").json()
    health_vacuums = status_payload["health"]["all_vacuums"]
    assert len(health_vacuums) == 2
    assert [vac["duid"] for vac in health_vacuums] == ["cloud-q7-b", "cloud-q7-a"]

    matched = next(vac for vac in health_vacuums if vac["duid"] == "cloud-q7-a")
    assert matched["did"] == "1103821560705"
    assert matched["linked_via"] == "did"


def test_scene_update_routes_persist_name_and_zone_ranges(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    device_id = "6HL2zfniaoYYV01CkVuhkO"

    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "home": {"id": 1233716, "name": "My Home"},
                "devices": [
                    {
                        "duid": device_id,
                        "name": "Qrevo MaxV",
                        "model": "roborock.vacuum.a87",
                    }
                ],
                "scenes": [
                    {
                        "id": 4491073,
                        "name": "Old after dinner",
                        "device_id": device_id,
                        "device_name": "Qrevo MaxV",
                        "enabled": True,
                        "type": "WORKFLOW",
                        "param": json.dumps(_after_dinner_param_payload(device_id, include_ranges=False), separators=(",", ":")),
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _seed_protocol_snapshot(paths.cloud_snapshot_path)
    _write_scene_zone_trace(paths.mqtt_jsonl_path)

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    rename_response = client.put(
        "/user/scene/4491073/name",
        data={"name": "After dinner"},
        headers=_hawk_headers(
            paths.cloud_snapshot_path,
            "/user/scene/4491073/name",
            form_values={"name": "After dinner"},
        ),
    )
    assert rename_response.status_code == 200
    assert rename_response.json()["data"] is None

    update_payload = _after_dinner_param_payload(device_id, include_ranges=False)
    update_body = json.dumps(update_payload, separators=(",", ":"))
    update_response = client.put(
        "/user/scene/4491073/param",
        content=update_body,
        headers={
            "content-type": "application/json",
            **_hawk_headers(
            paths.cloud_snapshot_path,
            "/user/scene/4491073/param",
            json_body=update_body,
        ),
        },
    )
    assert update_response.status_code == 200
    assert update_response.json()["data"] is None

    stored_inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    scene = next(scene for scene in stored_inventory["scenes"] if scene["id"] == 4491073)
    assert scene["name"] == "After dinner"

    outer = json.loads(scene["param"])
    first_item = outer["action"]["items"][0]
    second_item = outer["action"]["items"][1]
    first_step = json.loads(first_item["param"])
    second_step = json.loads(second_item["param"])
    assert first_step["params"]["data"][0]["zones"][0]["range"] == [32800, 22750, 34550, 25350]
    assert second_step["params"]["data"][0]["zones"][0]["range"] == [32550, 22650, 34550, 25200]


def test_get_scenes_for_device_includes_edit_context(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    device_id = "6HL2zfniaoYYV01CkVuhkO"

    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "home": {"id": 1233716, "name": "My Home"},
                "devices": [
                    {
                        "duid": device_id,
                        "name": "Qrevo MaxV",
                        "model": "roborock.vacuum.a87",
                    }
                ],
                "scenes": [
                    {
                        "id": 4491073,
                        "name": "After dinner",
                        "device_id": device_id,
                        "device_name": "Qrevo MaxV",
                        "enabled": True,
                        "type": "WORKFLOW",
                        "param": json.dumps(_after_dinner_param_payload(device_id, include_ranges=True), separators=(",", ":")),
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _seed_protocol_snapshot(paths.cloud_snapshot_path)

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    response = client.get(
        f"/user/scene/device/{device_id}",
        headers=_hawk_headers(paths.cloud_snapshot_path, f"/user/scene/device/{device_id}"),
    )
    assert response.status_code == 200

    scenes = response.json()["data"]
    assert len(scenes) == 1
    assert scenes[0]["homeId"] == 1233716
    assert scenes[0]["deviceId"] == device_id
    assert scenes[0]["deviceName"] == "Qrevo MaxV"


def test_post_scene_create_accepts_hawk_json_body_signature(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    device_id = "6HL2zfniaoYYV01CkVuhkO"

    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "home": {"id": 1233716, "name": "My Home"},
                "devices": [
                    {
                        "duid": device_id,
                        "name": "Qrevo MaxV",
                        "model": "roborock.vacuum.a87",
                    }
                ],
                "scenes": [],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _seed_protocol_snapshot(paths.cloud_snapshot_path)
    _write_scene_zone_trace(paths.mqtt_jsonl_path)

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    create_payload = {
        "name": "Party prep",
        "homeId": "1233716",
        "param": {
            **_after_dinner_param_payload(device_id, include_ranges=False),
            "tagId": 1002,
        },
    }
    create_body = json.dumps(create_payload, separators=(",", ":"))
    response = client.post(
        "/v2/user/scene",
        content=create_body,
        headers={
            "content-type": "application/json",
            **_hawk_headers(
                paths.cloud_snapshot_path,
                "/v2/user/scene",
                json_body=create_body,
            ),
        },
    )
    assert response.status_code == 200
    assert response.json()["data"]["name"] == "Party prep"

    stored_inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    assert any(scene["name"] == "Party prep" for scene in stored_inventory["scenes"])

def test_shared_device_query_routes_return_rooms_and_received_devices(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    device_id = "6HL2zfniaoYYV01CkVuhkO"

    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "home": {
                    "id": 1316433,
                    "name": "My Home",
                    "rooms": [
                        {"id": 10283928, "name": "Kitchen"},
                        {"id": 10283924, "name": "Living room"},
                    ],
                },
                "received_devices": [
                    {
                        "duid": device_id,
                        "name": "Roborock Qrevo MaxV 2",
                        "model": "roborock.vacuum.a87",
                        "product_id": "5gUei3OIJIXVD3eD85Balg",
                        "local_key": "xPd5Dr8CGGqtdDlH",
                        "online": True,
                        "pv": "1.0",
                        "share": True,
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _seed_protocol_snapshot(paths.cloud_snapshot_path)
    cloud_snapshot = json.loads(paths.cloud_snapshot_path.read_text(encoding="utf-8"))
    cloud_snapshot.update(
        {
            "id": 1316433,
            "name": "My Home",
            "receivedDevices": [
                {
                    "duid": device_id,
                    "name": "Roborock Qrevo MaxV 2",
                    "productId": "5gUei3OIJIXVD3eD85Balg",
                    "share": True,
                }
            ],
            "products": [
                {
                    "id": "5gUei3OIJIXVD3eD85Balg",
                    "name": "Roborock Qrevo MaxV",
                    "model": "roborock.vacuum.a87",
                    "category": "robot.vacuum.cleaner",
                }
            ],
        }
    )
    paths.cloud_snapshot_path.write_text(json.dumps(cloud_snapshot) + "\n", encoding="utf-8")

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    received_devices_response = client.get(
        "/user/deviceshare/query/receiveddevices",
        headers=_hawk_headers(paths.cloud_snapshot_path, "/user/deviceshare/query/receiveddevices"),
    )
    assert received_devices_response.status_code == 200
    received_devices = received_devices_response.json()["data"]
    assert len(received_devices) == 1
    assert received_devices[0]["duid"] == device_id

    rooms_response = client.get(
        f"/user/deviceshare/query/{device_id}/rooms",
        headers=_hawk_headers(paths.cloud_snapshot_path, f"/user/deviceshare/query/{device_id}/rooms"),
    )
    assert rooms_response.status_code == 200
    assert rooms_response.json()["data"] == [
        {"id": 10283928, "name": "Kitchen"},
        {"id": 10283924, "name": "Living room"},
    ]
def test_execute_scene_hydrates_missing_zone_ranges_from_mqtt(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    device_id = "6HL2zfniaoYYV01CkVuhkO"

    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps(
            {
                "home": {"id": 1233716, "name": "My Home"},
                "devices": [
                    {
                        "duid": device_id,
                        "name": "Qrevo MaxV",
                        "model": "roborock.vacuum.a87",
                    }
                ],
                "scenes": [
                    {
                        "id": 4491073,
                        "name": "After dinner",
                        "device_id": device_id,
                        "device_name": "Qrevo MaxV",
                        "enabled": True,
                        "type": "WORKFLOW",
                        "param": json.dumps(_after_dinner_param_payload(device_id, include_ranges=False), separators=(",", ":")),
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    _write_scene_zone_trace(paths.mqtt_jsonl_path)

    captured_scene: dict[str, object] = {}

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.context._routine_runner = type(
        "DummyRoutineRunner",
        (),
        {
            "start_scene": lambda self, scene: (
                captured_scene.clear(),
                captured_scene.update(scene),
                {"accepted": True, "status": "started"},
            )[-1]
        },
    )()
    route_name, response_payload = resolve_route(
        rules=supervisor.endpoint_rules,
        context=supervisor.context,
        clean_path="/user/scene/4491073/execute",
        query_params={},
        body_params={},
        method="POST",
    )
    assert route_name == "execute_scene"
    assert response_payload["data"]["status"] == "started"

    executed_outer = json.loads(str(captured_scene["param"]))
    executed_step = json.loads(executed_outer["action"]["items"][0]["param"])
    assert executed_step["params"]["data"][0]["zones"][0]["range"] == [32800, 22750, 34550, 25350]

    stored_inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    scene = next(scene for scene in stored_inventory["scenes"] if scene["id"] == 4491073)
    persisted_outer = json.loads(scene["param"])
    persisted_step = json.loads(persisted_outer["action"]["items"][0]["param"])
    assert persisted_step["params"]["data"][0]["zones"][0]["range"] == [32800, 22750, 34550, 25350]


def test_create_room_returns_bare_id_in_result_and_object_in_data(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    paths.inventory_path.write_text(
        json.dumps({"home": {"id": 1316433, "name": "My Home", "rooms": [{"id": 10283928, "name": "Kitchen"}]}}) + "\n",
        encoding="utf-8",
    )
    _seed_protocol_snapshot(paths.cloud_snapshot_path)

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    path = "/user/homes/1316433/rooms"
    response = client.post(
        path,
        data={"name": "Study"},
        headers=_hawk_headers(paths.cloud_snapshot_path, path, form_values={"name": "Study"}),
    )

    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["result"], int)
    assert body["data"]["id"] == body["result"]
    assert body["data"]["name"] == "Study"
    assert body["data"]["created"] is True


def test_create_room_with_new_capitalization_updates_existing_room(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.inventory_path.parent.mkdir(parents=True, exist_ok=True)
    rooms = [{"id": 11100, "name": "Master bedroom"}, {"id": 11101, "name": "Hallway"}]
    paths.inventory_path.write_text(
        json.dumps({"home": {"id": 1316433, "name": "My Home", "rooms": rooms}, "rooms": rooms}) + "\n",
        encoding="utf-8",
    )
    _seed_protocol_snapshot(paths.cloud_snapshot_path)

    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    path = "/user/homes/1316433/rooms"
    response = client.post(
        path,
        data={"name": "Master Bedroom"},
        headers=_hawk_headers(paths.cloud_snapshot_path, path, form_values={"name": "Master Bedroom"}),
    )

    assert response.status_code == 200
    body = response.json()
    assert body["result"] == 11100
    assert body["data"]["name"] == "Master Bedroom"
    assert body["data"]["created"] is False

    stored_inventory = json.loads(paths.inventory_path.read_text(encoding="utf-8"))
    for stored_rooms in (stored_inventory["home"]["rooms"], stored_inventory["rooms"]):
        assert stored_rooms == [{"id": 11100, "name": "Master Bedroom"}, {"id": 11101, "name": "Hallway"}]


def test_admin_plugin_catalog_endpoints_require_auth_and_report_the_snapshot(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    assert client.get("/admin/api/cloud/plugins").status_code == 401
    assert client.post("/admin/api/cloud/refresh-plugins", json={}).status_code == 401

    assert client.post("/admin/api/login", json={"password": "correct horse battery staple"}).status_code == 200
    assert client.get("/admin/api/cloud/plugins").json() == {"success": True}

    paths.cloud_snapshot_path.write_text(
        json.dumps(
            {
                "web_api_cache": {
                    "plugin_catalogs": {
                        "appplugin": {"json": {"type": 2}, "data": [{"productid": 110, "version": 7006, "url": "https://files.roborock.com/a.zip"}]},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    stored = client.get("/admin/api/cloud/plugins").json()
    assert stored["appplugin"]["plugins"] == [{"productid": 110, "version": 7006, "url": "https://files.roborock.com/a.zip"}]

    refused = client.post("/admin/api/cloud/refresh-plugins", json={})
    assert refused.status_code == 400
    assert refused.json()["step"] == "plugin_refresh_failed"
    assert "No cloud login" in refused.json()["error"]


def test_last_known_route_returns_the_stored_snapshot(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    _seed_protocol_snapshot(paths.cloud_snapshot_path)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)
    device_id = "duid-test-2"
    path = f"/user/devices/{device_id}/last_known"

    from https_server.routes.user.devices.last_known import build as build_last_known

    assert build_last_known(supervisor.context, {}, {}, path)["data"] == {"duid": device_id, "known": False}

    store = supervisor.context.snapshot_store
    store.record_dps(device_id, json.dumps({"dps": {"122": 5, "121": 12}}))
    store.mark_offline(device_id)

    known = client.get(path, headers=_hawk_headers(paths.cloud_snapshot_path, path))
    assert known.status_code == 200
    data = known.json()["data"]
    assert data["known"] is True
    assert data["status"]["battery"] == 5
    assert data["offline_at"]
    assert data["has_map"] is False
    assert "map" not in data


def test_last_known_route_names_each_room_of_the_robots_room_table(tmp_path: Path, monkeypatch) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    _seed_protocol_snapshot(paths.cloud_snapshot_path)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    device_id = "duid-test-2"
    path = f"/user/devices/{device_id}/last_known"

    from https_server.routes.user.devices import last_known as route

    monkeypatch.setattr(route, "home_rooms_payload", lambda ctx: [{"id": 1, "name": "Living Room"}, {"id": 4, "name": "Kitchen"}])
    store = supervisor.context.snapshot_store
    store.record_dps(device_id, json.dumps({"dps": {"122": 5}}))
    store.record_room_mapping(device_id, [[21, "1", 6], [19, "4", 14], [18, "999", 1]])

    rooms = route.build(supervisor.context, {}, {}, path)["data"]["rooms"]

    assert rooms == [
        {"segment": 21, "iot_id": "1", "tag": 6, "name": "Living Room"},
        {"segment": 19, "iot_id": "4", "tag": 14, "name": "Kitchen"},
        {"segment": 18, "iot_id": "999", "tag": 1, "name": None},
    ]


def _logged_in_client(supervisor: ReleaseSupervisor) -> TestClient:
    client = TestClient(supervisor.app)
    response = client.post("/admin/api/login", json={"password": "correct horse battery staple"})
    assert response.status_code == 200
    return client


def test_admin_activity_requires_auth(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    response = client.get("/admin/api/activity")

    assert response.status_code == 401


def test_admin_activity_returns_redacted_entries_by_default(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.http_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    paths.http_jsonl_path.write_text(
        json.dumps(
            {
                "time": "2026-01-01T00:00:00Z",
                "method": "GET",
                "clean_path": "/api/v1/user/login",
                "headers": {"authorization": "Bearer super-secret"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = _logged_in_client(supervisor)

    response = client.get("/admin/api/activity")

    assert response.status_code == 200
    payload = response.json()
    assert payload["raw"] is False
    assert len(payload["entries"]) == 1
    assert payload["entries"][0]["method"] == "GET"
    assert "headers" not in payload["entries"][0]
    assert "super-secret" not in json.dumps(payload)


def test_admin_activity_raw_mode_via_env_var(tmp_path: Path, monkeypatch) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.http_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    paths.http_jsonl_path.write_text(
        json.dumps({"time": "2026-01-01T00:00:00Z", "method": "GET", "headers": {"x": "y"}}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ROBOROCK_SERVER_ACTIVITY_RAW", "1")
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = _logged_in_client(supervisor)

    response = client.get("/admin/api/activity")

    assert response.status_code == 200
    payload = response.json()
    assert payload["raw"] is True
    assert payload["entries"][0]["headers"] == {"x": "y"}


def test_admin_activity_rejects_non_integer_limit(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = _logged_in_client(supervisor)

    response = client.get("/admin/api/activity", params={"limit": "not-a-number"})

    assert response.status_code == 400


def test_admin_activity_clamps_limit(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.http_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    paths.http_jsonl_path.write_text(
        "\n".join(
            json.dumps({"time": f"2026-01-01T00:00:{i:02d}Z", "method": "GET"}) for i in range(10)
        )
        + "\n",
        encoding="utf-8",
    )
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = _logged_in_client(supervisor)

    response = client.get("/admin/api/activity", params={"limit": "2"})

    assert response.status_code == 200
    assert len(response.json()["entries"]) == 2


def test_catchall_requests_are_logged_for_route_discovery(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    client = TestClient(supervisor.app)

    client.get("/favicon.ico")
    client.get("/region")

    log_entries = [
        json.loads(line) for line in paths.http_jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    routes = [entry.get("route") for entry in log_entries]
    assert "catchall" in routes
    assert "region" in routes


def test_admin_assets_are_local_allowlisted_and_do_not_expose_templates(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    supervisor = ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))
    client = TestClient(supervisor.app)

    for name, media_type in (("schedules.css", "text/css"), ("schedules.js", "text/javascript")):
        response = client.get(f"/admin/assets/{name}")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith(media_type)
        assert response.headers["cache-control"] == "no-cache"
        assert response.text.strip()

    for name in ("schedule_sections.html", "dashboard.html", "login.html", "config.toml", "missing.js"):
        assert client.get(f"/admin/assets/{name}").status_code == 404
    assert client.get("/admin/api/auth").status_code == 401


def test_admin_support_payload_cannot_break_out_of_inline_script() -> None:
    from html.parser import HTMLParser
    from roborock_local_server.standalone_admin import _admin_dashboard_html

    class Scripts(HTMLParser):
        def __init__(self):
            super().__init__()
            self.scripts = []
            self.in_script = False

        def handle_starttag(self, tag, attrs):
            if tag == "script":
                self.scripts.append("")
                self.in_script = True

        def handle_data(self, data):
            if self.in_script:
                self.scripts[-1] += data

        def handle_endtag(self, tag):
            if tag == "script":
                self.in_script = False

    support = {"title": '</script><script>alert("example")</script>', "links": []}
    parser = Scripts()
    parser.feed(_admin_dashboard_html(support))
    inline = [script for script in parser.scripts if script.strip()]
    assert len(inline) == 1
    serialized = inline[0].split("const support = ", 1)[1].split(";", 1)[0]
    assert json.loads(serialized) == support
    assert "</script>" not in inline[0]


def test_admin_pages_are_not_cached(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    supervisor = ReleaseSupervisor(config=config, paths=resolve_paths(config_file, config))
    client = TestClient(supervisor.app)
    assert client.get("/admin").headers["cache-control"] == "no-store"
    assert client.post("/admin/api/login", json={"password": "correct horse battery staple"}).status_code == 200
    page = client.get("/admin")
    assert page.headers["cache-control"] == "no-store"
    assert 'id="schedulePanel"' in page.text
    assert 'id="credentialPanel"' in page.text
    assert 'id="activityList"' in page.text

