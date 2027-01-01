"""B01 (Q7 / sc05) bootstrap. Vectors were checked against the Q7 ARM code in Unicorn."""

import base64
import json
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from fastapi.testclient import TestClient
import pytest

from conftest import write_release_config
from roborock_local_server.b01_import import import_device
from roborock_local_server.bundled_backend.shared.b01_bootstrap import encrypt_result, mqtt_credentials
from roborock_local_server.bundled_backend.shared.runtime_credentials import RuntimeCredentialsStore
from roborock_local_server.config import load_config, resolve_paths
from roborock_local_server.server import ReleaseSupervisor

SECRET = "0123456789abcdef0123456789abcdef"
NONCE = "0123456789abcdef"
DID = "123456789"
DUID = "synthetic-cloud-duid"
MODEL = "roborock.vacuum.sc05"
LOCALKEY = "0123456789abcdef"
SESSION = "abcdefghijklmnop"
TOKEN = "fedcba9876543210"
REGION_QUERY = f"d={DID}&m={MODEL}&r=rr-lab.example/&s={SESSION}&t={TOKEN}"
NC_BODY = f"d={DID}&m={MODEL}&n=Synthetic&p=B01&r=rr-lab.example/&s={SESSION}&scheme=1&t={TOKEN}"
HEADERS = {"nonce": NONCE, "ts": "123456", "sign": "unchecked", "host": "api-roborock.example.com"}


def decrypt(response):
    # Key secret[8:24] and IV md5(nonce)[12:28] as observed at firmware 0x1a010.
    cipher = AES.new(b"89abcdef01234567", AES.MODE_CBC, b"5123906e58e06714")
    return json.loads(unpad(cipher.decrypt(base64.b64decode(response.json()["result"])), 16))


def make_stack(tmp_path, entry):
    config_file = write_release_config(tmp_path, https_port=8443, mqtt_tls_port=9443)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    paths.state_dir.mkdir(parents=True, exist_ok=True)
    (paths.state_dir / "b01_devices.json").write_text(json.dumps({"devices": {DID: entry}}))
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor.runtime_credentials.ensure_device(did=DID, model=MODEL, localkey=LOCALKEY)
    return TestClient(supervisor.app), supervisor


@pytest.fixture
def stack(tmp_path):
    return make_stack(tmp_path, {"secret": SECRET, "duid": DUID})


@pytest.mark.parametrize(
    "token,password",
    [(TOKEN, "01a3fc9993655075ecef7cabcf76af48"), ("12345678", "cde0a3149b622a8c642008273eb40eed")],
)
def test_mqtt_credentials_match_firmware_trace(token, password):
    assert mqtt_credentials(DUID, LOCALKEY, SESSION, token) == {
        "client_id": "4d12f0da94689dbb",
        "username": "943561986905f676",
        "password": password,
    }


@pytest.mark.parametrize("prefix", ["", "/.roborock.com"])
def test_region_answers_with_aes(stack, prefix):
    client, _ = stack
    response = client.get(f"{prefix}/b/region?{REGION_QUERY}", headers=HEADERS)
    assert response.status_code == 200
    assert decrypt(response) == {
        "apiUrl": "https://api-roborock.example.com:8443",
        "mqttUrl": "ssl://api-roborock.example.com:9443",
    }


def test_nc_returns_cloud_duid_and_stores_robot_mqtt_login(stack):
    client, supervisor = stack
    response = client.post(
        "/.roborock.com/b/nc",
        content=NC_BODY,
        headers={**HEADERS, "content-type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 200
    assert decrypt(response) == {"k": LOCALKEY, "d": DUID}
    device = supervisor.runtime_credentials.resolve_device(did=DID)
    assert device["duid"] == DUID
    assert device["device_mqtt_usr"] == "943561986905f676"
    assert device["device_mqtt_pass"] == "01a3fc9993655075ecef7cabcf76af48"


def test_nc_without_imported_duid_falls_back_to_did(tmp_path):
    client, _ = make_stack(tmp_path, {"secret": SECRET})
    response = client.post(
        "/b/nc", content=NC_BODY, headers={**HEADERS, "content-type": "application/x-www-form-urlencoded"}
    )
    assert decrypt(response) == {"k": LOCALKEY, "d": DID}


def test_other_dids_keep_the_v1_answer(stack):
    client, _ = stack
    response = client.get("/b/region?d=987654321&m=roborock.vacuum.a15", headers=HEADERS)
    assert response.status_code == 200
    assert "apiUrl" in json.dumps(response.json())


def test_topics_with_a_duid_resolve_the_device(tmp_path):
    store = RuntimeCredentialsStore(tmp_path / "creds.json")
    store.ensure_device(did=DID, duid=DUID, model=MODEL, localkey=LOCALKEY)
    assert store.localkey_for_topic(f"rr/d/o/{DUID}/943561986905f676") == LOCALKEY
    store.record_mqtt_topic(topic=f"rr/d/o/{DUID}/943561986905f676")
    assert [device["did"] for device in store.devices()] == [DID]


def test_encrypt_result_rejects_short_secrets():
    with pytest.raises(ValueError):
        encrypt_result("short", NONCE, {})


def test_import_writes_secret_and_optional_duid(tmp_path: Path):
    device_json = tmp_path / "device.json"
    device_json.write_text(json.dumps({"did": int(DID), "secret": SECRET, "model": MODEL}))
    iot_json = tmp_path / "iot.json"
    iot_json.write_text(json.dumps({"duid": DUID}))
    output = tmp_path / "state" / "b01_devices.json"

    assert import_device(device_json, output) == DID
    assert json.loads(output.read_text())["devices"][DID] == {"secret": SECRET, "model": MODEL}
    import_device(device_json, output, iot_json)
    assert json.loads(output.read_text())["devices"][DID]["duid"] == DUID
