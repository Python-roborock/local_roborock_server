import json
from pathlib import Path

import pytest

from roborock_local_server.bundled_backend.shared import runtime_credentials
from roborock_local_server.bundled_backend.shared.runtime_credentials import RuntimeCredentialsStore


def test_ensure_device_merges_split_did_and_duid_records(tmp_path: Path) -> None:
    credentials_path = tmp_path / "runtime_credentials.json"
    credentials_path.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "devices": [
                    {
                        "did": "1103821560705",
                        "duid": "",
                        "name": "",
                        "model": "",
                        "product_id": "",
                        "localkey": "",
                        "local_key_source": "",
                        "device_mqtt_usr": "mqtt-user-a",
                        "device_mqtt_pass": "",
                        "updated_at": "2026-03-16T00:22:31.225097+00:00",
                        "last_nc_at": "",
                        "last_mqtt_seen_at": "2026-03-16T00:22:31.225063+00:00",
                    },
                    {
                        "did": "",
                        "duid": "cloud-q7-a",
                        "name": "Q7 Upstairs",
                        "model": "roborock.vacuum.sc05",
                        "product_id": "product-q7-a",
                        "localkey": "local-key-a",
                        "local_key_source": "inventory",
                        "device_mqtt_usr": "",
                        "device_mqtt_pass": "",
                        "updated_at": "2026-03-16T00:22:20.199941+00:00",
                        "last_nc_at": "",
                        "last_mqtt_seen_at": "",
                    },
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    store = RuntimeCredentialsStore(credentials_path)
    merged = store.ensure_device(
        did="1103821560705",
        duid="cloud-q7-a",
        device_mqtt_usr="mqtt-user-a",
        device_mqtt_pass="mqtt-pass-a",
        assign_localkey=False,
    )

    devices = store.devices()
    assert len(devices) == 1
    assert devices[0]["did"] == "1103821560705"
    assert devices[0]["duid"] == "cloud-q7-a"
    assert devices[0]["name"] == "Q7 Upstairs"
    assert devices[0]["model"] == "roborock.vacuum.sc05"
    assert devices[0]["product_id"] == "product-q7-a"
    assert devices[0]["localkey"] == "local-key-a"
    assert devices[0]["device_mqtt_usr"] == "mqtt-user-a"
    assert devices[0]["device_mqtt_pass"] == "mqtt-pass-a"
    assert merged["duid"] == "cloud-q7-a"


TOPIC = "rr/d/i/1001/robot_user"


def _saved_device(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["devices"][0]


@pytest.fixture
def seen_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A store with one robot that has published once, a settable clock and a count of saves."""
    clock = {"now": 1000.0}
    times = iter(f"2027-01-01T00:{n // 60:02d}:{n % 60:02d}+00:00" for n in range(3600))
    monkeypatch.setattr(runtime_credentials.time, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(runtime_credentials, "utcnow_iso", lambda: next(times))
    path = tmp_path / "runtime_credentials.json"
    store = RuntimeCredentialsStore(path)
    store.ensure_device(did="1001", duid="robot", localkey="0123456789abcdef", device_mqtt_usr="robot_user")
    store.record_mqtt_topic(topic=TOPIC)
    saves: list[int] = []
    save = store._save_locked
    monkeypatch.setattr(store, "_save_locked", lambda: (saves.append(1), save()))
    return store, path, clock, saves


def test_the_first_message_of_a_robot_is_saved_at_once(seen_store) -> None:
    store, path, _clock, _saves = seen_store
    assert _saved_device(path)["last_mqtt_seen_at"] == store.resolve_device(did="1001")["last_mqtt_seen_at"] != ""


def test_a_busy_robot_does_not_rewrite_the_file_with_every_message(seen_store) -> None:
    store, path, clock, saves = seen_store
    first = _saved_device(path)["last_mqtt_seen_at"]
    for _ in range(50):
        store.record_mqtt_topic(topic=TOPIC)
    assert saves == [] and _saved_device(path)["last_mqtt_seen_at"] == first
    assert store.resolve_device(did="1001")["last_mqtt_seen_at"] > first

    clock["now"] += runtime_credentials.LAST_SEEN_SAVE_INTERVAL_S
    store.record_mqtt_topic(topic=TOPIC)
    assert len(saves) == 1
    assert _saved_device(path)["last_mqtt_seen_at"] == store.resolve_device(did="1001")["last_mqtt_seen_at"]


def test_changed_credentials_are_saved_at_once(seen_store) -> None:
    store, path, _clock, saves = seen_store
    store.record_mqtt_topic(topic="rr/d/i/1001/new_user")
    assert len(saves) == 1 and _saved_device(path)["device_mqtt_usr"] == "new_user"
    store.ensure_device(did="1001", localkey="fedcba9876543210")
    assert len(saves) == 2 and _saved_device(path)["localkey"] == "fedcba9876543210"


def test_flush_saves_a_pending_last_seen_time_once(seen_store) -> None:
    store, path, _clock, saves = seen_store
    store.record_mqtt_topic(topic=TOPIC)
    store.flush()
    store.flush()
    assert len(saves) == 1
    assert _saved_device(path)["last_mqtt_seen_at"] == store.resolve_device(did="1001")["last_mqtt_seen_at"]


def test_an_interrupted_save_keeps_the_previous_file(seen_store, monkeypatch: pytest.MonkeyPatch) -> None:
    store, path, _clock, _saves = seen_store
    before = path.read_bytes()

    def fail(_descriptor: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(runtime_credentials.os, "fsync", fail)
    with pytest.raises(OSError, match="disk full"):
        store.ensure_device(did="1001", name="Renamed")
    assert path.read_bytes() == before
    assert [p.name for p in path.parent.iterdir()] == [path.name]


def test_a_save_keeps_the_file_mode(seen_store) -> None:
    store, path, _clock, _saves = seen_store
    path.chmod(0o640)
    mode = path.stat().st_mode
    store.ensure_device(did="1001", name="Renamed")
    assert path.stat().st_mode == mode
