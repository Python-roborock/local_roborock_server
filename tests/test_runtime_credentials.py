import json
import logging
from pathlib import Path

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


def _write_credentials_file(path: Path, devices: list[dict]) -> None:
    path.write_text(
        json.dumps({"schema_version": 2, "devices": devices}) + "\n",
        encoding="utf-8",
    )


def _stale_duplicate_device_records() -> list[dict]:
    # Issue #222's runtime_credentials.json: a blind-onboarding record keyed by
    # a placeholder duid (duid == did) that learned MQTT credentials, plus a
    # later cloud-import record that shares the same did.
    return [
        {
            "did": "1103821560705",
            "duid": "1103821560705",
            "name": "",
            "model": "roborock.vacuum.a226",
            "product_id": "",
            "localkey": "blind-local-key",
            "local_key_source": "server_assigned",
            "device_mqtt_usr": "old-mqtt-user",
            "device_mqtt_pass": "old-mqtt-pass",
            "updated_at": "2026-04-01T00:00:00+00:00",
            "last_nc_at": "2026-04-01T00:00:00+00:00",
            "last_mqtt_seen_at": "2026-04-01T00:05:00+00:00",
        },
        {
            "did": "1103821560705",
            "duid": "cloud-duid-a226",
            "name": "TestVac",
            "model": "roborock.vacuum.a226",
            "product_id": "product-a226",
            "localkey": "cloud-local-key",
            "local_key_source": "inventory_cloud",
            "device_mqtt_usr": "",
            "device_mqtt_pass": "",
            "updated_at": "2026-04-02T00:00:00+00:00",
            "last_nc_at": "",
            "last_mqtt_seen_at": "",
        },
    ]


def test_load_merges_stale_duplicate_did_entries(tmp_path: Path) -> None:
    # Issue #222: a corrupted store must self-heal on load. The record with the
    # real cloud duid wins as the base; the stale credentials stay valid until
    # re-onboarding. The merge does not move the local key: the cloud/inventory
    # key wins, the same rule sync_inventory enforces on every refresh.
    credentials_path = tmp_path / "runtime_credentials.json"
    _write_credentials_file(credentials_path, _stale_duplicate_device_records())

    store = RuntimeCredentialsStore(credentials_path)
    devices = store.devices()
    assert len(devices) == 1
    merged = devices[0]
    assert merged["did"] == "1103821560705"
    assert merged["duid"] == "cloud-duid-a226"
    assert merged["name"] == "TestVac"
    assert merged["device_mqtt_usr"] == "old-mqtt-user"
    assert merged["device_mqtt_pass"] == "old-mqtt-pass"
    assert merged["localkey"] == "cloud-local-key"
    assert merged["local_key_source"] == "inventory_cloud"
    assert merged["last_mqtt_seen_at"] == "2026-04-01T00:05:00+00:00"

    # The healed state is persisted, so the duplicate does not come back.
    reloaded = json.loads(credentials_path.read_text(encoding="utf-8"))
    assert len(reloaded["devices"]) == 1


def test_sync_inventory_does_not_duplicate_a_did(tmp_path: Path) -> None:
    # Issue #222's duplicate-birth path: sync_inventory assigns a did from the
    # key state to a newly imported cloud record even though an existing record
    # already holds that did. The store must merge instead of duplicating.
    credentials_path = tmp_path / "runtime_credentials.json"
    _write_credentials_file(
        credentials_path,
        [_stale_duplicate_device_records()[0]],
    )
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-duid-a226",
                        "name": "TestVac",
                        "model": "roborock.vacuum.a226",
                        "product_id": "product-a226",
                        "local_key": "cloud-local-key",
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    key_state_path = tmp_path / "device_key_state.json"
    key_state_path.write_text(
        json.dumps(
            {
                "devices": {
                    "1103821560705": {
                        "modulus_hex": "ab",
                        "pid": "roborock.vacuum.a226",
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    store = RuntimeCredentialsStore(
        credentials_path,
        inventory_path=inventory_path,
        key_state_file=key_state_path,
    )
    store.sync_inventory()

    devices = store.devices()
    assert len(devices) == 1
    merged = devices[0]
    assert merged["did"] == "1103821560705"
    assert merged["duid"] == "cloud-duid-a226"
    assert merged["device_mqtt_usr"] == "old-mqtt-user"
    assert merged["device_mqtt_pass"] == "old-mqtt-pass"
    # The merge never moves the local key: the inventory/cloud key wins.
    assert merged["localkey"] == "cloud-local-key"
    assert merged["local_key_source"] == "inventory_cloud"


def test_load_merges_more_than_two_records_sharing_a_did(tmp_path: Path) -> None:
    # Three records sharing one did (two blind-onboarding placeholders plus a
    # cloud import) must collapse into a single record without index errors.
    # The most recently updated placeholder's credentials are the ones the
    # vacuum is most likely presenting, so they win over the older pair, and
    # the local key stays the cloud/inventory one (the merge never moves it).
    credentials_path = tmp_path / "runtime_credentials.json"
    _write_credentials_file(
        credentials_path,
        [
            {
                "did": "1103821560705",
                "duid": "1103821560705",
                "name": "",
                "model": "roborock.vacuum.a226",
                "product_id": "",
                "localkey": "first-blind-key",
                "local_key_source": "server_assigned",
                "device_mqtt_usr": "first-user",
                "device_mqtt_pass": "first-pass",
                "updated_at": "2026-04-01T00:00:00+00:00",
                "last_nc_at": "",
                "last_mqtt_seen_at": "",
            },
            {
                "did": "1103821560705",
                "duid": "1103821560705",
                "name": "",
                "model": "roborock.vacuum.a226",
                "product_id": "",
                "localkey": "second-blind-key",
                "local_key_source": "server_assigned",
                "device_mqtt_usr": "second-user",
                "device_mqtt_pass": "second-pass",
                "updated_at": "2026-04-01T01:00:00+00:00",
                "last_nc_at": "",
                "last_mqtt_seen_at": "",
            },
            {
                "did": "1103821560705",
                "duid": "cloud-duid-a226",
                "name": "TestVac",
                "model": "roborock.vacuum.a226",
                "product_id": "product-a226",
                "localkey": "cloud-local-key",
                "local_key_source": "inventory_cloud",
                "device_mqtt_usr": "",
                "device_mqtt_pass": "",
                "updated_at": "2026-04-02T00:00:00+00:00",
                "last_nc_at": "",
                "last_mqtt_seen_at": "",
            },
        ],
    )

    store = RuntimeCredentialsStore(credentials_path)
    devices = store.devices()
    assert len(devices) == 1
    merged = devices[0]
    assert merged["did"] == "1103821560705"
    assert merged["duid"] == "cloud-duid-a226"
    assert merged["name"] == "TestVac"
    assert merged["device_mqtt_usr"] == "second-user"
    assert merged["device_mqtt_pass"] == "second-pass"
    assert merged["localkey"] == "cloud-local-key"
    assert merged["local_key_source"] == "inventory_cloud"


def test_confirm_device_mqtt_credentials_can_replace_stale_credentials(tmp_path: Path) -> None:
    credentials_path = tmp_path / "runtime_credentials.json"
    _write_credentials_file(
        credentials_path,
        [
            {
                "did": "1103821560705",
                "duid": "cloud-duid-a226",
                "device_mqtt_usr": "old-mqtt-user",
                "device_mqtt_pass": "old-mqtt-pass",
            }
        ],
    )
    store = RuntimeCredentialsStore(credentials_path)

    # Default behaviour is unchanged: refuse to overwrite different credentials.
    refused = store.confirm_device_mqtt_credentials(
        did="1103821560705",
        duid="cloud-duid-a226",
        username="new-mqtt-user",
        password="new-mqtt-pass",
    )
    assert refused is None

    replaced = store.confirm_device_mqtt_credentials(
        did="1103821560705",
        duid="cloud-duid-a226",
        username="new-mqtt-user",
        password="new-mqtt-pass",
        allow_replace=True,
    )
    assert replaced is not None
    assert replaced["device_mqtt_usr"] == "new-mqtt-user"
    assert replaced["device_mqtt_pass"] == "new-mqtt-pass"

    device = store.resolve_device(did="1103821560705")
    assert device is not None
    assert device["device_mqtt_usr"] == "new-mqtt-user"
    assert device["device_mqtt_pass"] == "new-mqtt-pass"


def test_sync_inventory_key_rule_is_stable_across_syncs_and_restart(tmp_path: Path) -> None:
    # Regression for the review on this PR: the local key must follow one
    # rule everywhere — the cloud/inventory key wins, exactly like
    # sync_inventory enforces on every refresh. A key moved by the merge
    # would be silently reverted by the next sync (which runs on every
    # startup), so the merge must not move it at all, and the stale
    # credentials must survive repeated syncs and a store restart.
    credentials_path = tmp_path / "runtime_credentials.json"
    _write_credentials_file(credentials_path, _stale_duplicate_device_records())
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(
        json.dumps(
            {
                "devices": [
                    {
                        "duid": "cloud-duid-a226",
                        "name": "TestVac",
                        "model": "roborock.vacuum.a226",
                        "product_id": "product-a226",
                        "local_key": "cloud-local-key",
                    }
                ]
            }
        )
        + "\n",
        encoding="utf-8",
    )
    key_state_path = tmp_path / "device_key_state.json"
    key_state_path.write_text(
        json.dumps(
            {
                "devices": {
                    "1103821560705": {
                        "modulus_hex": "ab",
                        "pid": "roborock.vacuum.a226",
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )

    store = RuntimeCredentialsStore(
        credentials_path,
        inventory_path=inventory_path,
        key_state_file=key_state_path,
    )
    # The merge on load does not move the key: the cloud record's key is
    # already in place, and the stale credentials survived the merge.
    devices = store.devices()
    assert len(devices) == 1
    assert devices[0]["device_mqtt_usr"] == "old-mqtt-user"
    assert devices[0]["device_mqtt_pass"] == "old-mqtt-pass"
    assert devices[0]["localkey"] == "cloud-local-key"
    assert devices[0]["local_key_source"] == "inventory_cloud"

    # Repeated syncs (every startup and inventory refresh triggers one)
    # leave the key and the credentials untouched.
    store.sync_inventory()
    store.sync_inventory()
    devices = store.devices()
    assert len(devices) == 1
    assert devices[0]["device_mqtt_usr"] == "old-mqtt-user"
    assert devices[0]["device_mqtt_pass"] == "old-mqtt-pass"
    assert devices[0]["localkey"] == "cloud-local-key"
    assert devices[0]["local_key_source"] == "inventory_cloud"

    # A restart reloads the same healed state.
    restarted = RuntimeCredentialsStore(
        credentials_path,
        inventory_path=inventory_path,
        key_state_file=key_state_path,
    )
    devices = restarted.devices()
    assert len(devices) == 1
    assert devices[0]["duid"] == "cloud-duid-a226"
    assert devices[0]["device_mqtt_usr"] == "old-mqtt-user"
    assert devices[0]["device_mqtt_pass"] == "old-mqtt-pass"
    assert devices[0]["localkey"] == "cloud-local-key"
    assert devices[0]["local_key_source"] == "inventory_cloud"


def test_dedupe_keeps_two_real_duid_records_sharing_a_did(tmp_path: Path, caplog) -> None:
    # Regression for the review on this PR: sync_inventory assigns the did by
    # model and can give a newly imported cloud device the did of a different,
    # already-paired vacuum. Merging two distinct real duids would delete one
    # device's identity, so both records must be kept and the clash logged.
    credentials_path = tmp_path / "runtime_credentials.json"
    _write_credentials_file(
        credentials_path,
        [
            {
                "did": "1103821560705",
                "duid": "duid-vacuum-x",
                "name": "Vacuum X",
                "model": "roborock.vacuum.a226",
                "product_id": "product-a226",
                "localkey": "key-x",
                "local_key_source": "server_assigned",
                "device_mqtt_usr": "user-x",
                "device_mqtt_pass": "pass-x",
                "updated_at": "2026-04-01T00:00:00+00:00",
                "last_nc_at": "",
                "last_mqtt_seen_at": "",
            },
            {
                "did": "1103821560705",
                "duid": "duid-vacuum-y",
                "name": "Vacuum Y",
                "model": "roborock.vacuum.a226",
                "product_id": "product-a226",
                "localkey": "key-y",
                "local_key_source": "inventory_cloud",
                "device_mqtt_usr": "user-y",
                "device_mqtt_pass": "pass-y",
                "updated_at": "2026-04-02T00:00:00+00:00",
                "last_nc_at": "",
                "last_mqtt_seen_at": "",
            },
        ],
    )

    with caplog.at_level(logging.WARNING):
        store = RuntimeCredentialsStore(credentials_path)

    devices = store.devices()
    assert len(devices) == 2
    by_duid = {device["duid"]: device for device in devices}
    assert by_duid["duid-vacuum-x"]["device_mqtt_usr"] == "user-x"
    assert by_duid["duid-vacuum-x"]["localkey"] == "key-x"
    assert by_duid["duid-vacuum-y"]["device_mqtt_usr"] == "user-y"
    assert by_duid["duid-vacuum-y"]["localkey"] == "key-y"
    assert "1103821560705" in caplog.text
