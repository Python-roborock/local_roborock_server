import json
import os
from pathlib import Path

import pytest

from roborock_local_server.admin_settings import AdminSettingsStore

CONFIG_DEFAULTS = {"protocol_auth_enabled": True, "new_connections_enabled": True}


def test_without_stored_value_the_config_value_is_used(tmp_path: Path) -> None:
    store = AdminSettingsStore(tmp_path / "admin_settings.json", CONFIG_DEFAULTS)
    assert store.effective("protocol_auth_enabled", True) is True
    assert store.effective("new_connections_enabled", False) is False
    assert not store.path.exists()


def test_stored_value_applies_only_while_config_value_is_unchanged(tmp_path: Path) -> None:
    path = tmp_path / "state" / "admin_settings.json"
    AdminSettingsStore(path, CONFIG_DEFAULTS).set("new_connections_enabled", False, config_value=True)

    reloaded = AdminSettingsStore(path, CONFIG_DEFAULTS)
    assert reloaded.effective("new_connections_enabled", True) is False
    assert reloaded.effective("new_connections_enabled", False) is False
    assert reloaded.effective("protocol_auth_enabled", True) is True
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "new_connections_enabled": {"config_value": True, "value": False},
    }
    assert [entry.name for entry in path.parent.iterdir()] == ["admin_settings.json"]


def test_unknown_setting_names_are_rejected(tmp_path: Path) -> None:
    store = AdminSettingsStore(tmp_path / "admin_settings.json", CONFIG_DEFAULTS)
    with pytest.raises(KeyError):
        store.set("session_ttl_seconds", True, config_value=False)


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        '{"protocol_auth_enabled": {"value": "false", "config_value": true}}',
        '{"protocol_auth_enabled": {"value": false}}',
    ],
)
def test_invalid_file_fails_loudly_instead_of_reopening_access(tmp_path: Path, content: str) -> None:
    path = tmp_path / "admin_settings.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="admin_settings.json"):
        AdminSettingsStore(path, CONFIG_DEFAULTS)


def test_stale_value_is_discarded_when_config_changes(tmp_path: Path) -> None:
    path = tmp_path / "admin_settings.json"
    AdminSettingsStore(path, CONFIG_DEFAULTS).set("new_connections_enabled", False, config_value=True)

    changed = {**CONFIG_DEFAULTS, "new_connections_enabled": False}
    assert AdminSettingsStore(path, changed).effective("new_connections_enabled", False) is False
    assert json.loads(path.read_text(encoding="utf-8")) == {}

    assert AdminSettingsStore(path, CONFIG_DEFAULTS).effective("new_connections_enabled", True) is True


def test_rename_is_flushed_to_disk(tmp_path: Path, monkeypatch) -> None:
    events: list[str] = []
    real_replace = os.replace
    real_fsync = os.fsync

    def replace(source, destination):
        events.append("replace")
        real_replace(source, destination)

    def fsync(descriptor):
        events.append("fsync")
        real_fsync(descriptor)

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(os, "fsync", fsync)

    AdminSettingsStore(tmp_path / "admin_settings.json", CONFIG_DEFAULTS).set(
        "new_connections_enabled", False, config_value=True
    )

    # The directory is not synced on Windows; see test_directory_sync_is_skipped_on_windows.
    assert events == (["fsync", "replace"] if os.name == "nt" else ["fsync", "replace", "fsync"])


def test_directory_sync_is_skipped_on_windows(tmp_path: Path, monkeypatch) -> None:
    store = AdminSettingsStore(tmp_path / "admin_settings.json", CONFIG_DEFAULTS)

    def refuse_directory(path, flags, *args, **kwargs):
        raise PermissionError(13, "Permission denied", str(path))

    # Only the helper runs while os.name is patched: pathlib picks its
    # Windows flavour from os.name, so the rest of the store cannot run here.
    with monkeypatch.context() as patch:
        patch.setattr(os, "open", refuse_directory)
        patch.setattr(os, "name", "nt")
        store._sync_directory()

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", refuse_directory)
        patch.setattr(os, "name", "posix")
        with pytest.raises(PermissionError):
            store._sync_directory()


def test_failed_directory_sync_keeps_memory_and_file_in_step(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "admin_settings.json"
    store = AdminSettingsStore(path, CONFIG_DEFAULTS)

    def failing_sync() -> None:
        raise OSError(5, "directory fsync failed")

    monkeypatch.setattr(store, "_sync_directory", failing_sync)
    with pytest.raises(OSError):
        store.set("new_connections_enabled", False, config_value=True)
    assert store.effective("new_connections_enabled", True) is False

    monkeypatch.undo()
    store.set("protocol_auth_enabled", False, config_value=True)
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "new_connections_enabled": {"config_value": True, "value": False},
        "protocol_auth_enabled": {"config_value": True, "value": False},
    }
