import os

import pytest

from roborock_local_server.security import restrict_runtime_file_modes


@pytest.mark.skipif(os.name == "nt", reason="POSIX umask only")
def test_restrict_runtime_file_modes_sets_umask():
    old = os.umask(0o022)
    try:
        restrict_runtime_file_modes()
        # os.umask returns the previous value: assert the restrictive one is in effect.
        assert os.umask(0o077) == 0o077
    finally:
        os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX umask only")
def test_default_mode_writes_become_private(tmp_path):
    # runtime_credentials._save_locked, protocol_auth._persist_session_records_locked
    # and the jsonl handlers all create files with the process-default mode, so the
    # umask is the one control that covers every writer.
    old = os.umask(0o022)
    try:
        restrict_runtime_file_modes()
        target = tmp_path / "runtime_credentials.json"
        target.write_text("{}\n", encoding="utf-8")  # Path.write_text, as the stores use
        assert target.stat().st_mode & 0o777 == 0o600
    finally:
        os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX umask only")
def test_run_server_applies_umask_before_config_load(monkeypatch, tmp_path):
    # Regression test for the missing import: run_server() used to call
    # restrict_runtime_file_modes() without importing it, so it crashed with
    # NameError before any config was read. A sentinel from load_config proves
    # the umask step ran first.
    import asyncio

    from roborock_local_server import server

    def _raise_sentinel(*args, **kwargs):
        raise RuntimeError("sentinel")

    monkeypatch.setattr(server, "load_config", _raise_sentinel)

    old = os.umask(0o022)
    try:
        with pytest.raises(RuntimeError, match="sentinel"):
            asyncio.run(server.run_server(config_file=tmp_path / "missing.toml"))
        assert os.umask(0o022) == 0o077  # applied before load_config raised
    finally:
        os.umask(old)


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes only")
def test_startup_hardening_tightens_files_from_older_installs(tmp_path):
    # Upgraded installs keep world-readable files written by an older version:
    # Path.write_text truncates in place, so the old mode survives. The startup
    # pass must chmod what already exists.
    from roborock_local_server.config import AppPaths
    from roborock_local_server.security import harden_existing_runtime_files

    data = tmp_path / "data"
    runtime = data / "runtime"
    state = data / "state"
    acme = data / "acme"
    certs = data / "certs"
    for directory in (runtime, state, acme, certs):
        directory.mkdir(parents=True)

    credentials = state / "runtime_credentials.json"
    credentials.write_text("{}\n", encoding="utf-8")
    credentials.chmod(0o644)
    trace = runtime / "decompiled_http.jsonl"
    trace.write_text("{}\n", encoding="utf-8")
    trace.chmod(0o644)
    trace_backup = runtime / "decompiled_http.jsonl.1"
    trace_backup.write_text("{}\n", encoding="utf-8")
    trace_backup.chmod(0o644)
    state.chmod(0o755)

    paths = AppPaths(
        config_file=tmp_path / "config.toml",
        data_dir=data,
        runtime_dir=runtime,
        state_dir=state,
        certs_dir=certs,
        acme_dir=acme,
        inventory_path=state / "inventory.json",
        cloud_snapshot_path=state / "cloud_snapshot.json",
        protocol_auth_sessions_path=state / "protocol_auth_sessions.json",
        runtime_credentials_path=credentials,
        device_key_state_path=state / "device_key_state.json",
        http_jsonl_path=trace,
        mqtt_jsonl_path=runtime / "decompiled_mqtt.jsonl",
        cloudflare_token_file=state / "cloudflare_token",
        acme_eab_kid_file=state / "acme_eab_kid",
        acme_eab_hmac_key_file=state / "acme_eab_hmac_key",
        cert_file=certs / "fullchain.pem",
        key_file=certs / "privkey.pem",
    )

    harden_existing_runtime_files(paths)

    assert credentials.stat().st_mode & 0o777 == 0o600
    assert trace.stat().st_mode & 0o777 == 0o600
    assert trace_backup.stat().st_mode & 0o777 == 0o600
    assert (state.stat().st_mode & 0o777) == 0o700
    assert (runtime.stat().st_mode & 0o777) == 0o700
