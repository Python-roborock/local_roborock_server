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
        metrics_bearer_token_file=state / "metrics_token",
        cert_file=certs / "fullchain.pem",
        key_file=certs / "privkey.pem",
    )

    harden_existing_runtime_files(paths)

    assert credentials.stat().st_mode & 0o777 == 0o600
    assert trace.stat().st_mode & 0o777 == 0o600
    assert trace_backup.stat().st_mode & 0o777 == 0o600
    assert (state.stat().st_mode & 0o777) == 0o700
    assert (runtime.stat().st_mode & 0o777) == 0o700


def _make_paths(tmp_path):
    from roborock_local_server.config import AppPaths

    data = tmp_path / "data"
    runtime = data / "runtime"
    state = data / "state"
    acme = data / "acme"
    certs = data / "certs"
    for directory in (runtime, state, acme, certs):
        directory.mkdir(parents=True)
    return AppPaths(
        config_file=tmp_path / "config.toml",
        data_dir=data,
        runtime_dir=runtime,
        state_dir=state,
        certs_dir=certs,
        acme_dir=acme,
        inventory_path=state / "inventory.json",
        cloud_snapshot_path=state / "cloud_snapshot.json",
        protocol_auth_sessions_path=state / "protocol_auth_sessions.json",
        runtime_credentials_path=state / "runtime_credentials.json",
        device_key_state_path=state / "device_key_state.json",
        http_jsonl_path=runtime / "decompiled_http.jsonl",
        mqtt_jsonl_path=runtime / "decompiled_mqtt.jsonl",
        cloudflare_token_file=state / "cloudflare_token",
        acme_eab_kid_file=state / "acme_eab_kid",
        acme_eab_hmac_key_file=state / "acme_eab_hmac_key",
        metrics_bearer_token_file=state / "metrics_token",
        cert_file=certs / "fullchain.pem",
        key_file=certs / "privkey.pem",
    )


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes only")
def test_startup_hardening_leaves_user_supplied_paths_alone(tmp_path):
    # key_file / cloudflare_token_file / EAB files often live on read-only mounts
    # (/ssl, /run/secrets) or belong to another service. They must not be chmodded
    # and must not abort startup.
    from roborock_local_server.security import harden_existing_runtime_files

    paths = _make_paths(tmp_path)
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    key = secrets / "privkey.pem"
    key.write_text("key\n", encoding="utf-8")
    key.chmod(0o644)
    token = secrets / "cloudflare_token"
    token.write_text("token\n", encoding="utf-8")
    token.chmod(0o644)

    from dataclasses import replace

    harden_existing_runtime_files(
        replace(paths, key_file=key, cloudflare_token_file=token)
    )

    assert key.stat().st_mode & 0o777 == 0o644
    assert token.stat().st_mode & 0o777 == 0o644


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes only")
def test_startup_hardening_skips_symlink_pointing_outside_data_dir(tmp_path):
    from roborock_local_server.security import harden_existing_runtime_files

    paths = _make_paths(tmp_path)
    outside = tmp_path / "other_service" / "creds.json"
    outside.parent.mkdir()
    outside.write_text("{}\n", encoding="utf-8")
    outside.chmod(0o644)
    link = paths.state_dir / "runtime_credentials.json"
    link.symlink_to(outside)

    harden_existing_runtime_files(paths)

    assert outside.stat().st_mode & 0o777 == 0o644


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes only")
def test_startup_hardening_logs_and_continues_when_chmod_fails(tmp_path, monkeypatch, caplog):
    # A read-only or foreign-owned file inside the data directory used to raise
    # PermissionError / OSError out of startup. It should warn and keep going.
    from roborock_local_server import security
    from roborock_local_server.security import harden_existing_runtime_files

    paths = _make_paths(tmp_path)
    credentials = paths.runtime_credentials_path
    credentials.write_text("{}\n", encoding="utf-8")
    credentials.chmod(0o644)
    trace = paths.http_jsonl_path
    trace.write_text("{}\n", encoding="utf-8")
    trace.chmod(0o644)

    real_chmod = os.chmod

    def flaky_chmod(path, mode, *args, **kwargs):
        if os.path.abspath(path) == os.path.abspath(credentials):
            raise PermissionError(1, "Operation not permitted")
        return real_chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(security.os, "chmod", flaky_chmod)

    with caplog.at_level("WARNING", logger="roborock_local_server.security"):
        harden_existing_runtime_files(paths)

    assert trace.stat().st_mode & 0o777 == 0o600
    assert any("Could not restrict permissions" in rec.message for rec in caplog.records)
