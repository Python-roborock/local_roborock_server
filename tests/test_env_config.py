from __future__ import annotations

from pathlib import Path
import tomllib

import pytest

from roborock_local_server.env_config import SecretPaths, has_env_config, write_config_from_env

_BASE_ENV = {
    "ROBOROCK_SERVER_STACK_FQDN": "api-roborock.example.com",
    "ROBOROCK_SERVER_TLS_MODE": "provided",
    "ROBOROCK_SERVER_CERT_FILE": "/ssl/fullchain.pem",
    "ROBOROCK_SERVER_KEY_FILE": "/ssl/privkey.pem",
    "ROBOROCK_SERVER_ADMIN_PASSWORD": "super-secret-password",
    "ROBOROCK_SERVER_PROTOCOL_LOGIN_EMAIL": "user@example.com",
    "ROBOROCK_SERVER_PROTOCOL_LOGIN_PIN": "123456",
}


def test_has_env_config_requires_stack_fqdn() -> None:
    assert has_env_config({}) is False
    assert has_env_config({"ROBOROCK_SERVER_STACK_FQDN": "api-roborock.example.com"}) is True


def test_write_config_from_env_provided_tls(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"

    write_config_from_env(_BASE_ENV, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["network"]["stack_fqdn"] == "api-roborock.example.com"
    assert parsed["network"]["listener_mode"] == "local_tls"
    assert parsed["network"]["https_port"] == 555
    assert parsed["network"]["mqtt_tls_port"] == 8881
    assert parsed["network"]["advertised_https_port"] == 555
    assert parsed["network"]["advertised_mqtt_tls_port"] == 8881
    assert parsed["network"]["trusted_proxies"] == ["127.0.0.1", "::1"]
    assert parsed["broker"]["mode"] == "embedded"
    assert parsed["broker"]["host"] == "127.0.0.1"
    assert parsed["broker"]["port"] == 18830
    assert parsed["tls"]["mode"] == "provided"
    assert parsed["tls"]["cert_file"] == "/ssl/fullchain.pem"
    assert parsed["tls"]["key_file"] == "/ssl/privkey.pem"
    assert parsed["admin"]["protocol_auth_enabled"] is True
    assert parsed["admin"]["new_connections_enabled"] is True
    assert parsed["admin"]["protocol_login_email"] == "user@example.com"
    assert len(str(parsed["admin"]["session_secret"])) >= 24
    assert str(parsed["admin"]["password_hash"]).startswith("pbkdf2_sha256$")
    assert str(parsed["admin"]["protocol_login_pin_hash"]).startswith("pbkdf2_sha256$")


def test_write_config_from_env_reverse_proxy_ports(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_ADVERTISED_HTTPS_PORT"] = "443"
    env["ROBOROCK_SERVER_ADVERTISED_MQTT_TLS_PORT"] = "8883"

    write_config_from_env(env, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["network"]["https_port"] == 555
    assert parsed["network"]["advertised_https_port"] == 443
    assert parsed["network"]["advertised_mqtt_tls_port"] == 8883


def test_write_config_from_env_external_tls_requires_provided(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_LISTENER_MODE"] = "external_tls"
    env["ROBOROCK_SERVER_TLS_MODE"] = "cloudflare_acme"
    del env["ROBOROCK_SERVER_CERT_FILE"]
    del env["ROBOROCK_SERVER_KEY_FILE"]

    with pytest.raises(ValueError, match="external_tls"):
        write_config_from_env(env, config_path=config_path)


def test_write_config_from_env_external_broker_requires_host(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_BROKER_MODE"] = "external"

    with pytest.raises(ValueError, match="BROKER_HOST"):
        write_config_from_env(env, config_path=config_path)


def test_write_config_from_env_external_broker(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_BROKER_MODE"] = "external"
    env["ROBOROCK_SERVER_BROKER_HOST"] = "mqtt.internal"

    write_config_from_env(env, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["broker"]["mode"] == "external"
    assert parsed["broker"]["host"] == "mqtt.internal"
    assert parsed["broker"]["port"] == 1883


def test_write_config_from_env_cloudflare_writes_secret(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "run" / "secrets" / "cloudflare_token"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_TLS_MODE"] = "cloudflare_acme"
    env["ROBOROCK_SERVER_TLS_BASE_DOMAIN"] = "example.com"
    env["ROBOROCK_SERVER_TLS_EMAIL"] = "acme@example.com"
    env["ROBOROCK_SERVER_CLOUDFLARE_TOKEN"] = "cloudflare-token-123"
    del env["ROBOROCK_SERVER_CERT_FILE"]
    del env["ROBOROCK_SERVER_KEY_FILE"]

    write_config_from_env(
        env,
        config_path=config_path,
        secret_paths=SecretPaths(cloudflare_token_file=token_path),
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["tls"]["mode"] == "cloudflare_acme"
    assert parsed["tls"]["base_domain"] == "example.com"
    assert parsed["tls"]["cloudflare_token_file"] == str(token_path)
    assert token_path.read_text(encoding="utf-8") == "cloudflare-token-123"


def test_write_config_from_env_cloudflare_token_file_override_skips_write(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    existing_token_path = tmp_path / "existing-token"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_TLS_MODE"] = "cloudflare_acme"
    env["ROBOROCK_SERVER_TLS_BASE_DOMAIN"] = "example.com"
    env["ROBOROCK_SERVER_TLS_EMAIL"] = "acme@example.com"
    env["ROBOROCK_SERVER_CLOUDFLARE_TOKEN_FILE"] = str(existing_token_path)
    del env["ROBOROCK_SERVER_CERT_FILE"]
    del env["ROBOROCK_SERVER_KEY_FILE"]

    write_config_from_env(env, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["tls"]["cloudflare_token_file"] == str(existing_token_path)
    assert existing_token_path.exists() is False


def test_write_config_from_env_actalis_requires_eab(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_TLS_MODE"] = "cloudflare_acme"
    env["ROBOROCK_SERVER_TLS_BASE_DOMAIN"] = "example.com"
    env["ROBOROCK_SERVER_TLS_EMAIL"] = "acme@example.com"
    env["ROBOROCK_SERVER_ACME_SERVER"] = "actalis"
    env["ROBOROCK_SERVER_CLOUDFLARE_TOKEN"] = "cloudflare-token-123"
    del env["ROBOROCK_SERVER_CERT_FILE"]
    del env["ROBOROCK_SERVER_KEY_FILE"]

    with pytest.raises(ValueError, match="ACME_EAB_KID"):
        write_config_from_env(env, config_path=config_path)


def test_write_config_from_env_actalis_writes_eab(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "cloudflare_token"
    kid_path = tmp_path / "acme_eab_kid"
    hmac_path = tmp_path / "acme_eab_hmac_key"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_TLS_MODE"] = "cloudflare_acme"
    env["ROBOROCK_SERVER_TLS_BASE_DOMAIN"] = "example.com"
    env["ROBOROCK_SERVER_TLS_EMAIL"] = "acme@example.com"
    env["ROBOROCK_SERVER_ACME_SERVER"] = "actalis"
    env["ROBOROCK_SERVER_ACME_EAB_KID"] = "kid-123"
    env["ROBOROCK_SERVER_ACME_EAB_HMAC_KEY"] = "hmac-456"
    env["ROBOROCK_SERVER_CLOUDFLARE_TOKEN"] = "cloudflare-token-123"
    del env["ROBOROCK_SERVER_CERT_FILE"]
    del env["ROBOROCK_SERVER_KEY_FILE"]

    write_config_from_env(
        env,
        config_path=config_path,
        secret_paths=SecretPaths(
            cloudflare_token_file=token_path,
            acme_eab_kid_file=kid_path,
            acme_eab_hmac_key_file=hmac_path,
        ),
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["tls"]["acme_server"] == "actalis"
    assert parsed["tls"]["acme_eab_kid_file"] == str(kid_path)
    assert parsed["tls"]["acme_eab_hmac_key_file"] == str(hmac_path)
    assert kid_path.read_text(encoding="utf-8") == "kid-123"
    assert hmac_path.read_text(encoding="utf-8") == "hmac-456"


def test_write_config_from_env_rejects_partial_admin_fields(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    del env["ROBOROCK_SERVER_ADMIN_PASSWORD"]

    with pytest.raises(ValueError, match="Set all of .*ADMIN_PASSWORD.*or none of them"):
        write_config_from_env(env, config_path=config_path)


def test_write_config_from_env_omits_admin_section_when_all_admin_fields_absent(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    del env["ROBOROCK_SERVER_ADMIN_PASSWORD"]
    del env["ROBOROCK_SERVER_PROTOCOL_LOGIN_EMAIL"]
    del env["ROBOROCK_SERVER_PROTOCOL_LOGIN_PIN"]

    write_config_from_env(env, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert "admin" not in parsed
    # Network/broker/storage/tls are still fully written - the Setup Wizard
    # only needs to fill in [admin] on top of this.
    assert parsed["network"]["stack_fqdn"] == "api-roborock.example.com"
    assert parsed["tls"]["mode"] == "provided"


def test_write_config_from_env_writes_admin_section_when_all_admin_fields_present(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"

    write_config_from_env(_BASE_ENV, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["admin"]["protocol_login_email"] == "user@example.com"


def test_write_config_from_env_requires_api_prefix(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_STACK_FQDN"] = "roborock.example.com"

    with pytest.raises(ValueError, match="STACK_FQDN must start with api-"):
        write_config_from_env(env, config_path=config_path)


def test_write_config_from_env_rejects_bad_pin(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_PROTOCOL_LOGIN_PIN"] = "12"

    with pytest.raises(ValueError, match="PROTOCOL_LOGIN_PIN must be exactly 6 digits"):
        write_config_from_env(env, config_path=config_path)


def test_write_config_from_env_reuses_existing_session_secret(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"

    write_config_from_env(_BASE_ENV, config_path=config_path)
    first_secret = tomllib.loads(config_path.read_text(encoding="utf-8"))["admin"]["session_secret"]

    write_config_from_env(_BASE_ENV, config_path=config_path)
    second_secret = tomllib.loads(config_path.read_text(encoding="utf-8"))["admin"]["session_secret"]

    assert len(str(first_secret)) >= 24
    assert second_secret == first_secret


def test_write_config_from_env_trusted_proxies(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_TRUSTED_PROXIES"] = "10.0.0.0/8, 192.168.1.5"

    write_config_from_env(env, config_path=config_path)

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["network"]["trusted_proxies"] == ["10.0.0.0/8", "192.168.1.5"]


def test_write_config_from_env_rejects_invalid_trusted_proxy(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    env = dict(_BASE_ENV)
    env["ROBOROCK_SERVER_TRUSTED_PROXIES"] = "not-an-ip"

    with pytest.raises(ValueError, match="not a valid IP address"):
        write_config_from_env(env, config_path=config_path)


def test_ota_install_is_off_unless_the_env_var_turns_it_on(tmp_path: Path) -> None:
    off, on = tmp_path / "off.toml", tmp_path / "on.toml"
    write_config_from_env(_BASE_ENV, config_path=off)
    write_config_from_env({**_BASE_ENV, "ROBOROCK_SERVER_OTA_ENABLE_INSTALL": "true"}, config_path=on)

    assert tomllib.loads(off.read_text(encoding="utf-8"))["ota"]["enable_install"] is False
    assert tomllib.loads(on.read_text(encoding="utf-8"))["ota"]["enable_install"] is True


from roborock_local_server.env_config import patch_config_from_env, plan_config_patch  # noqa: E402

_CONFIG = """# my notes
[network]
stack_fqdn = "api-rr.binarycow.io"   # the server name
listener_mode = "local_tls"
https_port = 555
advertised_https_port = 555
mqtt_tls_port = 8881

[broker]
mode = "embedded"

[admin]
password_hash = "keep-me"
session_secret = "0123456789012345678901234567890123456789"

[turn]
mode = "provided"
host = "10.0.30.15"
password = "hand-written-secret"
"""


def _patched(tmp_path: Path, env: dict[str, str], text: str = _CONFIG):
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    changes = patch_config_from_env(env, config_path=path)
    return path, changes, tomllib.loads(path.read_text(encoding="utf-8"))


def test_only_the_keys_whose_variable_is_set_and_different_change(tmp_path: Path) -> None:
    env = {"ROBOROCK_SERVER_STACK_FQDN": "api-r.binarycow.io", "ROBOROCK_SERVER_HTTPS_PORT": "443", "ROBOROCK_SERVER_ADVERTISED_HTTPS_PORT": "443"}
    path, changes, parsed = _patched(tmp_path, env)

    assert parsed["network"]["stack_fqdn"] == "api-r.binarycow.io"
    assert parsed["network"]["https_port"] == 443 and parsed["network"]["advertised_https_port"] == 443
    assert parsed["network"]["mqtt_tls_port"] == 8881 and parsed["network"]["listener_mode"] == "local_tls"
    assert len(changes) == 3
    text = path.read_text(encoding="utf-8")
    assert text.startswith("# my notes") and 'password = "hand-written-secret"' in text and 'password_hash = "keep-me"' in text


def test_a_second_run_with_the_same_environment_changes_nothing(tmp_path: Path) -> None:
    env = {"ROBOROCK_SERVER_HTTPS_PORT": "443"}
    path, first, _ = _patched(tmp_path, env)
    before = path.read_text(encoding="utf-8")

    assert first and patch_config_from_env(env, config_path=path) == []
    assert path.read_text(encoding="utf-8") == before


def test_nothing_changes_without_variables(tmp_path: Path) -> None:
    path, changes, _ = _patched(tmp_path, {})
    assert changes == [] and path.read_text(encoding="utf-8") == _CONFIG


def test_the_turn_block_can_be_set_from_variables_without_touching_other_keys(tmp_path: Path) -> None:
    env = {"ROBOROCK_SERVER_TURN_PORT": "3479", "ROBOROCK_SERVER_TURN_REALM": "binarycow.io"}
    _, changes, parsed = _patched(tmp_path, env)

    assert parsed["turn"] == {"mode": "provided", "host": "10.0.30.15", "password": "hand-written-secret", "port": 3479, "realm": "binarycow.io"}
    assert len(changes) == 2


def test_a_missing_section_is_added_and_a_secret_is_not_printed(tmp_path: Path) -> None:
    text = _CONFIG.split("[turn]")[0]
    _, changes, parsed = _patched(tmp_path, {"ROBOROCK_SERVER_TURN_MODE": "provided", "ROBOROCK_SERVER_TURN_PASSWORD": "s3cret"}, text)

    assert parsed["turn"] == {"mode": "provided", "password": "s3cret"}
    assert all("s3cret" not in change for change in changes)


def test_an_invalid_variable_is_reported_and_skipped(tmp_path: Path) -> None:
    env = {"ROBOROCK_SERVER_HTTPS_PORT": "not-a-port", "ROBOROCK_SERVER_STACK_FQDN": "no-prefix.example.com", "ROBOROCK_SERVER_MQTT_TLS_PORT": "9000"}
    _, changes, parsed = _patched(tmp_path, env)

    assert parsed["network"]["https_port"] == 555 and parsed["network"]["stack_fqdn"] == "api-rr.binarycow.io"
    assert parsed["network"]["mqtt_tls_port"] == 9000
    assert sum(1 for change in changes if change.startswith("skipped")) == 2


def test_windows_line_endings_and_array_values_survive(tmp_path: Path) -> None:
    text = '[network]\r\nstack_fqdn = "api-a.example.com"\r\ntrusted_proxies = [\r\n  "127.0.0.1",\r\n  "::1",\r\n]\r\nhttps_port = 555\r\n'
    path = tmp_path / "config.toml"
    path.write_bytes(text.encode("utf-8"))
    patch_config_from_env({"ROBOROCK_SERVER_TRUSTED_PROXIES": "10.0.0.0/8", "ROBOROCK_SERVER_HTTPS_PORT": "443"}, config_path=path)

    raw = path.read_bytes().decode("utf-8")
    parsed = tomllib.loads(raw)
    assert parsed["network"]["trusted_proxies"] == ["10.0.0.0/8"] and parsed["network"]["https_port"] == 443
    assert "\r\n" in raw and "\n" not in raw.replace("\r\n", "")


def test_a_broken_file_is_left_alone(tmp_path: Path) -> None:
    broken = "[network\nhttps_port = 555\n"
    patched, changes = plan_config_patch({"ROBOROCK_SERVER_HTTPS_PORT": "443"}, broken)
    assert patched == broken and "not valid TOML" in changes[0]


def test_write_config_from_env_replaces_atomically_with_private_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    config_path = tmp_path / "config.toml"
    config_path.write_text("stale", encoding="utf-8")
    replaced: list[tuple[str, str]] = []
    real_replace = os.replace

    def spy(src: object, dst: object) -> None:
        replaced.append((Path(str(src)).name, Path(str(dst)).name))
        real_replace(src, dst)

    monkeypatch.setattr("roborock_local_server.env_config.os.replace", spy)

    write_config_from_env(_BASE_ENV, config_path=config_path)

    assert replaced == [("config.toml.tmp", "config.toml")]
    assert "api-roborock.example.com" in config_path.read_text(encoding="utf-8")
    assert not (tmp_path / "config.toml.tmp").exists()
    if os.name != "nt":
        assert config_path.stat().st_mode & 0o777 == 0o600


def test_write_private_file_fallback_keeps_0600(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import sys

    from roborock_local_server import env_config

    def _fail(*args, **kwargs):
        raise OSError("busy")

    monkeypatch.setattr(env_config.os, "replace", _fail)
    target = tmp_path / "config.toml"
    target.write_text("old", encoding="utf-8")
    os.chmod(target, 0o644)

    env_config._write_private_file(target, "new")

    assert target.read_text(encoding="utf-8") == "new"
    if sys.platform != "win32":
        assert target.stat().st_mode & 0o777 == 0o600


def test_patching_keeps_a_0600_config_private(tmp_path: Path) -> None:
    import os
    import sys

    path = tmp_path / "config.toml"
    path.write_text('[network]\nstack_fqdn = "api-rr.binarycow.io"\nhttps_port = 555\n', encoding="utf-8")
    os.chmod(path, 0o600)

    changes = patch_config_from_env({"ROBOROCK_SERVER_HTTPS_PORT": "443"}, config_path=path)

    assert changes and "https_port = 443" in path.read_text(encoding="utf-8")
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o777 == 0o600
