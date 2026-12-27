from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest
import yaml

from roborock_local_server.config import load_config
from roborock_local_server.ha_addon import write_config_from_home_assistant_options


def _write_options(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.parametrize("addon", ["roborock_local_server_addon", "roborock_local_server_beta_addon"])
def test_logging_options_round_trip_from_addon_schema(tmp_path, addon):
    manifest = yaml.safe_load((Path(addon) / "config.yaml").read_text())
    assert manifest["options"]["log_max_size_mb"] == 10
    assert manifest["options"]["log_backup_count"] == 3
    assert manifest["schema"]["log_max_size_mb"] == "int(1,1024)?"
    assert manifest["schema"]["log_backup_count"] == "int(0,20)?"
    options = {**manifest["options"], "stack_fqdn": "api-roborock.example.com",
               "cert_file": "cert", "key_file": "key", "admin_password": "secret",
               "protocol_login_email": "user@example.com", "protocol_login_pin": "123456",
               "log_max_size_mb": 2, "log_backup_count": 0}
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    _write_options(options_path, options)
    write_config_from_home_assistant_options(options_path=options_path, config_path=config_path)
    config = load_config(config_path)
    assert config.logging.max_bytes == 2 * 1024 * 1024
    assert config.logging.backup_count == 0


@pytest.mark.parametrize("addon", ["roborock_local_server_addon", "roborock_local_server_beta_addon"])
@pytest.mark.parametrize("enabled", [None, "ota_enable_install", "ota_allow_downgrade", "ota_keep_previous_package"])
def test_ota_options_round_trip_from_addon_schema(tmp_path, monkeypatch, addon, enabled):
    monkeypatch.delenv("ROBOROCK_SERVER_OTA_ENABLE_INSTALL", raising=False)
    names = ("ota_enable_install", "ota_allow_downgrade", "ota_keep_previous_package")
    manifest = yaml.safe_load((Path(addon) / "config.yaml").read_text())
    for name in names:
        assert manifest["options"][name] is False
        assert manifest["schema"][name] == "bool?"
    options = {**manifest["options"], "cert_file": "cert", "key_file": "key", "admin_password": "secret",
               "protocol_login_email": "user@example.com", "protocol_login_pin": "123456"}
    if enabled:
        options[enabled] = True
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    _write_options(options_path, options)
    write_config_from_home_assistant_options(options_path=options_path, config_path=config_path)
    ota = load_config(config_path).ota
    assert ota.enable_install is (enabled == "ota_enable_install")
    assert ota.allow_downgrade is (enabled == "ota_allow_downgrade")
    assert ota.keep_previous_package is (enabled == "ota_keep_previous_package")


def test_ota_options_default_to_off_for_existing_installs(tmp_path, monkeypatch):
    monkeypatch.delenv("ROBOROCK_SERVER_OTA_ENABLE_INSTALL", raising=False)
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    _write_options(options_path, {
        "stack_fqdn": "api-roborock.example.com", "cert_file": "cert", "key_file": "key",
        "admin_password": "secret", "protocol_login_email": "user@example.com", "protocol_login_pin": "123456",
    })
    write_config_from_home_assistant_options(options_path=options_path, config_path=config_path)
    assert tomllib.loads(config_path.read_text(encoding="utf-8"))["ota"] == {
        "enable_install": False,
        "allow_downgrade": False,
        "keep_previous_package": False,
    }


@pytest.mark.parametrize("options", [{"log_max_size_mb": 0}, {"log_max_size_mb": 1.5},
                                    {"log_backup_count": -1}, {"log_backup_count": True}])
def test_addon_rejects_invalid_logging_options_before_writing_config(tmp_path, options):
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    config_path.write_text("existing configuration")
    _write_options(options_path, options)
    with pytest.raises(ValueError, match="logging."):
        write_config_from_home_assistant_options(options_path=options_path, config_path=config_path)
    assert config_path.read_text() == "existing configuration"


def test_write_config_from_home_assistant_options_provided_tls(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "cloudflare_token"

    _write_options(
        options_path,
        {
            "stack_fqdn": "https://api-roborock.example.com",
            "https_port": 8443,
            "mqtt_tls_port": 9443,
            "region": "us",
            "tls_mode": "provided",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "super-secret-password",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "123456",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
        cloudflare_token_path=token_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["network"]["stack_fqdn"] == "api-roborock.example.com"
    assert parsed["network"]["https_port"] == 8443
    assert parsed["network"]["mqtt_tls_port"] == 9443
    assert parsed["network"]["advertised_https_port"] == 8443
    assert parsed["network"]["advertised_mqtt_tls_port"] == 9443
    assert parsed["broker"]["mode"] == "embedded"
    assert parsed["broker"]["host"] == "127.0.0.1"
    assert parsed["broker"]["port"] == 18830
    assert parsed["broker"]["enable_topic_bridge"] is True
    assert parsed["logging"] == {"max_size_mb": 10, "backup_count": 3}
    assert parsed["tls"]["mode"] == "provided"
    assert parsed["tls"]["cert_file"] == "/ssl/fullchain.pem"
    assert parsed["tls"]["key_file"] == "/ssl/privkey.pem"
    assert parsed["admin"]["protocol_auth_enabled"] is True
    assert parsed["admin"]["new_connections_enabled"] is True
    assert parsed["admin"]["protocol_login_email"] == "user@example.com"
    assert len(str(parsed["admin"]["session_secret"])) >= 24
    assert str(parsed["admin"]["password_hash"]).startswith("pbkdf2_sha256$")
    assert str(parsed["admin"]["protocol_login_pin_hash"]).startswith("pbkdf2_sha256$")
    assert token_path.exists() is False


def test_write_config_from_home_assistant_options_reverse_proxy_settings(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "https_port": 555,
            "mqtt_tls_port": 8881,
            "advertised_https_port": 443,
            "advertised_mqtt_tls_port": 8883,
            "tls_mode": "provided",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "super-secret-password",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "123456",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["network"]["https_port"] == 555
    assert parsed["network"]["mqtt_tls_port"] == 8881
    assert parsed["network"]["advertised_https_port"] == 443
    assert parsed["network"]["advertised_mqtt_tls_port"] == 8883


def test_write_config_from_home_assistant_options_provided_tls_requires_paths_when_blank(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "provided",
            "cert_file": "",
            "key_file": "",
            "admin_password": "super-secret-password",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "123456",
        },
    )

    with pytest.raises(ValueError, match="cert_file is required"):
        write_config_from_home_assistant_options(
            options_path=options_path,
            config_path=config_path,
        )


def test_write_config_from_home_assistant_options_ignores_legacy_protocol_auth_toggle(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "secret",
            "protocol_auth_enabled": False,
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["admin"]["protocol_auth_enabled"] is True
    assert parsed["admin"]["new_connections_enabled"] is True


def test_write_config_from_home_assistant_options_reuses_existing_session_secret(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
    )
    first_secret = tomllib.loads(config_path.read_text(encoding="utf-8"))["admin"]["session_secret"]

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
    )
    second_secret = tomllib.loads(config_path.read_text(encoding="utf-8"))["admin"]["session_secret"]

    assert len(str(first_secret)) >= 24
    assert second_secret == first_secret


def test_write_config_from_home_assistant_options_ignores_legacy_broker_flags(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "use_external_broker": True,
            "broker_host": "mqtt.internal",
            "broker_port": 1883,
            "enable_topic_bridge": False,
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["broker"]["mode"] == "embedded"
    assert parsed["broker"]["host"] == "127.0.0.1"
    assert parsed["broker"]["port"] == 18830
    assert parsed["broker"]["enable_topic_bridge"] is True


def test_write_config_from_home_assistant_options_cloudflare(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "run" / "secrets" / "cloudflare_token"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "cloudflare_acme",
            "tls_base_domain": "example.com",
            "tls_email": "acme@example.com",
            "acme_server": "zerossl",
            "cloudflare_token": "cloudflare-token-123",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
        cloudflare_token_path=token_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["tls"]["mode"] == "cloudflare_acme"
    assert parsed["tls"]["base_domain"] == "example.com"
    assert parsed["tls"]["email"] == "acme@example.com"
    assert parsed["tls"]["acme_server"] == "zerossl"
    assert parsed["tls"]["cloudflare_token_file"] == str(token_path)
    assert token_path.read_text(encoding="utf-8") == "cloudflare-token-123"


def test_write_config_from_home_assistant_options_infers_cloudflare_acme_from_token(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "run" / "secrets" / "cloudflare_token"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "provided",
            "tls_base_domain": "example.com",
            "tls_email": "acme@example.com",
            "acme_server": "zerossl",
            "cloudflare_token": "cloudflare-token-123",
            "cert_file": "",
            "key_file": "",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
        cloudflare_token_path=token_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["tls"]["mode"] == "cloudflare_acme"
    assert parsed["tls"]["base_domain"] == "example.com"
    assert parsed["tls"]["email"] == "acme@example.com"
    assert parsed["tls"]["acme_server"] == "zerossl"
    assert parsed["tls"]["cloudflare_token_file"] == str(token_path)
    assert "cert_file" not in parsed["tls"]
    assert "key_file" not in parsed["tls"]
    assert token_path.read_text(encoding="utf-8") == "cloudflare-token-123"


def test_write_config_from_home_assistant_options_actalis_requires_eab(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "cloudflare_acme",
            "tls_base_domain": "example.com",
            "tls_email": "acme@example.com",
            "acme_server": "actalis",
            "cloudflare_token": "cloudflare-token-123",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    with pytest.raises(ValueError, match="acme_eab_kid is required"):
        write_config_from_home_assistant_options(
            options_path=options_path,
            config_path=config_path,
        )


def test_write_config_from_home_assistant_options_actalis_writes_eab(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "run" / "secrets" / "cloudflare_token"
    kid_path = tmp_path / "run" / "secrets" / "acme_eab_kid"
    hmac_path = tmp_path / "run" / "secrets" / "acme_eab_hmac_key"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "cloudflare_acme",
            "tls_base_domain": "example.com",
            "tls_email": "acme@example.com",
            "acme_server": "actalis",
            "acme_eab_kid": "kid-123",
            "acme_eab_hmac_key": "hmac-456",
            "cloudflare_token": "cloudflare-token-123",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
        cloudflare_token_path=token_path,
        acme_eab_kid_path=kid_path,
        acme_eab_hmac_key_path=hmac_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["tls"]["acme_server"] == "actalis"
    assert parsed["tls"]["acme_eab_kid"] == ""
    assert parsed["tls"]["acme_eab_hmac_key"] == ""
    assert parsed["tls"]["acme_eab_kid_file"] == str(kid_path)
    assert parsed["tls"]["acme_eab_hmac_key_file"] == str(hmac_path)
    assert kid_path.read_text(encoding="utf-8") == "kid-123"
    assert hmac_path.read_text(encoding="utf-8") == "hmac-456"


def test_write_config_from_home_assistant_options_rejects_invalid_acme_server(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "provided",
            "acme_server": "bad-ca",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    with pytest.raises(ValueError, match="acme_server must be 'zerossl' or 'actalis'"):
        write_config_from_home_assistant_options(
            options_path=options_path,
            config_path=config_path,
        )


def test_write_config_from_home_assistant_options_rejects_external_tls(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "listener_mode": "external_tls",
            "https_port": 443,
            "mqtt_tls_port": 8883,
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    with pytest.raises(ValueError, match="external_tls"):
        write_config_from_home_assistant_options(
            options_path=options_path,
            config_path=config_path,
        )


def test_write_config_from_home_assistant_options_requires_admin_password(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "123456",
        },
    )

    with pytest.raises(ValueError, match="admin_password is required"):
        write_config_from_home_assistant_options(
            options_path=options_path,
            config_path=config_path,
        )


def test_write_config_from_home_assistant_options_requires_api_prefix(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            "stack_fqdn": "lashleyhomeassist.duckdns.org",
            "admin_password": "super-secret-password",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "123456",
        },
    )

    with pytest.raises(ValueError, match="stack_fqdn must start with api-"):
        write_config_from_home_assistant_options(
            options_path=options_path,
            config_path=config_path,
        )


def test_write_config_from_home_assistant_options_removes_stale_cloudflare_token_when_using_provided_tls(
    tmp_path: Path,
) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    token_path = tmp_path / "run" / "secrets" / "cloudflare_token"
    kid_path = tmp_path / "run" / "secrets" / "acme_eab_kid"
    hmac_path = tmp_path / "run" / "secrets" / "acme_eab_hmac_key"
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text("stale-token", encoding="utf-8")
    kid_path.write_text("stale-kid", encoding="utf-8")
    hmac_path.write_text("stale-hmac", encoding="utf-8")

    _write_options(
        options_path,
        {
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "provided",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "secret",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "654321",
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
        cloudflare_token_path=token_path,
        acme_eab_kid_path=kid_path,
        acme_eab_hmac_key_path=hmac_path,
    )

    assert token_path.exists() is False
    assert kid_path.exists() is False
    assert hmac_path.exists() is False


def test_write_config_from_home_assistant_options_renders_turn_settings(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"

    _write_options(
        options_path,
        {
            **yaml.safe_load(Path("roborock_local_server_addon/config.yaml").read_text())["options"],
            "stack_fqdn": "api-roborock.example.com",
            "tls_mode": "provided",
            "cert_file": "/ssl/fullchain.pem",
            "key_file": "/ssl/privkey.pem",
            "admin_password": "super-secret-password",
            "protocol_login_email": "user@example.com",
            "protocol_login_pin": "123456",
            "turn_mode": "external",
            "turn_host": "turn.example.com",
            "turn_port": 3478,
            "turn_username": "rrturn",
            "turn_password": "secretpassword",
            "turn_realm": "turn.example.com",
            "turn_ttl": 86400,
        },
    )

    write_config_from_home_assistant_options(
        options_path=options_path,
        config_path=config_path,
    )

    parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    assert parsed["turn"]["mode"] == "external"
    assert parsed["turn"]["host"] == "turn.example.com"
    assert parsed["turn"]["port"] == 3478
    assert parsed["turn"]["username"] == "rrturn"
    assert parsed["turn"]["password"] == "secretpassword"
    assert parsed["turn"]["realm"] == "turn.example.com"
    assert parsed["turn"]["ttl"] == 86400


def test_provided_turn_generates_stable_credentials_and_uses_stack_host(tmp_path: Path) -> None:
    options_path = tmp_path / "options.json"
    config_path = tmp_path / "config.toml"
    _write_options(options_path, {
        "stack_fqdn": "api-vac.cc",
        "tls_mode": "provided",
        "cert_file": "/ssl/fullchain.pem",
        "key_file": "/ssl/privkey.pem",
        "admin_password": "super-secret-password",
        "protocol_login_email": "user@example.com",
        "protocol_login_pin": "123456",
        "turn_mode": "provided",
    })
    write_config_from_home_assistant_options(options_path=options_path, config_path=config_path)
    first = tomllib.loads(config_path.read_text(encoding="utf-8"))["turn"]
    write_config_from_home_assistant_options(options_path=options_path, config_path=config_path)
    second = tomllib.loads(config_path.read_text(encoding="utf-8"))["turn"]
    assert first["mode"] == "provided"
    assert first["host"] == "api-vac.cc"
    assert first["realm"] == "api-vac.cc"
    assert first["username"] == "roborock"
    assert len(first["password"]) >= 32
    assert first["password"] == second["password"]


def test_provided_turn_rejects_unpublished_custom_listener_port(tmp_path):
    options = yaml.safe_load(Path("roborock_local_server_addon/config.yaml").read_text())["options"]
    options.update(stack_fqdn="api-vac.cc", tls_mode="provided", cert_file="cert", key_file="key",
                   admin_password="secret", protocol_login_email="user@example.com", protocol_login_pin="123456",
                   turn_mode="provided", turn_port=3479)
    options_path = tmp_path / "options.json"
    _write_options(options_path, options)
    with pytest.raises(ValueError, match="requires turn_port 3478"):
        write_config_from_home_assistant_options(options_path=options_path, config_path=tmp_path / "config.toml")


def test_empty_generated_turn_password_is_replaced_atomically(tmp_path, monkeypatch):
    from roborock_local_server import ha_addon
    options = yaml.safe_load(Path("roborock_local_server_addon/config.yaml").read_text())["options"]
    options.update(stack_fqdn="api-vac.cc", tls_mode="provided", cert_file="cert", key_file="key",
                   admin_password="secret", protocol_login_email="user@example.com", protocol_login_pin="123456",
                   turn_mode="provided")
    options_path = tmp_path / "options.json"
    _write_options(options_path, options)
    password_path = tmp_path / "state" / "turn_password"
    password_path.parent.mkdir()
    password_path.write_text("")
    actual_replace = ha_addon.os.replace
    replacements = []
    def replace(source, target):
        assert len(Path(source).read_text()) >= 32
        replacements.append(target)
        actual_replace(source, target)
    monkeypatch.setattr(ha_addon.os, "replace", replace)
    write_config_from_home_assistant_options(options_path=options_path, config_path=tmp_path / "config.toml")
    assert replacements == [password_path]
    assert len(password_path.read_text()) >= 32
