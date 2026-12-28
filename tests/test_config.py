from pathlib import Path

import pytest
from conftest import write_release_config

from roborock_local_server.config import diagnose_config, load_config, resolve_paths


def test_metrics_defaults_and_validation(tmp_path: Path) -> None:
    path = write_release_config(tmp_path)
    defaults = load_config(path).metrics
    assert defaults.enabled is False
    assert defaults.bearer_token == ""
    assert defaults.bearer_token_file == ""

    config = load_config(path)
    paths = resolve_paths(path, config)
    assert paths.metrics_bearer_token_file == (tmp_path / "data" / "state" / "metrics_token").resolve()

    path.write_text(path.read_text() + '\n[metrics]\nenabled = true\n')
    with pytest.raises(ValueError, match="metrics.enabled requires"):
        load_config(path)

    path.write_text(
        path.read_text().replace(
            '\n[metrics]\nenabled = true\n',
            '\n[metrics]\nenabled = true\nbearer_token_file = "secrets/metrics_token"\n',
        )
    )
    # resolve_paths only resolves paths; the fail-at-startup token check lives
    # in ReleaseSupervisor construction (see test_metrics.py).
    config = load_config(path)
    paths = resolve_paths(path, config)
    assert paths.metrics_bearer_token_file == (tmp_path / "secrets" / "metrics_token").resolve()


def test_metrics_inline_token_minimum_length(tmp_path: Path) -> None:
    path = write_release_config(tmp_path)
    base = path.read_text()
    path.write_text(base + '\n[metrics]\nenabled = true\nbearer_token = "x"\n')
    with pytest.raises(ValueError, match="metrics.bearer_token must be at least 24 characters"):
        load_config(path)

    path.write_text(base + '\n[metrics]\nenabled = true\nbearer_token = "' + "a" * 24 + '"\n')
    assert load_config(path).metrics.bearer_token == "a" * 24

    # Disabled metrics do not validate the token.
    path.write_text(base + '\n[metrics]\nenabled = false\nbearer_token = "x"\n')
    assert load_config(path).metrics.enabled is False


def test_logging_defaults_and_overrides(tmp_path):
    path = write_release_config(tmp_path)
    defaults = load_config(path).logging
    assert defaults.max_bytes == 10 * 1024 * 1024
    assert defaults.backup_count == 3
    path.write_text(path.read_text() + '\n[logging]\nmax_size_mb=2\nbackup_count=0\n')
    config = load_config(path)
    assert config.logging.max_bytes == 2 * 1024 * 1024
    assert config.logging.backup_count == 0


@pytest.mark.parametrize("field,value", [
    ("max_size_mb", "0"), ("max_size_mb", "-1"), ("max_size_mb", "1025"),
    ("max_size_mb", "1.5"), ("max_size_mb", "true"), ("max_size_mb", '"10"'),
    ("backup_count", "-1"), ("backup_count", "21"), ("backup_count", "false"),
])
def test_logging_rejects_invalid_limits(tmp_path, field, value):
    path = write_release_config(tmp_path)
    path.write_text(path.read_text() + f'\n[logging]\n{field}={value}\n')
    with pytest.raises(ValueError, match=f"logging.{field} must be an integer"):
        load_config(path)


def test_turn_config_defaults_and_rejects_unsafe_provided_credentials(tmp_path):
    path = write_release_config(tmp_path)
    base = path.read_text()
    path.write_text(base + '\n[turn]\nmode="provided"\nhost="relay.example"\npassword="secret"\n')
    config = load_config(path)
    assert config.turn.realm == "relay.example"
    assert config.turn.username == "roborock"
    path.write_text(base + '\n[turn]\nmode="provided"\nhost="relay.example"\npassword="bad:secret"\n')
    with pytest.raises(ValueError, match="turn.password cannot"):
        load_config(path)


def test_turn_config_mode_is_case_insensitive(tmp_path):
    path = write_release_config(tmp_path)
    path.write_text(path.read_text() + '\n[turn]\nmode="Provided"\nhost="relay.example"\npassword="secret"\n')
    config = load_config(path)
    assert config.turn.mode == "provided"
    assert config.turn.username == "roborock"


def test_turn_config_legacy_enabled_flag_maps_to_external(tmp_path):
    path = write_release_config(tmp_path)
    path.write_text(path.read_text() + '\n[turn]\nenabled=true\nhost="relay.example"\nusername="user"\npassword="secret"\n')
    assert load_config(path).turn.mode == "external"


def test_turn_config_rejects_nonpositive_ttl(tmp_path):
    path = write_release_config(tmp_path)
    path.write_text(path.read_text() + '\n[turn]\nmode="external"\nhost="relay.example"\nusername="user"\npassword="secret"\nttl=0\n')
    with pytest.raises(ValueError, match="turn.ttl must"):
        load_config(path)


def test_load_config_and_resolve_paths(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)
    paths = resolve_paths(config_file, config)

    assert config.network.stack_fqdn == "api-roborock.example.com"
    assert config.network.https_port == 555
    assert config.network.mqtt_tls_port == 8881
    assert config.network.advertised_https_port == 555
    assert config.network.advertised_mqtt_tls_port == 8881
    assert config.admin.protocol_auth_enabled is True
    assert config.admin.new_connections_enabled is True
    assert config.admin.protocol_login_email == "user@example.com"
    assert paths.data_dir == (tmp_path / "data").resolve()
    assert paths.cert_file == (tmp_path / "certs" / "fullchain.pem").resolve()
    assert paths.key_file == (tmp_path / "certs" / "privkey.pem").resolve()


def test_load_config_requires_protocol_login_credentials(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
        """.strip(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="admin.protocol_login_email is required"):
        load_config(config_file)


def test_load_config_requires_api_prefix_for_stack_fqdn(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "lashleyhomeassist.duckdns.org"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="network.stack_fqdn must start with api-"):
        load_config(config_file)


def test_load_config_normalizes_stack_fqdn_and_validates_cloudflare_base_domain(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "https://API-Roborock.Example.com:8443/path"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "cloudflare_acme"
base_domain = "https://Example.com/path"
email = "acme@example.com"
cloudflare_token_file = "secrets/cloudflare_token"
acme_server = "zerossl"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)

    assert config.network.stack_fqdn == "api-roborock.example.com"
    assert config.tls.base_domain == "example.com"


def test_load_config_requires_actalis_eab(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "cloudflare_acme"
base_domain = "example.com"
email = "acme@example.com"
cloudflare_token_file = "secrets/cloudflare_token"
acme_server = "actalis"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Actalis requires"):
        load_config(config_file)


def test_load_config_accepts_actalis_eab_file_paths(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "cloudflare_acme"
base_domain = "example.com"
email = "acme@example.com"
cloudflare_token_file = "secrets/cloudflare_token"
acme_server = "actalis"
acme_eab_kid_file = "secrets/acme_eab_kid"
acme_eab_hmac_key_file = "secrets/acme_eab_hmac_key"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    assert config.tls.acme_server == "actalis"
    assert config.tls.acme_eab_kid == ""
    assert config.tls.acme_eab_hmac_key == ""
    assert paths.acme_eab_kid_file == (tmp_path / "secrets" / "acme_eab_kid").resolve()
    assert paths.acme_eab_hmac_key_file == (tmp_path / "secrets" / "acme_eab_hmac_key").resolve()


def test_load_config_accepts_legacy_inline_actalis_eab(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "cloudflare_acme"
base_domain = "example.com"
email = "acme@example.com"
cloudflare_token_file = "secrets/cloudflare_token"
acme_server = "actalis"
acme_eab_kid = "kid-123"
acme_eab_hmac_key = "hmac-456"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)
    assert config.tls.acme_eab_kid == "kid-123"
    assert config.tls.acme_eab_hmac_key == "hmac-456"


def test_load_config_normalizes_mixed_case_actalis(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "cloudflare_acme"
base_domain = "example.com"
email = "acme@example.com"
cloudflare_token_file = "secrets/cloudflare_token"
acme_server = "Actalis"
acme_eab_kid = "kid-123"
acme_eab_hmac_key = "hmac-456"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)
    assert config.tls.acme_server == "actalis"


def test_load_config_rejects_invalid_ports(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"
https_port = 70000

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="network.https_port must be between 1 and 65535"):
        load_config(config_file)


def test_load_config_accepts_reverse_proxy_network_settings(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"
https_port = 555
mqtt_tls_port = 8881
advertised_https_port = 443
advertised_mqtt_tls_port = 8883

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)

    assert config.network.https_port == 555
    assert config.network.mqtt_tls_port == 8881
    assert config.network.advertised_https_port == 443
    assert config.network.advertised_mqtt_tls_port == 8883
    assert config.network.listener_mode == "local_tls"
    assert config.network.trusted_proxies == ("127.0.0.1", "::1")


def test_load_config_external_tls_requires_no_certificate_material(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"
listener_mode = "external_tls"
https_port = 555
mqtt_tls_port = 8881

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    config = load_config(config_file)

    assert config.network.listener_mode == "external_tls"
    assert config.tls.cert_file == ""
    assert config.tls.key_file == ""


def test_load_config_rejects_unknown_listener_mode(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"
listener_mode = "passthrough"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="listener_mode must be 'local_tls' or 'external_tls'"):
        load_config(config_file)


def test_load_config_rejects_external_tls_with_cloudflare_acme(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[network]
stack_fqdn = "api-roborock.example.com"
listener_mode = "external_tls"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "cloudflare_acme"
base_domain = "example.com"
email = "user@example.com"
cloudflare_token_file = "secrets/cf_token"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
        """.strip(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="external_tls.*requires tls.mode='provided'"):
        load_config(config_file)


_TRUSTED_PROXIES_CONFIG = """
[network]
stack_fqdn = "api-roborock.example.com"
trusted_proxies = {trusted_proxies}

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"

[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
"""


def test_load_config_accepts_trusted_proxies(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        _TRUSTED_PROXIES_CONFIG.format(trusted_proxies='["10.42.0.0/16", "10.1.1.10", "fd00::/8"]').strip(),
        encoding="utf-8",
    )

    assert load_config(config_file).network.trusted_proxies == ("10.42.0.0/16", "10.1.1.10", "fd00::/8")


def test_load_config_rejects_invalid_trusted_proxy(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(_TRUSTED_PROXIES_CONFIG.format(trusted_proxies='["traefik"]').strip(), encoding="utf-8")

    with pytest.raises(ValueError, match="network.trusted_proxies entry 'traefik'"):
        load_config(config_file)


_VALID_NETWORK_BROKER_STORAGE_TLS = """
[network]
stack_fqdn = "api-roborock.example.com"

[broker]
mode = "embedded"

[storage]
data_dir = "data"

[tls]
mode = "provided"
cert_file = "certs/fullchain.pem"
key_file = "certs/privkey.pem"
"""

_VALID_ADMIN = """
[admin]
password_hash = "pbkdf2_sha256$600000$abc$def"
session_secret = "abcdefghijklmnopqrstuvwxyz123456"
protocol_login_email = "user@example.com"
protocol_login_pin_hash = "pbkdf2_sha256$600000$ghi$jkl"
"""


def test_diagnose_config_ok(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text((_VALID_NETWORK_BROKER_STORAGE_TLS + _VALID_ADMIN).strip(), encoding="utf-8")

    assert diagnose_config(config_file) == "ok"


def test_diagnose_config_missing_admin_when_only_admin_section_absent(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    config_file.write_text(_VALID_NETWORK_BROKER_STORAGE_TLS.strip(), encoding="utf-8")

    assert diagnose_config(config_file) == "missing_admin"


def test_diagnose_config_invalid_admin_when_admin_table_exists_but_fails(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    short_secret = _VALID_ADMIN.replace("abcdefghijklmnopqrstuvwxyz123456", "short")
    config_file.write_text((_VALID_NETWORK_BROKER_STORAGE_TLS + short_secret).strip(), encoding="utf-8")

    assert diagnose_config(config_file) == "invalid_admin"


def test_diagnose_config_invalid_when_file_does_not_exist(tmp_path: Path) -> None:
    assert diagnose_config(tmp_path / "does-not-exist.toml") == "invalid"


def test_diagnose_config_invalid_when_network_is_broken_even_if_admin_is_fine(tmp_path: Path) -> None:
    config_file = tmp_path / "config.toml"
    broken_network = _VALID_NETWORK_BROKER_STORAGE_TLS.replace('mode = "embedded"', 'mode = "bogus"')
    config_file.write_text((broken_network + _VALID_ADMIN).strip(), encoding="utf-8")

    assert diagnose_config(config_file) == "invalid"
