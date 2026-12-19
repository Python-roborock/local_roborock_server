"""Bootstrap /admin app, served before config.toml exists.

There's only one admin surface, at /admin. Before setup, this app serves the
Setup Wizard in plain HTTP on the same https_port the real stack will use
once configured (it can't depend on anything that requires a config -  TLS
certs, ReleaseSupervisor, admin auth). Once the wizard writes config.toml,
the process restarts and ReleaseSupervisor's own /admin (standalone_admin.py,
with TLS if local_tls) takes over that same port for good.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import html
import json
import os
from pathlib import Path
import secrets
from textwrap import dedent
import threading
import tomllib
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .config import diagnose_config
from .configure import (
    ConfigureAnswers,
    _normalize_acme_server,
    _normalize_hostname,
    _validate_protocol_login_pin,
    hash_password,
    write_config_setup,
)
from .env_config import ENV_PREFIX
from .web_theme import HEAD_ASSETS, NAV_HTML, SCRIPT_ASSETS, register_theme_routes

DEFAULT_BOOTSTRAP_HTTPS_PORT = 555
_CONFIG_WRITE_LOCK = threading.Lock()
_ENV_HTTPS_PORT = "ROBOROCK_SERVER_HTTPS_PORT"


def bootstrap_port_from_env(env: Mapping[str, str]) -> int:
    """The port the setup wizard listens on, before config.toml sets https_port.

    Reuses ROBOROCK_SERVER_HTTPS_PORT, the same env var already used for the
    Docker Compose port mapping, so there's one port/one env var either way.
    """
    raw_value = str(env.get(_ENV_HTTPS_PORT, "") or "").strip()
    if not raw_value:
        return DEFAULT_BOOTSTRAP_HTTPS_PORT
    try:
        port = int(raw_value)
    except ValueError as exc:
        raise ValueError(f"{_ENV_HTTPS_PORT} must be an integer") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"{_ENV_HTTPS_PORT} must be between 1 and 65535")
    return port


def _as_port(value: Any, *, field_name: str, default: int) -> int:
    if value in (None, ""):
        return default
    try:
        candidate = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be an integer") from exc
    if not (1 <= candidate <= 65535):
        raise ValueError(f"{field_name} must be between 1 and 65535")
    return candidate


def _answers_from_payload(body: Mapping[str, Any]) -> ConfigureAnswers:
    def s(key: str, default: str = "") -> str:
        return str(body.get(key, default) or "").strip()

    stack_fqdn = _normalize_hostname(s("stack_fqdn"), field_name="stack_fqdn", require_api_prefix=True)
    https_port = _as_port(body.get("https_port"), field_name="https_port", default=555)
    mqtt_tls_port = _as_port(body.get("mqtt_tls_port"), field_name="mqtt_tls_port", default=8881)

    broker_mode = s("broker_mode", "embedded").lower()
    if broker_mode not in {"embedded", "external"}:
        raise ValueError("broker_mode must be 'embedded' or 'external'")
    broker_host = s("broker_host")
    if broker_mode == "external" and not broker_host:
        raise ValueError("broker_host is required when broker_mode is 'external'")

    tls_mode = s("tls_mode", "cloudflare_acme").lower()
    if tls_mode not in {"cloudflare_acme", "provided"}:
        raise ValueError("tls_mode must be 'cloudflare_acme' or 'provided'")

    base_domain = ""
    email = ""
    acme_server = "zerossl"
    acme_eab_kid = ""
    acme_eab_hmac_key = ""
    cloudflare_token = ""
    if tls_mode == "cloudflare_acme":
        base_domain = _normalize_hostname(s("base_domain"), field_name="base_domain")
        email = s("email")
        if not email:
            raise ValueError("email is required")
        acme_server = _normalize_acme_server(s("acme_server", "zerossl"))
        cloudflare_token = s("cloudflare_token")
        if not cloudflare_token:
            raise ValueError("cloudflare_token is required")
        if acme_server == "actalis":
            acme_eab_kid = s("acme_eab_kid")
            acme_eab_hmac_key = s("acme_eab_hmac_key")
            if not acme_eab_kid or not acme_eab_hmac_key:
                raise ValueError("Actalis requires both acme_eab_kid and acme_eab_hmac_key")

    admin_password = s("admin_password")
    if not admin_password:
        raise ValueError("admin_password is required")
    protocol_login_email = s("protocol_login_email")
    if "@" not in protocol_login_email:
        raise ValueError("protocol_login_email must be an email address")
    protocol_login_pin = _validate_protocol_login_pin(s("protocol_login_pin"))

    return ConfigureAnswers(
        stack_fqdn=stack_fqdn,
        https_port=https_port,
        mqtt_tls_port=mqtt_tls_port,
        broker_mode=broker_mode,
        broker_host=broker_host,
        tls_mode=tls_mode,
        base_domain=base_domain,
        email=email,
        acme_server=acme_server,
        acme_eab_kid=acme_eab_kid,
        acme_eab_hmac_key=acme_eab_hmac_key,
        cloudflare_token=cloudflare_token,
        password_hash=hash_password(admin_password),
        session_secret=secrets.token_urlsafe(32),
        protocol_login_email=protocol_login_email,
        protocol_login_pin_hash=hash_password(protocol_login_pin),
    )


def _toml_string(value: str) -> str:
    return json.dumps(value)


def _admin_fields_from_payload(body: Mapping[str, Any]) -> tuple[str, str, str]:
    def s(key: str, default: str = "") -> str:
        return str(body.get(key, default) or "").strip()

    admin_password = s("admin_password")
    if not admin_password:
        raise ValueError("admin_password is required")
    protocol_login_email = s("protocol_login_email")
    if "@" not in protocol_login_email:
        raise ValueError("protocol_login_email must be an email address")
    protocol_login_pin = _validate_protocol_login_pin(s("protocol_login_pin"))
    return admin_password, protocol_login_email, protocol_login_pin


def complete_admin_section(
    *,
    config_file: Path,
    admin_password: str,
    protocol_login_email: str,
    protocol_login_pin: str,
) -> None:
    """Append [admin] to a partial config.toml (network/broker/storage/tls
    already written, e.g. by env_config.py) that's only missing credentials.

    Appending is safe here because env_config.py never writes an [admin]
    section itself when these vars are unset - there's nothing to collide
    with or overwrite.
    """
    admin_block = "\n".join(
        [
            "",
            "[admin]",
            f"password_hash = {_toml_string(hash_password(admin_password))}",
            f"session_secret = {_toml_string(secrets.token_urlsafe(32))}",
            "session_ttl_seconds = 86400",
            "protocol_auth_enabled = true",
            "new_connections_enabled = true",
            f"protocol_login_email = {_toml_string(protocol_login_email)}",
            f"protocol_login_pin_hash = {_toml_string(hash_password(protocol_login_pin))}",
            "",
        ]
    )
    with _CONFIG_WRITE_LOCK:
        existing = config_file.read_bytes().decode("utf-8")
        if "admin" in tomllib.loads(existing):
            raise ValueError("config.toml already has an [admin] section.")
        newline = "\r\n" if "\r\n" in existing else "\n"
        new_text = existing + admin_block.replace("\n", newline)
        tmp_path = config_file.with_name(f"{config_file.name}.{secrets.token_hex(4)}.tmp")
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(new_text)
            os.replace(tmp_path, config_file)
        finally:
            tmp_path.unlink(missing_ok=True)


def _status_html() -> str:
    return (
        dedent(
            """\
            <!doctype html><html><head><meta charset="utf-8">
            <title>Roborock Local Server</title>
            """
        )
        + HEAD_ASSETS
        + dedent(
            """\
            </head><body>
            """
        )
        + NAV_HTML
        + dedent(
            """\
            <div class="container">
              <h4 class="header rls-heading">Setup is complete</h4>
              <p>The stack is restarting into the full dashboard at this same address - reload in a few
              seconds.</p>
            </div>
            """
        )
        + SCRIPT_ASSETS
        + "\n</body></html>\n"
    )


def _invalid_admin_html() -> str:
    return (
        dedent(
            """\
            <!doctype html><html><head><meta charset="utf-8">
            <title>Roborock Local Server</title>
            """
        )
        + HEAD_ASSETS
        + "</head><body>\n"
        + NAV_HTML
        + dedent(
            """\
            <div class="container">
              <h4 class="header rls-heading">config.toml needs attention</h4>
              <p>config.toml has an [admin] section that fails validation (for example a session_secret
              shorter than 24 characters). The setup wizard never modifies an existing [admin] section.
              Fix it by hand and restart the container.</p>
            </div>
            """
        )
        + SCRIPT_ASSETS
        + "\n</body></html>\n"
    )


_WIZARD_SCRIPT_HEAD = dedent(
    """\
    <script>
    const form = document.getElementById("setup");
    const resultEl = document.getElementById("result");
    const successEl = document.getElementById("success");

    function showResult(text) {
      resultEl.textContent = text;
      resultEl.classList.toggle("shown", Boolean(text));
    }
    function showSuccess(text) {
      successEl.textContent = text;
      successEl.classList.toggle("shown", Boolean(text));
    }
    """
)

_WIZARD_SCRIPT_SUBMIT_COMMON = dedent(
    """\
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      showResult("");
      showSuccess("");

      const data = Object.fromEntries(new FormData(form).entries());
      if (data.admin_password !== data.admin_password_confirm) {
        showResult("Admin password and confirmation do not match.");
        return;
      }
      if (data.protocol_login_pin !== data.protocol_login_pin_confirm) {
        showResult("PIN and confirmation do not match.");
        return;
      }

      const setupToken = data.setup_token || "";
      delete data.setup_token;
      const response = await fetch("/admin/api/setup", {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-Setup-Token": setupToken},
        body: JSON.stringify(data),
      });
      const payload = await response.json().catch(() => ({error: "Invalid response"}));
      if (!response.ok) {
        showResult(payload.error || "Setup failed.");
        return;
      }
      form.classList.add("hidden");
      showSuccess("Saved. The stack is restarting into the full HTTPS/MQTT service - " +
        "give it a minute, then reload this page.");
    });
    </script>
    """
)


def _wizard_prefill_from_env(env: Mapping[str, str]) -> dict[str, str]:
    """Values already set via ROBOROCK_SERVER_* env vars, to pre-fill the wizard with.

    Only covers non-secret fields (never cloudflare_token/admin_password/PIN -
    those are exactly what the wizard exists to collect in the browser rather
    than a compose file). Used when env-var generation fails partway through
    (see container_entrypoint.py) so whatever *was* set doesn't have to be
    retyped.
    """

    def get(name: str) -> str:
        return str(env.get(f"{ENV_PREFIX}{name}", "") or "").strip()

    prefill = {
        "stack_fqdn": get("STACK_FQDN"),
        "https_port": get("HTTPS_PORT"),
        "mqtt_tls_port": get("MQTT_TLS_PORT"),
        "broker_mode": get("BROKER_MODE").lower(),
        "broker_host": get("BROKER_HOST"),
        "tls_mode": get("TLS_MODE").lower(),
        "base_domain": get("TLS_BASE_DOMAIN"),
        "email": get("TLS_EMAIL"),
        "acme_server": get("ACME_SERVER").lower(),
    }
    return {key: value for key, value in prefill.items() if value}


def _checked(prefill: Mapping[str, str], field: str, value: str, *, default: str) -> str:
    return "checked" if prefill.get(field, default) == value else ""


def _selected(prefill: Mapping[str, str], field: str, value: str, *, default: str) -> str:
    return "selected" if prefill.get(field, default) == value else ""


def _hidden_unless(prefill: Mapping[str, str], field: str, value: str, *, default: str) -> str:
    return "" if prefill.get(field, default) == value else "hidden"


def _setup_wizard_html(prefill: Mapping[str, str] | None = None) -> str:
    prefill = prefill or {}
    stack_fqdn_value = html.escape(prefill.get("stack_fqdn", ""))
    https_port_value = html.escape(prefill.get("https_port", "") or "555")
    mqtt_tls_port_value = html.escape(prefill.get("mqtt_tls_port", "") or "8881")
    broker_host_value = html.escape(prefill.get("broker_host", ""))
    base_domain_value = html.escape(prefill.get("base_domain", ""))
    email_value = html.escape(prefill.get("email", ""))
    broker_embedded_checked = _checked(prefill, "broker_mode", "embedded", default="embedded")
    broker_external_checked = _checked(prefill, "broker_mode", "external", default="embedded")
    broker_external_hidden = _hidden_unless(prefill, "broker_mode", "external", default="embedded")
    tls_cloudflare_checked = _checked(prefill, "tls_mode", "cloudflare_acme", default="cloudflare_acme")
    tls_provided_checked = _checked(prefill, "tls_mode", "provided", default="cloudflare_acme")
    tls_cloudflare_hidden = _hidden_unless(prefill, "tls_mode", "cloudflare_acme", default="cloudflare_acme")
    tls_provided_hidden = _hidden_unless(prefill, "tls_mode", "provided", default="cloudflare_acme")
    acme_zerossl_selected = _selected(prefill, "acme_server", "zerossl", default="zerossl")
    acme_actalis_selected = _selected(prefill, "acme_server", "actalis", default="zerossl")
    acme_actalis_hidden = _hidden_unless(prefill, "acme_server", "actalis", default="zerossl")

    return (
        dedent(
            """\
            <!doctype html><html><head><meta charset="utf-8">
            <title>Roborock Local Server Setup</title>
            """
        )
        + HEAD_ASSETS
        + dedent(
            """\
            </head><body>
            """
        )
        + NAV_HTML
        + dedent(
            f"""\
            <div class="container">
            <p class="rls-muted">This runs once, the first time the stack boots without a config.toml. Fill
            this in, submit, and the container will restart into the full HTTPS/MQTT stack. Fields already
            set via ROBOROCK_SERVER_* env vars are pre-filled below.</p>
            <form id="setup">
              <h5 class="header rls-heading">Network</h5>
              <div class="row">
                <div class="input-field col s12">
                  <input id="stack_fqdn" name="stack_fqdn" type="text" value="{stack_fqdn_value}" required>
                  <label for="stack_fqdn" class="{'active' if stack_fqdn_value else ''}">Stack FQDN (must start with api-)</label>
                </div>
              </div>
              <div class="row">
                <div class="input-field col s6">
                  <input id="https_port" name="https_port" type="number" value="{https_port_value}" required>
                  <label for="https_port" class="active">HTTPS port</label>
                </div>
                <div class="input-field col s6">
                  <input id="mqtt_tls_port" name="mqtt_tls_port" type="number" value="{mqtt_tls_port_value}" required>
                  <label for="mqtt_tls_port" class="active">MQTT TLS port</label>
                </div>
              </div>
              <div class="divider"></div>

              <h5 class="header rls-heading">MQTT Broker</h5>
              <p>
                <label><input class="with-gap" name="broker_mode" type="radio" value="embedded" {broker_embedded_checked} /><span>Embedded (recommended)</span></label>
              </p>
              <p>
                <label><input class="with-gap" name="broker_mode" type="radio" value="external" {broker_external_checked} /><span>Use my own broker</span></label>
              </p>
              <div id="broker_external" class="row {broker_external_hidden}">
                <div class="input-field col s12">
                  <input id="broker_host" name="broker_host" type="text" value="{broker_host_value}">
                  <label for="broker_host" class="{'active' if broker_host_value else ''}">Broker host</label>
                </div>
              </div>
              <div class="divider"></div>

              <h5 class="header rls-heading">Certificates</h5>
              <p>
                <label><input class="with-gap" name="tls_mode" type="radio" value="cloudflare_acme" {tls_cloudflare_checked} /><span>Cloudflare DNS-01 auto-renew</span></label>
              </p>
              <p>
                <label><input class="with-gap" name="tls_mode" type="radio" value="provided" {tls_provided_checked} /><span>Bring my own certificate</span></label>
              </p>
              <div id="tls_cloudflare" class="{tls_cloudflare_hidden}">
                <div class="row">
                  <div class="input-field col s12">
                    <input id="base_domain" name="base_domain" type="text" value="{base_domain_value}">
                    <label for="base_domain" class="{'active' if base_domain_value else ''}">Base domain / DNS zone</label>
                  </div>
                </div>
                <div class="row">
                  <div class="input-field col s6">
                    <input id="email" name="email" type="email" value="{email_value}">
                    <label for="email" class="{'active' if email_value else ''}">ACME account email</label>
                  </div>
                  <div class="input-field col s6">
                    <input id="cloudflare_token" name="cloudflare_token" type="password">
                    <label for="cloudflare_token">Cloudflare API token</label>
                  </div>
                </div>
                <div class="row">
                  <div class="input-field col s12">
                    <select name="acme_server" id="acme_server">
                      <option value="zerossl" {acme_zerossl_selected}>ZeroSSL (recommended)</option>
                      <option value="actalis" {acme_actalis_selected}>Actalis</option>
                    </select>
                    <label>Certificate authority</label>
                  </div>
                </div>
                <div id="acme_actalis" class="row {acme_actalis_hidden}">
                  <div class="input-field col s6">
                    <input id="acme_eab_kid" name="acme_eab_kid" type="text">
                    <label for="acme_eab_kid">Actalis EAB KID</label>
                  </div>
                  <div class="input-field col s6">
                    <input id="acme_eab_hmac_key" name="acme_eab_hmac_key" type="password">
                    <label for="acme_eab_hmac_key">Actalis EAB HMAC key</label>
                  </div>
                </div>
              </div>
              <p id="tls_provided" class="{tls_provided_hidden} rls-muted">
                Place your certificate at <code>data/certs/fullchain.pem</code> and key at
                <code>data/certs/privkey.pem</code> (relative to the compose file) before starting the stack.
              </p>
              <div class="divider"></div>"""
        )
        + dedent(
            """\


              <h5 class="header rls-heading">Setup Token</h5>
              <div class="row">
                <div class="input-field col s12">
                  <input id="setup_token" name="setup_token" type="password" autocomplete="off" required>
                  <label for="setup_token">Setup token (printed in the container log)</label>
                </div>
              </div>
              <div class="divider"></div>

              <h5 class="header rls-heading">Admin Access</h5>
              <div class="row">
                <div class="input-field col s6">
                  <input id="admin_password" name="admin_password" type="password" required>
                  <label for="admin_password">Admin password</label>
                </div>
                <div class="input-field col s6">
                  <input id="admin_password_confirm" name="admin_password_confirm" type="password" required>
                  <label for="admin_password_confirm">Confirm admin password</label>
                </div>
              </div>
              <div class="divider"></div>

              <h5 class="header rls-heading">App / Home Assistant Login</h5>
              <div class="row">
                <div class="input-field col s12">
                  <input id="protocol_login_email" name="protocol_login_email" type="email" required>
                  <label for="protocol_login_email">Protocol login email</label>
                </div>
              </div>
              <div class="row">
                <div class="input-field col s6">
                  <input id="protocol_login_pin" name="protocol_login_pin" type="text" inputmode="numeric" maxlength="6" required>
                  <label for="protocol_login_pin">Protocol login PIN (6 digits)</label>
                </div>
                <div class="input-field col s6">
                  <input id="protocol_login_pin_confirm" name="protocol_login_pin_confirm" type="text" inputmode="numeric" maxlength="6" required>
                  <label for="protocol_login_pin_confirm">Confirm PIN</label>
                </div>
              </div>

              <button class="btn waves-effect waves-light" type="submit">
                Save and start the stack<i class="material-icons right">rocket_launch</i>
              </button>
            </form>
            <div id="result" class="alert-banner error"></div>
            <div id="success" class="alert-banner success"></div>
            </div>
            """
        )
        + SCRIPT_ASSETS
        + "\n"
        + _WIZARD_SCRIPT_HEAD
        + dedent(
            """\
            document.addEventListener("DOMContentLoaded", () => {
              M.FormSelect.init(document.querySelectorAll("select"));
              M.updateTextFields();
            });

            function toggle(radioName, mapping) {
              for (const radio of document.getElementsByName(radioName)) {
                radio.addEventListener("change", () => {
                  for (const other of document.getElementsByName(radioName)) {
                    if (other.checked) {
                      for (const [value, elementId] of Object.entries(mapping)) {
                        document.getElementById(elementId).classList.toggle("hidden", other.value !== value);
                      }
                    }
                  }
                });
              }
            }
            toggle("broker_mode", {external: "broker_external"});
            toggle("tls_mode", {cloudflare_acme: "tls_cloudflare", provided: "tls_provided"});
            document.getElementById("acme_server").addEventListener("change", (event) => {
              document.getElementById("acme_actalis").classList.toggle("hidden", event.target.value !== "actalis");
            });

            """
        )
        + _WIZARD_SCRIPT_SUBMIT_COMMON
        + "</body></html>\n"
    )


def _admin_only_wizard_html() -> str:
    return (
        dedent(
            """\
            <!doctype html><html><head><meta charset="utf-8">
            <title>Roborock Local Server Setup</title>
            """
        )
        + HEAD_ASSETS
        + dedent(
            """\
            </head><body>
            """
        )
        + NAV_HTML
        + dedent(
            """\
            <div class="container">
            <p class="rls-muted">Network, broker, and certificate settings are already set (from environment
            variables). Just add admin credentials to finish setup.</p>
            <form id="setup">
              <h5 class="header rls-heading">Setup Token</h5>
              <div class="row">
                <div class="input-field col s12">
                  <input id="setup_token" name="setup_token" type="password" autocomplete="off" required>
                  <label for="setup_token">Setup token (printed in the container log)</label>
                </div>
              </div>
              <div class="divider"></div>

              <h5 class="header rls-heading">Admin Access</h5>
              <div class="row">
                <div class="input-field col s6">
                  <input id="admin_password" name="admin_password" type="password" required>
                  <label for="admin_password">Admin password</label>
                </div>
                <div class="input-field col s6">
                  <input id="admin_password_confirm" name="admin_password_confirm" type="password" required>
                  <label for="admin_password_confirm">Confirm admin password</label>
                </div>
              </div>
              <div class="divider"></div>

              <h5 class="header rls-heading">App / Home Assistant Login</h5>
              <div class="row">
                <div class="input-field col s12">
                  <input id="protocol_login_email" name="protocol_login_email" type="email" required>
                  <label for="protocol_login_email">Protocol login email</label>
                </div>
              </div>
              <div class="row">
                <div class="input-field col s6">
                  <input id="protocol_login_pin" name="protocol_login_pin" type="text" inputmode="numeric" maxlength="6" required>
                  <label for="protocol_login_pin">Protocol login PIN (6 digits)</label>
                </div>
                <div class="input-field col s6">
                  <input id="protocol_login_pin_confirm" name="protocol_login_pin_confirm" type="text" inputmode="numeric" maxlength="6" required>
                  <label for="protocol_login_pin_confirm">Confirm PIN</label>
                </div>
              </div>

              <button class="btn waves-effect waves-light" type="submit">
                Save and start the stack<i class="material-icons right">rocket_launch</i>
              </button>
            </form>
            <div id="result" class="alert-banner error"></div>
            <div id="success" class="alert-banner success"></div>
            </div>
            """
        )
        + SCRIPT_ASSETS
        + "\n"
        + _WIZARD_SCRIPT_HEAD
        + _WIZARD_SCRIPT_SUBMIT_COMMON
        + "</body></html>\n"
    )


def _origin_matches_host(request: Request) -> bool:
    """False for a browser request whose Origin is not this server's own Host."""
    origin = request.headers.get("origin")
    if origin is None:
        return True
    host = request.headers.get("host", "")
    return urlsplit(origin).netloc.lower() == host.lower() and bool(host)


def create_management_app(
    *,
    config_file: Path,
    on_configured: Callable[[], None] | None = None,
    setup_token: str | None = None,
) -> FastAPI:
    """Bootstrap app. POST /admin/api/setup needs the one-time setup_token.

    The token is generated per process when not given; the caller logs it
    (see server.py) so only someone who can read the container log can finish
    setup. The POST must also be application/json from the same origin.
    """
    expected_token = setup_token or secrets.token_urlsafe(24)
    app = FastAPI(title="Roborock Local Server Setup", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.setup_token = expected_token
    register_theme_routes(app)

    @app.get("/", response_class=HTMLResponse)
    @app.get("/admin", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        status = diagnose_config(config_file)
        if status == "ok":
            return HTMLResponse(_status_html())
        if status == "invalid_admin":
            return HTMLResponse(_invalid_admin_html(), status_code=409)
        if status == "missing_admin":
            return HTMLResponse(_admin_only_wizard_html())
        return HTMLResponse(_setup_wizard_html(prefill=_wizard_prefill_from_env(os.environ)))

    @app.get("/admin/api/setup/status")
    async def setup_status() -> JSONResponse:
        return JSONResponse({"status": diagnose_config(config_file)})

    @app.post("/admin/api/setup")
    async def submit_setup(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            return JSONResponse({"error": "Content-Type must be application/json."}, status_code=415)
        if not _origin_matches_host(request):
            return JSONResponse({"error": "Cross-origin requests are not allowed."}, status_code=403)
        supplied_token = request.headers.get("x-setup-token", "")
        if not secrets.compare_digest(supplied_token.encode("utf-8"), expected_token.encode("utf-8")):
            return JSONResponse({"error": "Invalid or missing setup token."}, status_code=403)
        status = diagnose_config(config_file)
        if status == "ok":
            return JSONResponse({"error": "Already configured."}, status_code=409)
        if status == "invalid_admin":
            return JSONResponse(
                {"error": "config.toml has an [admin] section that fails validation. Fix it by hand."},
                status_code=409,
            )

        try:
            raw_body = await request.body()
            body = json.loads(raw_body or b"{}")
            if not isinstance(body, dict):
                raise ValueError("Request body must be a JSON object.")

            if status == "missing_admin":
                admin_password, protocol_login_email, protocol_login_pin = _admin_fields_from_payload(body)
                complete_admin_section(
                    config_file=config_file,
                    admin_password=admin_password,
                    protocol_login_email=protocol_login_email,
                    protocol_login_pin=protocol_login_pin,
                )
                result_config_file = config_file
            else:
                answers = _answers_from_payload(body)
                with _CONFIG_WRITE_LOCK:
                    result_config_file = write_config_setup(config_file=config_file, answers=answers).config_file
        except (ValueError, FileExistsError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except OSError as exc:
            return JSONResponse(
                {
                    "error": (
                        f"Cannot write the config file ({exc.strerror or exc}). If config.toml is a "
                        "bind-mounted single file, mount its directory instead, or set the values "
                        "with environment variables."
                    )
                },
                status_code=500,
            )
        if on_configured is not None:
            on_configured()
        return JSONResponse({"ok": True, "config_file": str(result_config_file)})

    return app
