import importlib
import io
import json
import ssl
import sys
import types
from urllib.error import HTTPError

import pytest


class _FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False

    def read(self) -> bytes:
        return b""


def _load_mitm_redirect(monkeypatch):
    fake_log = types.SimpleNamespace(
        info=lambda *args, **kwargs: None,
        warn=lambda *args, **kwargs: None,
        error=lambda *args, **kwargs: None,
    )
    fake_mitmproxy = types.SimpleNamespace(
        ctx=types.SimpleNamespace(log=fake_log),
        http=types.SimpleNamespace(HTTPFlow=object),
    )
    monkeypatch.setitem(sys.modules, "mitmproxy", fake_mitmproxy)
    sys.modules.pop("mitm_redirect", None)
    return importlib.import_module("mitm_redirect")


def _sample_user_data() -> dict[str, object]:
    return {
        "token": "real-cloud-token-999",
        "rruid": "real-cloud-rruid-999",
        "rriot": {
            "u": "real-cloud-hawk-user",
            "s": "real-cloud-hawk-session",
            "h": "real-cloud-hawk-secret",
            "k": "real-cloud-mqtt-key",
        },
    }


class _FakeRequest:
    def __init__(self, host: str, path: str) -> None:
        self.pretty_host = host
        self.path = path
        self.pretty_url = f"https://{host}{path}"
        self.method = "GET"
        self.headers: dict[str, str] = {}
        self.content = b""
        self.scheme = "https"
        self.host = host
        self.port = 443


class _FakeFlow:
    def __init__(self, host: str, path: str) -> None:
        self.request = _FakeRequest(host, path)
        self.response = None


class _FakeResponseFlow:
    def __init__(self, host: str, path: str, content: bytes) -> None:
        self.request = _FakeRequest(host, path)
        self.response = types.SimpleNamespace(
            headers={"content-type": "application/json"},
            content=content,
            status_code=200,
            reason="OK",
        )


def test_sync_protocol_user_data_verifies_tls_by_default(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    captured: dict[str, object] = {}

    def fake_urlopen(request, timeout, context):
        captured["request"] = request
        captured["timeout"] = timeout
        captured["context"] = context
        return _FakeResponse()

    monkeypatch.setattr(mitm_redirect, "urlopen", fake_urlopen)
    mitm_redirect.LOCAL_SYNC_SECRET = "abcdefghijklmnopqrstuvwxyz123456"
    mitm_redirect.LOCAL_API = "api-roborock.example.com"

    mitm_redirect._sync_protocol_user_data(_sample_user_data())

    context = captured["context"]
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_preflight_sync_endpoint_accepts_expected_missing_user_data(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)

    def fake_urlopen(request, timeout, context):
        raise HTTPError(
            request.full_url,
            400,
            "Bad Request",
            hdrs=None,
            fp=io.BytesIO(
                b'{"code":40041,"msg":"protocol_sync_failed","data":{"reason":"missing_user_data"}}'
            ),
        )

    monkeypatch.setattr(mitm_redirect, "urlopen", fake_urlopen)

    mitm_redirect._preflight_sync_endpoint("https://api-roborock.example.com", "abcdefghijklmnopqrstuvwxyz123456")


def test_preflight_sync_endpoint_rejects_invalid_secret(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)

    def fake_urlopen(request, timeout, context):
        raise HTTPError(
            request.full_url,
            401,
            "Unauthorized",
            hdrs=None,
            fp=io.BytesIO(
                b'{"code":40041,"msg":"protocol_sync_failed","data":{"reason":"invalid_sync_secret"}}'
            ),
        )

    monkeypatch.setattr(mitm_redirect, "urlopen", fake_urlopen)

    with pytest.raises(mitm_redirect.SyncEndpointError, match="preflight failed: HTTP 401 - protocol_sync_failed - invalid_sync_secret"):
        mitm_redirect._preflight_sync_endpoint("https://api-roborock.example.com", "bad-secret")


def test_login_response_is_blocked_when_sync_fails(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    monkeypatch.setattr(mitm_redirect, "_log_flow", lambda *args, **kwargs: None)

    def fake_sync(_user_data):
        raise mitm_redirect.SyncEndpointError(
            "https://127.0.0.1:555/internal/protocol/user-data",
            "request failed: certificate verify failed",
        )

    monkeypatch.setattr(mitm_redirect, "_sync_protocol_user_data", fake_sync)
    flow = _FakeResponseFlow(
        "usiot.roborock.com",
        "/api/v5/auth/email/login/code",
        json.dumps({"data": _sample_user_data()}).encode("utf-8"),
    )

    mitm_redirect.response(flow)

    assert flow.response.status_code == 502
    body = json.loads(flow.response.content)
    assert body["msg"] == "local_sync_failed"
    assert body["data"]["reason"] == "sync_unreachable"
    assert "127.0.0.1:555" in body["data"]["syncUrl"]


def test_rewrite_value_supports_custom_ports(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    mitm_redirect.LOCAL_API_HOST = "api-roborock.example.com"
    mitm_redirect.LOCAL_API_PORT = 8443
    mitm_redirect.LOCAL_MQTT_HOST = "mqtt-roborock.example.com"
    mitm_redirect.LOCAL_MQTT_PORT = 9443
    mitm_redirect.LOCAL_WOOD_HOST = "wood-roborock.example.com"
    mitm_redirect.LOCAL_WOOD_PORT = 8443

    rewritten = mitm_redirect._rewrite_value(
        "https://api-us.roborock.com ssl://mqtt-us.roborock.com:8883 https://wood-us.roborock.com"
    )

    assert "https://api-roborock.example.com:8443" in rewritten
    assert "ssl://mqtt-roborock.example.com:9443" in rewritten
    assert "https://wood-roborock.example.com:8443" in rewritten


def test_rewrite_value_preserves_default_mqtt_port_when_only_host_changes(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    mitm_redirect.LOCAL_MQTT_HOST = "api-roborock.example.com"
    mitm_redirect.LOCAL_MQTT_PORT = None

    rewritten = mitm_redirect._rewrite_value("ssl://mqtt-us.roborock.com:8883")

    assert rewritten == "ssl://api-roborock.example.com:8883"


def test_request_routes_to_custom_api_port(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    mitm_redirect.LOCAL_API = "api-roborock.example.com:8443"
    mitm_redirect.LOCAL_API_HOST = "api-roborock.example.com"
    mitm_redirect.LOCAL_API_PORT = 8443
    flow = _FakeFlow("api-us.roborock.com", "/api/v1/getHomeDetail")

    mitm_redirect.request(flow)

    assert flow.request.host == "api-roborock.example.com"
    assert flow.request.port == 8443
    assert flow.request.headers["Host"] == "api-roborock.example.com:8443"


def test_request_routes_v4_home_detail_to_local_api(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    mitm_redirect.LOCAL_API = "api-roborock.example.com:555"
    mitm_redirect.LOCAL_API_HOST = "api-roborock.example.com"
    mitm_redirect.LOCAL_API_PORT = 555
    flow = _FakeFlow("api-us.roborock.com", "/v4/user/homes/123456")

    mitm_redirect.request(flow)

    assert flow.request.host == "api-roborock.example.com"
    assert flow.request.port == 555


def test_parse_endpoint_defaults_to_new_stack_ports(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)

    api_host, api_port = mitm_redirect._parse_endpoint(
        "api-roborock.example.com",
        fallback_port=mitm_redirect.DEFAULT_LOCAL_API_PORT,
    )
    mqtt_host, mqtt_port = mitm_redirect._parse_endpoint(
        "",
        fallback_host=api_host,
        fallback_port=mitm_redirect.DEFAULT_LOCAL_MQTT_PORT,
    )

    assert (api_host, api_port) == ("api-roborock.example.com", 555)
    assert (mqtt_host, mqtt_port) == ("api-roborock.example.com", 8881)


def test_explicit_443_survives_cli_to_addon_round_trip(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)

    host, port = mitm_redirect._parse_endpoint(
        "api-rr.example.com:443",
        fallback_port=mitm_redirect.DEFAULT_LOCAL_API_PORT,
    )
    env_authority = mitm_redirect._format_authority(host, port)

    reloaded_host, reloaded_port = mitm_redirect._parse_endpoint(
        env_authority,
        fallback_port=mitm_redirect.DEFAULT_LOCAL_API_PORT,
    )
    local_api = mitm_redirect._format_authority(reloaded_host, reloaded_port, default_port=443)

    assert (host, port) == ("api-rr.example.com", 443)
    assert env_authority == "api-rr.example.com:443"
    assert (reloaded_host, reloaded_port) == ("api-rr.example.com", 443)
    assert local_api == "api-rr.example.com"
    assert (
        mitm_redirect._sync_callback_url(local_api)
        == "https://api-rr.example.com/internal/protocol/user-data"
    )


def test_host_only_local_api_still_defaults_to_555(monkeypatch) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)

    host, port = mitm_redirect._parse_endpoint(
        "api-rr.example.com",
        fallback_port=mitm_redirect.DEFAULT_LOCAL_API_PORT,
    )
    env_authority = mitm_redirect._format_authority(host, port)

    assert (host, port) == ("api-rr.example.com", 555)
    assert env_authority == "api-rr.example.com:555"


def test_local_sync_secret_is_read_from_session_secret_file(monkeypatch, tmp_path) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    monkeypatch.setattr(mitm_redirect, "SCRIPT_DIR", str(tmp_path))
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "session_secret").write_text("file-secret\n", encoding="utf-8")
    (tmp_path / "config.toml").write_text(
        '[admin]\nsession_secret_file = "secrets/session_secret"\n',
        encoding="utf-8",
    )

    assert mitm_redirect._load_local_sync_secret() == "file-secret"


def test_unreadable_session_secret_file_is_reported(monkeypatch, tmp_path, capsys) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    monkeypatch.setattr(mitm_redirect, "SCRIPT_DIR", str(tmp_path))
    (tmp_path / "config.toml").write_text(
        '[admin]\nsession_secret_file = "missing"\n',
        encoding="utf-8",
    )

    assert mitm_redirect._load_local_sync_secret() == ""
    assert "could not read admin.session_secret_file" in capsys.readouterr().err


def test_session_secret_file_that_is_not_utf8_is_reported_without_its_contents(
    monkeypatch, tmp_path, capsys
) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    monkeypatch.setattr(mitm_redirect, "SCRIPT_DIR", str(tmp_path))
    (tmp_path / "session_secret").write_bytes(b"\xff" + b"s" * 31)
    (tmp_path / "config.toml").write_text('[admin]\nsession_secret_file = "session_secret"\n', encoding="utf-8")

    assert mitm_redirect._load_local_sync_secret() == ""
    err = capsys.readouterr().err
    assert "is not valid UTF-8; sync disabled" in err
    assert "0xff" not in err


def test_empty_session_secret_file_is_reported(monkeypatch, tmp_path, capsys) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    monkeypatch.setattr(mitm_redirect, "SCRIPT_DIR", str(tmp_path))
    (tmp_path / "session_secret").write_text("\n", encoding="utf-8")
    (tmp_path / "config.toml").write_text('[admin]\nsession_secret_file = "session_secret"\n', encoding="utf-8")

    assert mitm_redirect._load_local_sync_secret() == ""
    assert "is empty; sync disabled" in capsys.readouterr().err


@pytest.mark.parametrize("inline_value", ['"inline-secret"', "0", "false"])
def test_session_secret_and_session_secret_file_together_disable_sync(
    monkeypatch, tmp_path, capsys, inline_value
) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    monkeypatch.setattr(mitm_redirect, "SCRIPT_DIR", str(tmp_path))
    (tmp_path / "session_secret").write_text("file-secret\n", encoding="utf-8")
    (tmp_path / "config.toml").write_text(
        f'[admin]\nsession_secret = {inline_value}\nsession_secret_file = "session_secret"\n',
        encoding="utf-8",
    )

    assert mitm_redirect._load_local_sync_secret() == ""
    assert "are both set; sync disabled" in capsys.readouterr().err


def test_session_secret_file_is_relative_to_the_symlinked_config_target(monkeypatch, tmp_path) -> None:
    mitm_redirect = _load_mitm_redirect(monkeypatch)
    script_dir = tmp_path / "script"
    config_dir = tmp_path / "config"
    script_dir.mkdir()
    config_dir.mkdir()
    (config_dir / "session_secret").write_text("target-secret\n", encoding="utf-8")
    (script_dir / "session_secret").write_text("wrong-secret\n", encoding="utf-8")
    (config_dir / "config.toml").write_text('[admin]\nsession_secret_file = "session_secret"\n', encoding="utf-8")
    (script_dir / "config.toml").symlink_to(config_dir / "config.toml")
    monkeypatch.setattr(mitm_redirect, "SCRIPT_DIR", str(script_dir))

    assert mitm_redirect._load_local_sync_secret() == "target-secret"
