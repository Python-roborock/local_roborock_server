"""Extra certificates (tls.extra_certs) served by the server name a client asks for (SNI)."""

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest

from conftest import write_release_config
from roborock_local_server.certs import CertificateManager, SniCertificates
from roborock_local_server.config import load_config, resolve_paths
from roborock_local_server.server import ReleaseSupervisor

MAIN_NAME = "api-roborock.example.com"
STRIPPED_NAME = "roborock.example.com"


def _make_pair(common_name: str, san_names: list[str] | None = None) -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
    )
    if san_names is None:
        san_names = [common_name]
    if san_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(item) for item in san_names]), critical=False
        )
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _write_pair(directory: Path, stem: str, pair: tuple[bytes, bytes]) -> tuple[Path, Path]:
    cert_file, key_file = directory / f"{stem}.crt", directory / f"{stem}.key"
    cert_file.write_bytes(pair[0])
    key_file.write_bytes(pair[1])
    return cert_file, key_file


def _der(cert_pem: bytes) -> bytes:
    return x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _served_cert(port: int, server_name: str | None) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
        ctx.wrap_socket(raw, server_hostname=server_name) as tls,
    ):
        return tls.getpeercert(binary_form=True)


def _replace(path: Path, content: bytes) -> None:
    """Overwrite in place but force a new mtime so the change is always visible."""
    path.write_bytes(content)
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))


def _add_extra_certs(config_file: Path, entries: str) -> None:
    text = config_file.read_text(encoding="utf-8")
    marker = 'key_file = "certs/privkey.pem"\n'
    assert marker in text
    config_file.write_text(text.replace(marker, marker + entries, 1), encoding="utf-8")


def _setup(tmp_path: Path, **config_kwargs):
    config_file = write_release_config(tmp_path, **config_kwargs)
    _add_extra_certs(
        config_file,
        'extra_certs = [{ cert_file = "certs/stripped.crt", key_file = "certs/stripped.key" }]\n',
    )
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    main = _make_pair(MAIN_NAME)
    paths.cert_file.write_bytes(main[0])
    paths.key_file.write_bytes(main[1])
    extra = _make_pair(STRIPPED_NAME)
    _write_pair(tmp_path / "certs", "stripped", extra)
    return config, paths, main, extra


def test_extra_certs_are_parsed_and_resolved_against_the_config_dir(tmp_path: Path) -> None:
    config, paths, _, _ = _setup(tmp_path)

    assert len(config.tls.extra_certs) == 1
    assert config.tls.extra_certs[0].cert_file == "certs/stripped.crt"
    assert paths.extra_cert_files == (
        ((tmp_path / "certs" / "stripped.crt").resolve(), (tmp_path / "certs" / "stripped.key").resolve()),
    )


def test_extra_certs_default_to_none(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path)
    config = load_config(config_file)
    assert config.tls.extra_certs == ()
    assert resolve_paths(config_file, config).extra_cert_files == ()


@pytest.mark.parametrize(
    "entries,message",
    [
        ('extra_certs = "certs/stripped.crt"\n', "must be a list"),
        ('extra_certs = ["certs/stripped.crt"]\n', r"tls.extra_certs\[0\] must be a table"),
        ('extra_certs = [{ cert_file = "certs/stripped.crt" }]\n', r"tls.extra_certs\[0\].key_file is required"),
        ('extra_certs = [{ key_file = "certs/stripped.key" }]\n', r"tls.extra_certs\[0\].cert_file is required"),
    ],
)
def test_extra_certs_reject_malformed_entries(tmp_path: Path, entries: str, message: str) -> None:
    config_file = write_release_config(tmp_path)
    _add_extra_certs(config_file, entries)
    with pytest.raises(ValueError, match=message):
        load_config(config_file)


def test_extra_certs_need_local_tls(tmp_path: Path) -> None:
    config_file = write_release_config(tmp_path, listener_mode="external_tls")
    _add_extra_certs(
        config_file,
        'extra_certs = [{ cert_file = "certs/stripped.crt", key_file = "certs/stripped.key" }]\n',
    )
    with pytest.raises(ValueError, match="tls.extra_certs needs network.listener_mode='local_tls'"):
        load_config(config_file)


def test_sni_certificates_match_names_and_wildcards(tmp_path: Path) -> None:
    exact = _write_pair(tmp_path, "exact", _make_pair(STRIPPED_NAME))
    wildcard = _write_pair(tmp_path, "wildcard", _make_pair("*.vac.example.com"))
    no_san = _write_pair(tmp_path, "nosan", _make_pair("Legacy.Example.com", san_names=[]))
    sni = SniCertificates([exact, wildcard, no_san])

    assert sni.names == (STRIPPED_NAME, "*.vac.example.com", "legacy.example.com")
    assert sni.context_for(STRIPPED_NAME) is not None
    assert sni.context_for("ROBOROCK.example.com.") is sni.context_for(STRIPPED_NAME)
    assert sni.context_for("one.vac.example.com") is not None
    assert sni.context_for("legacy.example.com") is not None
    # A wildcard covers exactly one label, and other names keep the main certificate.
    assert sni.context_for("vac.example.com") is None
    assert sni.context_for("two.one.vac.example.com") is None
    assert sni.context_for(MAIN_NAME) is None
    assert sni.context_for(None) is None
    assert sni.context_for("") is None


def test_sni_certificates_keep_the_loaded_set_when_a_pair_is_bad(tmp_path: Path) -> None:
    good = _write_pair(tmp_path, "good", _make_pair(STRIPPED_NAME))
    sni = SniCertificates([good])
    loaded = sni.context_for(STRIPPED_NAME)

    other_cert, _ = _make_pair("other.example.com")
    _, mismatched_key = _make_pair("other.example.com")
    bad = _write_pair(tmp_path, "bad", (other_cert, mismatched_key))
    with pytest.raises(ssl.SSLError):
        sni.load([good, bad])

    assert sni.context_for(STRIPPED_NAME) is loaded
    assert sni.context_for("other.example.com") is None


def test_extra_wildcard_does_not_take_names_the_main_cert_covers(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    main_cert, _ = _write_pair(tmp_path, "main", _make_pair(MAIN_NAME))
    wildcard = _write_pair(tmp_path, "wildcard", _make_pair("*.example.com"))

    with caplog.at_level("WARNING", logger="roborock_local_server.certs"):
        sni = SniCertificates([wildcard], main_cert_file=main_cert)

    assert sni.main_names == (MAIN_NAME,)
    assert sni.context_for(MAIN_NAME) is None
    assert sni.context_for("API-roborock.example.com.") is None
    assert sni.context_for(STRIPPED_NAME) is not None
    assert str(wildcard[0]) in caplog.text
    assert MAIN_NAME in caplog.text
    assert "main certificate is kept" in caplog.text


def test_extra_certs_that_do_not_overlap_log_no_warning(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    main_cert, _ = _write_pair(tmp_path, "main", _make_pair(MAIN_NAME))
    stripped = _write_pair(tmp_path, "stripped", _make_pair(STRIPPED_NAME))

    with caplog.at_level("WARNING", logger="roborock_local_server.certs"):
        sni = SniCertificates([stripped], main_cert_file=main_cert)

    assert sni.context_for(STRIPPED_NAME) is not None
    assert caplog.text == ""


def test_extra_cert_change_is_reported_until_marked_applied(tmp_path: Path) -> None:
    config, paths, _, _ = _setup(tmp_path)
    manager = CertificateManager(config=config, paths=paths)

    assert manager.ensure_certificate() is False  # baseline at startup
    cert_file, key_file = paths.extra_cert_files[0]
    renewed = _make_pair(STRIPPED_NAME)
    _replace(cert_file, renewed[0])
    _replace(key_file, renewed[1])

    assert manager.ensure_certificate() is True
    manager.mark_certificate_applied()  # the main certificate alone does not clear it
    assert manager.ensure_certificate() is True
    manager.mark_extra_certificates_applied()
    assert manager.ensure_certificate() is False


def test_missing_extra_cert_fails_at_startup(tmp_path: Path) -> None:
    config, paths, _, _ = _setup(tmp_path)
    paths.extra_cert_files[0][1].unlink()
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    with pytest.raises(FileNotFoundError, match="Extra TLS key not found"):
        supervisor._load_sni_certificates()


def test_missing_extra_cert_does_not_hide_a_main_cert_change(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config, paths, _, _ = _setup(tmp_path)
    manager = CertificateManager(config=config, paths=paths)
    assert manager.ensure_certificate() is False  # baseline at startup

    missing = paths.extra_cert_files[0][0]
    missing.unlink()
    renewed = _make_pair(MAIN_NAME)
    _replace(paths.cert_file, renewed[0])
    _replace(paths.key_file, renewed[1])

    with caplog.at_level("WARNING", logger="roborock_local_server.certs"):
        assert manager.ensure_certificate() is True
    assert str(missing) in caplog.text
    manager.mark_certificate_applied()
    assert manager.ensure_certificate() is False


def test_missing_extra_cert_does_not_stop_acme_renewal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config, paths, _, _ = _setup(tmp_path)
    config = replace(config, tls=replace(config.tls, mode="cloudflare_acme"))
    manager = CertificateManager(config=config, paths=paths)
    renewals: list[bool] = []
    monkeypatch.setattr(manager, "_needs_refresh", lambda: True)
    monkeypatch.setattr(manager, "_provision_or_renew", lambda: renewals.append(True))
    paths.extra_cert_files[0][0].unlink()

    assert manager.ensure_certificate() is True
    assert renewals == [True]


def test_listeners_serve_extra_cert_by_server_name_and_reload_it(tmp_path: Path) -> None:
    https_port, mqtt_port = _free_port(), _free_port()
    config, paths, main, extra = _setup(tmp_path, https_port=https_port, mqtt_tls_port=mqtt_port)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    renewed, restored = _make_pair(STRIPPED_NAME), _make_pair(STRIPPED_NAME)
    renewed_main = _make_pair(MAIN_NAME)

    async def served(port: int, server_name: str | None) -> bytes:
        return await asyncio.to_thread(_served_cert, port, server_name)

    async def scenario() -> None:
        supervisor.certificate_manager.ensure_certificate()  # baseline, as in start()
        supervisor._load_sni_certificates()
        await supervisor._start_http_server()
        supervisor._start_mqtt_proxy()
        try:
            for port in (https_port, mqtt_port):
                assert await served(port, STRIPPED_NAME) == _der(extra[0])
                assert await served(port, MAIN_NAME) == _der(main[0])
                assert await served(port, None) == _der(main[0])

            # Renewing only the extra certificate reaches both listeners without a restart.
            cert_file, key_file = paths.extra_cert_files[0]
            _replace(cert_file, renewed[0])
            _replace(key_file, renewed[1])
            await supervisor._check_certificate()
            for port in (https_port, mqtt_port):
                assert await served(port, STRIPPED_NAME) == _der(renewed[0])
                assert await served(port, MAIN_NAME) == _der(main[0])
            assert supervisor.certificate_manager.ensure_certificate() is False

            # Renewing the main certificate works while an extra file is missing, and the
            # extra certificate that is already loaded stays in use.
            cert_file.unlink()
            _replace(paths.cert_file, renewed_main[0])
            _replace(paths.key_file, renewed_main[1])
            await supervisor._check_certificate()
            for port in (https_port, mqtt_port):
                assert await served(port, MAIN_NAME) == _der(renewed_main[0])
                assert await served(port, STRIPPED_NAME) == _der(renewed[0])
            assert supervisor.certificate_manager.ensure_certificate() is False

            # Once the file is back, the new extra certificate is loaded.
            _write_pair(cert_file.parent, cert_file.stem, restored)
            await supervisor._check_certificate()
            for port in (https_port, mqtt_port):
                assert await served(port, STRIPPED_NAME) == _der(restored[0])
        finally:
            supervisor._mqtt_proxy.stop()
            await supervisor._http_server.stop()

    asyncio.run(scenario())


def test_main_cert_names_follow_a_main_cert_reload(tmp_path: Path) -> None:
    config, paths, _, _ = _setup(tmp_path)
    supervisor = ReleaseSupervisor(config=config, paths=paths)
    supervisor._load_sni_certificates()
    sni = supervisor.sni_certificates
    assert sni.main_names == (MAIN_NAME,)
    assert sni.context_for(STRIPPED_NAME) is not None

    # A renewed main certificate that also covers the stripped name takes it back.
    renewed_main = _make_pair(MAIN_NAME, [MAIN_NAME, STRIPPED_NAME])
    _replace(paths.cert_file, renewed_main[0])
    _replace(paths.key_file, renewed_main[1])
    asyncio.run(supervisor.reload_tls_services())

    assert sni.main_names == (MAIN_NAME, STRIPPED_NAME)
    assert sni.context_for(STRIPPED_NAME) is None


def test_listeners_without_extra_certs_install_no_sni_callback(tmp_path: Path) -> None:
    https_port = _free_port()
    config_file = write_release_config(tmp_path, https_port=https_port)
    config = load_config(config_file)
    paths = resolve_paths(config_file, config)
    main = _make_pair(MAIN_NAME)
    paths.cert_file.write_bytes(main[0])
    paths.key_file.write_bytes(main[1])
    supervisor = ReleaseSupervisor(config=config, paths=paths)

    async def scenario() -> None:
        supervisor.certificate_manager.ensure_certificate()
        supervisor._load_sni_certificates()
        assert supervisor.sni_certificates is None
        await supervisor._start_http_server()
        try:
            assert supervisor._http_server._server.config.ssl.sni_callback is None
            assert await asyncio.to_thread(_served_cert, https_port, STRIPPED_NAME) == _der(main[0])
        finally:
            await supervisor._http_server.stop()

    asyncio.run(scenario())
