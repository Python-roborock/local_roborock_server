"""Certificate provisioning and renewal helpers."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from typing import Iterable, Iterator

from cryptography import x509
from cryptography.x509.oid import NameOID

from .config import AppConfig, AppPaths


LOG = logging.getLogger("roborock_local_server.certs")
ACME_SH_PATH = Path("/opt/acme.sh/acme.sh")
ACME_RENEW_SKIP_RETURN_CODE = 2


@dataclass(frozen=True)
class CertificatePaths:
    cert_file: Path
    key_file: Path


# (st_ino, st_mtime_ns, st_size) for the cert file and the key file.
_FilesSignature = tuple[tuple[int, int, int], tuple[int, int, int]]


def certificate_expiry_unix_seconds(cert_file: Path) -> float | None:
    """Return not_valid_after_utc as a Unix timestamp, or None if the file cannot be parsed."""
    try:
        cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
    except Exception:
        return None
    return cert.not_valid_after_utc.timestamp()


def validate_certificate_pair(cert_file: Path, key_file: Path) -> None:
    """Raise if the key does not belong to the certificate or either file cannot be parsed."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Same security level as the listeners, so a cert they accept is not rejected here.
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.load_cert_chain(str(cert_file), str(key_file))


def _certificate_dns_names(cert_file: Path) -> tuple[str, ...]:
    """Return the host names the first (leaf) certificate in a PEM file covers.

    Its DNS subject alternative names, or its common name when it has none.
    """
    certificate = x509.load_pem_x509_certificate(cert_file.read_bytes())
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = [str(name) for name in san.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        names = [str(attribute.value) for attribute in certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    return tuple(name.strip().lower().rstrip(".") for name in names if name.strip())


def _name_matches(pattern: str, server_name: str) -> bool:
    """Match a certificate name against a requested host, with a wildcard covering one label."""
    if pattern == server_name:
        return True
    if pattern.startswith("*."):
        first_label, _, rest = server_name.partition(".")
        return bool(first_label) and rest == pattern[2:]
    return False


class SniCertificates:
    """Extra certificates (tls.extra_certs) chosen by the server name a client asks for.

    The listeners keep serving their main certificate. A handshake whose server name
    (SNI) one of these certificates covers gets that certificate instead. Robots, for
    example, reach this server under a second name for some requests (the stack name
    without its ``api-`` prefix, see docs/matter.md), which a CA that issues one name
    per certificate cannot add to the main certificate. A name the main certificate
    covers always keeps the main certificate, so an extra wildcard from another CA
    cannot take the main name from clients that only trust the main certificate's CA.
    """

    def __init__(self, pairs: Iterable[tuple[Path, Path]] = (), main_cert_file: Path | None = None) -> None:
        self._entries: tuple[tuple[tuple[str, ...], ssl.SSLContext], ...] = ()
        self._main_names: tuple[str, ...] = ()
        if main_cert_file is not None:
            self.set_main_certificate(main_cert_file)
        self.load(pairs)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(name for names, _ in self._entries for name in names)

    @property
    def main_names(self) -> tuple[str, ...]:
        return self._main_names

    def set_main_certificate(self, cert_file: Path) -> None:
        """Record the names the main certificate covers; those always get the main certificate."""
        self._main_names = _certificate_dns_names(cert_file)

    def load(self, pairs: Iterable[tuple[Path, Path]]) -> None:
        """Load every cert/key pair. If any pair fails, keep the current certificates and raise."""
        entries: list[tuple[tuple[str, ...], ssl.SSLContext]] = []
        overlaps: list[tuple[Path, list[str]]] = []
        for cert_file, key_file in pairs:
            if not cert_file.exists():
                raise FileNotFoundError(f"Extra TLS cert not found: {cert_file}")
            if not key_file.exists():
                raise FileNotFoundError(f"Extra TLS key not found: {key_file}")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # Same security level as the listeners, so a cert they accept is accepted here.
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ctx.load_cert_chain(str(cert_file), str(key_file))
            names = _certificate_dns_names(cert_file)
            if not names:
                raise ValueError(f"Extra TLS certificate names no host: {cert_file}")
            entries.append((names, ctx))
            overlap = [main for main in self._main_names if any(_name_matches(name, main) for name in names)]
            overlap += [name for name in names if name not in overlap and self._covered_by_main(name)]
            if overlap:
                overlaps.append((cert_file, overlap))
        self._entries = tuple(entries)
        for cert_file, overlap in overlaps:
            LOG.warning(
                "Extra TLS certificate %s also covers %s, which the main certificate covers; "
                "the main certificate is kept for those names",
                cert_file,
                ", ".join(overlap),
            )

    def _covered_by_main(self, server_name: str) -> bool:
        return any(_name_matches(pattern, server_name) for pattern in self._main_names)

    def context_for(self, server_name: str | None) -> ssl.SSLContext | None:
        """Return the context whose certificate covers server_name, or None for the main one.

        None also when the main certificate covers server_name, even if an extra one does too.
        """
        if not server_name:
            return None
        requested = server_name.strip().lower().rstrip(".")
        if self._covered_by_main(requested):
            return None
        for names, ctx in self._entries:
            if any(_name_matches(pattern, requested) for pattern in names):
                return ctx
        return None

    def install(self, ctx: ssl.SSLContext) -> None:
        """Let a listener's context hand matching handshakes to an extra certificate."""
        ctx.sni_callback = self._select

    def _select(self, ssl_object: ssl.SSLObject, server_name: str | None, _ctx: ssl.SSLContext) -> None:
        selected = self.context_for(server_name)
        if selected is not None:
            ssl_object.context = selected


class CertificateManager:
    """Owns certificate provisioning for the release stack."""

    def __init__(self, *, config: AppConfig, paths: AppPaths) -> None:
        self.config = config
        self.paths = paths
        # Signature of the provided cert/key the listeners are serving, and of a change
        # reported by ensure_certificate() that has not been applied yet.
        self._applied_signature: _FilesSignature | None = None
        self._pending_signature: _FilesSignature | None = None
        # The same for the tls.extra_certs files, in every TLS mode.
        self._applied_extra_signature: tuple[_FilesSignature, ...] | None = None
        self._pending_extra_signature: tuple[_FilesSignature, ...] | None = None

    @property
    def certificate_paths(self) -> CertificatePaths:
        return CertificatePaths(cert_file=self.paths.cert_file, key_file=self.paths.key_file)

    @property
    def extra_certificate_files(self) -> tuple[tuple[Path, Path], ...]:
        return self.paths.extra_cert_files

    def ensure_certificate(self) -> bool:
        # The main certificate comes first, and a problem with the optional extra files is
        # only logged, so it cannot keep the main one from being renewed or reloaded.
        main_changed = self._ensure_main_certificate()
        try:
            extra_changed = self._extra_files_changed()
        except OSError as exc:
            LOG.warning("Cannot check the extra TLS certificates: %s", exc)
            extra_changed = False
        return main_changed or extra_changed

    def _ensure_main_certificate(self) -> bool:
        if self.config.tls.mode == "provided":
            if not self.paths.cert_file.exists():
                raise FileNotFoundError(f"Provided TLS cert not found: {self.paths.cert_file}")
            if not self.paths.key_file.exists():
                raise FileNotFoundError(f"Provided TLS key not found: {self.paths.key_file}")
            return self._provided_files_changed()
        if not self._needs_refresh():
            return False
        self._provision_or_renew()
        return True

    @staticmethod
    def _files_signature(cert_file: Path, key_file: Path) -> _FilesSignature:
        cert_stat = cert_file.stat()
        key_stat = key_file.stat()
        return (
            (cert_stat.st_ino, cert_stat.st_mtime_ns, cert_stat.st_size),
            (key_stat.st_ino, key_stat.st_mtime_ns, key_stat.st_size),
        )

    def _provided_files_signature(self) -> _FilesSignature:
        return self._files_signature(self.paths.cert_file, self.paths.key_file)

    def _extra_files_changed(self) -> bool:
        """Return True when a tls.extra_certs file differs from the ones being served.

        Works like _provided_files_changed(): the first call records a baseline, and a change
        stays reported until mark_extra_certificates_applied() is called.
        """
        if not self.paths.extra_cert_files:
            return False
        signature = tuple(self._files_signature(cert, key) for cert, key in self.paths.extra_cert_files)
        if self._applied_extra_signature is None:
            self._applied_extra_signature = signature
            return False
        if signature == self._applied_extra_signature:
            self._pending_extra_signature = None
            return False
        self._pending_extra_signature = signature
        return True

    def mark_extra_certificates_applied(self) -> None:
        """Record the tls.extra_certs change last reported by ensure_certificate() as served."""
        if self._pending_extra_signature is not None:
            self._applied_extra_signature = self._pending_extra_signature
            self._pending_extra_signature = None

    def _provided_files_changed(self) -> bool:
        """Return True when externally managed cert/key files differ from the ones being served.

        The first call only records a baseline, so startup never reports a change. A reported
        change is only recorded as served once mark_certificate_applied() is called, so a
        half-written or mismatched pair is reported again on the next check.
        """
        signature = self._provided_files_signature()
        if self._applied_signature is None:
            self._applied_signature = signature
            return False
        if signature == self._applied_signature:
            self._pending_signature = None
            return False
        self._pending_signature = signature
        return True

    def mark_certificate_applied(self) -> None:
        """Record the change last reported by ensure_certificate() as served by the listeners."""
        if self._pending_signature is not None:
            self._applied_signature = self._pending_signature
            self._pending_signature = None

    @contextmanager
    def certificate_snapshot(self) -> Iterator[CertificatePaths]:
        """Yield private copies of the current cert/key after checking that they form a valid pair.

        Loading every listener from the same copies means a file replaced on disk mid-reload
        cannot leave the listeners with different, or mismatched, certificates.
        """
        cert_bytes = self.paths.cert_file.read_bytes()
        key_bytes = self.paths.key_file.read_bytes()
        with tempfile.TemporaryDirectory(prefix="tls-reload-") as tmp:
            snapshot = CertificatePaths(cert_file=Path(tmp) / "cert.pem", key_file=Path(tmp) / "key.pem")
            snapshot.cert_file.write_bytes(cert_bytes)
            fd = os.open(snapshot.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(key_bytes)
            validate_certificate_pair(snapshot.cert_file, snapshot.key_file)
            yield snapshot

    def _needs_refresh(self) -> bool:
        if not self.paths.cert_file.exists() or not self.paths.key_file.exists():
            return True
        try:
            cert = x509.load_pem_x509_certificate(self.paths.cert_file.read_bytes())
        except Exception:
            return True
        deadline = datetime.now(timezone.utc) + timedelta(days=self.config.tls.renew_days_before)
        if cert.not_valid_after_utc <= deadline:
            return True
        return not self._certificate_matches_configuration(cert)

    def _read_cloudflare_token(self) -> str:
        token = self.paths.cloudflare_token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise RuntimeError(f"Cloudflare token file is empty: {self.paths.cloudflare_token_file}")
        return token

    @staticmethod
    def _read_optional_secret_file(path: Path) -> str:
        if not path.exists():
            return ""
        return path.read_text(encoding="utf-8").strip()

    def _load_eab_credentials(self) -> tuple[str, str]:
        kid = self.config.tls.acme_eab_kid or self._read_optional_secret_file(self.paths.acme_eab_kid_file)
        hmac_key = self.config.tls.acme_eab_hmac_key or self._read_optional_secret_file(self.paths.acme_eab_hmac_key_file)
        if bool(kid) != bool(hmac_key):
            raise RuntimeError("ACME EAB credentials are incomplete; both KID and HMAC key are required")
        if self.config.tls.acme_server == "actalis" and not kid:
            raise RuntimeError(
                "Actalis ACME requires EAB credentials. "
                f"Checked inline config plus {self.paths.acme_eab_kid_file} and {self.paths.acme_eab_hmac_key_file}."
            )
        return kid, hmac_key

    @staticmethod
    def _redact_command(command: list[str]) -> str:
        redacted: list[str] = []
        redact_next = False
        for part in command:
            if redact_next:
                redacted.append("<redacted>")
                redact_next = False
                continue
            redacted.append(part)
            if part in {"--eab-kid", "--eab-hmac-key"}:
                redact_next = True
        return " ".join(redacted)

    @staticmethod
    def _redact_text(text: str, sensitive_values: Iterable[str]) -> str:
        redacted = text
        for value in sorted({item for item in sensitive_values if item}, key=len, reverse=True):
            redacted = redacted.replace(value, "<redacted>")
        return redacted

    @staticmethod
    def _sensitive_values(command: list[str], env: dict[str, str]) -> list[str]:
        sensitive_values: list[str] = []
        for index, part in enumerate(command[:-1]):
            if part in {"--eab-kid", "--eab-hmac-key"}:
                sensitive_values.append(command[index + 1])
        cloudflare_token = env.get("CF_Token", "").strip()
        if cloudflare_token:
            sensitive_values.append(cloudflare_token)
        return sensitive_values

    def _certificate_matches_configuration(self, cert: x509.Certificate) -> bool:
        try:
            san_names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
                x509.DNSName
            )
        except x509.ExtensionNotFound:
            return False
        actual_domains = {name.strip().lower() for name in san_names if name.strip()}
        _primary_domain, issue_domains = self._certificate_domains()
        expected_domains = {domain.strip().lower() for domain in issue_domains if domain.strip()}
        return actual_domains == expected_domains

    def _run_acme(self, args: Iterable[str]) -> None:
        self.paths.acme_dir.mkdir(parents=True, exist_ok=True)
        if not ACME_SH_PATH.exists():
            raise FileNotFoundError(f"acme.sh not found in image at {ACME_SH_PATH}")
        env = dict(os.environ)
        env["CF_Token"] = self._read_cloudflare_token()
        command = [
            str(ACME_SH_PATH),
            *args,
            "--home",
            str(self.paths.acme_dir),
            "--server",
            self.config.tls.acme_server,
        ]
        display_command = self._redact_command(command)
        sensitive_values = self._sensitive_values(command, env)
        LOG.info("Running ACME command: %s", display_command)
        result = subprocess.run(
            command,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if result.stdout.strip():
            LOG.info("ACME output:\n%s", self._redact_text(result.stdout.strip(), sensitive_values))
        if result.returncode == ACME_RENEW_SKIP_RETURN_CODE:
            LOG.info("ACME command skipped because certificate renewal is not due: %s", display_command)
            return
        if result.returncode != 0:
            raise RuntimeError(f"ACME command failed ({result.returncode}): {display_command}")

    def _provision_or_renew(self) -> None:
        self.paths.certs_dir.mkdir(parents=True, exist_ok=True)
        primary_domain, issue_domains = self._certificate_domains()
        register_args = ["--register-account", "-m", self.config.tls.email]
        eab_kid, eab_hmac_key = self._load_eab_credentials()
        if eab_kid and eab_hmac_key:
            register_args.extend(
                [
                    "--eab-kid",
                    eab_kid,
                    "--eab-hmac-key",
                    eab_hmac_key,
                ]
            )
        self._run_acme(register_args)
        issue_args = ["--issue", "--dns", "dns_cf"]
        for domain in issue_domains:
            issue_args.extend(["-d", domain])
        issue_args.extend(["--keylength", "2048"])
        self._run_acme(
            issue_args
        )
        self._run_acme(
            [
                "--install-cert",
                "-d",
                primary_domain,
                "--fullchain-file",
                str(self.paths.cert_file),
                "--key-file",
                str(self.paths.key_file),
            ]
        )
        if not self.paths.cert_file.exists() or not self.paths.key_file.exists():
            raise RuntimeError("ACME completed without writing certificate files")

    def _certificate_domains(self) -> tuple[str, list[str]]:
        if self.config.tls.acme_server == "actalis":
            stack_fqdn = self.config.network.stack_fqdn
            return stack_fqdn, [stack_fqdn]
        base_domain = self.config.tls.base_domain
        return base_domain, [base_domain, f"*.{base_domain}"]
