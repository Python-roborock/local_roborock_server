# Custom certificate management

Use this if you do not want Cloudflare DNS-01 automation and instead want to provide the TLS certificate files yourself during [Installation](installation.md).

Check [Tested Vacuums](tested_vacuums.md) first. This is the right path when your vacuum works better with a certificate chain other than the built-in `zerossl` or `actalis` options, or when you already have certs you want to reuse. Older vacuums are less likely to support certs from places like LetsEncrypt. Newer vacuums may work, but this is not tested. Please report back any findings you have via a PR to the tested_vacuums page.

## Required Config

Set the TLS section in `config.toml` to the provided-certificate mode:

```toml
[tls]
mode = "provided"
cert_file = "/data/certs/fullchain.pem"
key_file = "/data/certs/privkey.pem"
```

If you use the setup wizard and answer no to Cloudflare, it will write these values for you. You then need to place your certificate files at `data/certs/fullchain.pem` and `data/certs/privkey.pem` before starting the stack.

### Docker Container Paths vs Host Paths

Paths in `config.toml` are evaluated **inside the container**.

With the default `compose.yaml`, the host directory `./data` is mounted to `/data` in the container (`- ./data:/data`).

- Place your certificate files on the host inside the repository's `data/certs/` directory (e.g. `./data/certs/fullchain.pem` and `./data/certs/privkey.pem`).
- In `config.toml`, refer to them using their container path: `/data/certs/fullchain.pem` and `/data/certs/privkey.pem`.
- **Do not** specify host-absolute paths (such as `/etc/letsencrypt/live/...` or `~/.acme.sh/...`) in `config.toml` unless you also mount those directories as volumes in `compose.yaml`.
- If a path is specified that does not exist inside the container, the server will exit on startup with:
  ```text
  FileNotFoundError: Provided TLS cert not found: <path>
  ```
  Because `docker compose up -d` starts the container in the background, this error will not appear on your terminal directly. If the container stops immediately, inspect the logs:
  ```bash
  docker compose logs roborock-local-server
  ```

If you manage certificates externally on the host (for example via `acme.sh` or `certbot`), either:
1. Configure your host tool's deploy/copy hook to write certificates to `./data/certs/`, or
2. Add an additional volume mount to `compose.yaml` (e.g. `- /etc/letsencrypt:/etc/letsencrypt:ro`) and set `cert_file` to the corresponding container path.

### Certificate renewal

When your certificate tool renews the certificate, the server picks it up on its own; no restart needed. Connected vacuums stay connected.

- It can take up to 12 hours for the new certificate to be used. Restart the container if you need it sooner, or check more often by setting the interval in seconds in `config.toml` (lowest allowed is 1 hour):
  ```toml
  [tls]
  renew_check_seconds = 3600
  ```
- If you mount certificate files from elsewhere on the host, mount the folder, not the individual files. Otherwise the container may never see the renewed files.

### A second certificate for another name

The robot reaches the server under a second name for some requests: the stack name without `api-`, for its Matter
key (see [Matter](matter.md)) and the camera. A wildcard certificate covers both names. If your CA issues only one
name per certificate (the free Actalis account does), get a second certificate for that name and list it in
`extra_certs`:

```toml
[tls]
mode = "provided"
cert_file = "/data/certs/fullchain.pem"
key_file = "/data/certs/privkey.pem"
extra_certs = [
  { cert_file = "/data/certs/vac.example.com.crt", key_file = "/data/certs/vac.example.com.key" },
]
```

The HTTPS and MQTT listeners serve an extra certificate to a client that asks for one of its names (TLS SNI), and the
main certificate to everyone else. A client that sends no server name always gets the main certificate, so a wildcard
main certificate is still the option that covers every client. A name the main certificate covers always gets the main
certificate, even when an extra certificate (a wildcard, say) covers it too; the server logs a warning about such overlaps.

Renewed extra certificates are picked up like the main one. `extra_certs` works with `mode = "cloudflare_acme"` too, but
the server never issues or renews extra certificates itself. The files must exist when the server starts. If one goes
missing later, the server logs a warning and keeps the extra certificates it has loaded.

`extra_certs` needs a `config.toml` you write yourself. The Home Assistant add-on generates its config from the add-on
options, which have no field for it.

## Related Docs

- [Installation](installation.md)
- [Cloudflare setup](cloudflare_setup.md)
- [Onboarding](onboarding.md)

