# Roborock Local Server

This add-on runs the same `ghcr.io/python-roborock/local_roborock_server` image used for Docker installs.

It publishes two TLS ports directly:

- `555/tcp` for the Roborock HTTPS API
- `8881/tcp` for the Roborock MQTT TLS proxy
- `3478/udp` for TURN/STUN and `49160` through `49179/udp` for media relay in provided mode

## Setup

1. Set `stack_fqdn` to your `api-...` hostname.
2. Set `admin_password`, `protocol_login_email`, and `protocol_login_pin` (6 digits).
3. Choose TLS mode:
   - `provided`: set `cert_file` and `key_file`
     - If using the official Home Assistant Let's Encrypt add-on, certificates are located in `/ssl` (e.g. `cert_file: /ssl/fullchain.pem` and `key_file: /ssl/privkey.pem`).
     - If using another add-on such as Nginx Proxy Manager, certificates are available under `/all_addon_configs/...` (e.g. `/all_addon_configs/a0d7b954_nginxproxymanager/letsencrypt/live/npm-3/fullchain.pem`).
   - `cloudflare_acme`: set `tls_base_domain`, `tls_email`, `cloudflare_token`
4. Start the add-on.

For camera live view, set `turn_mode` to `provided` to start coturn inside the add-on. It uses `stack_fqdn` as the advertised host and generates a persistent password when `turn_password` is blank. Set `turn_mode` to `external` with `turn_host`, `turn_port`, `turn_username`, `turn_password`, and optionally `turn_realm` to advertise your existing relay. `disabled` leaves TURN off. In provided mode, allow UDP 3478 and 49160-49179 between the robot, viewer, and Home Assistant host.

Before choosing the TLS mode, check the tested-vacuum certificate guidance in `docs/tested_vacuums.md`. Different models may need `zerossl`, `actalis`, or your own certificate chain. For most users, prefer `zerossl`. Use `actalis` mainly for older vacuums or when your model is already known to need it.

The add-on always runs the embedded MQTT broker and keeps the topic bridge enabled.

Then open `https://api-roborock.example.com:555/admin` using your configured `stack_fqdn` and HTTPS port.

After the dashboard opens:

1. Use the admin dashboard cloud import to fetch your Roborock account data.
2. Confirm the expected vacuum appears in the inventory.
3. Run onboarding from a second machine. If you copy the onboarding scripts to that machine, keep `start_onboarding_gui.py`, `ui.html`, and `onboarding_shared.py` together for the GUI flow, or keep `start_onboarding.py` and `onboarding_shared.py` together for the CLI flow.

## Connecting Home Assistant

The Roborock Home Assistant integration supports a native configuration flow with custom server support:

1. In Home Assistant, go to **Settings** > **Devices & services**.
2. If setting up freshly: Add the **Roborock** integration, select **Manual** in the region dropdown, and enter your local server URL (e.g. `https://api-roborock.example.com:555`).
3. Enter your configured `protocol_login_email` and your 6-digit `protocol_login_pin` as the code.

For existing cloud integrations, Home Assistant does not support changing the server URL via UI. You can either delete and re-add the integration using the **Manual** region flow, or edit `/config/.storage/core.config_entries` while Home Assistant is stopped to repoint the endpoints while preserving entity IDs. See `docs/home_assistant.md` for details.

## Notes

Service logs and HTTP/MQTT JSONL traces rotate automatically at 10 MiB per file,
with three backups each. Set `log_max_size_mb` (1–1024 MiB) and
`log_backup_count` (0–20), then restart to change retention. Zero backups keeps
only the active file while still limiting growth. Existing oversized logs are
trimmed at startup after state recovery. See [Log retention](../docs/logging.md)
for upgrade behavior and storage estimates.

- Local-only access is still the preferred setup. If you expose it for remote access, the server handles auth and can disable new devices from connecting, but any publicly accessible self-hosted service has risk.
- If you change `https_port` or `mqtt_tls_port`, update your DNS/clients to use those ports.
- The current server advertises the same hostname for HTTPS and MQTT/TLS, so Home Assistant's Roborock entry should normally use `ssl://api-roborock.example.com:8881`, not a separate `mqtt-...` hostname.
- For `tls_mode: provided`, certificates from the official Home Assistant Let's Encrypt add-on are stored in `/ssl` (e.g. `/ssl/fullchain.pem` and `/ssl/privkey.pem`). If you manage certificates in another add-on such as Nginx Proxy Manager, you can point `cert_file` and `key_file` at that add-on's certs through `/all_addon_configs/...` (example: `/all_addon_configs/a0d7b954_nginxproxymanager/letsencrypt/live/npm-3/fullchain.pem`).
- If a reverse proxy exposes different public ports than the add-on listeners, keep `https_port`/`mqtt_tls_port` as the add-on listener ports and set `advertised_https_port`/`advertised_mqtt_tls_port` to the public ports. The proxy must preserve the original `Host` header, and MQTT/TLS still needs a reachable port or a TCP/stream proxy.

### Firmware updates

The official app shows available firmware updates. Installing them from its Update button is off by default; set
`ota_enable_install` to `true` and restart to allow it. `ota_allow_downgrade` also allows installing other catalog
versions, older ones included, and needs `ota_enable_install` too. Downgrading was proven on one Qrevo Curv 2 Flow
only. `ota_keep_previous_package` keeps the package files from before and after an install (about 300 MB each),
which also end up in Home Assistant backups of the add-on.
See [Firmware updates](../docs/firmware_updates.md) for the checks and limits.

### Camera TURN networking

`turn_mode` supports `disabled` (default), `provided` (starts coturn), and
`external` (uses an existing relay). Provided mode requires enabling UDP 3478
and every relay port 49160–49179 in the add-on Network settings. These mappings
default to unpublished; Supervisor cannot enable them based on mode. Remove
them for disabled/external mode. Camera bootstrap may use `token.r` with an
explicit port rather than the camera domain on 443. The selected model's
endpoint needs DNS, routing and trusted TLS; unknown models are checked for
both. An API-only certificate is insufficient for the stripped Qrevo alias.
See [Camera documentation](../docs/camera.md) for certificate choices, pattern
PIN conversion and troubleshooting.
