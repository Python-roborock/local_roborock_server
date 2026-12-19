# Changelog

Beta is currently unused. Use **Roborock Local Server** for the stable `1.3.0` release.

## 1.3.0-rc2

Replaces `1.3.0-rc1`, whose release build failed, so no rc1 image was published. Includes everything listed under `1.3.0-rc1`, plus:

Fixed:
- Offline vacuums no longer show as online in the app when the app or Home Assistant keeps asking them for status. Only the vacuum's own MQTT traffic or login marks it online.
- A failed routine run now returns a JSON error and is logged, instead of a plain-text 500 with nothing in the log.
- Closing an MQTT connection could write a stray TLS record into the MQTT trace log, which later made routines fail to run.

## 1.3.0-rc1

Prerelease of everything merged since `1.2.1`. The stable **Roborock Local Server** add-on stays on `1.2.1`.

New:
- Server-side schedules that run the way the Roborock cloud runs them.
- Each robot's last-known state, served at `/user/devices/{duid}/last_known`.
- Live camera video: the server answers the robot's TURN request and can provide its own TURN relay (`turn_mode`, off by default).
- Voice pack lists and packages are proxied for clients that pass the server's URL to the robot.
- Opt-in forwarding of a robot's Matter key request to the Roborock cloud (off by default).
- TLS listeners reload when the provided certificate or key files change, without dropping vacuum connections.
- Refresh the app plugin catalogs on demand with the stored cloud login.

Fixed:
- A certificate renewal check could crash the MQTT TLS listener with "Address already in use" and take vacuums offline.
- The MQTT TLS handshake now runs off the accept loop with a timeout, so one stalled client can't block new connections.
- Access renewal on newer firmware (`/devices/{did}/sh`) and signed or V2-signed device info uploads.
- A vacuum's device record is only updated from its own MQTT login, and same-model vacuums are mapped by their learned DID/DUID pairs.
- The device time zone defaults to the server's, and the firmware version an onboarded vacuum reports is used.
- Many Roborock app responses: product details, agreements, device order, scene order and edits, room creation, the device plugin (including iOS and map loading), and activity and recommendation pages.
- Routines no longer send unset (`-1`) scene settings, and fan power from `set_clean_motor_mode` is kept.
- Up to 64 protocol login sessions are kept instead of 8.
- Service logs and HTTP/MQTT traces are size-limited, and MQTT CONNECT/AUTH packets are logged without their bytes.
- Updated container security dependencies.

Known issues:
- Routines can still fail with `-10005` on robots in SmartPlan mode (#249).

Beta has its own settings and data. Existing Beta installs keep their settings when updating; a new Beta install needs its own cloud import and pairing.

## 1.1.0-rc2

- Parse multipart NC form fields so the server can identify the vacuum, preserve its provisioning values, encrypt the reply with its recovered public key, and record the NC onboarding step.
- Keep existing Beta settings, samples, and recovered keys when updating. Retry pairing after the update; clearing state or repeating key recovery is not required for this fix.
- Full V2 onboarding and MQTT connectivity still require hardware validation. The V2 unsupported onboarding status remains in place, and the stable add-on stays on 1.0.2.

## 1.1.0-rc1

- Added an opt-in Beta add-on with its own configuration and persistent data. The existing stable add-on stays on 1.0.2.
- Added experimental RSA-4096 / SHA-384 public-key recovery for V2 `GET /region` onboarding requests observed on Saros a279.
- Preserve request version metadata, resume pending recovery after a server restart, and verify all captured samples before accepting a recovered V2 public key.
- Full V2 onboarding and MQTT connectivity still require hardware validation. The V2 unsupported onboarding status remains in place.
