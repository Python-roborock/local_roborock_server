# Changelog

## 1.3.0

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
- Offline vacuums no longer show as online when the app or Home Assistant keeps asking them for status. Only the vacuum's own MQTT traffic or login marks it online.
- Closing an MQTT connection could write a stray TLS record into the MQTT trace log, which later made routines fail to run.
- A failed routine run now returns a JSON error and is logged, instead of a plain-text 500 with nothing in the log.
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

Existing settings, cloud imports, and recovered keys are retained when updating.

## 1.2.1

- Fixed vacuums losing control about 48 hours after onboarding with `rrcheck access denied` (seen on the Qrevo Edge 2). The server now answers the firmware's periodic `/f/c` access check locally.
- Fixed routines that start cleaning with `do_scenes_app_start` stopping before the vacuum started, because some firmware rejected the clean repeat count.
- Fixed region and timezone mismatches during onboarding for non-US regions: the location endpoint now uses the region's timezone, and European timezones map to the `eu` region.
- Fixed the Roborock app's v4 home requests reaching the Roborock cloud instead of the local API through the MITM redirect.
- Fixed cloud import rejecting every code for some accounts (for example UK accounts on the EU cloud).
- Fixed a crash in guided onboarding when the typed input was not valid UTF-8.
- Existing settings, cloud imports, and recovered keys are retained when updating.

## 1.2.0

- Added onboarding for vacuums that have never been on the Roborock cloud: choose **New vacuum** in the guided CLI or GUI. The server adopts the vacuum from its own onboarding traffic and adds it to the inventory as soon as it registers, with its model, product name, and product id taken from a built-in catalog of Roborock robot vacuums.
- Guided onboarding now shows when the server is calculating the public key, so you know to wait before starting the next pairing cycle.
- Fixed onboarding behind a reverse proxy or SNAT when the HTTP and MQTT client addresses differ.
- Fixed the advertised MQTT port when it differs from the listening port.
- Fixed explicit HTTPS ports for reverse proxies, including `--local-api` on `:443`.
- Deleting a routine in the Roborock app now persists.
- Existing settings, cloud imports, and recovered keys are retained when updating.

## 1.1.0

- Added V2 onboarding support, including automatic public-key recovery and multipart NC registration.
- Removed the obsolete V2 unsupported status from the dashboard and guided onboarding.
- Confirmed working on QRevo Edge 2 Set and Saros 20 Sonic. See the tested-vacuum list for firmware and certificate details.
- Fixed certificate renewal handling when acme.sh reports that renewal is not yet needed.
- Existing settings and recovered keys are retained when updating. The Beta add-on is currently unused; use the stable add-on for this release.

## 1.0.2

- Added external TLS support and basic reverse proxy support.
- Explicitly handle the unsupported `v2` `/region` flow so detection no longer falls through.
- Improved device id matching and routine resuming.

## 1.0.1

- Added support for the iOS app's `/v4/user/homes/{home_id}` home-data route so device lists no longer fall through to the generic catchall response.
- Protected `/v4/user/*` routes with the same Hawk authentication used by existing user API versions.

## 0.0.2-rc8

- Initial Home Assistant add-on manifest using the shared GHCR image.
