# Roborock Local Server Beta

This is an opt-in prerelease for testing the next release. Version `1.3.0-rc2`
contains everything merged since `1.2.1`; see the changelog for the list.

The stable **Roborock Local Server** add-on remains on `1.2.1`. Installing or
updating that add-on does not select this prerelease. Beta is a separate add-on,
with its own settings, cloud import, keys, and persistent `/data` directory.

## Installing

1. Wait until the `v1.3.0-rc2` GitHub prerelease has published its container image.
2. Back up the stable add-on, then stop it and disable **Start on boot**. Beta
   uses the same ports, so only one of them can run at a time.
3. Install **Roborock Local Server Beta** from the add-on store, configure it the
   same way as stable, and start it.
4. Open the admin dashboard, run the cloud import, and pair your vacuum again.

To go back, stop Beta and start stable. See
[switching from Beta to stable](https://python-roborock.github.io/local_roborock_server/updating/#switching-from-beta-to-stable).

## What to check

- The vacuum connects and stays connected across a certificate reload and an
  add-on restart.
- App control, maps and routines work as before.
- Any schedules you rely on run at the expected time.

Report problems with the model, firmware, Beta version and what stopped working.
Redact credentials from any logs you share.
