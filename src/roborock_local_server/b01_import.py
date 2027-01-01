"""Import a B01 (Q7) robot's bootstrap secret into state/b01_devices.json.

The secret comes from the robot's device.json. Pass its iot.json too if you have
one: its "duid" keeps the DUID the Roborock cloud gave the robot, so the device
keeps matching your app inventory.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile


def import_device(device_file: Path, output: Path, iot_file: Path | None = None) -> str:
    device = json.loads(device_file.read_text(encoding="utf-8"))
    did, secret = str(device.get("did") or ""), device.get("secret")
    if not did.isdecimal():
        raise ValueError("device.json has no numeric did")
    if not isinstance(secret, str) or len(secret) < 24 or not secret.isascii():
        raise ValueError("device.json has no usable secret")
    entry = {"secret": secret, "model": str(device.get("model") or "")}
    if iot_file is not None:
        duid = json.loads(iot_file.read_text(encoding="utf-8")).get("duid")
        if isinstance(duid, str) and duid:
            entry["duid"] = duid

    state = json.loads(output.read_text(encoding="utf-8")) if output.exists() else {}
    devices = state.setdefault("devices", {})
    devices[did] = entry
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(dir=output.parent, prefix=".b01-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, indent=2)
            stream.write("\n")
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, output)
    finally:
        Path(temp_path).unlink(missing_ok=True)
    return did


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--device-config", type=Path, required=True, help="the robot's device.json")
    parser.add_argument("--iot-config", type=Path, help="the robot's iot.json, if it has one")
    parser.add_argument("--output", type=Path, default=Path("data/state/b01_devices.json"))
    args = parser.parse_args()
    did = import_device(args.device_config, args.output, args.iot_config)
    print(f"Imported B01 device {did} into {args.output} (secret not shown).")


if __name__ == "__main__":
    main()
