"""Container entrypoint that supports compose and Home Assistant apps."""

from __future__ import annotations

import os
from pathlib import Path
import shutil

from .ha_addon import write_config_from_home_assistant_options


def _exec_server(config_path: Path) -> None:
    os.execvp(
        "roborock-local-server",
        ["roborock-local-server", "serve", "--config", str(config_path)],
    )


def _copy_b01_devices(addon_config_dir: Path, state_dir: Path) -> None:
    """Copy b01_devices.json from the add-on's config folder, where users can edit it."""
    source = addon_config_dir / "b01_devices.json"
    if not source.is_file():
        return
    state_dir.mkdir(parents=True, exist_ok=True)
    target = state_dir / "b01_devices.json"
    shutil.copyfile(source, target)
    os.chmod(target, 0o600)


def _run_entrypoint(*, compose_config: Path, data_config: Path, addon_options: Path) -> None:
    if compose_config.exists():
        _exec_server(compose_config)
        return

    if addon_options.exists():
        write_config_from_home_assistant_options(
            options_path=addon_options,
            config_path=data_config,
        )
        _copy_b01_devices(Path("/config"), data_config.parent / "state")
        _exec_server(data_config)
        return

    if data_config.exists():
        _exec_server(data_config)
        return

    raise SystemExit(
        "No config file found. Expected /app/config.toml, /data/config.toml, or /data/options.json."
    )


def main() -> int:
    _run_entrypoint(
        compose_config=Path("/app/config.toml"),
        data_config=Path("/data/config.toml"),
        addon_options=Path("/data/options.json"),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
