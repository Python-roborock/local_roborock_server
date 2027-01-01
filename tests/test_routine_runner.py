import asyncio
import json
import logging
from pathlib import Path

import pytest

from roborock.data import StatusV2
from roborock.exceptions import RoborockException, RoborockUnsupportedFeature
from roborock_local_server.bundled_backend.shared.context import ServerContext
import roborock_local_server.bundled_backend.shared.routine_runner as routine_runner_module
from roborock_local_server.bundled_backend.shared.routine_runner import (
    SCHEDULE_APP_START,
    SCHEDULE_SERVER_START,
    RoutineRunner,
    RoutineStep,
    RoutineExecutionError,
    parse_scene_steps,
)
from roborock_local_server.bundled_backend.shared.runtime_credentials import RuntimeCredentialsStore
from roborock.roborock_typing import RoborockCommand


def _test_context(tmp_path: Path) -> ServerContext:
    return ServerContext(
        api_host="api.example.com",
        mqtt_host="mqtt.example.com",
        wood_host="wood.example.com",
        region="us",
        protocol_login_email="user@example.com",
        localkey="local-key",
        duid="default-duid",
        mqtt_usr="mqtt-user",
        mqtt_passwd="mqtt-pass",
        mqtt_clientid="mqtt-client",
        https_port=443,
        mqtt_tls_port=8883,
        http_jsonl=tmp_path / "http.jsonl",
        mqtt_jsonl=tmp_path / "mqtt.jsonl",
        loggers={"api": logging.getLogger("test-routine-runner")},
    )


def _scene(*, scene_id: int, device_id: str, name: str) -> dict[str, object]:
    return {
        "id": scene_id,
        "name": name,
        "device_id": device_id,
        "param": (
            '{"action":{"items":[{"id":1,"type":"CMD","name":"Start",'
            '"finishDpIds":[130],"param":{"method":"do_scenes_app_start","params":[{"repeat":1}]}}]}}'
        ),
    }


def _scene_with_zone_tid(
    *,
    scene_id: int,
    device_id: str,
    name: str,
    tid: str,
    zid: int,
    range_coords: list[int] | None = None,
) -> dict[str, object]:
    zone_payload: dict[str, object] = {"zid": zid, "repeat": 1}
    if range_coords is not None:
        zone_payload["range"] = list(range_coords)
    return {
        "id": scene_id,
        "name": name,
        "device_id": device_id,
        "param": json.dumps(
            {
                "action": {
                    "items": [
                        {
                            "id": 1,
                            "type": "CMD",
                            "name": name,
                            "finishDpIds": [130],
                            "param": json.dumps(
                                {
                                    "method": "do_scenes_zones",
                                    "params": {
                                        "data": [
                                            {
                                                "tid": tid,
                                                "zones": [zone_payload],
                                                "fan_power": 108,
                                                "repeat": 1,
                                            }
                                        ]
                                    },
                                },
                                separators=(",", ":"),
                            ),
                        }
                    ]
                }
            },
            separators=(",", ":"),
        ),
    }


def test_repeating_scene_execute_requests_cancel(tmp_path: Path, monkeypatch) -> None:
    async def exercise() -> None:
        runner = RoutineRunner(_test_context(tmp_path))
        started = asyncio.Event()
        hold = asyncio.Event()
        stop_calls: list[tuple[str, int, str]] = []

        async def fake_run_scene(self: RoutineRunner, *, scene: dict[str, object], steps: list[object]) -> None:
            _ = self, scene, steps
            started.set()
            await hold.wait()

        async def fake_stop_scene(
            self: RoutineRunner,
            *,
            device_id: str,
            scene_id: int,
            scene_name: str,
        ) -> None:
            _ = self
            stop_calls.append((device_id, scene_id, scene_name))

        monkeypatch.setattr(RoutineRunner, "_run_scene", fake_run_scene)
        monkeypatch.setattr(RoutineRunner, "_stop_scene", fake_stop_scene)

        scene = _scene(scene_id=4491073, device_id="6HL2zfniaoYYV01CkVuhkO", name="After dinner")

        first = runner.start_scene(scene)
        assert first["accepted"] is True
        assert first["status"] == "started"

        await started.wait()

        second = runner.start_scene(scene)
        assert second["accepted"] is True
        assert second["status"] == "cancel_requested"

        await asyncio.sleep(0)
        await asyncio.sleep(0)

        assert stop_calls == [("6HL2zfniaoYYV01CkVuhkO", 4491073, "After dinner")]

    asyncio.run(exercise())


def test_different_scene_on_busy_device_stays_in_progress(tmp_path: Path, monkeypatch) -> None:
    async def exercise() -> None:
        runner = RoutineRunner(_test_context(tmp_path))
        started = asyncio.Event()
        hold = asyncio.Event()
        stop_calls: list[tuple[str, int, str]] = []

        async def fake_run_scene(self: RoutineRunner, *, scene: dict[str, object], steps: list[object]) -> None:
            _ = self, scene, steps
            started.set()
            await hold.wait()

        async def fake_stop_scene(
            self: RoutineRunner,
            *,
            device_id: str,
            scene_id: int,
            scene_name: str,
        ) -> None:
            _ = self
            stop_calls.append((device_id, scene_id, scene_name))

        monkeypatch.setattr(RoutineRunner, "_run_scene", fake_run_scene)
        monkeypatch.setattr(RoutineRunner, "_stop_scene", fake_stop_scene)

        first_scene = _scene(scene_id=4491073, device_id="6HL2zfniaoYYV01CkVuhkO", name="After dinner")
        second_scene = _scene(scene_id=4491074, device_id="6HL2zfniaoYYV01CkVuhkO", name="Kitchen")

        first = runner.start_scene(first_scene)
        assert first["accepted"] is True
        assert first["status"] == "started"

        await started.wait()

        second = runner.start_scene(second_scene)
        assert second["accepted"] is False
        assert second["status"] == "routine_in_progress"
        assert second["activeSceneId"] == 4491073
        assert second["activeSceneName"] == "After dinner"

        hold.set()
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        assert stop_calls == []

    asyncio.run(exercise())


def test_run_scene_syncs_scene_tids_before_step_commands(tmp_path: Path, monkeypatch) -> None:
    async def exercise() -> None:
        inventory_path = tmp_path / "web_api_inventory.json"
        device_id = "6HL2zfniaoYYV01CkVuhkO"
        current_scene = _scene_with_zone_tid(
            scene_id=4491073,
            device_id=device_id,
            name="After dinner",
            tid="1773791700088",
            zid=8,
            range_coords=[32800, 22750, 34550, 25350],
        )
        inventory_path.write_text(
            json.dumps(
                {
                    "scenes": [
                        _scene_with_zone_tid(
                            scene_id=4491072,
                            device_id=device_id,
                            name="Night living room",
                            tid="1756774254605",
                            zid=5,
                        ),
                        current_scene,
                        _scene_with_zone_tid(
                            scene_id=4499999,
                            device_id="other-device",
                            name="Other device scene",
                            tid="999",
                            zid=1,
                        ),
                    ]
                }
            ),
            encoding="utf-8",
        )

        sent_commands: list[tuple[RoborockCommand, object]] = []

        class FakeRoutineClient:
            def __init__(self, context, device, logger) -> None:
                _ = context, device, logger

            async def connect(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def send_command(self, command, params=None):
                sent_commands.append((command, params))
                return ["ok"]

            async def wait_for_step_complete(self) -> None:
                return None

        monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)

        runner = RoutineRunner(_test_context(tmp_path))
        await runner._run_scene(scene=current_scene, steps=parse_scene_steps(current_scene))

        assert sent_commands[0] == (
            RoborockCommand.REUNION_SCENES,
            {"data": [{"tid": "1756774254605"}, {"tid": "1773791700088"}]},
        )
        assert sent_commands[1] == (RoborockCommand.SET_CUSTOM_MODE, [108])
        assert sent_commands[2] == (
            RoborockCommand.APP_ZONED_CLEAN,
            [[32800, 22750, 34550, 25350, 1]],
        )

    asyncio.run(exercise())


def test_run_scene_sends_repeat_times_as_object_before_app_start(
    tmp_path: Path, monkeypatch
) -> None:
    """The repeat-times setting must precede APP_START in the accepted form.

    Firmware answers the list form with -10007 invalid params. Because the
    command sits immediately before APP_START, a rejection aborts the routine
    and the vacuum never starts, which is why the object form is asserted here.
    """
    async def exercise() -> None:
        device_id = "6HL2zfniaoYYV01CkVuhkO"
        scene = _scene(scene_id=4491073, device_id=device_id, name="Start")

        sent_commands: list[tuple[RoborockCommand, object]] = []

        class FakeRoutineClient:
            def __init__(self, context, device, logger) -> None:
                _ = context, device, logger

            async def connect(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def send_command(self, command, params=None):
                sent_commands.append((command, params))
                return ["ok"]

            async def wait_for_step_complete(self) -> None:
                return None

        monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)

        runner = RoutineRunner(_test_context(tmp_path))
        await runner._run_scene(scene=scene, steps=parse_scene_steps(scene))

        repeat_commands = [
            (command, params)
            for command, params in sent_commands
            if command == RoborockCommand.SET_CLEAN_REPEAT_TIMES
        ]
        assert repeat_commands == [(RoborockCommand.SET_CLEAN_REPEAT_TIMES, {"repeat": 1})]
        assert all(
            not isinstance(params, list)
            for command, params in repeat_commands
        )

        # The setting is useless if APP_START never follows it.
        app_start_index = next(
            index
            for index, (command, _) in enumerate(sent_commands)
            if command == RoborockCommand.APP_START
        )
        repeat_index = next(
            index
            for index, (command, _) in enumerate(sent_commands)
            if command == RoborockCommand.SET_CLEAN_REPEAT_TIMES
        )
        assert repeat_index < app_start_index

    asyncio.run(exercise())


def test_run_scene_retries_step_start_when_device_is_action_locked(tmp_path: Path, monkeypatch) -> None:
    async def exercise() -> None:
        device_id = "6HL2zfniaoYYV01CkVuhkO"
        scene = {
            "id": 4491073,
            "name": "Night clean",
            "device_id": device_id,
            "param": json.dumps(
                {
                    "action": {
                        "items": [
                            {
                                "id": 1,
                                "type": "CMD",
                                "name": "Step 1",
                                "finishDpIds": [130],
                                "param": json.dumps(
                                    {
                                        "method": "do_scenes_segments",
                                        "params": {
                                            "data": [
                                                {
                                                    "tid": "1755507280460",
                                                    "segs": [{"sid": 18}],
                                                    "fan_power": 108,
                                                    "repeat": 1,
                                                }
                                            ]
                                        },
                                    },
                                    separators=(",", ":"),
                                ),
                            },
                            {
                                "id": 2,
                                "type": "CMD",
                                "name": "Step 2",
                                "finishDpIds": [130],
                                "param": json.dumps(
                                    {
                                        "method": "do_scenes_segments",
                                        "params": {
                                            "data": [
                                                {
                                                    "tid": "1755507296636",
                                                    "segs": [{"sid": 19}],
                                                    "fan_power": 103,
                                                    "repeat": 1,
                                                }
                                            ]
                                        },
                                    },
                                    separators=(",", ":"),
                                ),
                            },
                        ]
                    }
                },
                separators=(",", ":"),
            ),
        }

        sent_commands: list[tuple[RoborockCommand, object]] = []
        settle_calls: list[float] = []
        segment_attempts = 0

        class FakeRoutineClient:
            def __init__(self, context, device, logger) -> None:
                _ = context, device, logger

            async def connect(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def send_command(self, command, params=None):
                nonlocal segment_attempts
                sent_commands.append((command, params))
                if command == RoborockCommand.APP_SEGMENT_CLEAN:
                    segment_attempts += 1
                    if segment_attempts == 2:
                        raise RoborockException({"code": -10003, "message": "action locked"})
                return ["ok"]

            async def wait_for_step_complete(self) -> None:
                return None

            async def wait_for_dock_settle(self, *, initial_delay_seconds=15.0) -> None:
                settle_calls.append(float(initial_delay_seconds))

        monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)

        runner = RoutineRunner(_test_context(tmp_path))
        await runner._run_scene(scene=scene, steps=parse_scene_steps(scene))

        assert sent_commands == [
            (
                RoborockCommand.REUNION_SCENES,
                {"data": [{"tid": "1755507280460"}, {"tid": "1755507296636"}]},
            ),
            (RoborockCommand.SET_CUSTOM_MODE, [108]),
            (RoborockCommand.APP_SEGMENT_CLEAN, [{"segments": [18], "repeat": 1}]),
            (RoborockCommand.SET_CUSTOM_MODE, [103]),
            (RoborockCommand.APP_SEGMENT_CLEAN, [{"segments": [19], "repeat": 1}]),
            (RoborockCommand.APP_SEGMENT_CLEAN, [{"segments": [19], "repeat": 1}]),
        ]
        assert settle_calls == [15.0, 5.0]

    asyncio.run(exercise())


# ---------------------------------------------------------------------------
# wait_for_step_complete tests
# ---------------------------------------------------------------------------


class _ScriptedStatusClient:
    """Minimal stand-in for _RoutineMqttClient that replays a status sequence."""

    def __init__(self, status_sequence: list[dict]) -> None:
        self._statuses = [StatusV2.from_dict(s) for s in status_sequence]
        self._index = 0
        self._logger = logging.getLogger("test-wait")
        self.sent_commands: list[tuple[RoborockCommand, list | dict | None]] = []

    async def get_status(self) -> StatusV2:
        if self._index < len(self._statuses):
            status = self._statuses[self._index]
            self._index += 1
            return status
        return self._statuses[-1]

    async def send_command(self, command: RoborockCommand, params=None) -> None:
        self.sent_commands.append((command, params))


_ScriptedStatusClient.wait_for_step_complete = (
    routine_runner_module._RoutineMqttClient.wait_for_step_complete
)
_ScriptedStatusClient.wait_for_dock_settle = (
    routine_runner_module._RoutineMqttClient.wait_for_dock_settle
)


def _set_fast_wait_constants(monkeypatch, *, confirm_seconds: float = 0.0) -> None:
    monkeypatch.setattr(routine_runner_module, "_STEP_COMPLETE_CONFIRM_SECONDS", confirm_seconds)


def test_wait_for_step_complete_dock_activity_does_not_end_step(monkeypatch) -> None:
    """Dock activity (emptying bin) followed by ready must not declare step complete."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 22, "in_cleaning": 0},  # emptying bin
            {"state": 15, "in_cleaning": 0},  # docking
            {"state": 8, "in_cleaning": 0},   # charging — should NOT end step
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
        ])
        with pytest.raises(routine_runner_module.RoutineExecutionError, match="did not leave ready state"):
            await client.wait_for_step_complete()

    asyncio.run(exercise())


def test_wait_for_step_complete_actual_cleaning_completes(monkeypatch) -> None:
    """Step completes when in_cleaning becomes non-zero then robot returns to ready."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3},  # segment cleaning
            {"state": 18, "in_cleaning": 3},
            {"state": 6, "in_cleaning": 3},   # returning home
            {"state": 8, "in_cleaning": 0},   # charging — step complete
        ])
        await client.wait_for_step_complete()

    asyncio.run(exercise())


def test_wait_for_step_complete_waits_for_ready_after_returning_non_cleaning(monkeypatch) -> None:
    """Returning/dock activity with in_cleaning=0 must not release the next step early."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3},  # segment cleaning
            {"state": 6, "in_cleaning": 0},   # returning, but not ready
            {"state": 6, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},   # charging, possible dock cycle race
            {"state": 22, "in_cleaning": 0},  # emptying bin starts after ready
            {"state": 15, "in_cleaning": 0},  # docking
            {"state": 8, "in_cleaning": 0},   # ready again
            {"state": 8, "in_cleaning": 0},
        ])
        await client.wait_for_step_complete()
        assert client._index >= 8

    asyncio.run(exercise())


def test_wait_for_step_complete_dock_then_cleaning_completes(monkeypatch) -> None:
    """Dock activity followed by actual cleaning should complete after cleaning finishes."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 22, "in_cleaning": 0},  # emptying bin
            {"state": 15, "in_cleaning": 0},  # docking
            {"state": 8, "in_cleaning": 0},   # charging — dock cycle ends, reset
            {"state": 18, "in_cleaning": 3},  # actual cleaning starts
            {"state": 18, "in_cleaning": 3},
            {"state": 6, "in_cleaning": 3},   # returning home
            {"state": 8, "in_cleaning": 0},   # step complete
        ])
        await client.wait_for_step_complete()

    asyncio.run(exercise())


def test_wait_for_step_complete_start_timeout(monkeypatch) -> None:
    """Raises RoutineExecutionError when robot stays in ready state past start deadline."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
        ])
        with pytest.raises(routine_runner_module.RoutineExecutionError, match="did not leave ready state"):
            await client.wait_for_step_complete()

    asyncio.run(exercise())


def test_wait_for_step_complete_resume_after_mid_clean_charge(monkeypatch) -> None:
    """Robot returns to dock mid-clean with low battery, charges, gets resumed, completes."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_RESUME_BATTERY_THRESHOLD", 80)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3, "battery": 55},  # segment cleaning
            {"state": 26, "in_cleaning": 3, "battery": 30},  # going to wash mop
            {"state": 6, "in_cleaning": 3, "battery": 14},   # returning home (low battery)
            {"state": 8, "in_cleaning": 3, "battery": 14},   # charging mid-clean, too low
            {"state": 8, "in_cleaning": 3, "battery": 50},   # still too low
            {"state": 8, "in_cleaning": 3, "battery": 80},   # threshold reached → resume sent
            {"state": 18, "in_cleaning": 3, "battery": 80},  # cleaning resumes
            {"state": 18, "in_cleaning": 3, "battery": 60},
            {"state": 6, "in_cleaning": 3, "battery": 40},   # returning home
            {"state": 8, "in_cleaning": 0, "battery": 40},   # step complete
        ])
        await client.wait_for_step_complete()
        assert len(client.sent_commands) == 1
        assert client.sent_commands[0] == (RoborockCommand.RESUME_SEGMENT_CLEAN, [])

    asyncio.run(exercise())


def test_wait_for_step_complete_resume_zoned_clean(monkeypatch) -> None:
    """Resume uses correct command for zone cleaning."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_RESUME_BATTERY_THRESHOLD", 80)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 2, "battery": 50},  # zone cleaning
            {"state": 8, "in_cleaning": 2, "battery": 80},   # charging mid-clean → resume
            {"state": 18, "in_cleaning": 2, "battery": 80},  # resumes
            {"state": 8, "in_cleaning": 0, "battery": 60},   # step complete
        ])
        await client.wait_for_step_complete()
        assert len(client.sent_commands) == 1
        assert client.sent_commands[0] == (RoborockCommand.RESUME_ZONED_CLEAN, [])

    asyncio.run(exercise())


def test_wait_for_step_complete_no_resume_when_battery_low(monkeypatch) -> None:
    """No resume sent while battery is below threshold."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STEP_COMPLETE_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(routine_runner_module, "_RESUME_BATTERY_THRESHOLD", 80)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3, "battery": 50},  # cleaning
            {"state": 8, "in_cleaning": 3, "battery": 14},   # charging, below threshold
            {"state": 8, "in_cleaning": 3, "battery": 50},   # still below
            {"state": 8, "in_cleaning": 3, "battery": 79},   # still below
        ])
        with pytest.raises(routine_runner_module.RoutineExecutionError, match="Timed out"):
            await client.wait_for_step_complete()
        assert len(client.sent_commands) == 0

    asyncio.run(exercise())


def test_wait_for_step_complete_resume_only_sent_once(monkeypatch) -> None:
    """Resume command is only sent once even if robot returns to dock again."""
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_RESUME_BATTERY_THRESHOLD", 80)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3, "battery": 95},  # cleaning
            {"state": 8, "in_cleaning": 3, "battery": 80},   # charging → resume sent
            {"state": 18, "in_cleaning": 3, "battery": 80},  # cleaning resumes
            {"state": 8, "in_cleaning": 3, "battery": 80},   # back to charging again → second resume sent
            {"state": 18, "in_cleaning": 3, "battery": 80},  # cleaning resumes again
            {"state": 8, "in_cleaning": 0, "battery": 60},   # step complete
        ])
        await client.wait_for_step_complete()
        assert len(client.sent_commands) == 2

    asyncio.run(exercise())


def test_wait_for_step_complete_requires_stable_non_cleaning_state(monkeypatch) -> None:
    """A brief non-cleaning status must not end the step if cleaning resumes."""
    monkeypatch.setattr(routine_runner_module, "_STEP_COMPLETE_CONFIRM_SECONDS", 0.02)
    monkeypatch.setattr(routine_runner_module, "_STEP_START_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.01)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3},
            {"state": 8, "in_cleaning": 0},   # transient non-cleaning state
            {"state": 18, "in_cleaning": 3},  # cleaning resumes, so step is not done
            {"state": 18, "in_cleaning": 3},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
            {"state": 8, "in_cleaning": 0},
        ])
        await client.wait_for_step_complete()

    asyncio.run(exercise())


def test_wait_for_dock_settle_timeout_raises(monkeypatch) -> None:
    _set_fast_wait_constants(monkeypatch)
    monkeypatch.setattr(routine_runner_module, "_POST_STEP_SETTLE_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(routine_runner_module, "_STATUS_POLL_INTERVAL_SECONDS", 0.0)

    async def exercise() -> None:
        client = _ScriptedStatusClient([
            {"state": 18, "in_cleaning": 3},
            {"state": 18, "in_cleaning": 3},
            {"state": 18, "in_cleaning": 3},
        ])
        with pytest.raises(routine_runner_module.RoutineExecutionError, match="dock activity"):
            await client.wait_for_dock_settle(initial_delay_seconds=0.0)

    asyncio.run(exercise())


def _app_start_scene(*, scene_id: int, device_id: str, settings: dict[str, object]) -> dict[str, object]:
    return {
        "id": scene_id,
        "name": "Start",
        "device_id": device_id,
        "param": json.dumps(
            {
                "action": {
                    "items": [
                        {
                            "id": 1,
                            "type": "CMD",
                            "name": "Start",
                            "finishDpIds": [130],
                            "param": json.dumps(
                                {"method": "do_scenes_app_start", "params": [{**settings, "repeat": 1}]},
                                separators=(",", ":"),
                            ),
                        }
                    ]
                }
            },
            separators=(",", ":"),
        ),
    }


def test_commands_for_step_skips_unset_settings() -> None:
    """-1 marks a setting the user did not configure; it must not be sent."""
    scene = _app_start_scene(
        scene_id=1001,
        device_id="device-a",
        settings={"fan_power": 104, "water_box_mode": 200, "mop_mode": -1, "mop_template_id": -1},
    )
    [step] = parse_scene_steps(scene)

    commands = routine_runner_module.commands_for_step(step)

    assert [(command.command, command.params) for command in commands] == [
        (RoborockCommand.SET_CUSTOM_MODE, [104]),
        (RoborockCommand.SET_WATER_BOX_CUSTOM_MODE, [200]),
        (RoborockCommand.SET_CLEAN_REPEAT_TIMES, {"repeat": 1}),
        (RoborockCommand.APP_START, None),
    ]


def test_run_scene_with_unset_mop_mode_reaches_app_start(tmp_path: Path, monkeypatch) -> None:
    async def exercise() -> None:
        scene = _app_start_scene(
            scene_id=1002,
            device_id="device-a",
            settings={"fan_power": 104, "water_box_mode": 200, "mop_mode": -1},
        )
        sent_commands: list[tuple[RoborockCommand, object]] = []

        class FakeRoutineClient:
            def __init__(self, context, device, logger) -> None:
                _ = context, device, logger

            async def connect(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def send_command(self, command, params=None):
                # Firmware rejects out-of-range settings such as [-1].
                if params == [-1]:
                    raise RoborockException({"code": -10007, "message": "invalid params"})
                sent_commands.append((command, params))
                return ["ok"]

            async def wait_for_step_complete(self) -> None:
                return None

        monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)

        runner = RoutineRunner(_test_context(tmp_path))
        await runner._run_scene(scene=scene, steps=parse_scene_steps(scene))

        assert RoborockCommand.SET_MOP_MODE not in [command for command, _ in sent_commands]
        assert sent_commands[-1] == (RoborockCommand.APP_START, None)

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "unsupported_command",
    [
        RoborockCommand.SET_MOP_MODE,
        RoborockCommand.SET_MOP_TEMPLATE_ID,
        RoborockCommand.SET_CLEAN_REPEAT_TIMES,
    ],
)
def test_run_scene_skips_unsupported_setting_and_still_starts(
    tmp_path: Path, monkeypatch, unsupported_command: RoborockCommand
) -> None:
    async def exercise() -> None:
        scene = _app_start_scene(
            scene_id=1003,
            device_id="device-a",
            settings={"fan_power": 104, "mop_mode": 300, "mop_template_id": 1},
        )
        sent_commands: list[RoborockCommand] = []

        class FakeRoutineClient:
            def __init__(self, context, device, logger) -> None:
                _ = context, device, logger

            async def connect(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def send_command(self, command, params=None):
                if command == unsupported_command:
                    raise RoborockUnsupportedFeature("The method called is not recognized by the device.")
                sent_commands.append(command)
                return ["ok"]

            async def wait_for_step_complete(self) -> None:
                return None

        monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)

        runner = RoutineRunner(_test_context(tmp_path))
        await runner._run_scene(scene=scene, steps=parse_scene_steps(scene))

        assert unsupported_command not in sent_commands
        assert sent_commands[-1] == RoborockCommand.APP_START

    asyncio.run(exercise())


def test_run_scene_aborts_when_start_command_is_unsupported(tmp_path: Path, monkeypatch) -> None:
    async def exercise() -> None:
        scene = _app_start_scene(scene_id=1004, device_id="device-a", settings={"fan_power": 104})

        class FakeRoutineClient:
            def __init__(self, context, device, logger) -> None:
                _ = context, device, logger

            async def connect(self) -> None:
                return None

            async def close(self) -> None:
                return None

            async def send_command(self, command, params=None):
                if command == RoborockCommand.APP_START:
                    raise RoborockUnsupportedFeature("The method called is not recognized by the device.")
                return ["ok"]

            async def wait_for_step_complete(self) -> None:
                return None

        monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)

        runner = RoutineRunner(_test_context(tmp_path))
        with pytest.raises(RoborockUnsupportedFeature):
            await runner._run_scene(scene=scene, steps=parse_scene_steps(scene))

    asyncio.run(exercise())


def _schedule_step(**entry) -> RoutineStep:
    return RoutineStep(step_id=1, name="Schedule 1", method=SCHEDULE_APP_START, params=[entry], finish_dp_ids=())


def _run_schedule_step(tmp_path: Path, monkeypatch, step: RoutineStep, *, refuse_single_start_with: dict | None):
    """Run [step] against a fake robot; returns every command it was sent, refused ones included."""
    sent_commands: list[tuple[RoborockCommand, object]] = []

    class FakeRoutineClient:
        def __init__(self, context, device, logger) -> None:
            _ = context, device, logger

        async def connect(self) -> None:
            return None

        async def close(self) -> None:
            return None

        async def send_command(self, command, params=None):
            sent_commands.append((command, params))
            if command == routine_runner_module.SchedulerCommand.GET_SERVER_TIMER:
                return [[step.params[0]["name"], "on", 1]]
            if refuse_single_start_with is not None and command == RoborockCommand.APP_START and params is not None:
                raise RoborockException(refuse_single_start_with)
            return ["ok"]

        async def wait_for_step_complete(self) -> None:
            return None

    monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)
    scene = _scene(scene_id=1, device_id="6HL2zfniaoYYV01CkVuhkO", name="Schedule 1")
    runner = RoutineRunner(_test_context(tmp_path))
    return sent_commands, asyncio.run(runner._run_steps(scene=scene, steps=[step], sync_scene_tids=False))


def test_a_schedule_start_is_one_app_start_carrying_the_whole_entry(tmp_path: Path, monkeypatch) -> None:
    # A robot accepted app_start with all of these together and applied the modes (confirmed live).
    step = _schedule_step(fan_power=104, water_box_mode=203, mop_mode=300)

    sent, _ = _run_schedule_step(tmp_path, monkeypatch, step, refuse_single_start_with=None)

    assert sent == [
        (
            RoborockCommand.APP_START,
            [{"fan_power": 104, "water_box_mode": 203, "mop_mode": 300,
              "repeat": 1, "segments": "0", "clean_mop": 1, "map_index": -1,
              # "source" 3 is what makes the robot's history say "Schedule" instead of "App".
              "source": 3}],
        )
    ]


def test_a_schedule_start_falls_back_to_separate_commands_on_a_param_error(tmp_path: Path, monkeypatch) -> None:
    # A route the robot's model lacks makes it answer -10005 "Param error", and a refused command
    # changes nothing, so the same settings go out the longer way.
    step = _schedule_step(fan_power=104, water_box_mode=203, mop_mode=300)

    sent, _ = _run_schedule_step(
        tmp_path, monkeypatch, step, refuse_single_start_with={"code": -10005, "message": "Param error"}
    )

    assert [command for command, _ in sent] == [
        RoborockCommand.APP_START,
        RoborockCommand.SET_CUSTOM_MODE,
        RoborockCommand.SET_WATER_BOX_CUSTOM_MODE,
        RoborockCommand.SET_MOP_MODE,
        RoborockCommand.SET_CLEAN_REPEAT_TIMES,
        RoborockCommand.APP_START,
    ]
    assert sent[-1] == (RoborockCommand.APP_START, None)


def test_a_schedule_start_does_not_fall_back_on_any_other_refusal(tmp_path: Path, monkeypatch) -> None:
    step = _schedule_step(fan_power=104)

    with pytest.raises(RoborockException):
        _run_schedule_step(
            tmp_path, monkeypatch, step, refuse_single_start_with={"code": -10001, "message": "Busy"}
        )


def _run_schedule_step_refusing(tmp_path: Path, monkeypatch, step: RoutineStep, error: dict):
    """Like _run_schedule_step, but the robot refuses server_scheduled_start and accepts the rest."""
    sent_commands: list[tuple[object, object]] = []

    class FakeRoutineClient:
        def __init__(self, context, device, logger) -> None:
            _ = context, device, logger

        async def connect(self) -> None:
            return None

        async def close(self) -> None:
            return None

        async def send_command(self, command, params=None):
            sent_commands.append((command, params))
            if command == routine_runner_module.SchedulerCommand.GET_SERVER_TIMER:
                return [[step.params[0]["name"], "on", 1]]
            if command == routine_runner_module.SchedulerCommand.SERVER_SCHEDULED_START:
                raise RoborockException(error)
            return ["ok"]

        async def wait_for_step_complete(self) -> None:
            return None

    monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", FakeRoutineClient)
    scene = _scene(scene_id=1, device_id="6HL2zfniaoYYV01CkVuhkO", name="Schedule 1")
    runner = RoutineRunner(_test_context(tmp_path))
    with pytest.raises(RoborockException):
        asyncio.run(runner._run_steps(scene=scene, steps=[step], sync_scene_tids=False))
    return sent_commands


def _server_start_step(**entry) -> RoutineStep:
    return RoutineStep(step_id=1, name="Schedule 1", method=SCHEDULE_SERVER_START, params=[entry], finish_dp_ids=())


def test_a_server_start_asks_the_robot_to_run_the_schedule_with_its_whole_entry(tmp_path: Path, monkeypatch) -> None:
    # Sent exactly as the cloud job's settings entry, "name" (the robot-side timer id) included;
    # confirmed live to start a clean the robot records as "Schedules | Rooms".
    step = _server_start_step(
        repeat=1, water_box_mode=202, segments="16,17", fan_power=102, mop_mode=300,
        clean_mop=1, map_index=0, name="1792336598179", clean_order_mode=0,
        mop_template_id=42, future_model_option={"mode": 7},
    )

    sent, _ = _run_schedule_step(tmp_path, monkeypatch, step, refuse_single_start_with=None)

    assert [command for command, _ in sent] == [
        routine_runner_module.SchedulerCommand.GET_SERVER_TIMER,
        routine_runner_module.SchedulerCommand.SERVER_SCHEDULED_START,
    ]
    assert sent[1][1] == [
        {"repeat": 1, "water_box_mode": 202, "segments": "16,17", "fan_power": 102, "mop_mode": 300,
         "clean_mop": 1, "map_index": 0, "name": "1792336598179", "clean_order_mode": 0,
         "mop_template_id": 42, "future_model_option": {"mode": 7}}
    ]


@pytest.mark.parametrize("segments", ["16,17", "0"])
@pytest.mark.parametrize("code", [-10005, -10003, -10007])
def test_a_refused_server_start_never_falls_back_or_retries(tmp_path: Path, monkeypatch, segments, code) -> None:
    # "Invalid timer" (the robot no longer holds that timer) is a -10005 like any bad parameter.
    step = _server_start_step(fan_power=102, water_box_mode=202, segments=segments, name="gone")
    sent = _run_schedule_step_refusing(tmp_path, monkeypatch, step, {"code": code, "message": "Refused"})

    commands = [command for command, _ in sent]
    assert commands == [routine_runner_module.SchedulerCommand.GET_SERVER_TIMER,
                        routine_runner_module.SchedulerCommand.SERVER_SCHEDULED_START]


@pytest.mark.parametrize("timers", [[], [["timer", "off", 0]], [["different", "on", 1]],
                                   [["timer", "on", 1], ["timer", "off", 0]]])
def test_a_native_schedule_requires_one_enabled_robot_timer(
    tmp_path: Path, monkeypatch, timers
) -> None:
    sent = []
    class Client:
        def __init__(self, *args): pass
        async def connect(self): pass
        async def close(self): pass
        async def send_command(self, command, params=None):
            sent.append(command)
            return timers
    monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", Client)
    runner = RoutineRunner(_test_context(tmp_path))
    scene = _scene(scene_id=1, device_id="6HL2zfniaoYYV01CkVuhkO", name="Schedule 1")
    asyncio.run(runner._run_steps(scene=scene, steps=[_server_start_step(name="timer")], sync_scene_tids=False))
    assert sent == [routine_runner_module.SchedulerCommand.GET_SERVER_TIMER]


def test_offline_timer_read_never_publishes_a_start(tmp_path, monkeypatch):
    sent = []
    closed = []
    class Client:
        def __init__(self, *args): pass
        async def connect(self): pass
        async def close(self): closed.append(True)
        async def send_command(self, command, params=None):
            sent.append(command)
            raise RoutineExecutionError("timed out")
    monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", Client)
    runner = RoutineRunner(_test_context(tmp_path))
    scene = _scene(scene_id=1, device_id="6HL2zfniaoYYV01CkVuhkO", name="Schedule 1")
    with pytest.raises(RoutineExecutionError, match="timed out"):
        asyncio.run(runner._run_steps(scene=scene, steps=[_server_start_step(name="timer")], sync_scene_tids=False))
    assert sent == [routine_runner_module.SchedulerCommand.GET_SERVER_TIMER]
    assert closed == [True]


@pytest.mark.parametrize("change", ["edit", "disable", "delete", "expire"])
def test_dispatch_rechecks_job_and_deadline_after_waiting_for_the_robot(tmp_path, monkeypatch, change):
    from datetime import datetime, timedelta, timezone
    from shared import schedule_store
    ctx = _test_context(tmp_path)
    duid = "6HL2zfniaoYYV01CkVuhkO"
    job = schedule_store.upsert_job(ctx, duid, job_id=1, cron="0 9 * * *", enabled=True,
                                    param={"method": "server_scheduled_start", "params": [{"name": "timer"}]})
    sent = []
    class Client:
        def __init__(self, *args): pass
        async def connect(self): pass
        async def close(self): pass
        async def send_command(self, command, params=None):
            sent.append(command)
            if change == "edit":
                schedule_store.upsert_job(ctx, duid, job_id=1, cron="0 10 * * *", enabled=True)
            elif change == "disable":
                schedule_store.set_enabled(ctx, duid, 1, False)
            elif change == "delete":
                schedule_store.delete_job(ctx, duid, 1)
            return [["timer", "on", 1]]
    monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", Client)
    deadline = datetime.now(timezone.utc) + timedelta(seconds=-1 if change == "expire" else 60)
    runner = RoutineRunner(ctx)
    asyncio.run(runner._run_steps(scene=_scene(scene_id=1, device_id=duid, name="Schedule 1"),
                                  steps=[_server_start_step(name="timer")], sync_scene_tids=False,
                                  schedule_job=job, schedule_deadline=deadline))
    assert sent == [routine_runner_module.SchedulerCommand.GET_SERVER_TIMER]


# What an S6 MaxV (a10, 02.62.46) answers to get_server_timer: one string per timer, 0 at the end,
# and "off" before the 0 when the timer is off.
S6_TIMER_ON = [["Y 1765735413736 1 1 00 10 * * ? app_start", 0]]
S6_TIMER_OFF = [["Y 1765735413736 1 1 00 10 * * ? app_start", "off", 0]]


def _run_native_step_against(tmp_path: Path, monkeypatch, timers) -> list:
    sent = []

    class Client:
        def __init__(self, *args): pass
        async def connect(self): pass
        async def close(self): pass
        async def send_command(self, command, params=None):
            sent.append(command)
            if command == routine_runner_module.SchedulerCommand.GET_SERVER_TIMER:
                return timers
            return ["ok"]

    monkeypatch.setattr(routine_runner_module, "_RoutineMqttClient", Client)
    runner = RoutineRunner(_test_context(tmp_path))
    scene = _scene(scene_id=1, device_id="6HL2zfniaoYYV01CkVuhkO", name="Schedule 1")
    asyncio.run(runner._run_steps(scene=scene, steps=[_server_start_step(name="1765735413736")], sync_scene_tids=False))
    return sent


def test_a_native_schedule_starts_when_an_s6_style_timer_entry_is_on(tmp_path: Path, monkeypatch) -> None:
    sent = _run_native_step_against(tmp_path, monkeypatch, S6_TIMER_ON)
    assert sent == [routine_runner_module.SchedulerCommand.GET_SERVER_TIMER,
                    routine_runner_module.SchedulerCommand.SERVER_SCHEDULED_START]


def test_a_native_schedule_is_skipped_when_an_s6_style_timer_entry_is_off(tmp_path: Path, monkeypatch) -> None:
    sent = _run_native_step_against(tmp_path, monkeypatch, S6_TIMER_OFF)
    assert sent == [routine_runner_module.SchedulerCommand.GET_SERVER_TIMER]


@pytest.mark.parametrize(
    ("base", "expected_host", "expected_port"),
    [
        ({"mqtt_backend_host": "192.168.101.3", "mqtt_backend_port": 1884}, "192.168.101.3", 1884),
        ({"mqtt_backend_port": 18830}, "127.0.0.1", 18830),
    ],
)
def test_routine_client_connects_to_configured_broker(
    tmp_path: Path, base: dict[str, object], expected_host: str, expected_port: int
) -> None:
    context = _test_context(tmp_path)
    context.runtime_credentials = RuntimeCredentialsStore(tmp_path / "runtime_credentials.json")
    context.runtime_credentials.update_base(**base)

    client = routine_runner_module._RoutineMqttClient(
        context,
        {"duid": "default-duid", "localkey": "0123456789abcdef"},
        logging.getLogger("test-routine-runner"),
    )

    assert (client._mqtt_params.host, client._mqtt_params.port) == (expected_host, expected_port)
