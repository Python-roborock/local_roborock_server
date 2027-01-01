"""Persistent last-known state of each robot the server manages.

A robot that dies, loses Wi-Fi or gets stuck stops answering, and from then on nothing
can say where it was or what it last reported. This store keeps, per device, the last
status, battery and error the robot sent, its last position on the map and the map it
was drawn on, and when it last spoke or went offline. It survives a server restart.

It is fed from the MQTT proxy: status pushes (``dps`` 120/121/122), ``get_status``
answers, and the ``get_map_v1`` reply, which is decrypted with the nonce of the request
that asked for it. Position needs that map; nothing else in the protocol carries it.
"""

from __future__ import annotations

import base64
import json
import logging
import re
import struct
import threading
import time
from pathlib import Path
from collections.abc import Callable
from typing import Any

from roborock_local_server.log_retention import iter_log_lines

from .data_helpers import utcnow_iso

logger = logging.getLogger(__name__)

_DIR_NAME = "device_snapshots"
_MAX_NONCES_PER_DEVICE = 16
_SAFE_DUID = re.compile(r"^[A-Za-z0-9_-]+$")

# dps keys the robot pushes on its own.
_DPS_ERROR = "120"
_DPS_STATE = "121"
_DPS_BATTERY = "122"

_HEX = re.compile(r"^[0-9a-fA-F]+$")


def _bytes_from_hex(value: Any) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _point(point: Any) -> dict[str, int] | None:
    if point is None:
        return None
    try:
        return {"x": int(point.x), "y": int(point.y), "angle": int(getattr(point, "a", 0) or 0)}
    except (AttributeError, TypeError, ValueError):
        return None


def _parse_map(map_bytes: bytes) -> tuple[dict[str, int] | None, dict[str, int] | None]:
    """(robot position, charger position) in robot millimetres, or Nones if it will not parse."""
    from roborock.map.map_parser import MapParser, MapParserConfig

    parsed = MapParser(MapParserConfig()).parse(map_bytes)
    map_data = parsed.map_data if parsed is not None else None
    if map_data is None:
        return None, None
    return _point(map_data.vacuum_position), _point(map_data.charger)


def _dps_update(payload_utf8: str | None) -> dict[str, int]:
    """The status a push carries: ``{"dps": {"122": 5}}`` -> ``{"battery": 5}``."""
    if not payload_utf8:
        return {}
    try:
        payload = json.loads(payload_utf8)
    except (TypeError, json.JSONDecodeError):
        return {}
    dps = payload.get("dps") if isinstance(payload, dict) else None
    if not isinstance(dps, dict):
        return {}
    update: dict[str, int] = {}
    for key, name in ((_DPS_STATE, "state"), (_DPS_BATTERY, "battery"), (_DPS_ERROR, "error_code")):
        value = _int_or_none(dps.get(key))
        if value is not None:
            update[name] = value
    return update


def is_mower_model(model: Any) -> bool:
    """Mowers push dps 121/122 as something other than state and battery."""
    return str(model or "").lower().startswith("roborock.mower")


def is_status_answer(response_to: dict[str, Any]) -> bool:
    """True for the answer to ``get_status`` or ``get_prop ["get_status"]`` (both carry the same status)."""
    method = response_to.get("request_method")
    if method == "get_status":
        return True
    return method == "get_prop" and response_to.get("request_params") == ["get_status"]


def _status_update(result: Any) -> dict[str, int]:
    """The status a ``get_status`` answer carries: a one-item list holding the status object."""
    status = result[0] if isinstance(result, list) and result else result
    if not isinstance(status, dict):
        return {}
    update: dict[str, int] = {}
    for key in ("state", "battery", "error_code", "clean_percent"):
        value = _int_or_none(status.get(key))
        if value is not None:
            update[key] = value
    return update


def _room_table(result: Any) -> list[dict[str, Any]]:
    """The rows of a ``get_room_mapping`` answer, ``[segment, iot room id, type tag]``, as dicts."""
    rows: list[dict[str, Any]] = []
    for row in result if isinstance(result, list) else []:
        if not isinstance(row, (list, tuple)) or len(row) < 2:
            continue
        segment = _int_or_none(row[0])
        if segment is None or row[1] in (None, ""):
            continue
        rows.append({"segment": segment, "iot_id": str(row[1]), "tag": _int_or_none(row[2]) if len(row) > 2 else None})
    return rows


def _security_in(value: Any) -> tuple[str, str] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None
    if not isinstance(value, dict):
        return None
    security = value.get("security")
    if isinstance(security, dict):
        endpoint, nonce = security.get("endpoint"), security.get("nonce")
        if isinstance(endpoint, str) and endpoint and isinstance(nonce, str) and _HEX.match(nonce):
            return endpoint, nonce
    return None


def _security_of(payload_utf8: str | None) -> tuple[str, str] | None:
    """(endpoint, nonce) from a request that asked for a map, or None."""
    if not payload_utf8 or "security" not in payload_utf8:
        return None
    try:
        payload = json.loads(payload_utf8)
    except json.JSONDecodeError:
        return None
    found = _security_in(payload)
    if found is not None:
        return found
    dps = payload.get("dps") if isinstance(payload, dict) else None
    for inner in dps.values() if isinstance(dps, dict) else ():
        found = _security_in(inner)
        if found is not None:
            return found
    return None


def _decode_map(payload: bytes, nonce: str) -> tuple[bytes, dict[str, int] | None, dict[str, int] | None]:
    """Decrypt a map reply: (the map bytes, robot position, charger position)."""
    from roborock.protocol import Utils

    # 24-byte header (endpoint, request id), then the gzipped map encrypted with the nonce.
    map_bytes = Utils.decompress(Utils.decrypt_cbc(payload[24:], bytes.fromhex(nonce)))
    position, charger = _parse_map(map_bytes)
    return map_bytes, position, charger


class DeviceSnapshotStore:
    """Thread-safe, file-backed last-known state per device, keyed by duid."""

    def __init__(self, directory: Path, *, flush_interval_s: float = 30.0, map_interval_s: float = 60.0) -> None:
        self._dir = directory / _DIR_NAME
        self._flush_interval_s = flush_interval_s
        self._map_interval_s = map_interval_s
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._data: dict[str, dict[str, Any]] = {}
        self._maps: dict[str, bytes] = {}
        self._nonces: dict[str, dict[str, str]] = {}
        self._dirty: set[str] = set()
        self._dirty_maps: set[str] = set()
        self._last_flush = 0.0
        self._last_map_at: dict[str, float] = {}
        self._load()

    # ---- persistence -------------------------------------------------------------

    def _load(self) -> None:
        try:
            files = sorted(self._dir.glob("*.json"))
        except OSError:
            return
        for path in files:
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            duid = str(raw.get("duid") or path.stem) if isinstance(raw, dict) else ""
            if not isinstance(raw, dict) or not duid or not _SAFE_DUID.match(duid):
                continue
            # Whatever was connected when the server stopped is not connected now; the first packet clears this.
            if not raw.get("offline_at"):
                raw["offline_at"] = raw.get("last_seen_at")
            self._data[duid] = raw
            map_path = self._dir / f"{duid}.map"
            if map_path.exists():
                try:
                    self._maps[duid] = map_path.read_bytes()
                except OSError:
                    pass

    def flush(self) -> None:
        """Write everything changed since the last flush; flushes are serialised and I/O runs outside the store lock."""
        with self._io_lock:
            with self._lock:
                if not self._dirty and not self._dirty_maps:
                    return
                dirty, dirty_maps = set(self._dirty), set(self._dirty_maps)
                jobs = [(self._dir / f"{d}.json", json.dumps(self._data[d], separators=(",", ":")).encode()) for d in dirty]
                jobs += [(self._dir / f"{d}.map", self._maps[d]) for d in dirty_maps if d in self._maps]
                self._dirty.clear()
                self._dirty_maps.clear()
                self._last_flush = time.monotonic()
            try:
                self._dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                self._requeue(dirty, dirty_maps)
                return
            failed_paths = [path for path, content in jobs if not self._write(path, content)]
            if failed_paths:
                self._requeue(
                    {p.stem for p in failed_paths if p.suffix == ".json"},
                    {p.stem for p in failed_paths if p.suffix == ".map"},
                )

    def _requeue(self, dirty: set[str], dirty_maps: set[str]) -> None:
        with self._lock:
            self._dirty |= dirty
            self._dirty_maps |= dirty_maps

    @staticmethod
    def _write(path: Path, content: bytes) -> bool:
        tmp = path.with_suffix(path.suffix + ".tmp")
        try:
            tmp.write_bytes(content)
            tmp.replace(path)
        except OSError:
            logger.warning("Could not write %s", path)
            return False
        return True

    def _touch(self, duid: str, *, force_flush: bool = False) -> bool:
        """Mark a device dirty; True when the caller should flush once it has released the lock."""
        self._dirty.add(duid)
        return force_flush or time.monotonic() - self._last_flush >= self._flush_interval_s

    # ---- recording ---------------------------------------------------------------

    def _entry(self, duid: str) -> dict[str, Any]:
        entry = self._data.get(duid)
        if entry is None:
            entry = {"duid": duid, "last_seen_at": None, "offline_at": None, "status": {}, "position": None}
            self._data[duid] = entry
        return entry

    def mark_seen(self, duid: str) -> None:
        """The robot spoke: it is online, so any earlier offline mark is cleared."""
        if not _SAFE_DUID.match(duid or ""):
            return
        with self._lock:
            entry = self._entry(duid)
            entry["last_seen_at"] = utcnow_iso()
            was_offline = bool(entry.get("offline_at"))
            if was_offline:
                entry["offline_at"] = None
            due = self._touch(duid, force_flush=was_offline)
        if due:
            self.flush()

    def mark_offline(self, duid: str) -> None:
        """The robot's connection closed. Written at once, since the next restart may lose the rest."""
        if not _SAFE_DUID.match(duid or ""):
            return
        with self._lock:
            entry = self._entry(duid)
            if not entry.get("offline_at"):
                entry["offline_at"] = utcnow_iso()
            self._touch(duid, force_flush=True)
        self.flush()

    def record_dps(self, duid: str, payload_utf8: str | None) -> None:
        """A status push, ``{"dps": {"122": 5}}``."""
        update = _dps_update(payload_utf8)
        if update and _SAFE_DUID.match(duid or ""):
            self._update_status(duid, update)

    def record_firmware_version(self, duid: str, payload_utf8: str | None) -> None:
        """The robot's firmware report (protocol 203), sent each time it connects: ``{"mqttOtaData": {"mqttOtaFirmwareVersion": {"version": ...}}}``."""
        try:
            version = json.loads(payload_utf8 or "")["mqttOtaData"]["mqttOtaFirmwareVersion"]["version"]
        except (ValueError, KeyError, TypeError):
            return
        if isinstance(version, str) and version and _SAFE_DUID.match(duid or ""):
            with self._lock:
                self._entry(duid)["firmware_version"] = version
                due = self._touch(duid, force_flush=True)
            if due:
                self.flush()

    def record_status_result(self, duid: str, result: Any) -> None:
        """The answer to ``get_status``."""
        update = _status_update(result)
        if update and _SAFE_DUID.match(duid or ""):
            self._update_status(duid, update)

    def record_room_mapping(self, duid: str, result: Any) -> None:
        """The answer to ``get_room_mapping``: which room each map segment is, and its type."""
        rooms = _room_table(result)
        if not rooms or not _SAFE_DUID.match(duid or ""):
            return
        with self._lock:
            entry = self._entry(duid)
            if entry.get("rooms") == rooms:
                return
            entry["rooms"] = rooms
            due = self._touch(duid)
        if due:
            self.flush()

    def _update_status(self, duid: str, update: dict[str, int]) -> None:
        with self._lock:
            entry = self._entry(duid)
            status = entry.setdefault("status", {})
            status.update(update)
            status["updated_at"] = utcnow_iso()
            due = self._touch(duid)
        if due:
            self.flush()

    def note_request(self, duid: str, payload_utf8: str | None) -> None:
        """Remember the nonce a client sent with a request, so its map reply can be decrypted."""
        security = _security_of(payload_utf8)
        if security is None or not _SAFE_DUID.match(duid or ""):
            return
        endpoint, nonce = security
        with self._lock:
            nonces = self._nonces.setdefault(duid, {})
            nonces.pop(endpoint, None)
            nonces[endpoint] = nonce
            while len(nonces) > _MAX_NONCES_PER_DEVICE:
                nonces.pop(next(iter(nonces)))

    def record_map(self, duid: str, payload: bytes) -> None:
        """A ``get_map_v1`` reply (protocol 301): decrypt, keep the map, and read the robot's position."""
        if not payload or len(payload) < 24 or not _SAFE_DUID.match(duid or ""):
            return
        now = time.monotonic()
        with self._lock:
            if now - self._last_map_at.get(duid, 0.0) < self._map_interval_s:
                return
            endpoint = struct.unpack("<8s", payload[:8])[0].decode("ascii", "replace")
            nonce = self._nonces.get(duid, {}).get(endpoint)
        if nonce is None:
            return
        try:
            map_bytes, position, charger = _decode_map(payload, nonce)
        except Exception:
            logger.debug("Could not decode a map reply for %s", duid, exc_info=True)
            return
        with self._lock:
            self._last_map_at[duid] = now
            entry = self._entry(duid)
            self._maps[duid] = map_bytes
            self._dirty_maps.add(duid)
            entry["position"] = {
                "robot": position,
                "charger": charger,
                "map_updated_at": utcnow_iso(),
            }
            due = self._touch(duid)
        if due:
            self.flush()

    # ---- backfill ----------------------------------------------------------------

    @staticmethod
    def _duid_in_topic(topic: str, resolve_duid: Callable[[str], str]) -> str:
        parts = topic.split("/")
        if topic.startswith("rr/m/") and len(parts) >= 6:
            return parts[5]
        if topic.startswith("rr/d/") and len(parts) >= 5:
            return resolve_duid(parts[3])
        return ""

    def seed_from_mqtt_jsonl(
        self,
        mqtt_jsonl: Path,
        resolve_duid: Callable[[str], str],
        is_mower: Callable[[str], bool] | None = None,
        is_own_topic: Callable[[str], bool] | None = None,
    ) -> int:
        """Fill in devices the store knows nothing about from the decoded MQTT log.

        The log holds what each robot last said, so a robot that stopped answering before this
        store existed still gets its last status and map. A device that already has a snapshot is
        left alone. ``resolve_duid`` turns the short id in a robot's topic into its duid. Returns
        how many devices were added; it can take a while on a large log, so run it off the main
        thread. With ``is_own_topic``, only publishes on a topic a robot's own login would use count.
        """
        with self._lock:
            known = set(self._data)
        nonces: dict[str, dict[str, str]] = {}
        seen: dict[str, dict[str, Any]] = {}
        for line in iter_log_lines(mqtt_jsonl):
            # Most lines are neither a robot's own frame nor a map request; skip them unparsed.
            if "rr/d/i/" not in line and "security" not in line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            topic = str(entry.get("topic") or "")
            at = str(entry.get("time") or "")
            duid = self._duid_in_topic(topic, resolve_duid)
            if not duid or duid in known or not _SAFE_DUID.match(duid):
                continue
            from_robot = topic.startswith("rr/d/i/") and entry.get("direction") == "c2b"
            if from_robot and is_own_topic is not None and not is_own_topic(topic):
                from_robot = False
            for message in entry.get("decoded_messages") or []:
                if not isinstance(message, dict):
                    continue
                payload_utf8 = message.get("payload_utf8")
                payload_utf8 = payload_utf8 if isinstance(payload_utf8, str) else None
                proto = message.get("protocol_value")
                if proto == 101:
                    security = _security_of(payload_utf8)
                    if security is not None:
                        nonces.setdefault(duid, {})[security[0]] = security[1]
                    continue
                if not from_robot:
                    continue
                acc = seen.setdefault(duid, {"status": {}, "status_at": None, "map": None, "rooms": []})
                acc["last_seen_at"] = at
                # B01 robots use other dps keys; their 121 is not the V1 state.
                if message.get("version") == "B01":
                    continue
                if proto == 301:
                    raw = _bytes_from_hex(message.get("payload_hex"))
                    if raw is not None and len(raw) >= 24:
                        nonce = nonces.get(duid, {}).get(raw[:8].decode("ascii", "replace"))
                        if nonce:
                            acc["map"] = (at, raw, nonce)
                elif proto == 102:
                    response_to = message.get("response_to")
                    if isinstance(response_to, dict) and response_to.get("request_method") == "get_room_mapping":
                        rooms = _room_table(response_to.get("result")) if response_to.get("error") is None else []
                        if rooms:
                            acc["rooms"] = rooms
                        continue
                    if is_mower is not None and is_mower(duid):
                        update = {}
                    elif isinstance(response_to, dict):
                        update = (
                            _status_update(response_to.get("result"))
                            if is_status_answer(response_to) and response_to.get("error") is None
                            else {}
                        )
                    else:
                        update = _dps_update(payload_utf8)
                    if update:
                        acc["status"].update(update)
                        acc["status_at"] = at

        added = 0
        for duid, acc in seen.items():
            map_bytes = position = charger = None
            if acc["map"] is not None:
                try:
                    map_bytes, position, charger = _decode_map(acc["map"][1], acc["map"][2])
                except Exception:
                    logger.debug("Could not decode the last logged map for %s", duid, exc_info=True)
            with self._lock:
                if duid in self._data:
                    continue
                entry = self._entry(duid)
                entry["last_seen_at"] = acc.get("last_seen_at")
                # Nothing is connected right after a start, so a robot rebuilt from the log is offline since it last spoke.
                entry["offline_at"] = acc.get("last_seen_at")
                if acc["status"]:
                    entry["status"] = {**acc["status"], "updated_at": acc["status_at"]}
                if acc["rooms"]:
                    entry["rooms"] = acc["rooms"]
                if map_bytes is not None:
                    self._maps[duid] = map_bytes
                    self._dirty_maps.add(duid)
                    entry["position"] = {"robot": position, "charger": charger, "map_updated_at": acc["map"][0]}
                self._dirty.add(duid)
                added += 1
        if added:
            self.flush()
        return added

    # ---- reading -----------------------------------------------------------------

    def get(self, duid: str, *, include_map: bool = False) -> dict[str, Any] | None:
        with self._lock:
            entry = self._data.get(duid)
            if entry is None:
                return None
            result = json.loads(json.dumps(entry))
            map_bytes = self._maps.get(duid)
        result["has_map"] = map_bytes is not None
        if include_map and map_bytes is not None:
            result["map"] = base64.b64encode(map_bytes).decode("ascii")
        return result
