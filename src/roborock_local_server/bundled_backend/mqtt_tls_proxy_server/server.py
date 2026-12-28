"""TLS MQTT proxy with Roborock payload decoding."""

from __future__ import annotations

import binascii
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import queue
import re
import socket
import ssl
import threading
from typing import Any, Callable

from shared.constants import MQTT_TYPES
from shared.decoder import build_decoder
from shared.io_utils import append_jsonl, payload_preview
from shared.protocol_auth import ProtocolAuthStore
from shared.runtime_credentials import RuntimeCredentialsStore, parse_mqtt_connect_packet
from shared.runtime_state import RuntimeState
from shared.device_snapshot_store import DeviceSnapshotStore, is_mower_model, is_status_answer
from shared.zone_ranges_store import ZoneRangesStore

from .command_handlers import RpcCommandRegistry

# Vacuums publish {"mqttOtaData": {"mqttOtaFirmwareVersion": {"version": "02.44.86"}}}
# with protocol 203 on their own topic after connecting.
_FIRMWARE_REPORT_PROTOCOL = 203
_SAFE_FIRMWARE_VERSION = re.compile(r"[A-Za-z0-9._-]{1,64}")
# CONNECT results that mean the client logged in with a vacuum's own MQTT credentials.
_DEVICE_AUTH_REASONS = frozenset({"device_mqtt_user", "device_mqtt_recovered"})
# Trace queue direction for the marker _handle_client queues after a connection's last packet.
_CONN_CLOSED = "closed"


def _shutdown_endpoint(endpoint: socket.socket) -> None:
    """Shut a relay endpoint down so a thread blocked in recv() or send() on it wakes up.

    close() alone does not interrupt a recv() blocked in another thread on Linux, so the
    socket is shut down. For an SSLSocket the plain socket shutdown is used:
    SSLSocket.shutdown() clears the SSL object before shutting down, which would let the
    other relay thread fall through to a plaintext recv/send on the same socket.

    This does not close the socket. Its file descriptor must stay allocated until every
    thread that may still be using the socket has finished: once it is closed the kernel
    hands the same number to the next file or socket opened (typically the decode log the
    trace worker opens per line), and an SSL write already in flight in the other relay
    thread then lands in that file as a raw TLS record.
    """
    try:
        if isinstance(endpoint, ssl.SSLSocket):
            socket.socket.shutdown(endpoint, socket.SHUT_RDWR)
        else:
            endpoint.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _close_endpoint(endpoint: socket.socket) -> None:
    try:
        endpoint.close()
    except OSError:
        pass


class MqttTlsProxy:
    _MAX_FIRST_PACKET_BYTES = 1024 * 1024
    _TLS_HANDSHAKE_TIMEOUT_SECONDS = 10.0

    def __init__(
        self,
        *,
        cert_file: Path | None,
        key_file: Path | None,
        listen_host: str,
        listen_port: int,
        backend_host: str,
        backend_port: int,
        localkey: str,
        logger: logging.Logger,
        decoded_jsonl: Path,
        cloud_snapshot_path: Path | None = None,
        protocol_auth_sessions_path: Path | None = None,
        protocol_auth_enabled: Callable[[], bool] | None = None,
        new_connections_enabled: Callable[[], bool] | None = None,
        runtime_state: RuntimeState | None = None,
        runtime_credentials: RuntimeCredentialsStore | None = None,
        zone_ranges_store: ZoneRangesStore | None = None,
        snapshot_store: DeviceSnapshotStore | None = None,
        tls_enabled: bool = True,
        on_onboarding_credentials_learned: Callable[[], None] | None = None,
        on_device_firmware_reported: Callable[[str, str], None] | None = None,
    ) -> None:
        self.cert_file = cert_file
        self.key_file = key_file
        self.tls_enabled = tls_enabled
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.backend_host = backend_host
        self.backend_port = backend_port
        self.localkey = localkey
        self.logger = logger
        self.decoded_jsonl = decoded_jsonl
        self.cloud_snapshot_path = cloud_snapshot_path
        self._protocol_auth_enabled = protocol_auth_enabled or (lambda: True)
        self._new_connections_enabled = new_connections_enabled or (lambda: True)
        self.runtime_state = runtime_state
        self.runtime_credentials = runtime_credentials
        self.zone_ranges_store = zone_ranges_store
        self.snapshot_store = snapshot_store
        self._conn_duids: dict[str, set[str]] = {}
        self._duid_conn: dict[str, str] = {}
        self._on_onboarding_credentials_learned = on_onboarding_credentials_learned
        self._on_device_firmware_reported = on_device_firmware_reported
        self._server_socket: socket.socket | None = None
        self._tls_ctx: ssl.SSLContext | None = None
        self._running = False
        self._counter = 0
        self._lock = threading.Lock()
        self._device_auth_lock = threading.RLock()
        self._conn_devices: dict[str, dict[str, str]] = {}
        self._revoked_connections: set[str] = set()
        self._conn_protocol_levels: dict[str, int] = {}
        self._conn_endpoints: dict[str, tuple[socket.socket, socket.socket]] = {}
        self._pending_onboarding_auth: dict[str, dict[str, str]] = {}
        self._conn_device_topics: dict[str, str] = {}
        self._trace_queue: queue.Queue[tuple[str, str, bytes] | None] = queue.Queue()
        self._trace_thread: threading.Thread | None = None
        self._protocol_auth = (
            ProtocolAuthStore(
                cloud_snapshot_path,
                session_store_path=protocol_auth_sessions_path,
            )
            if cloud_snapshot_path is not None
            else None
        )
        default_decoder, self._protocol_names = build_decoder(localkey)
        self._decoder_cache: dict[str, Any] = {localkey: default_decoder}
        self._command_registry = RpcCommandRegistry()

    def _next_conn(self) -> str:
        with self._lock:
            self._counter += 1
            return str(self._counter)

    def _register_conn_endpoints(self, conn_id: str, client_conn: socket.socket, backend_conn: socket.socket) -> bool:
        with self._device_auth_lock:
            if conn_id in self._revoked_connections:
                return False
            with self._lock:
                self._conn_endpoints[conn_id] = (client_conn, backend_conn)
            return True

    def clear_device_mqtt_credentials(self, *, duid: str) -> dict[str, str]:
        """Revoke a device login and its live connections without restarting the proxy."""
        if self.runtime_credentials is None:
            raise KeyError(duid)
        with self._device_auth_lock:
            device = self.runtime_credentials.clear_device_mqtt_credentials(duid=duid)
            if self.runtime_state is not None:
                self.runtime_state.clear_device_mqtt_state(did=device.get("did", ""), duid=duid)
            for conn_id, identity in self._conn_devices.items():
                if identity.get("duid") == duid or (
                    device.get("did") and identity.get("did") == device["did"]
                ):
                    self._revoked_connections.add(conn_id)
                    self._pop_pending_onboarding_auth(conn_id)
                    self._close_conn_endpoints(conn_id)
            return device

    def _pop_conn_endpoints(self, conn_id: str) -> tuple[socket.socket, socket.socket] | None:
        with self._lock:
            return self._conn_endpoints.pop(conn_id, None)

    def _close_conn_endpoints(self, conn_id: str) -> None:
        endpoints = self._pop_conn_endpoints(conn_id)
        if endpoints is None:
            return
        # Only shut down: the relay threads may still be inside recv/send on these sockets.
        # _handle_client closes them once both relay threads have exited.
        for endpoint in endpoints:
            _shutdown_endpoint(endpoint)

    def _set_pending_onboarding_auth(self, conn_id: str, candidate: dict[str, str]) -> None:
        with self._lock:
            self._pending_onboarding_auth[conn_id] = dict(candidate)

    def _get_pending_onboarding_auth(self, conn_id: str) -> dict[str, str] | None:
        with self._lock:
            candidate = self._pending_onboarding_auth.get(conn_id)
            return dict(candidate) if candidate is not None else None

    def _pop_pending_onboarding_auth(self, conn_id: str) -> dict[str, str] | None:
        with self._lock:
            candidate = self._pending_onboarding_auth.pop(conn_id, None)
            return dict(candidate) if candidate is not None else None

    def _set_conn_device_topic(self, conn_id: str, topic: str) -> None:
        with self._lock:
            self._conn_device_topics[conn_id] = topic

    def _get_conn_device_topic(self, conn_id: str) -> str | None:
        with self._lock:
            return self._conn_device_topics.get(conn_id)

    def _bind_authenticated_device_topic(self, conn_id: str, auth_reason: str, username: str) -> None:
        """Remember the topic of the vacuum whose own MQTT credentials this connection used."""
        if auth_reason not in _DEVICE_AUTH_REASONS or self.runtime_credentials is None:
            return
        normalized_username = username.strip()
        device = self.runtime_credentials.resolve_device_by_mqtt_username(normalized_username)
        did = str((device or {}).get("did") or "").strip()
        if did:
            self._set_conn_device_topic(conn_id, f"rr/d/i/{did}/{normalized_username}")
            if self.runtime_state is not None:
                try:
                    self.runtime_state.record_device_mqtt_login(conn_id=conn_id, did=did)
                except Exception:
                    self.logger.exception("[conn %s] recording the robot MQTT login failed", conn_id)
            # Logging in with its own credentials means the robot is back, even before it publishes.
            duid = str((device or {}).get("duid") or "").strip()
            if duid and self.snapshot_store is not None:
                try:
                    self._note_robot_online(conn_id, duid)
                except Exception:
                    self.logger.exception("[conn %s] marking the robot online failed", conn_id)

    def _note_robot_online(self, conn_id: str, duid: str) -> None:
        with self._lock:
            self._conn_duids.setdefault(conn_id, set()).add(duid)
            self._duid_conn[duid] = conn_id
        if self.snapshot_store is not None:
            self.snapshot_store.mark_seen(duid)

    @staticmethod
    def _decode_remaining_length(data: bytes, start: int) -> tuple[int | None, int]:
        multiplier = 1
        value = 0
        consumed = 0
        idx = start
        while idx < len(data):
            byte_val = data[idx]
            consumed += 1
            value += (byte_val & 0x7F) * multiplier
            if (byte_val & 0x80) == 0:
                return value, consumed
            multiplier *= 128
            idx += 1
            if consumed >= 4:
                break
        return None, 0

    @staticmethod
    def _remaining_length_invalid(data: bytes, start: int) -> bool:
        if start + 3 >= len(data):
            return False
        return (data[start + 3] & 0x80) != 0

    def _extract_packets(self, frame_buf: bytearray) -> list[bytes]:
        packets: list[bytes] = []
        offset = 0
        data = bytes(frame_buf)
        while True:
            if len(data) - offset < 2:
                break
            remaining_len, remaining_len_bytes = self._decode_remaining_length(data, offset + 1)
            if remaining_len is None or remaining_len_bytes == 0:
                break
            packet_len = 1 + remaining_len_bytes + remaining_len
            if len(data) - offset < packet_len:
                break
            packets.append(data[offset : offset + packet_len])
            offset += packet_len
        if offset:
            del frame_buf[:offset]
        return packets

    @classmethod
    def _extract_connect_protocol_level(cls, packet: bytes) -> int | None:
        if len(packet) < 8:
            return None
        remaining_len, remaining_len_bytes = cls._decode_remaining_length(packet, 1)
        if remaining_len is None or remaining_len_bytes == 0:
            return None
        start = 1 + remaining_len_bytes
        if start + 2 > len(packet):
            return None
        protocol_name_len = int.from_bytes(packet[start : start + 2], "big")
        protocol_level_idx = start + 2 + protocol_name_len
        if protocol_level_idx >= len(packet):
            return None
        return packet[protocol_level_idx]

    @staticmethod
    def _build_connect_reject_packet(protocol_level: int | None) -> bytes | None:
        if protocol_level == 5:
            # MQTT 5 CONNACK with reason code 0x87 "Not authorized".
            return b"\x20\x03\x00\x87\x00"
        if protocol_level in (None, 3, 4):
            # MQTT 3.1/3.1.1 CONNACK with return code 0x05 "Not authorized".
            return b"\x20\x02\x00\x05"
        return None

    @classmethod
    def _read_first_packet(cls, conn: socket.socket) -> tuple[bytes, bytes] | None:
        buffer = bytearray()
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buffer.extend(chunk)
            if len(buffer) > cls._MAX_FIRST_PACKET_BYTES:
                raise ValueError("MQTT CONNECT exceeds maximum supported size")
            if len(buffer) < 2:
                continue
            if cls._remaining_length_invalid(buffer, 1):
                raise ValueError("Invalid MQTT remaining length in CONNECT packet")
            remaining_len, remaining_len_bytes = cls._decode_remaining_length(buffer, 1)
            if remaining_len is None or remaining_len_bytes == 0:
                continue
            total_len = 1 + remaining_len_bytes + remaining_len
            if total_len > cls._MAX_FIRST_PACKET_BYTES:
                raise ValueError("MQTT CONNECT exceeds maximum supported size")
            if len(buffer) < total_len:
                continue
            return bytes(buffer[:total_len]), bytes(buffer[total_len:])

    def _expected_bootstrap_credentials(self) -> tuple[str, str, str] | None:
        if self.runtime_credentials is None:
            return None
        username = str(self.runtime_credentials.bootstrap_value("mqtt_usr", "") or "").strip()
        password = str(self.runtime_credentials.bootstrap_value("mqtt_passwd", "") or "").strip()
        client_id = str(self.runtime_credentials.bootstrap_value("mqtt_clientid", "") or "").strip()
        if not username or not password:
            return None
        return username, password, client_id

    def _authorize_connect_packet(self, packet: bytes) -> tuple[bool, str, dict[str, Any] | None]:
        authorized, reason, info, _candidate = self._authorize_connect_packet_for_client(packet, client_ip="")
        return authorized, reason, info

    def _authorize_connect_packet_for_client(
        self,
        packet: bytes,
        *,
        client_ip: str,
    ) -> tuple[bool, str, dict[str, Any] | None, dict[str, str] | None]:
        info = parse_mqtt_connect_packet(packet)
        if info is None:
            return False, "invalid_connect_packet", None, None

        username = str(info.get("username") or "").strip()
        password = str(info.get("password") or "").strip()
        client_id = str(info.get("client_id") or "").strip()
        if not username or not password:
            return False, "missing_mqtt_credentials", info, None

        if self._protocol_auth is not None and self._protocol_auth_enabled():
            authorized, auth_reason, _matched_user = self._protocol_auth.verify_user_mqtt_credentials(username, password)
            if authorized:
                return True, auth_reason, info, None

        bootstrap_credentials = self._expected_bootstrap_credentials()
        if bootstrap_credentials is not None:
            expected_username, expected_password, expected_client_id = bootstrap_credentials
            if username == expected_username and password == expected_password:
                if expected_client_id and client_id and client_id != expected_client_id:
                    return False, "invalid_bootstrap_client_id", info, None
                return True, "bootstrap", info, None

        if self.runtime_credentials is not None:
            authorized, auth_reason, _matched_device = self.runtime_credentials.verify_device_mqtt_credentials(
                username=username,
                password=password,
            )
            if authorized:
                return True, auth_reason, info, None
            if auth_reason == "device_mqtt_password_missing":
                recovered_device = self.runtime_credentials.recover_device_mqtt_password(
                    username=username,
                    password=password,
                )
                if recovered_device is not None:
                    return True, "device_mqtt_recovered", info, None
            if auth_reason == "unknown_device_mqtt_username":
                if not self._new_connections_enabled():
                    return False, "new_connections_disabled", info, None
                candidate = self._resolve_onboarding_device_mqtt_candidate(
                    client_ip=client_ip,
                    username=username,
                    password=password,
                )
                if candidate is not None:
                    return True, "device_mqtt_onboarding_pending", info, candidate

        return False, "invalid_mqtt_credentials", info, None

    def _resolve_onboarding_device_mqtt_candidate(
        self,
        *,
        client_ip: str,
        username: str,
        password: str,
    ) -> dict[str, str] | None:
        if self.runtime_state is None or self.runtime_credentials is None:
            return None
        candidate = self.runtime_state.onboarding_device_mqtt_candidate(client_ip=client_ip)
        if candidate is None:
            return None
        device = self.runtime_credentials.resolve_device(
            did=str(candidate.get("did") or ""),
            duid=str(candidate.get("duid") or ""),
        )
        if device is None:
            return None
        existing_username = str(device.get("device_mqtt_usr") or "").strip()
        existing_password = str(device.get("device_mqtt_pass") or "").strip()
        if existing_username or existing_password:
            return None
        return {
            "did": str(device.get("did") or "").strip(),
            "duid": str(device.get("duid") or "").strip(),
            "name": str(device.get("name") or candidate.get("name") or "").strip(),
            "username": username.strip(),
            "password": password.strip(),
            "client_ip": client_ip.strip(),
            "reset_at": device.get("device_mqtt_reset_at", ""),
        }

    def _confirm_pending_onboarding_auth(self, conn_id: str, *, direction: str, topic: str) -> bool:
        if direction != "c2b" or self.runtime_credentials is None:
            return True
        candidate = self._get_pending_onboarding_auth(conn_id)
        if candidate is None:
            return True
        expected_topic = f"rr/d/i/{candidate['did']}/{candidate['username']}"
        if topic != expected_topic:
            self.logger.warning(
                "[conn %s] rejected provisional onboarding MQTT session expected_topic=%s got=%s",
                conn_id,
                expected_topic,
                topic,
            )
            self._pop_pending_onboarding_auth(conn_id)
            self._close_conn_endpoints(conn_id)
            return False
        learned = self.runtime_credentials.confirm_device_mqtt_credentials(
            did=candidate.get("did", ""),
            duid=candidate.get("duid", ""),
            username=candidate["username"],
            password=candidate["password"],
            expected_reset_at=candidate.get("reset_at", ""),
        )
        self._pop_pending_onboarding_auth(conn_id)
        if learned is None:
            self.logger.warning(
                "[conn %s] failed to persist confirmed onboarding MQTT credentials did=%s duid=%s",
                conn_id,
                candidate.get("did", ""),
                candidate.get("duid", ""),
            )
            self._close_conn_endpoints(conn_id)
            return False
        self._set_conn_device_topic(conn_id, expected_topic)
        self.logger.info(
            "[conn %s] learned onboarding MQTT credentials did=%s duid=%s username=%s",
            conn_id,
            learned.get("did", ""),
            learned.get("duid", ""),
            candidate["username"],
        )
        if self._on_onboarding_credentials_learned is not None:
            try:
                self._on_onboarding_credentials_learned()
            except Exception as exc:  # noqa: BLE001
                self.logger.warning("[conn %s] onboarding credentials callback failed: %s", conn_id, exc)
        return True

    @classmethod
    def _extract_publish(cls, packet: bytes, protocol_level: int | None = None) -> tuple[str | None, bytes | None]:
        if len(packet) < 4:
            return None, None
        flags = packet[0] & 0x0F
        qos = (flags >> 1) & 0x03
        remaining_len, remaining_len_bytes = cls._decode_remaining_length(packet, 1)
        if remaining_len is None or remaining_len_bytes == 0:
            return None, None
        start = 1 + remaining_len_bytes
        if start + 2 > len(packet):
            return None, None
        topic_len = int.from_bytes(packet[start : start + 2], "big")
        topic_start = start + 2
        topic_end = topic_start + topic_len
        if topic_end > len(packet):
            return None, None
        topic = packet[topic_start:topic_end].decode("utf-8", errors="replace")
        cursor = topic_end + (2 if qos > 0 else 0)
        if cursor > len(packet):
            return None, None
        if protocol_level == 5:
            property_len, property_len_bytes = cls._decode_remaining_length(packet, cursor)
            if property_len is None or property_len_bytes == 0:
                return None, None
            payload_start = cursor + property_len_bytes + property_len
        else:
            payload_start = cursor
        if payload_start > len(packet):
            return None, None
        return topic, packet[payload_start:]

    def _set_conn_protocol_level(self, conn_id: str, protocol_level: int) -> None:
        with self._lock:
            self._conn_protocol_levels[conn_id] = protocol_level

    def _get_conn_protocol_level(self, conn_id: str) -> int | None:
        with self._lock:
            return self._conn_protocol_levels.get(conn_id)

    @staticmethod
    def _candidate_payloads(payload: bytes) -> list[tuple[str, bytes]]:
        out: list[tuple[str, bytes]] = [("raw", payload)]
        seen = {payload}

        versions = (b"1.0", b"A01", b"B01", b"L01")
        max_prefix = min(8, max(0, len(payload) - 3))
        for idx in range(1, max_prefix + 1):
            if payload[idx : idx + 3] in versions:
                candidate = payload[idx:]
                if candidate not in seen:
                    seen.add(candidate)
                    out.append((f"offset+{idx}", candidate))

        if len(payload) >= 19:
            declared_len = int.from_bytes(payload[17:19], "big")
            nominal = 19 + declared_len
            if len(payload) == nominal:
                crc = binascii.crc32(payload) & 0xFFFFFFFF
                candidate = payload + crc.to_bytes(4, "big")
                if candidate not in seen:
                    out.append(("raw+crc32", candidate))

        return out

    @staticmethod
    def _decode_payload_bytes(payload: bytes | None) -> dict[str, Any]:
        if payload is None:
            return {"payload_utf8": None}
        if not payload:
            return {"payload_utf8": ""}
        try:
            text = payload.decode("utf-8")
            return {"payload_utf8": text}
        except UnicodeDecodeError:
            return {"payload_utf8": None, "payload_hex": payload.hex()}

    def _get_decoder(self, localkey: str) -> Any:
        normalized_key = str(localkey or "").strip() or self.localkey
        with self._lock:
            cached = self._decoder_cache.get(normalized_key)
        if cached is not None:
            return cached
        decoder, protocol_names = build_decoder(normalized_key)
        with self._lock:
            cached = self._decoder_cache.setdefault(normalized_key, decoder)
            if not self._protocol_names:
                self._protocol_names = protocol_names
        return cached

    def _candidate_localkeys(self, topic: str) -> list[tuple[str, str]]:
        candidates: list[tuple[str, str]] = []
        if self.runtime_credentials is not None:
            topic_key = self.runtime_credentials.localkey_for_topic(topic)
            if topic_key:
                candidates.append(("topic", topic_key))
        default_key = str(self.localkey or "").strip()
        if default_key and all(candidate_key != default_key for _, candidate_key in candidates):
            candidates.append(("default", default_key))
        return candidates

    def _decode_mqtt_payload(self, topic: str, payload: bytes) -> tuple[list[Any], str, str, str]:
        errors: list[str] = []
        for key_source, localkey in self._candidate_localkeys(topic):
            decoder = self._get_decoder(localkey)
            for variant, candidate in self._candidate_payloads(payload):
                try:
                    messages = decoder(candidate)
                except Exception as exc:
                    errors.append(f"{key_source}/{variant}: {exc}")
                    continue
                if messages:
                    return messages, variant, "", key_source
                errors.append(f"{key_source}/{variant}: decoder returned 0 messages")
        return [], "none", "; ".join(errors[:6]), ""

    @staticmethod
    def _parse_v1_rpc_payload(payload_utf8: str | None, protocol_value: int) -> dict[str, Any] | None:
        if not payload_utf8:
            return None
        try:
            payload_obj = json.loads(payload_utf8)
        except (TypeError, json.JSONDecodeError):
            return None
        if not isinstance(payload_obj, dict):
            return None
        datapoints = payload_obj.get("dps")
        if not isinstance(datapoints, dict):
            return None
        dps_key = "101" if protocol_value == 101 else "102" if protocol_value == 102 else None
        if dps_key is None:
            return None
        raw_rpc = datapoints.get(dps_key)
        if raw_rpc is None:
            return None
        if isinstance(raw_rpc, str):
            try:
                rpc_obj = json.loads(raw_rpc)
            except json.JSONDecodeError:
                return None
        elif isinstance(raw_rpc, dict):
            rpc_obj = raw_rpc
        else:
            return None
        if not isinstance(rpc_obj, dict):
            return None

        parsed: dict[str, Any] = {"id": rpc_obj.get("id")}
        if protocol_value == 101:
            parsed["method"] = rpc_obj.get("method")
            parsed["params"] = rpc_obj.get("params")
        else:
            parsed["result"] = rpc_obj.get("result")
            parsed["error"] = rpc_obj.get("error")
        return parsed

    @staticmethod
    def _reported_firmware_version(payload_utf8: str | None) -> str | None:
        if not payload_utf8:
            return None
        try:
            payload_obj = json.loads(payload_utf8)
        except (TypeError, json.JSONDecodeError):
            return None
        ota_data = payload_obj.get("mqttOtaData") if isinstance(payload_obj, dict) else None
        firmware = ota_data.get("mqttOtaFirmwareVersion") if isinstance(ota_data, dict) else None
        version = firmware.get("version") if isinstance(firmware, dict) else None
        if not isinstance(version, str):
            return None
        version = version.strip()
        return version if _SAFE_FIRMWARE_VERSION.fullmatch(version) else None

    @staticmethod
    def _device_id_from_topic(topic: str) -> str | None:
        # Device-to-broker topics are rr/d/i/<did>/<device mqtt username>.
        parts = topic.split("/")
        if len(parts) < 4 or parts[:3] != ["rr", "d", "i"]:
            return None
        return parts[3].strip() or None

    def _report_device_firmware(self, conn_id: str, topic: str, payload_utf8: str | None) -> None:
        if self._on_device_firmware_reported is None:
            return
        # App and bootstrap logins can publish on any topic, so a report counts only on the
        # topic of the vacuum whose own credentials this connection logged in with.
        if topic != self._get_conn_device_topic(conn_id):
            return
        device_id = self._device_id_from_topic(topic)
        firmware_version = self._reported_firmware_version(payload_utf8)
        if device_id is None or firmware_version is None:
            return
        try:
            self._on_device_firmware_reported(device_id, firmware_version)
        except Exception:
            self.logger.exception("recording firmware %s reported by %s failed", firmware_version, device_id)

    def _duid_for_topic(self, topic: str) -> str:
        parts = topic.split("/")
        if topic.startswith("rr/m/") and len(parts) >= 6:
            return parts[5]
        if topic.startswith("rr/d/") and len(parts) >= 5 and self.runtime_credentials is not None:
            device = self.runtime_credentials.resolve_device(did=parts[3])
            return str(device.get("duid") or "") if device else ""
        return ""

    def _is_mower(self, duid: str) -> bool:
        # Mower dps 121/122 are not state/battery, so their pushes must not fill the vacuum fields.
        device = self.runtime_credentials.resolve_device(duid=duid) if self.runtime_credentials is not None else None
        return is_mower_model((device or {}).get("model"))

    def _observe_snapshot(
        self,
        conn_id: str,
        direction: str,
        topic: str,
        proto_value: int,
        decoded_entry: dict[str, Any],
        payload_bytes: bytes,
    ) -> None:
        """Feed what the robot says into the last-known-state store."""
        if self.snapshot_store is None:
            return
        try:
            duid = self._duid_for_topic(topic)
            if not duid:
                return
            payload_utf8 = decoded_entry.get("payload_utf8")
            payload_utf8 = payload_utf8 if isinstance(payload_utf8, str) else None
            if proto_value == 101:
                # Any client's request: the nonce in it is what decrypts the map reply it gets.
                self.snapshot_store.note_request(duid, payload_utf8)
                return
            # App and bootstrap logins can publish on any topic; only the vacuum's own login speaks for it.
            if direction != "c2b" or topic != self._get_conn_device_topic(conn_id):
                return
            self._note_robot_online(conn_id, duid)
            # B01 robots (Q7, Q10) use other dps keys; their 121 is not the V1 state.
            if decoded_entry.get("version") == "B01":
                return
            if proto_value == 301:
                self.snapshot_store.record_map(duid, payload_bytes)
            elif proto_value == 203:
                self.snapshot_store.record_firmware_version(duid, payload_utf8)
            elif proto_value == 102:
                response_to = decoded_entry.get("response_to")
                if isinstance(response_to, dict):
                    if is_status_answer(response_to) and response_to.get("error") is None:
                        self.snapshot_store.record_status_result(duid, response_to.get("result"))
                    elif response_to.get("request_method") == "get_room_mapping" and response_to.get("error") is None:
                        self.snapshot_store.record_room_mapping(duid, response_to.get("result"))
                elif not self._is_mower(duid):
                    self.snapshot_store.record_dps(duid, payload_utf8)
        except Exception:
            self.logger.exception("[conn %s] snapshot update failed", conn_id)

    def _trace_packet(self, conn_id: str, direction: str, packet: bytes) -> None:
        with self._device_auth_lock:
            if conn_id in self._revoked_connections:
                return
            self._trace_packet_locked(conn_id, direction, packet)

    def _trace_packet_locked(self, conn_id: str, direction: str, packet: bytes) -> None:
        packet_type = packet[0] >> 4
        if packet_type in (12, 13):  # PINGREQ, PINGRESP
            return
        packet_name = MQTT_TYPES.get(packet_type, f"TYPE_{packet_type}")
        if packet_type in (1, 15):  # CONNECT, AUTH
            # These carry the client's MQTT username and password (or auth data); a hex
            # preview would write them to mqtt_server.log in recoverable form.
            self.logger.info("[conn %s %s] %s len=%d", conn_id, direction, packet_name, len(packet))
        else:
            preview = packet[:96].hex()
            self.logger.info("[conn %s %s] %s len=%d hex=%s", conn_id, direction, packet_name, len(packet), preview)

        if packet_type == 1 and direction == "c2b":
            protocol_level = self._extract_connect_protocol_level(packet)
            if protocol_level is not None:
                self._set_conn_protocol_level(conn_id, protocol_level)
                self.logger.info(
                    "[conn %s %s] CONNECT protocol_level=%s",
                    conn_id,
                    direction,
                    protocol_level,
                )

        if packet_type != 3:
            return

        topic, payload = self._extract_publish(packet, self._get_conn_protocol_level(conn_id))
        if topic is None or payload is None:
            return
        if not self._confirm_pending_onboarding_auth(conn_id, direction=direction, topic=topic):
            return
        if self.runtime_state is not None:
            self.runtime_state.record_mqtt_message(
                conn_id=conn_id,
                direction=direction,
                topic=topic,
                payload_preview=payload_preview(payload),
            )
        # App, bootstrap and other vacuums' logins can publish on any rr/d topic, so only the
        # vacuum's own login, publishing on its own topic, may update its stored device record.
        if (
            self.runtime_credentials is not None
            and direction == "c2b"
            and topic == self._get_conn_device_topic(conn_id)
        ):
            self.runtime_credentials.record_mqtt_topic(topic=topic)

        messages, variant, decode_error, decode_key_source = self._decode_mqtt_payload(topic, payload)
        entry: dict[str, Any] = {
            "time": datetime.now(timezone.utc).isoformat(),
            "conn": conn_id,
            "direction": direction,
            "topic": topic,
            "payload_hex": payload[:4096].hex(),
            "payload_preview": payload_preview(payload),
            "decoder_variant": variant,
        }
        if decode_key_source:
            entry["decode_key_source"] = decode_key_source
        if not messages:
            entry["decode_error"] = decode_error or "python-roborock returned no messages"
            append_jsonl(self.decoded_jsonl, entry)
            self.logger.info(
                "[conn %s %s] PUBLISH topic=%s decode_error=%s key_source=%s",
                conn_id,
                direction,
                topic,
                entry["decode_error"],
                decode_key_source or "none",
            )
            return

        decoded_messages: list[dict[str, Any]] = []
        for message in messages:
            proto_value = int(getattr(message.protocol, "value", message.protocol))
            proto_name = self._protocol_names.get(proto_value, f"P{proto_value}")
            version = (
                message.version.decode("utf-8", "replace")
                if isinstance(message.version, (bytes, bytearray))
                else str(message.version)
            )
            payload_bytes = message.payload if isinstance(message.payload, bytes) else b""
            payload_data = self._decode_payload_bytes(payload_bytes)
            if direction == "c2b" and proto_value == _FIRMWARE_REPORT_PROTOCOL:
                payload_utf8 = payload_data.get("payload_utf8")
                self._report_device_firmware(conn_id, topic, payload_utf8 if isinstance(payload_utf8, str) else None)
            payload_compact = payload_data.get("payload_utf8")
            if isinstance(payload_compact, str):
                try:
                    payload_compact = json.dumps(
                        json.loads(payload_compact), ensure_ascii=True, separators=(",", ":")
                    )
                except json.JSONDecodeError:
                    pass
            preview = payload_preview(
                payload_compact.encode("utf-8")
                if isinstance(payload_compact, str)
                else payload_bytes
            )
            decoded_entry: dict[str, Any] = {
                "protocol": proto_name,
                "protocol_value": proto_value,
                "version": version,
                "seq": getattr(message, "seq", None),
                "timestamp": getattr(message, "timestamp", None),
                **payload_data,
            }
            rpc_data = self._parse_v1_rpc_payload(
                payload_data.get("payload_utf8") if isinstance(payload_data.get("payload_utf8"), str) else None,
                proto_value,
            )
            if rpc_data is not None:
                decoded_entry["rpc"] = rpc_data
                if proto_value == 101:
                    handled = self._command_registry.handle_request(rpc_data)
                    if handled is not None:
                        decoded_entry["handled"] = handled
                        self.logger.info(
                            "[conn %s %s] handled method=%s request_id=%s details=%s",
                            conn_id,
                            direction,
                            rpc_data.get("method"),
                            rpc_data.get("id"),
                            handled,
                        )
                    if (
                        self.zone_ranges_store is not None
                        and str(rpc_data.get("method") or "").strip() == "set_scenes_zones"
                    ):
                        self.zone_ranges_store.merge_set_scenes_zones_request(
                            rpc_data.get("params"),
                        )
                elif proto_value == 102:
                    response_to = self._command_registry.handle_response(rpc_data)
                    if response_to is not None:
                        decoded_entry["response_to"] = response_to
                        if (
                            self.zone_ranges_store is not None
                            and str(response_to.get("request_method") or "").strip() == "set_scenes_zones"
                            and response_to.get("error") is None
                        ):
                            self.zone_ranges_store.merge_set_scenes_zones_response(
                                request_params=response_to.get("request_params"),
                                result=response_to.get("result"),
                            )
                        self.logger.info(
                            "[conn %s %s] rpc_response request_id=%s method=%s error=%s",
                            conn_id,
                            direction,
                            response_to.get("request_id"),
                            response_to.get("request_method"),
                            response_to.get("error"),
                        )
            self._observe_snapshot(conn_id, direction, topic, proto_value, decoded_entry, payload_bytes)
            decoded_messages.append(decoded_entry)
            self.logger.info(
                "[conn %s %s] PUBLISH topic=%s proto=%s(%d) ver=%s seq=%s key_source=%s payload=%s",
                conn_id,
                direction,
                topic,
                proto_name,
                proto_value,
                version,
                getattr(message, "seq", None),
                decode_key_source or "default",
                preview,
            )
        state = self._command_registry.state
        if state:
            entry["command_state"] = state
        entry["decoded_messages"] = decoded_messages
        append_jsonl(self.decoded_jsonl, entry)

    def _forget_conn_trace_state(self, conn_id: str) -> None:
        with self._lock:
            self._conn_protocol_levels.pop(conn_id, None)
            self._conn_device_topics.pop(conn_id, None)
            self._pending_onboarding_auth.pop(conn_id, None)
            gone_duids = self._conn_duids.pop(conn_id, set())
            # A robot that already reconnected on a newer connection is still online.
            gone_duids = {duid for duid in gone_duids if self._duid_conn.get(duid) == conn_id}
            for duid in gone_duids:
                del self._duid_conn[duid]
        if self.snapshot_store is not None:
            try:
                for duid in gone_duids:
                    self.snapshot_store.mark_offline(duid)
            except Exception:
                self.logger.exception("[conn %s] marking robots offline failed", conn_id)

    def _run_trace_worker(self) -> None:
        while True:
            item = self._trace_queue.get()
            if item is None:
                return
            conn_id, direction, packet = item
            if direction == _CONN_CLOSED:
                # Retain revocation until all queued packets have been discarded.
                with self._device_auth_lock:
                    self._conn_devices.pop(conn_id, None)
                    self._revoked_connections.discard(conn_id)
                    self._forget_conn_trace_state(conn_id)
                continue
            try:
                self._trace_packet(conn_id, direction, packet)
            except Exception:
                self.logger.exception(
                    "[conn %s %s] tracing failed",
                    conn_id,
                    direction,
                )

    def _ensure_trace_worker(self) -> None:
        with self._lock:
            if self._trace_thread is not None and self._trace_thread.is_alive():
                return
            self._trace_thread = threading.Thread(
                target=self._run_trace_worker,
                daemon=True,
                name="mqtt-tls-proxy-trace",
            )
            self._trace_thread.start()

    def _queue_trace_packet(self, conn_id: str, direction: str, packet: bytes) -> None:
        self._ensure_trace_worker()
        self._trace_queue.put((conn_id, direction, packet))

    def _queue_conn_closed(self, conn_id: str) -> None:
        """Forget the connection's trace state once the worker has traced its queued packets."""
        self._ensure_trace_worker()
        self._trace_queue.put((conn_id, _CONN_CLOSED, b""))

    def _relay(self, src: socket.socket, dst: socket.socket, conn_id: str, direction: str, frame_buf: bytearray) -> None:
        try:
            while self._running:
                chunk = src.recv(4096)
                if not chunk:
                    break
                frame_buf.extend(chunk)
                for packet in self._extract_packets(frame_buf):
                    self._queue_trace_packet(conn_id, direction, packet)
                dst.sendall(chunk)
        except (OSError, ValueError):
            # ValueError: the other relay thread closed an SSL endpoint between
            # SSLSocket.recv/sendall checking it and reading or writing.
            pass
        finally:
            # Wake the other relay thread, but leave closing to _handle_client: closing here
            # frees the fd while the other thread may still be about to write to it.
            for endpoint in (src, dst):
                _shutdown_endpoint(endpoint)

    def _authorize_client_connect(self, conn_id: str, packet: bytes, *, client_ip: str):
        with self._device_auth_lock:
            result = self._authorize_connect_packet_for_client(packet, client_ip=client_ip)
            authorized, reason, info, candidate = result
            if authorized and reason.startswith("device_mqtt") and self.runtime_credentials is not None:
                device = candidate or self.runtime_credentials.resolve_device_by_mqtt_username(
                    str((info or {}).get("username") or "")
                )
                if device is not None:
                    self._conn_devices[conn_id] = {key: device.get(key, "") for key in ("did", "duid")}
                if candidate is not None:
                    self._set_pending_onboarding_auth(conn_id, candidate)
            return result

    def _handle_client(self, tls_conn: socket.socket | ssl.SSLSocket, addr: tuple[str, int]) -> None:
        conn_id = self._next_conn()
        backend: socket.socket | None = None
        relay_threads: list[threading.Thread] = []
        self.logger.info(
            "[conn %s] backend connect %s:%d from %s:%d",
            conn_id,
            self.backend_host,
            self.backend_port,
            addr[0],
            addr[1],
        )
        if self.runtime_state is not None:
            self.runtime_state.record_mqtt_connection(conn_id=conn_id, client_ip=addr[0], client_port=addr[1])
        try:
            first_packet = self._read_first_packet(tls_conn)
            if first_packet is None:
                self.logger.warning("[conn %s] client closed before MQTT CONNECT", conn_id)
                return
            connect_packet, initial_remainder = first_packet
            authorized, auth_reason, connect_info, _candidate = self._authorize_client_connect(
                conn_id, connect_packet,
                client_ip=addr[0],
            )
            if connect_info is not None:
                protocol_level = connect_info.get("protocol_level")
                if isinstance(protocol_level, int):
                    self._set_conn_protocol_level(conn_id, protocol_level)
            self._queue_trace_packet(conn_id, "c2b", connect_packet)
            if not authorized:
                self.logger.warning(
                    "[conn %s] rejected MQTT CONNECT reason=%s client_id=%s username=%s",
                    conn_id,
                    auth_reason,
                    str((connect_info or {}).get("client_id") or ""),
                    str((connect_info or {}).get("username") or ""),
                )
                reject_packet = self._build_connect_reject_packet(
                    connect_info.get("protocol_level") if isinstance(connect_info, dict) else None
                )
                if reject_packet is not None:
                    try:
                        tls_conn.sendall(reject_packet)
                    except (OSError, ConnectionResetError, BrokenPipeError):
                        pass
                    else:
                        self._queue_trace_packet(conn_id, "b2c", reject_packet)
                return

            self._bind_authenticated_device_topic(conn_id, auth_reason, str((connect_info or {}).get("username") or ""))
            backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            backend.connect((self.backend_host, self.backend_port))
            if not self._register_conn_endpoints(conn_id, tls_conn, backend):
                return
            c2b_frame_buf = bytearray(initial_remainder)
            for packet in self._extract_packets(c2b_frame_buf):
                self._queue_trace_packet(conn_id, "c2b", packet)
            backend.sendall(connect_packet + initial_remainder)
            c2b = threading.Thread(
                target=self._relay,
                args=(tls_conn, backend, conn_id, "c2b", c2b_frame_buf),
                daemon=True,
            )
            b2c = threading.Thread(target=self._relay, args=(backend, tls_conn, conn_id, "b2c", bytearray()), daemon=True)
            for thread in (c2b, b2c):
                thread.start()
                relay_threads.append(thread)
            for thread in relay_threads:
                thread.join()
        except Exception as exc:
            self.logger.error("[conn %s] connection error: %s", conn_id, exc)
        finally:
            self._pop_conn_endpoints(conn_id)
            endpoints = [endpoint for endpoint in (tls_conn, backend) if endpoint is not None]
            for endpoint in endpoints:
                _shutdown_endpoint(endpoint)
            # Close only after both relay threads are gone, so no thread still holds the fds.
            for thread in relay_threads:
                thread.join()
            for endpoint in endpoints:
                _close_endpoint(endpoint)
            if self.runtime_state is not None:
                self.runtime_state.record_mqtt_disconnect(conn_id=conn_id)
            # The trace worker may not have reached this connection's last packets yet, and
            # tracing them needs its protocol level, device topic and onboarding candidate.
            self._queue_conn_closed(conn_id)
            self.logger.info("[conn %s] closed", conn_id)

    def start(self) -> threading.Thread:
        """Bind the listener, then serve it on a background thread.

        TLS context and bind errors are raised here, in the caller's thread, rather than
        lost inside the accept thread.
        """
        self._tls_ctx = self._build_tls_context() if self.tls_enabled else None
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind((self.listen_host, self.listen_port))
            server_socket.listen(10)
        except OSError:
            server_socket.close()
            raise
        self._server_socket = server_socket
        self._running = True
        self._ensure_trace_worker()
        thread = threading.Thread(target=self._run, daemon=True, name="mqtt-tls-proxy")
        thread.start()
        return thread

    def reload_certificate(self, cert_file: Path, key_file: Path) -> None:
        """Serve a new certificate to new connections; established connections are kept.

        The new context is built completely before it replaces the old one, so a failure
        leaves the current certificate in place.
        """
        if not self.tls_enabled:
            return
        self._tls_ctx = self._build_tls_context(cert_file=cert_file, key_file=key_file)
        self.logger.info("MQTT TLS certificate reloaded")

    def _build_tls_context(self, *, cert_file: Path | None = None, key_file: Path | None = None) -> ssl.SSLContext:
        cert_file = cert_file or self.cert_file
        key_file = key_file or self.key_file
        if cert_file is None or key_file is None:
            raise RuntimeError("TLS-enabled MQTT proxy requires cert_file and key_file")
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        # Older Roborock firmware MQTT clients negotiate TLSv1.0/1.1.
        if hasattr(ssl, "TLSVersion"):
            try:
                tls_ctx.minimum_version = ssl.TLSVersion.TLSv1  # type: ignore[attr-defined]
            except Exception:
                pass
        for opt_name in ("OP_NO_TLSv1", "OP_NO_TLSv1_1"):
            opt_value = getattr(ssl, opt_name, None)
            if opt_value is not None:
                tls_ctx.options &= ~opt_value
        tls_ctx.load_cert_chain(str(cert_file), str(key_file))
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE
        return tls_ctx

    def _accept_client_connection(
        self,
        *,
        raw_conn: socket.socket,
        addr: tuple[str, int],
        tls_ctx: ssl.SSLContext | None,
    ) -> socket.socket | ssl.SSLSocket | None:
        if not self.tls_enabled:
            self.logger.info("Plain MQTT accept from %s:%d", addr[0], addr[1])
            return raw_conn
        if tls_ctx is None:
            raise RuntimeError("TLS MQTT accept requires an SSL context")
        try:
            tls_conn = tls_ctx.wrap_socket(raw_conn, server_side=True)
            self.logger.info("TLS handshake ok from %s:%d (%s)", addr[0], addr[1], tls_conn.version())
            return tls_conn
        except (ssl.SSLError, ConnectionResetError, OSError) as exc:
            self.logger.warning("TLS handshake failed from %s:%d: %s", addr[0], addr[1], exc)
            raw_conn.close()
            return None

    def _accept_and_handle_client(
        self,
        raw_conn: socket.socket,
        addr: tuple[str, int],
        tls_ctx: ssl.SSLContext | None,
    ) -> None:
        # Runs on its own thread with a bounded handshake,
        # so a client that stalls mid-handshake cannot block accept() for everyone else.
        raw_conn.settimeout(self._TLS_HANDSHAKE_TIMEOUT_SECONDS)
        client_conn = self._accept_client_connection(raw_conn=raw_conn, addr=addr, tls_ctx=tls_ctx)
        if client_conn is None:
            return
        client_conn.settimeout(None)
        self._handle_client(client_conn, addr)

    def _run(self) -> None:
        server_socket = self._server_socket
        if server_socket is None:
            raise RuntimeError("MQTT proxy listener was not bound; call start()")
        self.logger.info(
            "%s MQTT proxy listening on %s:%d -> %s:%d",
            "TLS" if self.tls_enabled else "Plain",
            self.listen_host,
            self.listen_port,
            self.backend_host,
            self.backend_port,
        )

        while self._running:
            try:
                raw_conn, addr = server_socket.accept()
                threading.Thread(
                    target=self._accept_and_handle_client,
                    # Read per connection so a reloaded certificate applies to new handshakes.
                    args=(raw_conn, addr, self._tls_ctx),
                    daemon=True,
                ).start()
            except OSError as exc:
                if not self._running:
                    break
                # Keep serving if a single accept call fails transiently.
                self.logger.warning("accept() failed: %s", exc)
                continue

    def stop(self) -> None:
        self._running = False
        if self._server_socket:
            # close() alone does not wake a thread blocked in accept() on Linux.
            try:
                self._server_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._server_socket.close()
            except OSError:
                pass
        trace_thread: threading.Thread | None = None
        with self._lock:
            trace_thread = self._trace_thread
            self._trace_thread = None
        if trace_thread is not None and trace_thread.is_alive():
            self._trace_queue.put(None)
            trace_thread.join(timeout=2.0)
        # Updates traced while the worker drained its queue came after the caller's own flush.
        if self.snapshot_store is not None:
            self.snapshot_store.flush()
        self.logger.info("TLS MQTT proxy stopped")
