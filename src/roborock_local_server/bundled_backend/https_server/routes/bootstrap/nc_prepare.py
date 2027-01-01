from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from shared import b01_bootstrap
from shared.context import ServerContext
from shared.http_helpers import pick_first, route_header, wrap_response

from .service import extract_explicit_did


def match(path: str) -> bool:
    return "nc" in path and ("prepare" in path or path.endswith("/nc"))


def build(
    ctx: ServerContext,
    query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
    _clean_path: str,
) -> dict[str, Any]:
    did = ctx.extract_did(query_params, body_params)
    b01_device = ctx.b01_device(did)
    if b01_device is not None:
        return _build_b01(ctx, did, b01_device, query_params, body_params)
    nc_data = ctx.nc_payload(query_params, body_params)
    did = str(nc_data.get("d") or ctx.extract_did(query_params, body_params))
    explicit_did = extract_explicit_did(query_params, body_params)
    minimal_nc: dict[str, Any] = {
        "s": str(nc_data.get("s") or ""),
        "t": str(nc_data.get("t") or ""),
        "k": str(
            nc_data.get("k")
            or ctx.resolve_device_localkey(did=did, source="nc_prepare_minimal", assign_if_missing=False)
            or ctx.localkey
        ),
    }
    if did:
        minimal_nc["d"] = did
    encrypted = ctx.encrypt_bootstrap_result(explicit_did, minimal_nc) if explicit_did else None
    if encrypted is not None:
        return encrypted
    return wrap_response(minimal_nc)



def _build_b01(
    ctx: ServerContext,
    did: str,
    device: dict[str, str],
    query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
) -> dict[str, Any]:
    """B01 (Q7) /nc: answer {k, d} AES-encrypted and store the MQTT login the robot will use."""

    def param(name: str) -> str:
        return pick_first((body_params.get(name) or []) + (query_params.get(name) or []))

    model = ctx.extract_pid(query_params, body_params)
    known = ctx.runtime_credentials.resolve_device(did=did) if ctx.runtime_credentials is not None else None
    # "d" becomes the DUID the robot uses in its MQTT topics and login, so it must
    # match the app inventory: prefer the imported cloud DUID.
    duid = device["duid"] or (known or {}).get("duid") or did
    localkey = ctx.resolve_device_localkey(did=did, duid=duid, model=model, source="b01_nc")
    if ctx.runtime_credentials is not None:
        mqtt = b01_bootstrap.mqtt_credentials(duid, localkey, param("s"), param("t"))
        ctx.runtime_credentials.ensure_device(
            did=did,
            duid=duid,
            model=model,
            localkey=localkey,
            local_key_source="b01_nc",
            device_mqtt_usr=mqtt["username"],
            device_mqtt_pass=mqtt["password"],
            last_nc_at=datetime.now(timezone.utc).isoformat(),
        )
    return b01_bootstrap.encrypt_result(
        device["secret"], route_header(query_params, "nonce"), {"k": localkey, "d": duid}
    )
