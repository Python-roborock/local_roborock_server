from __future__ import annotations

import logging
import re
from typing import Any

from shared.context import ServerContext
from shared.http_helpers import wrap_response
from shared.routine_runner import RoutineExecutionError

from .service import delete_scene, execute_scene, update_scene_name, update_scene_param


_LOGGER = logging.getLogger(__name__)

_SCENE_ITEM_RE = re.compile(r"/user/scene/(\d+)/(execute|name|param)")


def _scene_id_from_path(clean_path: str) -> int:
    match = _SCENE_ITEM_RE.fullmatch(clean_path.rstrip("/"))
    if match is None:
        return 0
    try:
        return int(match.group(1))
    except (TypeError, ValueError):
        return 0


def match_execute(path: str, method: str = "GET") -> bool:
    clean = path.rstrip("/")
    return method.upper() == "POST" and bool(re.fullmatch(r"/user/scene/\d+/execute", clean))


def build_execute(
    ctx: ServerContext,
    _query_params: dict[str, list[str]],
    _body_params: dict[str, list[str]],
    clean_path: str,
) -> dict[str, Any]:
    scene_id = _scene_id_from_path(clean_path)
    # Clients (python-roborock, the app) expect the JSON envelope and check "success";
    # an escaping exception becomes Starlette's text/plain 500 and leaves no trace in api_server.log.
    logger = ctx.loggers.get("api", _LOGGER)
    try:
        return wrap_response(execute_scene(ctx, scene_id))
    except RoutineExecutionError as exc:
        logger.warning("Scene %s execute rejected: %s", scene_id, exc)
        message = str(exc)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Scene %s execute failed", scene_id)
        message = f"scene execute failed: {type(exc).__name__}"
    return {"success": False, "code": 500, "msg": message, "data": None, "result": None}


def match_put_name(path: str, method: str = "GET") -> bool:
    clean = path.rstrip("/")
    return method.upper() == "PUT" and bool(re.fullmatch(r"/user/scene/\d+/name", clean))


def build_put_name(
    ctx: ServerContext,
    _query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
    clean_path: str,
) -> dict[str, Any]:
    scene_id = _scene_id_from_path(clean_path)
    # The app types this endpoint as ApiReturn<Void>; its React Native routine screen
    # renders a non-null data field as text and crashes on a scene object.
    update_scene_name(ctx, scene_id, body_params)
    return wrap_response(None)


def match_put_param(path: str, method: str = "GET") -> bool:
    clean = path.rstrip("/")
    return method.upper() == "PUT" and bool(re.fullmatch(r"/user/scene/\d+/param", clean))


def build_put_param(
    ctx: ServerContext,
    _query_params: dict[str, list[str]],
    body_params: dict[str, list[str]],
    clean_path: str,
) -> dict[str, Any]:
    scene_id = _scene_id_from_path(clean_path)
    # The app types this endpoint as ApiReturn<Void>; its React Native routine screen
    # renders a non-null data field as text and crashes on a scene object.
    update_scene_param(ctx, scene_id, body_params)
    return wrap_response(None)



def match_delete(path: str, method: str = "GET") -> bool:
    clean = path.rstrip("/")
    return method.upper() == "DELETE" and bool(re.fullmatch(r"/user/scene/\d+", clean))


def build_delete(
    ctx: ServerContext,
    _query_params: dict[str, list[str]],
    _body_params: dict[str, list[str]],
    clean_path: str,
) -> dict[str, Any]:
    scene_id = int(clean_path.rstrip("/").split("/")[-1])
    return wrap_response(delete_scene(ctx, scene_id))
