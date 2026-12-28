"""Standalone admin/dashboard adapter routes."""

from __future__ import annotations

import asyncio
import json
from functools import lru_cache
from importlib.resources import files
from textwrap import dedent
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from . import firmware_versions
from .firmware_catalog import SOURCE_PROBE
from .ota_dry_run import package_address, package_headers, package_md5
from .security import verify_password
from .web_theme import HEAD_ASSETS, NAV_HTML, SCRIPT_ASSETS, register_theme_routes


_ADMIN_ASSETS = {"schedules.css": "text/css", "schedules.js": "text/javascript"}


@lru_cache(maxsize=3)
def _admin_asset(name: str) -> str:
    return files("roborock_local_server").joinpath("admin_ui", name).read_text(encoding="utf-8")


def _admin_login_html() -> str:
    return (
        dedent(
            """\
            <!doctype html><html><head><meta charset="utf-8">
            <title>Roborock Local Server</title>
            """
        )
        + HEAD_ASSETS
        + dedent(
            """\
            </head><body>
            """
        )
        + NAV_HTML
        + dedent(
            """\
            <div class="container" style="max-width:420px">
              <p class="rls-muted">Sign in to manage the stack.</p>
              <div class="row">
                <div class="input-field col s12">
                  <input id="password" type="password">
                  <label for="password">Admin password</label>
                </div>
              </div>
              <button id="login" class="btn waves-effect waves-light" style="width:100%">
                Sign In<i class="material-icons right">login</i>
              </button>
              <div id="result" class="alert-banner error"></div>
            </div>
            """
        )
        + SCRIPT_ASSETS
        + dedent(
            """\
            <script>
            const resultEl = document.getElementById("result");
            document.getElementById("login").addEventListener("click", async () => {
              const response = await fetch("/admin/api/login", {
                method: "POST",
                headers: {"Content-Type":"application/json"},
                body: JSON.stringify({password: document.getElementById("password").value})
              });
              const payload = await response.json().catch(() => ({error: "Invalid response"}));
              if (!response.ok) {
                resultEl.textContent = payload.error || "Sign-in failed";
                resultEl.classList.add("shown");
                return;
              }
              window.location.reload();
            });
            </script></body></html>
            """
        )
    )


def _admin_dashboard_html(project_support: dict[str, Any]) -> str:
    support_payload = json.dumps(project_support).replace("<", "\\u003c")
    return dedent(
        f"""\
        <!doctype html><html><head><meta charset="utf-8">
        <title>Roborock Local Server</title>
        {HEAD_ASSETS}
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link rel="stylesheet" href="/admin/assets/schedules.css">
        </head><body>
        <nav>
          <div class="nav-wrapper container">
            <a href="#" class="brand-logo"><i class="material-icons">smart_toy</i>Roborock Local Server</a>
            <span style="flex:1"></span>
            <span id="overall" style="color:#fff;margin-right:16px">Loading</span>
            <button id="logout" class="btn-flat" style="color:#fff">Sign Out<i class="material-icons right">logout</i></button>
          </div>
        </nav>

        <div class="container">
          <div id="deviceTabs" class="rls-chips">Loading vacuums...</div>
        </div>

        <div id="devicePanel" class="hidden">
          <div class="container">
            <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
              <h4 id="deviceTitle" class="header rls-heading" style="margin:0"></h4>
              <span id="deviceState" class="rls-badge http"></span>
            </div>
            <div id="deviceFacts" class="rls-facts" style="margin-top:14px"></div>
            <div id="deviceNotice" class="alert-banner"></div>
          </div>

          {_admin_asset("schedule_sections.html")}

          <div class="container">
            <h4 class="header rls-heading">Activity</h4>
            <div id="activityMeta" class="rls-muted" style="margin-bottom:10px"></div>
            <div id="activityList" class="rls-activity-list"></div>
          </div>

          <div class="container">
            <details class="rls-details">
              <summary>Raw details</summary>
              <pre id="deviceRaw" class="rls-pre" style="margin-top:10px"></pre>
            </details>
          </div>
        </div>

        <div id="serverPanel" class="hidden">
        <div class="container">
          <h4 id="supportTitle" class="header rls-heading"></h4>
          <p id="supportText" class="rls-muted"></p>
          <div id="supportLinks" style="display:flex;gap:12px;flex-wrap:wrap"></div>
        </div>

        <div class="container">
          <h4 class="header rls-heading">Cloud Import</h4>
          <div class="row" style="margin-bottom:0">
            <div class="input-field col s12 m6">
              <input id="email" type="email">
              <label for="email">Roborock account email</label>
            </div>
            <div class="input-field col s12 m6">
              <button id="sendCode" class="btn waves-effect waves-light">Send Code</button>
            </div>
          </div>
          <div class="row">
            <div class="input-field col s12 m6">
              <input id="code" type="text">
              <label for="code">Email code</label>
            </div>
            <div class="input-field col s12 m6">
              <button id="fetchData" class="btn waves-effect waves-light">Fetch Data</button>
            </div>
          </div>
          <pre id="cloudResult" class="rls-pre">No cloud request yet.</pre>
        </div>

        <div class="container">
          <h4 class="header rls-heading">New Connections</h4>
          <p>
            <label><input id="newConnectionsEnabled" type="checkbox" /><span>Allow new app logins, onboarding, and first-time vacuum connections</span></label>
          </p>
          <button id="saveConnections" class="btn waves-effect waves-light">Save</button>
          <div id="authMeta" class="rls-muted" style="margin-top:10px">Loading connection state...</div>
          <div style="margin-top:18px">
            <div style="font-weight:600">Protocol Sync Secret</div>
            <div class="row" style="margin-top:6px;margin-bottom:0">
              <div class="input-field col s12 m9">
                <input id="adminSessionSecret" readonly>
              </div>
              <div class="input-field col s12 m3">
                <button id="copySessionSecret" class="btn-flat waves-effect">Copy<i class="material-icons right">content_copy</i></button>
              </div>
            </div>
            <div id="syncSecretMeta" class="rls-muted">Use this with <code>mitm_redirect.py --local-api YOUR_SERVER_HOST --sync-secret &lt;secret above&gt; --activity-sync</code>.</div>
          </div>
          <div id="pendingRecovery" class="rls-muted" style="margin-top:10px"></div>
          <div style="margin-top:16px;font-weight:600">Protocol Sessions</div>
          <div id="sessionList" style="display:grid;gap:8px;margin-top:12px">Loading sessions...</div>
        </div>

        <div class="container">
          <h4 class="header rls-heading">Health</h4>
          <pre id="health" class="rls-pre"></pre>
        </div>
        </div>
        {SCRIPT_ASSETS}
        <script src="/admin/assets/schedules.js"></script>
        <script>
        const support = {support_payload};
        let cloudSessionId = "";
        document.getElementById("supportTitle").textContent = support.title || "Support This Project";
        document.getElementById("supportText").textContent = support.text || "";
        const supportLinks = document.getElementById("supportLinks");
        for (const link of (support.links || [])) {{
          const anchor = document.createElement("a");
          anchor.href = link.url;
          anchor.target = "_blank";
          anchor.rel = "noreferrer";
          anchor.textContent = link.label || link.url;
          anchor.style.display = "inline-block";
          anchor.style.padding = "8px 12px";
          anchor.style.border = "1px solid var(--rls-border)";
          anchor.style.borderRadius = "7px";
          anchor.style.textDecoration = "none";
          anchor.style.color = "inherit";
          supportLinks.appendChild(anchor);
        }}
        async function fetchJson(url, options) {{
          const response = await fetch(url, options);
          const raw = await response.text();
          const payload = raw ? JSON.parse(raw) : {{}};
          if (!response.ok) throw new Error(payload.error || `HTTP ${{response.status}}`);
          return payload;
        }}
        function yesNo(value) {{
          return value ? "Yes" : "No";
        }}
        let vacuumList = [];
        let vacuumRevision = 0;
        window.addEventListener("rls:vacuum-mutation", () => {{ vacuumRevision += 1; }});
        const deviceKey = (vac) => vac.duid || vac.did || "";
        const vacuumLabel = (vac) => vac.name || vac.did || vac.duid || "Unknown vacuum";
        function currentSelection() {{
          const hash = decodeURIComponent(window.location.hash.replace(/^#/, ""));
          if (hash === "server") return "server";
          const wanted = hash.startsWith("device=") ? hash.slice(7) : "";
          if (wanted && vacuumList.some((vac) => deviceKey(vac) === wanted || vac.did === wanted)) return wanted;
          // Nothing (valid) selected: open the first vacuum, or the Server view if there are none.
          return vacuumList.length ? deviceKey(vacuumList[0]) : "server";
        }}
        function renderDeviceTabs(selected) {{
          const tabs = document.getElementById("deviceTabs");
          tabs.innerHTML = "";
          const addChip = (key, label, state) => {{
            const chip = document.createElement("button");
            chip.type = "button";
            chip.className = "rls-chip" + (key === selected ? " active" : "");
            const dot = document.createElement("span");
            dot.className = "rls-dot " + state;
            chip.appendChild(dot);
            chip.appendChild(document.createTextNode(label));
            chip.addEventListener("click", () => {{
              window.location.hash = key === "server" ? "server" : `device=${{encodeURIComponent(key)}}`;
            }});
            tabs.appendChild(chip);
          }};
          for (const vac of vacuumList) {{
            addChip(deviceKey(vac), vacuumLabel(vac), vac.connected ? "ok" : "wait");
          }}
          addChip("server", "Server", "");
          if (!vacuumList.length) {{
            const hint = document.createElement("span");
            hint.className = "rls-muted";
            hint.textContent = "No vacuums yet. Use Cloud Import under Server to fetch yours.";
            tabs.appendChild(hint);
          }}
        }}
        function renderDevice(vac) {{
          document.getElementById("deviceTitle").textContent = vacuumLabel(vac);
          const state = document.getElementById("deviceState");
          state.textContent = vac.connected ? "Connected" : "Not connected";
          state.className = "rls-badge " + (vac.connected ? "mqtt" : "http");

          const onboarding = vac.onboarding || {{}};
          const keyState = onboarding.key_state || {{}};
          const lastMessage = vac.last_message_at
            ? `${{vac.last_message_at}} (${{vac.last_message_source || "unknown"}})`
            : "None yet";
          const rows = [
            ["Model", vac.model || "Unknown"],
            ["DUID", vac.duid || "-"],
            ["DID", vac.did || "-"],
            ["Product ID", vac.product_id || "-"],
            ["Last message", lastMessage],
            ["Mqtt connected", yesNo(Boolean(vac.connected))],
            ["Num query samples", Number(keyState.query_samples || 0)],
            ["Public Key determined", yesNo(Boolean(onboarding.has_public_key))],
          ];
          const facts = document.getElementById("deviceFacts");
          facts.innerHTML = "";
          for (const [label, value] of rows) {{
            const cell = document.createElement("div");
            const labelEl = document.createElement("div");
            labelEl.className = "rls-fact-label";
            labelEl.textContent = label;
            const valueEl = document.createElement("div");
            valueEl.className = "rls-fact-value";
            valueEl.textContent = String(value);
            cell.appendChild(labelEl);
            cell.appendChild(valueEl);
            facts.appendChild(cell);
          }}

          const notice = document.getElementById("deviceNotice");
          if (onboarding.unsupported) {{
            notice.textContent =
              onboarding.guidance || "This vacuum is not supported by the current onboarding flow.";
            notice.className = "alert-banner shown error";
          }} else {{
            notice.textContent = "";
            notice.className = "alert-banner";
          }}
          // The local key is a credential; never render it, even in the raw view.
          const redacted = Object.assign({{}}, vac, {{local_key: vac.local_key ? "<redacted>" : ""}});
          document.getElementById("deviceRaw").textContent = JSON.stringify(redacted, null, 2);
        }}
        // The page refreshes every 2 seconds. Until Save is pressed, a changed checkbox keeps the
        // user's choice instead of snapping back to the saved setting.
        let connectionsEdited = false;
        document.getElementById("newConnectionsEnabled").addEventListener("change", () => {{
          connectionsEdited = true;
          document.getElementById("authMeta").textContent = "Unsaved change: press Save to apply it.";
        }});
        function renderAuth(auth) {{
          const enabled = Boolean(auth.new_connections_enabled);
          if (!connectionsEdited) {{
            document.getElementById("newConnectionsEnabled").checked = enabled;
            document.getElementById("authMeta").textContent =
              `New connections: ${{enabled ? "Allowed" : "Blocked"}}. Persisted sessions: ${{Number(auth.protocol_session_count || 0)}}.`;
          }}
          const sessionSecret = String(auth.admin_session_secret || "");
          document.getElementById("adminSessionSecret").value = sessionSecret;
          document.getElementById("syncSecretMeta").textContent = sessionSecret
            ? `Use this with mitm_redirect.py --local-api YOUR_SERVER_HOST --sync-secret ${{sessionSecret}} --activity-sync`
            : "No protocol sync secret is configured.";

          const pendingContainer = document.getElementById("pendingRecovery");
          const pendingItems = Array.isArray(auth.pending_device_mqtt_recovery) ? auth.pending_device_mqtt_recovery : [];
          if (!pendingItems.length) {{
            pendingContainer.textContent = "No devices are waiting for MQTT password recovery.";
          }} else {{
            pendingContainer.textContent =
              "Devices waiting for first reconnect MQTT password recovery: " +
              pendingItems.map((item) => item.name || item.duid || item.did || item.device_mqtt_usr).join(", ");
          }}

          const sessionList = document.getElementById("sessionList");
          sessionList.innerHTML = "";
          const sessions = Array.isArray(auth.protocol_sessions) ? auth.protocol_sessions : [];
          if (!sessions.length) {{
            const empty = document.createElement("div");
            empty.textContent = "No persisted protocol sessions.";
            empty.style.color = "var(--rls-text-muted)";
            sessionList.appendChild(empty);
            return;
          }}
          for (const session of sessions) {{
            const card = document.createElement("div");
            card.style.border = "1px solid var(--rls-border)";
            card.style.borderRadius = "8px";
            card.style.padding = "10px";
            card.style.background = "var(--rls-bg)";
            const label = document.createElement("div");
            label.textContent = session.rruid || session.hawk_id || "Protocol session";
            label.style.fontWeight = "600";
            card.appendChild(label);

            const detail = document.createElement("div");
            detail.textContent = `source=${{session.source || "unknown"}} updated=${{session.updated_at_utc || "unknown"}} hawk_id=${{session.hawk_id || ""}}`;
            detail.style.marginTop = "6px";
            detail.style.fontSize = "12px";
            card.appendChild(detail);

            const remove = document.createElement("button");
            remove.textContent = "Remove";
            remove.className = "btn-flat waves-effect";
            remove.style.marginTop = "8px";
            remove.style.padding = "0 8px";
            remove.addEventListener("click", async () => {{
              try {{
                await fetchJson(
                  `/admin/api/auth/sessions/${{encodeURIComponent(session.hawk_id || "")}}/${{encodeURIComponent(session.hawk_session || "")}}`,
                  {{method: "DELETE"}}
                );
                await refresh();
              }} catch (error) {{
                document.getElementById("authMeta").textContent = error.message;
              }}
            }});
            card.appendChild(remove);
            sessionList.appendChild(card);
          }}
        }}

        function renderActivity(payload) {{
          document.getElementById("activityMeta").textContent = payload.raw
            ? "Showing full raw entries (ROBOROCK_SERVER_ACTIVITY_RAW is enabled) - headers/bodies/payloads are not redacted."
            : "Showing redacted summaries. Set ROBOROCK_SERVER_ACTIVITY_RAW=1 to see full raw entries.";
          const list = document.getElementById("activityList");
          list.innerHTML = "";
          const entries = Array.isArray(payload.entries) ? payload.entries : [];
          if (!entries.length) {{
            const empty = document.createElement("div");
            empty.textContent = "No recent activity.";
            empty.style.color = "var(--rls-text-muted)";
            list.appendChild(empty);
            return;
          }}
          const makeBadge = (source) => {{
            const span = document.createElement("span");
            span.className = `rls-badge ${{source}}`;
            span.textContent = source;
            return span;
          }};
          const appendText = (parent, text) => {{
            parent.appendChild(document.createTextNode(text));
          }};
          for (const entry of entries) {{
            const row = document.createElement("div");
            row.className = "rls-activity-entry";
            const time = document.createElement("span");
            time.className = "rls-activity-time";
            time.textContent = entry.time || "";
            row.appendChild(time);
            const detail = document.createElement("span");
            detail.className = "rls-activity-detail";
            if (payload.raw) {{
              detail.appendChild(makeBadge(entry.source || "http"));
              row.appendChild(detail);
              const pre = document.createElement("pre");
              pre.className = "rls-activity-raw";
              pre.textContent = JSON.stringify(entry, null, 2);
              row.appendChild(pre);
            }} else if (entry.source === "mqtt") {{
              const methods = (entry.rpc_methods || []).join(", ");
              detail.appendChild(makeBadge("mqtt"));
              appendText(detail, ` ${{entry.direction || ""}} ${{entry.topic || ""}}` + (methods ? ` - ${{methods}}` : ""));
              row.appendChild(detail);
            }} else if (entry.source === "mitm") {{
              detail.appendChild(makeBadge("mitm"));
              appendText(
                detail,
                ` ${{entry.method || ""}} ${{entry.host || ""}}${{entry.path || ""}}` +
                  (entry.status ? ` -> ${{entry.status}}` : "") +
                  (entry.rewritten ? " (rewritten to local)" : "")
              );
              row.appendChild(detail);
            }} else {{
              detail.appendChild(makeBadge("http"));
              appendText(detail, ` ${{entry.method || ""}} ${{entry.path || ""}}` + (entry.route ? ` (${{entry.route}})` : ""));
              row.appendChild(detail);
            }}
            list.appendChild(row);
          }}
        }}

        async function refresh() {{
          const revision = vacuumRevision;
          const status = await fetchJson("/admin/api/status");
          document.getElementById("overall").textContent = status.health.overall_ok ? "Healthy" : "Needs Attention";
          document.getElementById("health").textContent = JSON.stringify(status.health, null, 2);
          renderAuth(await fetchJson("/admin/api/auth"));
          const vacuums = await fetchJson("/admin/api/vacuums");
          if (revision !== vacuumRevision) return;
          vacuumList = Array.isArray(vacuums.vacuums) ? vacuums.vacuums : [];

          const selected = currentSelection();
          renderDeviceTabs(selected);
          const showServer = selected === "server";
          document.getElementById("serverPanel").classList.toggle("hidden", !showServer);
          document.getElementById("devicePanel").classList.toggle("hidden", showServer);
          if (showServer) {{
            window.dispatchEvent(new CustomEvent("rls:vacuum-selected", {{detail: null}}));
            return;
          }}
          const vac = vacuumList.find((item) => deviceKey(item) === selected || item.did === selected);
          if (!vac) return;
          renderDevice(vac);
          window.dispatchEvent(new CustomEvent("rls:vacuum-selected", {{detail: vac}}));
          const activity = await fetchJson(`/admin/api/activity?device=${{encodeURIComponent(deviceKey(vac))}}`);
          if (currentSelection() === selected) renderActivity(activity);
        }}
        window.addEventListener("rls:refresh", () => refresh().catch(() => {{}}));
        window.addEventListener("hashchange", () => refresh().catch(() => {{}}));
        document.getElementById("sendCode").addEventListener("click", async () => {{
          try {{
            const payload = await fetchJson("/admin/api/cloud/request-code", {{
              method: "POST",
              headers: {{"Content-Type":"application/json"}},
              body: JSON.stringify({{email: document.getElementById("email").value}})
            }});
            cloudSessionId = payload.session_id || "";
            document.getElementById("cloudResult").textContent = JSON.stringify(payload, null, 2);
          }} catch (error) {{
            document.getElementById("cloudResult").textContent = error.message;
          }}
        }});
        document.getElementById("fetchData").addEventListener("click", async () => {{
          try {{
            const payload = await fetchJson("/admin/api/cloud/submit-code", {{
              method: "POST",
              headers: {{"Content-Type":"application/json"}},
              body: JSON.stringify({{session_id: cloudSessionId, code: document.getElementById("code").value}})
            }});
            cloudSessionId = "";
            document.getElementById("cloudResult").textContent = JSON.stringify(payload, null, 2);
            await refresh();
          }} catch (error) {{
            document.getElementById("cloudResult").textContent = error.message;
          }}
        }});
        document.getElementById("saveConnections").addEventListener("click", async () => {{
          try {{
            const payload = await fetchJson("/admin/api/auth", {{
              method: "POST",
              headers: {{"Content-Type":"application/json"}},
              body: JSON.stringify({{
                new_connections_enabled: document.getElementById("newConnectionsEnabled").checked
              }})
            }});
            // Only a choice the server now holds stops being unsaved; a change made while Save
            // was in flight stays unsaved.
            if (document.getElementById("newConnectionsEnabled").checked === Boolean(payload.new_connections_enabled)) {{
              connectionsEdited = false;
            }}
            renderAuth(payload);
            await refresh();
          }} catch (error) {{
            document.getElementById("authMeta").textContent = error.message;
          }}
        }});
        document.getElementById("copySessionSecret").addEventListener("click", async () => {{
          const input = document.getElementById("adminSessionSecret");
          if (!input.value) {{
            document.getElementById("syncSecretMeta").textContent = "No protocol sync secret is configured.";
            return;
          }}
          try {{
            if (navigator.clipboard && navigator.clipboard.writeText) {{
              await navigator.clipboard.writeText(input.value);
            }} else {{
              input.focus();
              input.select();
              document.execCommand("copy");
            }}
            document.getElementById("syncSecretMeta").textContent = "Copied protocol sync secret.";
          }} catch (error) {{
            document.getElementById("syncSecretMeta").textContent = "Copy failed. Select the field and copy it manually.";
          }}
        }});

        document.getElementById("logout").addEventListener("click", async () => {{
          await fetch("/admin/api/logout", {{method:"POST"}});
          window.location.reload();
        }});
        refresh().catch((error) => document.getElementById("overall").textContent = error.message);
        setInterval(() => refresh().catch(() => {{}}), 2000);
        </script></body></html>
        """
    )


def register_standalone_admin_routes(
    *,
    app: FastAPI,
    supervisor: Any,
    project_support: dict[str, Any],
) -> None:
    register_theme_routes(app)
    from .admin_schedules import register_schedule_routes

    register_schedule_routes(app, supervisor)

    @app.get("/admin/assets/{asset_name}")
    async def admin_asset(asset_name: str) -> Response:
        media_type = _ADMIN_ASSETS.get(asset_name)
        if media_type is None:
            return JSONResponse({"error": "Asset not found"}, status_code=404)
        return Response(_admin_asset(asset_name), media_type=media_type,
                        headers={"Cache-Control": "no-cache"})

    @app.get("/admin", response_class=HTMLResponse)
    async def admin_page(request: Request) -> HTMLResponse:
        if not supervisor._authenticated(request):
            return HTMLResponse(_admin_login_html(), headers={"Cache-Control": "no-store"})
        return HTMLResponse(_admin_dashboard_html(project_support), headers={"Cache-Control": "no-store"})

    @app.post("/admin/api/login")
    async def admin_login(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        password = str((body or {}).get("password") or "")
        if not verify_password(password, supervisor.config.admin.password_hash):
            return JSONResponse({"error": "Invalid password"}, status_code=401)
        response = JSONResponse({"ok": True})
        response.set_cookie(
            supervisor.session_manager.cookie_name,
            supervisor.session_manager.issue(),
            httponly=True,
            secure=supervisor.cookie_secure(request),
            samesite="lax",
            max_age=supervisor.config.admin.session_ttl_seconds,
            path="/",
        )
        return response

    @app.post("/admin/api/logout")
    async def admin_logout() -> JSONResponse:
        response = JSONResponse({"ok": True})
        response.delete_cookie(supervisor.session_manager.cookie_name, path="/")
        return response

    @app.get("/admin/api/status")
    async def admin_status(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        return JSONResponse(supervisor._status_payload())

    @app.get("/admin/api/vacuums")
    async def admin_vacuums(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        return JSONResponse(supervisor._vacuums_payload())

    @app.get("/admin/api/auth")
    async def admin_auth(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        return JSONResponse(supervisor._auth_payload())

    @app.delete("/admin/api/vacuums/{duid}/mqtt-credentials")
    async def admin_clear_mqtt_credentials(duid: str, request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        origin = request.headers.get("origin")
        if origin:
            try:
                parsed = urlsplit(origin)
            except ValueError:
                return JSONResponse({"error": "Invalid request origin"}, status_code=403)
            if parsed.scheme not in ("http", "https") or parsed.netloc.casefold() != request.headers.get("host", "").casefold():
                return JSONResponse({"error": "Cross-origin credential changes are not allowed"}, status_code=403)
        try:
            payload = supervisor.clear_device_mqtt_credentials(duid=duid)
        except KeyError:
            return JSONResponse({"error": "Vacuum not found"}, status_code=404)
        except OSError:
            return JSONResponse({"error": "Could not save the credential reset. Please try again."}, status_code=500)
        return JSONResponse(payload)

    @app.get("/admin/api/activity")
    async def admin_activity(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        raw_limit = request.query_params.get("limit")
        try:
            limit = int(raw_limit) if raw_limit else 200
        except ValueError:
            return JSONResponse({"error": "limit must be an integer"}, status_code=400)
        limit = max(1, min(limit, 500))
        device = str(request.query_params.get("device") or "").strip()
        payload = supervisor._activity_payload(limit=limit, device=device)
        if device and not payload["device_known"]:
            return JSONResponse({"error": f"Unknown vacuum {device!r}"}, status_code=404)
        return JSONResponse(payload)

    @app.post("/admin/api/auth")
    async def admin_auth_update(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            return JSONResponse({"error": "Invalid JSON body"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "JSON body must be an object"}, status_code=400)
        if "new_connections_enabled" in body:
            new_connections_enabled = body.get("new_connections_enabled")
            if not isinstance(new_connections_enabled, bool):
                return JSONResponse({"error": "new_connections_enabled must be a boolean"}, status_code=400)
            try:
                payload = supervisor.set_new_connections_enabled(new_connections_enabled)
            except Exception as exc:  # noqa: BLE001
                return JSONResponse({"error": str(exc)}, status_code=500)
            return JSONResponse(payload)
        if "protocol_auth_enabled" in body:
            protocol_auth_enabled = body.get("protocol_auth_enabled")
            if not isinstance(protocol_auth_enabled, bool):
                return JSONResponse({"error": "protocol_auth_enabled must be a boolean"}, status_code=400)
            try:
                payload = supervisor.set_protocol_auth_enabled(protocol_auth_enabled)
            except Exception as exc:  # noqa: BLE001
                return JSONResponse({"error": str(exc)}, status_code=500)
            return JSONResponse(payload)
        return JSONResponse(
            {"error": "new_connections_enabled or protocol_auth_enabled is required"},
            status_code=400,
        )

    @app.delete("/admin/api/auth/sessions/{hawk_id}/{hawk_session}")
    async def admin_auth_delete_session(hawk_id: str, hawk_session: str, request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        if not supervisor.remove_protocol_session(hawk_id=hawk_id, hawk_session=hawk_session):
            return JSONResponse({"error": "Protocol session not found"}, status_code=404)
        return JSONResponse({"ok": True, "auth": supervisor._auth_payload()})

    @app.get("/admin/api/onboarding/devices")
    async def admin_onboarding_devices(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        return JSONResponse(supervisor._onboarding_devices_payload())

    @app.post("/admin/api/onboarding/sessions")
    async def admin_onboarding_start(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        duid = str((body or {}).get("duid") or "").strip()
        new_vacuum = bool((body or {}).get("new_vacuum"))
        name = str((body or {}).get("name") or "").strip()
        model = str((body or {}).get("model") or "").strip()
        try:
            payload = supervisor.start_onboarding_session(
                duid=duid,
                new_vacuum=new_vacuum,
                name=name,
                model=model,
            )
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        except KeyError:
            return JSONResponse({"error": "Unknown onboarding device"}, status_code=404)
        return JSONResponse(payload)

    @app.get("/admin/api/onboarding/sessions/{session_id}")
    async def admin_onboarding_status(session_id: str, request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            payload = supervisor.onboarding_session_snapshot(session_id=session_id)
        except KeyError:
            return JSONResponse({"error": "Onboarding session not found"}, status_code=404)
        return JSONResponse(payload)

    @app.delete("/admin/api/onboarding/sessions/{session_id}")
    async def admin_onboarding_delete(session_id: str, request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            payload = supervisor.clear_onboarding_session(session_id=session_id)
        except KeyError:
            return JSONResponse({"error": "Onboarding session not found"}, status_code=404)
        return JSONResponse(payload)


    @app.post("/admin/api/cloud/request-code")
    async def admin_cloud_request_code(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        try:
            result = await supervisor.cloud_manager.request_code(
                email=str((body or {}).get("email") or ""),
                base_url=str((body or {}).get("base_url") or ""),
            )
        except Exception as exc:  # noqa: BLE001
            result = {"success": False, "step": "code_request_failed", "error": str(exc)}
        supervisor.runtime_state.record_cloud_request(result)
        return JSONResponse(result, status_code=200 if result.get("success") else 400)

    @app.post("/admin/api/cloud/submit-code")
    async def admin_cloud_submit_code(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        try:
            result = await supervisor.cloud_manager.submit_code(
                session_id=str((body or {}).get("session_id") or ""),
                code=str((body or {}).get("code") or ""),
            )
            supervisor.refresh_inventory_state()
        except Exception as exc:  # noqa: BLE001
            result = {"success": False, "step": "code_submit_failed", "error": str(exc)}
        supervisor.runtime_state.record_cloud_request(result)
        return JSONResponse(result, status_code=200 if result.get("success") else 400)

    @app.get("/admin/api/cloud/plugins")
    async def admin_cloud_plugins(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        return JSONResponse({"success": True, **supervisor.cloud_manager.plugin_catalogs()})

    @app.get("/admin/api/cloud/firmware")
    async def admin_cloud_firmware(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            devices = await supervisor.cloud_manager.firmware_status()
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"success": False, "step": "firmware_status_failed", "error": str(exc)}, status_code=400)
        for row in devices:
            supervisor.ota_installer.learn_offers(row.get("update"), str(row.get("duid") or ""))
        return JSONResponse({"success": True, "devices": devices})

    @app.get("/admin/api/firmware/catalog")
    async def admin_firmware_catalog(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        model = str(request.query_params.get("model") or "").strip()
        return JSONResponse({"success": True, "models": supervisor.ota_installer.catalog.models(model)})

    @app.get("/admin/api/firmware/{duid}/versions")
    async def admin_firmware_versions(duid: str, request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        installer = supervisor.ota_installer
        return JSONResponse({
            "success": True, "duid": duid, "model": installer.model_of(duid),
            "lastInstall": installer.catalog.robot(duid), **installer.version_info(duid),
        })

    @app.post("/admin/api/firmware/{duid}/install-version")
    async def admin_firmware_install_version(duid: str, request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        version = str((body or {}).get("version") or "").strip() if isinstance(body, dict) else ""
        confirmed = isinstance(body, dict) and body.get("confirm_downgrade") is True
        started = await supervisor.ota_installer.start_version(duid, version, confirmed, version)
        return JSONResponse({"success": started["started"], **started}, status_code=200 if started["started"] else 409)

    @app.post("/admin/api/firmware/{duid}/learn-versions")
    async def admin_firmware_learn_versions(duid: str, request: Request) -> JSONResponse:
        """Adds listed versions to the catalog when the cloud itself gives a package address for them; installs nothing."""
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        versions = (body or {}).get("versions")
        if not isinstance(versions, list) or not 0 < len(versions) <= 100:
            return JSONResponse({"error": "versions must be a list of 1 to 100"}, status_code=400)
        installer = supervisor.ota_installer
        model = installer.model_of(duid)
        if not model:
            return JSONResponse({"success": False, "error": f"Unknown device {duid!r}"}, status_code=404)
        learned: list[str] = []
        for version in (str(v).strip() for v in versions):
            if firmware_versions.parse(version) is None:
                continue
            try:
                url = await package_address(supervisor.cloud_manager, duid, version)
            except Exception as exc:  # noqa: BLE001
                return JSONResponse({"success": False, "stoppedAt": version, "error": str(exc), "learned": learned}, status_code=502)
            if not url:
                await asyncio.sleep(0.2)
                continue
            known = installer.catalog.entry(model, version) or {}
            released, size = ("", None) if known.get("released") and known.get("size") else await package_headers(url)
            if installer.catalog.add(model, version, source=SOURCE_PROBE, url=url, md5=package_md5(url), size=size, released=released):
                learned.append(version)
            await asyncio.sleep(0.2)
        return JSONResponse({"success": True, "model": model, "checked": len(versions), "learned": learned})

    @app.post("/admin/api/firmware/{duid}/scan-versions")
    async def admin_firmware_scan_versions(duid: str, request: Request) -> JSONResponse:
        """Starts a background scan that asks the cloud for released versions below the current one; installs nothing."""
        supervisor._require_admin(request)
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}
        raw = body.get("max_empty_minors", 8) if isinstance(body, dict) else 8
        if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 30:
            return JSONResponse({"success": False, "error": "max_empty_minors must be an integer from 1 to 30"}, status_code=400)
        status, payload = await supervisor.ota_installer.start_scan(duid, raw)
        return JSONResponse(payload, status_code=status)

    @app.get("/admin/api/firmware/scan")
    async def admin_firmware_scan_state(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        return JSONResponse({"success": True, "scan": supervisor.ota_installer.scan.state()})

    @app.post("/admin/api/firmware/scan/cancel")
    async def admin_firmware_scan_cancel(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        cancelled = supervisor.ota_installer.scan.cancel()
        return JSONResponse({"success": True, "cancelled": cancelled, "scan": supervisor.ota_installer.scan.state()})

    @app.post("/admin/api/cloud/refresh-plugins")
    async def admin_cloud_refresh_plugins(request: Request) -> JSONResponse:
        supervisor._require_admin(request)
        try:
            result = await supervisor.cloud_manager.refresh_plugin_catalogs()
        except Exception as exc:  # noqa: BLE001
            result = {"success": False, "step": "plugin_refresh_failed", "error": str(exc)}
        supervisor.runtime_state.record_cloud_request(result)
        return JSONResponse(result, status_code=200 if result.get("success") else 400)
