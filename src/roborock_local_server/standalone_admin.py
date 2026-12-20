"""Standalone admin/dashboard adapter routes."""

from __future__ import annotations

import asyncio
import json
from textwrap import dedent
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import firmware_versions
from .firmware_catalog import SOURCE_PROBE
from .ota_dry_run import package_address, package_headers, package_md5
from .security import verify_password


def _admin_login_html() -> str:
    return dedent(
        """\
        <!doctype html><html><body style="font-family:Segoe UI,sans-serif;max-width:420px;margin:12vh auto">
        <h1>Roborock Local Server</h1>
        <p>Sign in to manage the stack.</p>
        <input id="password" type="password" placeholder="Admin password" style="width:100%;padding:10px" />
        <button id="login" style="width:100%;padding:10px;margin-top:8px">Sign In</button>
        <pre id="result"></pre>
        <script>
        document.getElementById("login").addEventListener("click", async () => {
          const response = await fetch("/admin/api/login", {
            method: "POST",
            headers: {"Content-Type":"application/json"},
            body: JSON.stringify({password: document.getElementById("password").value})
          });
          const payload = await response.json().catch(() => ({error: "Invalid response"}));
          if (!response.ok) {
            document.getElementById("result").textContent = payload.error || "Sign-in failed";
            return;
          }
          window.location.reload();
        });
        </script></body></html>
        """
    )


def _admin_dashboard_html(project_support: dict[str, Any]) -> str:
    support_payload = json.dumps(project_support)
    return dedent(
        f"""\
        <!doctype html><html><body style="font-family:Segoe UI,sans-serif;max-width:1100px;margin:20px auto;padding:0 12px">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <h1>Roborock Local Server</h1>
          <div><span id="overall">Loading</span> <button id="logout">Sign Out</button></div>
        </div>
        <section><h2>Vacuums</h2><div id="vacuumSummary" style="display:grid;gap:12px">Loading vacuums...</div></section>
        <section><h2 id="supportTitle"></h2><p id="supportText"></p><div id="supportLinks" style="display:flex;gap:12px;flex-wrap:wrap"></div></section>
        <section><h2>Cloud Import</h2>
          <input id="email" placeholder="email@example.com" />
          <button id="sendCode">Send Code</button>
          <input id="code" placeholder="Email code" style="margin-top:8px" />
          <button id="fetchData">Fetch Data</button>
          <pre id="cloudResult">No cloud request yet.</pre>
        </section>
        <section><h2>New Connections</h2>
          <label><input id="newConnectionsEnabled" type="checkbox" /> Allow new app logins, onboarding, and first-time vacuum connections</label>
          <button id="saveConnections" style="margin-left:8px">Save</button>
          <div id="authMeta" style="margin-top:8px;color:#333">Loading connection state...</div>
          <div style="margin-top:12px">
            <div style="font-weight:600">Protocol Sync Secret</div>
            <div style="margin-top:6px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
              <input id="adminSessionSecret" readonly style="flex:1;min-width:320px;padding:8px" />
              <button id="copySessionSecret">Copy</button>
            </div>
            <div id="syncSecretMeta" style="margin-top:6px;color:#555">Use this with <code>mitm_redirect.py --sync-secret ...</code>.</div>
          </div>
          <div id="pendingRecovery" style="margin-top:8px"></div>
          <div style="margin-top:12px;font-weight:600">Protocol Sessions</div>
          <div id="sessionList" style="display:grid;gap:8px;margin-top:12px">Loading sessions...</div>
        </section>

        <section><h2>Health</h2><pre id="health"></pre></section>
        <section><h2>Vacuums</h2><pre id="vacuums"></pre></section>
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
          anchor.style.border = "1px solid #999";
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
        function renderVacuumSummary(vacuums) {{
          const container = document.getElementById("vacuumSummary");
          container.innerHTML = "";
          const items = Array.isArray(vacuums) ? vacuums : [];
          if (!items.length) {{
            const empty = document.createElement("div");
            empty.textContent = "No vacuums yet.";
            empty.style.color = "#555";
            container.appendChild(empty);
            return;
          }}
          const addField = (parent, label, value) => {{
            const line = document.createElement("div");
            line.textContent = `${{label}}: ${{value}}`;
            line.style.marginTop = "4px";
            parent.appendChild(line);
          }};
          for (const vacuum of items) {{
            const card = document.createElement("div");
            card.style.border = "1px solid #ddd";
            card.style.borderRadius = "6px";
            card.style.padding = "12px";
            card.style.background = "#fafafa";

            const name = document.createElement("div");
            name.textContent = vacuum.name || vacuum.did || vacuum.duid || "Unknown vacuum";
            name.style.fontWeight = "600";
            name.style.marginBottom = "8px";
            card.appendChild(name);

            const onboarding = vacuum.onboarding || {{}};
            const keyState = onboarding.key_state || {{}};
            addField(card, "Num query samples", Number(keyState.query_samples || 0));
            addField(card, "Num header samples", Number(keyState.header_samples || 0));
            addField(card, "Public Key determined", yesNo(Boolean(onboarding.has_public_key)));
            addField(card, "Mqtt connected", yesNo(Boolean(vacuum.connected)));
            if (onboarding.unsupported) {{
              const alert = document.createElement("div");
              alert.textContent = onboarding.guidance || "This vacuum is not supported by the current onboarding flow.";
              alert.style.marginTop = "10px";
              alert.style.padding = "8px";
              alert.style.border = "1px solid #c2410c";
              alert.style.background = "#fff7ed";
              alert.style.color = "#7c2d12";
              card.appendChild(alert);
            }}
            container.appendChild(card);
          }}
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
            ? "Use this with mitm_redirect.py --sync-secret ..."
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
            empty.style.color = "#555";
            sessionList.appendChild(empty);
            return;
          }}
          for (const session of sessions) {{
            const card = document.createElement("div");
            card.style.border = "1px solid #ddd";
            card.style.borderRadius = "6px";
            card.style.padding = "10px";
            card.style.background = "#fafafa";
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
            remove.style.marginTop = "8px";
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

        async function refresh() {{
          const status = await fetchJson("/admin/api/status");
          document.getElementById("overall").textContent = status.health.overall_ok ? "Healthy" : "Needs Attention";
          document.getElementById("health").textContent = JSON.stringify(status.health, null, 2);
          renderAuth(await fetchJson("/admin/api/auth"));
          const vacuums = await fetchJson("/admin/api/vacuums");
          renderVacuumSummary(vacuums.vacuums);
          document.getElementById("vacuums").textContent = JSON.stringify(vacuums.vacuums, null, 2);
        }}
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
    @app.get("/admin", response_class=HTMLResponse)
    async def admin_page(request: Request) -> HTMLResponse:
        if not supervisor._authenticated(request):
            return HTMLResponse(_admin_login_html())
        return HTMLResponse(_admin_dashboard_html(project_support))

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
