"""Explicit, admin-only HA operations shared by MCP discovery and approvals."""

from __future__ import annotations

import asyncio
from copy import deepcopy
import json
import logging
import re

from .admin_files import Rejected, automation_store, digest, files, require

_LOGGER = logging.getLogger(__name__)
PREFIX = "ha_ai_gateway__"
# An argument ending in ? is optional. Commands are closed sets, never raw URLs,
# WebSocket method names or Python entry points supplied by a client.
GROUPS = {
    "integrations": ("Set up built-in or downloaded integrations. Use search, list, start (config/options/"
                     "reconfigure/subentry), then step with returned flow_id. External OAuth needs a user.", {
        "search": "query? category? offset?", "list": "domain? status?", "flows": "domain?",
        "start": "domain? entry_id? flow_type? subentry_id? subentry_type?",
        "step": "flow_id user_input? next_step_id? abort?", "reload": "entry_id",
        "disable": "entry_id", "enable": "entry_id", "remove": "entry_id",
    }),
    "marketplace": ("Find, add and install community repositories via HA Marketplace or HACS. "
                    "Use search result id as repository. For add use owner/repo and category. "
                    "Check for required restart and use integrations.start afterwards.", {
        "search": "query? installed? category? offset?", "add": "repository category",
        "install": "repository version?", "update": "repository version?", "uninstall": "repository",
        "refresh": "repository", "releases": "repository",
    }),
    "apps": ("Manage Supervisor apps (add-ons). Configure merges top-level options. Inspect job_id "
             "with system.job. Use app slug from list or search.", {
        "list": "query? offset?", "search": "query? offset?", "info": "slug", "logs": "slug",
        "install": "slug", "update": "slug", "configure": "slug options",
        "start": "slug", "stop": "slug", "restart": "slug", "uninstall": "slug",
    }),
    "files": ("Edit UTF-8 YAML, Python, JSON or Jinja relative to HA config. Read in character pages. "
              "Use returned sha256 or 'new' to create. Replace matches old exactly once. Back up first. "
              "Never request credentials, hidden files or storage.", {
        "list": "path? offset?", "read": "path offset?", "write": "path sha256 text",
        "replace": "path sha256 old text",
    }),
    "automations": ("Manage automations.yaml. Get by automation ID (not entity_id) for sha256 even before "
                    "creation. Validate without running. Trigger executes real actions with conditions.", {
        "list": "offset?", "get": "id", "validate": "id config", "save": "id config sha256",
        "delete": "id sha256", "trigger": "entity_id", "reload": "",
    }),
    "dashboards": ("Manage storage dashboards. Create using a hyphenated url_path. Get config and sha256 "
                   "before saving or editing. Path is an array of keys and indices, e.g. [\"views\",0,\"cards\"]. "
                   "Append a card to an array, set a field, or remove an item. Omit url_path for default.", {
        "list": "", "create": "url_path title icon? show_in_sidebar? require_admin?",
        "rename": "dashboard_id title icon? show_in_sidebar? require_admin?",
        "get": "url_path? path?", "save": "url_path? sha256 config",
        "append": "url_path? sha256 path value", "set": "url_path? sha256 path value",
        "remove": "url_path? sha256 path",
    }),
    "system": ("Check Home Assistant configuration, start automatic backups, list backups, inspect "
               "Supervisor jobs or request a Core restart. A restart disconnects MCP.", {
        "info": "", "result": "task_id", "check": "", "backup": "", "backups": "offset?", "job": "job_id", "restart": "",
    }),
}
NATIVE = {
    ("integrations", "search"): "config__search_integrations",
    ("integrations", "list"): "config__get_config_entries",
    ("integrations", "flows"): "config__get_flows_in_progress",
    ("integrations", "start"): "config__start_flow",
    ("integrations", "step"): "config__configure_flow",
    ("integrations", "reload"): "config__reload_config_entry",
    ("automations", "list"): "automation__list_automations",
    ("apps", "logs"): "hassio__get_logs",
    ("system", "info"): "system_health__get_system_info",
}


def validate(group, values):
    require(isinstance(values, dict) and group in GROUPS)
    op = values.get("operation")
    spec = GROUPS[group][1]
    require(isinstance(op, str) and op in spec, "unknown_operation")
    args = {k: v for k, v in values.items() if k != "operation"}
    keys = spec[op].split()
    require(set(args) <= {k.rstrip("?") for k in keys} and
            all(k in args for k in keys if not k.endswith("?")))
    for key, value in args.items():
        if key in {"installed", "abort", "show_in_sidebar", "require_admin"}:
            require(type(value) is bool)
        elif key == "offset":
            require(type(value) is int and 0 <= value <= 2**31)
        elif key in {"user_input", "options", "config"}:
            require(isinstance(value, dict))
        elif key == "path" and group == "dashboards":
            require(isinstance(value, list) and len(value) <= 40 and
                    all(isinstance(p, str) or type(p) is int and p >= 0 for p in value))
        elif key != "value":
            require(isinstance(value, str) and (value.strip() or key in {"text", "query", "path"}))
    if "slug" in args:
        require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,119}", args["slug"]))
    if "job_id" in args:
        require(re.fullmatch(r"[a-f0-9-]{32,36}", args["job_id"]))
    if group == "automations":
        if "id" in args:
            require(re.fullmatch(r"[\w-]{1,128}", args["id"]))
        if "config" in args:
            require(args["config"].get("id", args["id"]) == args["id"])
        if "entity_id" in args:
            require(re.fullmatch(r"automation\.[a-z0-9_]+", args["entity_id"]))
    if group == "marketplace" and "repository" in args:
        require(re.fullmatch(r"[\w.-]+/[\w.-]+" if op == "add" else r"[0-9]+", args["repository"]))
    return op, args


def page(rows, args, fields):
    query = args.get("query", "").casefold()
    rows = [{k: row[k] for k in fields if k in row} for row in rows
            if ("installed" not in args or bool(row.get("installed")) == args["installed"])
            and ("category" not in args or row.get("category") == args["category"])
            and (not query or any(query in str(row.get(k, "")).casefold()
                                  for k in ("name", "slug", "full_name", "domain", "description")))]
    start = args.get("offset", 0)
    return {"items": rows[start:start + 15], "total": len(rows),
            "next_offset": start + 15 if start + 15 < len(rows) else None}


async def ws(hass, user, command, args):
    """Use registered command schemas and admin guards with the original HA user.

    Run in a separate task to isolate HA's current_connection and current_request.
    No HTTP server, access token or persistent subscription.
    """
    from homeassistant.components.websocket_api import ActiveConnection

    async def dispatch():
        future = asyncio.get_running_loop().create_future()

        def receive(msg):
            if isinstance(msg, (str, bytes)):
                msg = json.loads(msg)
            if msg.get("id") == 1 and msg.get("type") == "result" and not future.done():
                future.set_result(msg)

        connection = ActiveConnection(_LOGGER, hass, receive, user, None, None)
        try:
            connection.async_handle({**args, "type": command, "id": 1})
            response = await future
            if not response.get("success"):
                code = response.get("error", {}).get("code", "command_failed")
                raise Rejected(code if re.fullmatch(r"[a-z0-9_]{1,80}", str(code)) else "command_failed")
            return response.get("result")
        finally:
            connection.async_handle_close()

    return await asyncio.create_task(dispatch())


async def marketplace(hass, user, op, args):
    backend = next((name for name in ("marketplace", "hacs")
                    if any(e.state.value == "loaded" for e in hass.config_entries.async_entries(name))), None)
    require(backend, "marketplace_or_hacs_not_loaded")
    if op == "search":
        rows = await ws(hass, user, backend + "/repositories/list", {})
        return {"backend": backend, **page(rows, args, (
            "id", "name", "domain", "category", "full_name", "installed", "installed_version",
            "available_version", "pending_upgrade", "can_install", "can_download"))}
    if op == "add":
        return {"backend": backend, "result": await ws(hass, user, backend + "/repositories/add", args)}
    action = {"install": "install", "update": "install", "refresh": "refresh",
              "uninstall": "uninstall", "releases": "releases"}[op]
    if backend == "hacs":
        action = {"install": "download", "uninstall": "remove"}.get(action, action)
    if op == "releases":
        args = {"repository_id": args["repository"]}
    if op in {"install", "update", "uninstall"}:
        rows = await ws(hass, user, backend + "/repositories/list", {})
        row = next((r for r in rows if str(r["id"]) == args["repository"]), None)
        require(row is not None, "repository_not_found")
        require(bool(row.get("installed")) == (op != "install"), "repository_state_changed")
    result = await ws(hass, user, backend + "/repository/" + action, args)
    return {"backend": backend, "operation": op, "result": result, "completed": True}


async def supervisor(hass, endpoint, body=None):
    from homeassistant.components.hassio.handler import get_supervisor_passthrough_client

    require("hassio" in hass.config.components, "supervisor_unavailable")
    client = get_supervisor_passthrough_client(hass)
    response = await client.send_command(endpoint, method="get" if body is None else "post",
                                         payload=body, timeout=60)
    require(response.get("result") == "ok", "supervisor_failed")
    return response.get("data") or {}


def select(data, fields):
    return {name: data[name] for name in fields.split() if name in data}


def redact(value):
    if isinstance(value, dict):
        return {key: "[redacted]" if re.search(
            r"passw|passphrase|token|secret|credential|cookie|auth|key|cert|url|webhook|pin$",
            key, re.I) else redact(v) for key, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str) and ("://" in value or "PRIVATE KEY" in value):
        return "[redacted]"
    return value


async def apps(hass, op, args):
    if op in {"search", "list"}:
        data = await supervisor(hass, "/store/addons" if op == "search" else "/addons")
        return page(data["addons"], args, ("slug", "name", "version", "version_latest", "state",
                                            "installed", "update_available"))
    slug = args["slug"]
    base = "/addons/" + slug
    if op in {"install", "update"}:
        request = {"background": True}
        if op == "update":
            request["backup"] = True
        result = await supervisor(hass, "/store" + base + "/" + op, request)
        return {"slug": slug, "state": "submitted" if result.get("job_id") else "completed",
                **select(result, "job_id")}
    if op in {"info", "configure"}:
        data = await supervisor(hass, base + "/info")
        if op == "info":
            return {**select(data, "name slug state version version_latest update_available boot"),
                    "options": redact(data.get("options", {})), "schema": data.get("schema")}
        require(isinstance(data.get("options"), dict) and args["options"], "missing_options")
        require("[redacted]" not in json.dumps(args["options"]), "do_not_replace_redacted_options")
        options = {**data["options"], **args["options"]}
        await supervisor(hass, base + "/options", {"options": options})
    else:
        require(op in {"start", "stop", "restart", "uninstall"})
        await supervisor(hass, base + "/" + op, {})
    return {"slug": slug, "operation": op, "completed": True}


async def integrations(hass, op, args):
    from homeassistant.config_entries import ConfigEntryDisabler

    domain, sep, suffix = args["entry_id"].partition(":")
    require(sep and len(suffix) >= 4 and domain != "ha_ai_gateway", "invalid_or_self_entry")
    entries = [entry for entry in hass.config_entries.async_entries(domain)
               if entry.entry_id.endswith(suffix)]
    require(len(entries) == 1, "unknown_or_ambiguous_entry")
    entry = entries[0]
    if op == "remove":
        return await asyncio.shield(hass.async_create_task(
            hass.config_entries.async_remove(entry.entry_id), "HA AI Gateway remove integration"))
    loaded = await hass.config_entries.async_set_disabled_by(
        entry.entry_id, ConfigEntryDisabler.USER if op == "disable" else None)
    return {"entry_id": args["entry_id"], "enabled": entry.disabled_by is None,
            "restart_required": not loaded}


def revision(config):
    return digest(json.dumps(config, sort_keys=True, allow_nan=False, ensure_ascii=False).encode())


def at_path(config, path):
    for p in path:
        if isinstance(config, list) and type(p) is int and 0 <= p < len(config):
            config = config[p]
        elif isinstance(config, dict) and isinstance(p, str) and p in config:
            config = config[p]
        else:
            raise Rejected("invalid_path")
    return config


def edit_dashboard(original, op, args):
    require(args["sha256"] == revision(original), "conflict")
    config = deepcopy(original)
    path = args.get("path")
    if op == "save":
        config = args["config"]
    elif op == "append":
        target = at_path(config, path)
        require(isinstance(target, list), "expected_array")
        target.append(args["value"])
    else:
        require(path, "invalid_path")
        parent, key = at_path(config, path[:-1]), path[-1]
        if op == "remove":
            at_path(config, path)
            del parent[key]
        else:
            if not (isinstance(parent, dict) and isinstance(key, str)):
                require(isinstance(parent, list), "invalid_path")
                at_path(config, path)
            parent[key] = args["value"]
    require(isinstance(config, dict) and (isinstance(config.get("views"), list)
                                          or isinstance(config.get("strategy"), dict)), "invalid_dashboard")
    return config


async def dashboards(hass, user, op, args):
    from homeassistant.components.lovelace import LOVELACE_DATA
    from homeassistant.components.lovelace.const import ConfigNotFound

    if op in {"create", "rename"}:
        action = "create" if op == "create" else "update"
        return {"dashboard": await ws(hass, user, "lovelace/dashboards/" + action, args)}
    boards = hass.data[LOVELACE_DATA].dashboards
    if op == "list":
        return {"dashboards": [{"url_path": key, "mode": board.mode,
                                **select(board.config or {}, "id title icon require_admin show_in_sidebar")}
                               for key, board in boards.items()]}
    board = boards.get(args.get("url_path"))
    require(board is not None, "unknown_dashboard")
    require(board.mode == "storage", "use_files_for_yaml_dashboard")
    try:
        config = await board.async_load(False)
    except ConfigNotFound:
        require(not hass.config.recovery_mode, "recovery_mode")
        config = {"views": []}
    if op == "get":
        return {"sha256": revision(config), "config": at_path(config, args.get("path", []))}
    updated = edit_dashboard(config, op, args)
    await board.async_save(updated)
    return {"saved": True, "sha256": revision(updated)}


async def automations(hass, ctx, op, args):
    if op in {"trigger", "reload"}:
        data = {"entity_id": args["entity_id"], "skip_condition": False} if op == "trigger" else {}
        await hass.services.async_call("automation", op, data, context=ctx.context, blocking=True)
        return {"completed": True, "operation": op}
    if op in {"validate", "save"}:
        from homeassistant.components.automation.config import async_validate_config_item
        await async_validate_config_item(hass, args["id"], deepcopy(args["config"]))
        if op == "validate":
            return {"valid": True}
    result = await hass.async_add_executor_job(automation_store, hass.config.path(), op, args)
    if op in {"save", "delete"}:
        try:
            if op == "delete":
                from homeassistant.helpers import entity_registry as er
                registry = er.async_get(hass)
                entity = registry.async_get_entity_id("automation", "automation", args["id"])
                if entity:
                    registry.async_remove(entity)
            await hass.services.async_call("automation", "reload", {}, blocking=True, context=ctx.context)
            result["reloaded"] = True
        except Exception:
            result["reloaded"] = False
    return result


async def system(hass, ctx, op, args):
    if op == "backups":
        data = await supervisor(hass, "/backups")
        return page(data["backups"], args, ("slug", "name", "date", "type", "protected"))
    if op == "job":
        data = await supervisor(hass, "/jobs/" + args["job_id"])
        return select(data, "uuid name done progress stage errors")
    if op == "backup":
        await hass.services.async_call("backup", "create_automatic", {}, blocking=False, context=ctx.context)
        return {"state": "submitted", "verify": "system.backups"}
    if "hassio" in hass.config.components:
        await supervisor(hass, "/core/check", {})
    else:
        from homeassistant.helpers.check_config import async_check_ha_config_file
        report = await async_check_ha_config_file(hass)
        require(not report.errors, "invalid_configuration")
    if op == "restart":
        await hass.services.async_call("homeassistant", "restart", {}, blocking=False, context=ctx.context)
        return {"state": "restart_requested"}
    return {"valid": True}


async def execute(hass, ctx, group, values):
    """Only called after policy, caller and payload checks, including on approval."""
    op, args = validate(group, values)
    user = await hass.auth.async_get_user(ctx.context.user_id)
    require(user and user.is_active and user.is_admin, "forbidden")
    if (native := NATIVE.get((group, op))) is not None:
        from homeassistant.helpers import llm
        api = await llm.async_get_api(hass, [llm.LLM_API_ASSIST, llm.LLM_API_HOME_ASSISTANT], ctx)
        require(any(tool.name == native for tool in api.tools), "native_tool_unavailable")
        if op == "logs":
            args = {"source": "app:" + args["slug"]}
        result = await api.async_call_tool(llm.ToolInput(tool_name=native, tool_args=args))
        if group == "automations" and op == "list":
            for row in result.data.get("automations", []):
                state = hass.states.get(row["entity_id"])
                if state and state.attributes.get("id") is not None:
                    row["id"] = str(state.attributes["id"])
        return result.data, bool(getattr(result, "error", False))
    if group == "files":
        result = await hass.async_add_executor_job(files, hass.config.path(), op, args)
    elif group == "apps":
        result = await apps(hass, op, args)
    elif group == "marketplace":
        result = await marketplace(hass, user, op, args)
    elif group == "integrations":
        result = await integrations(hass, op, args)
    elif group == "dashboards":
        result = await dashboards(hass, user, op, args)
    elif group == "automations":
        result = await automations(hass, ctx, op, args)
    else:
        result = await system(hass, ctx, op, args)
    return result, False
