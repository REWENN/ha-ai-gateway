"""Offline authorization tests. Run with probatio 0.13.0 and Python 3.12+."""
import asyncio
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType, SimpleNamespace as NS
import importlib.util
import sys
import unittest
from unittest.mock import AsyncMock, patch

import probatio


@dataclass
class API:
    hass: object
    id: str
    name: str


async def get_api(hass, api_id, context):
    return hass.native


llm = NS(API=API, Tool=object, ToolAnnotations=NS, ToolResult=NS, ToolInput=NS,
         LLM_API_ASSIST="assist", LLM_API_HOME_ASSISTANT="homeassistant",
         async_get_api=get_api, APIInstance=NS)
stubs = {
    "aiohttp": NS(ClientError=OSError, ClientTimeout=NS), "homeassistant": ModuleType("homeassistant"),
    "homeassistant.exceptions": NS(ConfigEntryNotReady=Exception, HomeAssistantError=RuntimeError),
    "homeassistant.helpers": NS(llm=llm, config_validation=NS(config_entry_only_config_schema=str)),
    "homeassistant.helpers.aiohttp_client": NS(async_get_clientsession=None),
}
path = Path(__file__).resolve().parents[1] / "custom_components/ha_ai_gateway/__init__.py"
spec = importlib.util.spec_from_file_location("gateway_test", path)
gw = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, stubs):
    spec.loader.exec_module(gw)


class AccessTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.entry = NS(data={"user_id": "alice"}, options={})
        self.user = NS(is_admin=True, is_active=True)
        self.ctx = NS(platform="mcp_server", context=NS(user_id="alice"))
        self.calls = []

        async def invoke(item):
            self.calls.append(item)
            return llm.ToolResult(data={"ok": True})

        async def user(_):
            return self.user

        def tool(name, safe):
            return NS(name=name, annotations=NS(read_only=safe),
                      parameters=probatio.Schema({probatio.Required("name"): str}))

        self.hass = NS(auth=NS(async_get_user=user),
                       native=NS(async_call_tool=invoke, custom_serializer=None,
                                 tools=[tool("homeassistant__GetLiveContext", True),
                                        tool("other", True), tool("admin", False)]))
        self.api = gw.GatewayAPI(self.hass, None, self.entry, "test-key")

    async def test_native_scope(self):
        safe = gw.SafeHomeAPI(self.hass, "safe", "Safe")
        instance = await safe.async_get_api_instance(self.ctx)
        self.assertEqual([t.name for t in instance.tools], ["homeassistant__GetLiveContext"])
        self.ctx.context.user_id = "bob"
        self.assertFalse((await self.api.async_get_api_instance(self.ctx)).tools)
        self.ctx.context.user_id = "alice"
        self.ctx.platform = "conversation"
        self.assertFalse((await self.api.async_get_api_instance(self.ctx)).tools)

    async def test_admin_switch_live_and_user_bound(self):
        class Policy:
            mode = "read"

            async def __aenter__(self):
                return NS(status=200, json=self.read)

            async def __aexit__(self, *_):
                return False

            async def read(self):
                return {"mode": self.mode}

        policy = Policy()
        self.enterContext(patch.object(gw, "async_get_clientsession",
                                      lambda _: NS(get=lambda *a, **kwargs: policy)))
        call = gw.HomeCallTool(None, self.entry, None)
        args = NS(tool_args={"tool": "admin", "arguments_json": '{"name":"example"}'})

        async def run():
            return (await call.async_call(self.hass, args, self.ctx)).data

        self.assertEqual((await run())["error"], "full_access_disabled")
        self.entry.options["full_access"] = True
        self.assertIn("error", await run())
        policy.mode = "full"
        self.assertTrue((await run())["ok"])
        self.ctx.context.user_id = "bob"
        self.assertIn("error", await run())
        self.ctx.context.user_id = "alice"
        self.user.is_admin = False
        self.assertIn("error", await run())
        self.user.is_admin = True
        args.tool_args["arguments_json"] = "{}"
        self.assertIn("error", await run())
        self.entry.options["full_access"] = False
        self.assertEqual((await run())["error"], "full_access_disabled")
        self.assertEqual(len(self.calls), 1)

    async def test_ha_admin_approval_binds_user_revision_and_exact_payload(self):
        class Response:
            status = 200

            def __init__(self, data):
                self.data = data

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return False

            async def json(self):
                return self.data

        policy = {"mode": "approval", "revision": "r1"}
        jobs = []

        def post(url, **kwargs):
            self.assertTrue(url.endswith("/requests/home"))
            self.assertEqual(kwargs["headers"]["Authorization"], "Bearer test-key")
            jobs.append(kwargs["json"])
            return Response({"request": jobs[-1]["request"], "state": "pending"})

        session = NS(get=lambda *a, **k: Response(policy), post=post)
        self.enterContext(patch.object(gw, "async_get_clientsession", lambda _: session))
        call = gw.HomeCallTool(None, self.entry, "test-key")
        args = NS(tool_args={"tool": "admin", "arguments_json": '{"name":"example"}'})

        async def submit():
            result = await call.async_call(self.hass, args, self.ctx)
            self.assertEqual(result.data["state"], "pending")
            return jobs[-1]

        tools = gw.HomeTool(None, self.entry, "test-key")
        catalog = await tools.async_call(self.hass, NS(tool_args={}), self.ctx)
        self.assertEqual(catalog.data["mode"], "approval")
        self.assertFalse(self.entry.options)
        job = await submit()
        self.assertEqual(len(self.calls), 0)
        self.assertFalse((await call.approved(self.hass, dict(job, arguments_json='{"name":"other"}')))["ok"])
        self.assertFalse((await call.approved(self.hass, job))["ok"])
        job = await submit()
        policy["revision"] = "r2"
        self.assertFalse((await call.approved(self.hass, job))["ok"])
        job = await submit()
        self.user.is_admin = False
        self.assertFalse((await call.approved(self.hass, job))["ok"])
        self.user.is_admin = True
        job = await submit()
        self.ctx.context.user_id = "bob"
        self.assertFalse((await call.approved(self.hass, job))["ok"])
        self.ctx.context.user_id = "alice"
        job = await submit()
        self.assertEqual(len(self.calls), 0)
        result = await call.approved(self.hass, job)
        self.assertTrue(result["ok"])
        self.assertEqual(self.calls[0].tool_args, {"name": "example"})
        self.assertFalse((await call.approved(self.hass, job))["ok"])
        self.assertEqual(len(self.calls), 1)
        self.entry.options["full_access"] = True
        await submit()
        self.assertEqual(len(self.calls), 1)

    async def test_native_entity_roles_and_service_target(self):
        self.enterContext(patch.dict(sys.modules, {"homeassistant.core": NS(Context=NS)}))
        self.user.permissions = NS(check_entity=lambda entity, key: entity == "switch.lab")
        self.user.id = "alice"
        self.hass.states = NS(get=lambda _: NS(state="on", attributes={}))

        async def service(domain, action, data, **kwargs):
            self.calls.append((domain, action, data, kwargs["context"].user_id))

        self.hass.services = NS(async_call=service)
        job = dict(action="turn_on", entity="switch.lab", direct=False, mode="approval")
        for invalid in [dict(mode="read"), dict(entity="switch.other"), dict(direct=True),
                        dict(action="toggle"), dict(entity="all"), dict(entity="lock.door")]:
            self.assertFalse((await gw._entity_action(self.hass, self.entry, {**job, **invalid}))["ok"])
        self.assertTrue((await gw._entity_action(self.hass, self.entry, job))["ok"])
        self.assertEqual(self.calls, [("switch", "turn_on", {"entity_id": "switch.lab"}, "alice")])

    async def test_grouped_entity_rechecks_ha_user_global_switch_and_registry(self):
        dev, key = "a" * 32, "b" * 32
        row = NS(entity_id="light.desk", id=key, device_id=dev, disabled_by=None)
        entity_spec = importlib.util.spec_from_file_location("registry_action_fixture", path.with_name("ha_device.py"))
        worker = importlib.util.module_from_spec(entity_spec)
        entity_spec.loader.exec_module(worker)
        self.enterContext(patch.dict(sys.modules, {
            "homeassistant.core": NS(Context=NS), "gateway_test.ha_device": worker,
            "homeassistant.helpers": NS(
                device_registry=NS(async_get=lambda _: NS(async_get=lambda d: NS(disabled_by=None) if d == dev else None)),
                entity_registry=NS(async_get=lambda _: NS(async_get=lambda e: row if e == row.entity_id else None))),
        }))
        self.hass.states = NS(get=lambda _: NS(state="on", attributes={}))
        self.user.id = "alice"
        self.user.permissions = NS(check_entity=lambda entity, key: True)

        async def service(domain, action, data, **kwargs):
            self.calls.append((domain, action, data, kwargs["context"].user_id))

        self.hass.services = NS(async_call=service)
        job = dict(action="turn_on", entity=row.entity_id, key=key, device=dev, direct=True, mode="full")

        async def ok(**changes):
            return (await gw._entity_action(self.hass, self.entry, {**job, **changes}))["ok"]

        self.assertFalse(await ok())  # global access disabled
        self.assertTrue(await ok(action="state", direct=False, mode="read"))
        self.entry.options["full_access"] = True
        self.user.is_admin = False
        self.assertFalse(await ok())
        self.user.is_admin = True
        self.assertTrue(await ok())
        row.id = "c" * 32
        self.assertFalse(await ok(direct=False, mode="approval"))
        self.assertFalse(await ok(action="state", direct=False, mode="read"))
        row.id = key
        self.user.permissions.check_entity = lambda _, p: p == "read"
        self.assertFalse(await ok())
        self.assertEqual(self.calls, [("light", "turn_on", {"entity_id": row.entity_id}, "alice")])

    async def test_no_direct_execution_by_default(self):
        tool = gw.ExecuteTool(None, self.entry, "key")
        args = NS(tool_args={"target": "lab", "kind": "command", "name": "backup"})
        result = await tool.async_call(self.hass, args, self.ctx)
        self.assertTrue(result.error)
        self.assertEqual(gw.RequestTool(None, self.entry, None).request(args.tool_args)[1], "/requests")
        self.assertFalse(tool.annotations.read_only)
        with self.assertRaises(ValueError):
            tool.request({**args.tool_args, "kind": "shell"})


    async def test_shell_guard(self):
        tool = gw.ExecuteTool(None, self.entry, "test-key")
        args = {"kind": "shell", "target": "lab", "name": "a" * 36, "text": "pwd"}
        self.assertEqual(tool.request(args)[1], "/requests/execute")
        with self.assertRaises(ValueError):
            gw.RequestTool(None, self.entry, None).request(args)
        result = await tool.async_call(self.hass, NS(tool_args=args), self.ctx)
        self.assertEqual(result.data["error"], "full_access_disabled")
        self.entry.options["full_access"] = True
        self.user.is_admin = False
        result = await tool.async_call(self.hass, NS(tool_args=args), self.ctx)
        self.assertEqual(result.data["error"], "full_access_disabled")
        for extra in ({"text": ""}, {"name": "backup"}, {"text": "ы" * 3000}, {"host": "other"}):
            with self.assertRaises(ValueError):
                tool.request({**args, **extra})


class ProtocolWorkerTest(unittest.IsolatedAsyncioTestCase):
    async def test_old_addon_keeps_legacy_entities_but_never_runs_unnegotiated_group(self):
        manual = {"token": "legacy", "entity": "sensor.room", "action": "state"}
        staged = {"token": "group-unsupported", "entity": "switch.desk", "device": "id", "key": "id",
                  "action": "turn_on"}
        negotiated = {**staged, "token": "group-negotiated", "_protocol": gw._BRIDGE_PROTOCOL}
        invalid = {**staged, "token": "group-invalid", "_protocol": {**gw._BRIDGE_PROTOCOL, "major": 99}}
        idle = {"_protocol": gw._BRIDGE_PROTOCOL}
        responses = iter([manual, staged, negotiated, invalid, idle])
        posts = []

        def post(url, **kwargs):
            posts.append((url, kwargs["json"]))
            job = next(responses, None)
            if job is None:
                raise asyncio.CancelledError
            response = AsyncMock()
            response.__aenter__.return_value = NS(raise_for_status=lambda: None,
                                                  json=AsyncMock(return_value=dict(job)))
            return response

        action = AsyncMock(return_value={"ok": True, "state": "off"})
        with patch.object(gw, "async_get_clientsession", return_value=NS(post=post)), \
                patch.object(gw.aiohttp, "ClientTimeout", create=True, new=lambda **kwargs: kwargs), \
                patch.object(gw, "_entity_action", action), self.assertLogs(gw.__name__, level="WARNING") as logs:
            with self.assertRaises(asyncio.CancelledError):
                await gw._worker(NS(), NS(options={}, data={}), None, "test-fixture", None)
        self.assertEqual(len(logs.output), 2)
        self.assertEqual([call.args[-1]["token"] for call in action.await_args_list],
                         ["legacy", "group-negotiated"])
        self.assertTrue(all(url.endswith("/v1/bridge") for url, _ in posts))
        self.assertTrue(all(body["protocol"] == gw._BRIDGE_PROTOCOL for _, body in posts))
        self.assertEqual([body["result"] for _, body in posts],
                         [None, {"ok": True, "state": "off", "token": "legacy"},
                          {"ok": False, "token": "group-unsupported"},
                          {"ok": True, "state": "off", "token": "group-negotiated"},
                          {"ok": False, "token": "group-invalid"}, None])

    def test_protocol_rejects_malformed_capabilities(self):
        self.assertTrue(gw._supports_groups(gw._BRIDGE_PROTOCOL))
        for proto in (None, {}, {"major": True}, {**gw._BRIDGE_PROTOCOL, "major": True},
                      {**gw._BRIDGE_PROTOCOL, "version": "bad"}, {**gw._BRIDGE_PROTOCOL, "features": ["future"]},
                      {**gw._BRIDGE_PROTOCOL, "features": [gw._GROUP_FEATURE, None]}):
            self.assertFalse(gw._supports_groups(proto))


class CatalogProtocolTest(unittest.IsolatedAsyncioTestCase):
    setUp = AccessTest.setUp
    async def test_paged_catalog_preserves_capabilities_and_reports_old_addon(self):
        tool = gw.GatewayTool(None, self.entry, "test-fixture")
        cursor = "a" * 20 + ".lab"
        body = {"protocol": 1, "targets": [
            {"id": "lab", "mode": "shell", "session": "local-session", "base_mode": "direct"},
        ], "next_cursor": cursor}
        args = NS(tool_args={"name": "Кухня", "limit": 1, "cursor": cursor})
        response = AsyncMock()
        status = 200
        response.__aenter__.side_effect = lambda: NS(status=status, content_length=245, json=AsyncMock(return_value=body))
        request = AsyncMock()
        def send(*a, **k):
            request(*a, **k).close()
            return response
        with patch.object(gw, "async_get_clientsession", return_value=NS(request=send)):
            result = await tool.async_call(self.hass, args, self.ctx)
            self.assertEqual(result.data["next_cursor"], cursor)
            self.assertFalse(result.data["targets"][0]["shell"])
            self.assertNotIn("session", result.data["targets"][0])
            self.assertIn("/catalog?name=%D0%9A",request.call_args.args[1])
            status = 404
            result = await tool.async_call(self.hass, args, self.ctx)
            self.assertEqual(result.data["error"], "catalog_upgrade_required")
            status = 200
            body["protocol"] = 2
            result = await tool.async_call(self.hass, args, self.ctx)
            self.assertEqual(result.data["error"], "catalog_upgrade_required")
        for bad in ({"limit": 21}, {"limit": True}, {"name": ""}, {"whatever": "x"}):
            with self.assertRaises(ValueError):
                tool.request(bad)


if __name__ == "__main__":
    unittest.main()
