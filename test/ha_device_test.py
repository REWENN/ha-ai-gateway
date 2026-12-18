"""Exercise the HA registry worker with representative native registry entries and permissions."""
import importlib.util
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("registry_job_module", Path(__file__).resolve().parents[1]
                                              / "custom_components/ha_ai_gateway/ha_device.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RegistryTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.dev = "a" * 32
        self.d = NS(id=self.dev, name_by_user=None, name="Стол", disabled_by=None)
        self.devices = {self.dev: self.d}
        self.rows = {}
        self.user = NS(is_active=True, permissions=NS(check_entity=self.allowed))
        self.control = True
        self.own = NS(data={"user_id": "mcp"})

        async def auth(uid):
            self.assertEqual(uid, "mcp")
            return self.user

        self.hass = NS(auth=NS(async_get_user=auth))
        dreg = NS(async_get=self.devices.get)
        ereg = NS(async_get=self.rows.get, entities=self.rows)
        helpers = NS(device_registry=NS(async_get=lambda h: dreg),
                     entity_registry=NS(async_get=lambda h: ereg,
                     async_entries_for_device=lambda r, d, include_disabled_entities:
                         [e for e in self.rows.values() if e.device_id == d]))
        self.enterContext(patch.dict(sys.modules, {"homeassistant.helpers": helpers}))
        self.add("light.desk", 1)
        self.add("sensor.temperature", 2)
        self.add("camera.room", 3)
        self.add("switch.disabled", 4, disabled="user")
        self.add("switch.private", 5)

    def add(self, entity, i, disabled=None):
        self.rows[entity] = NS(entity_id=entity, id=f"{i:032x}", name=None, original_name=entity,
                               device_id=self.dev, disabled_by=disabled)

    def allowed(self, entity, kind):
        return entity != "switch.private" and (kind == "read" or self.control)

    async def job(self, view, **kw):
        return await module.registry_job(self.hass, self.own, {"view": view, "device": self.dev, **kw})

    async def test_paged_scope_and_read_control(self):
        self.assertEqual((await self.job("devices"))["rows"], [{"key": self.dev, "label": "Стол"}])
        rows = (await self.job("entities"))["rows"]
        self.assertEqual([r["control"] for r in rows], [True, False, False, False])
        self.assertEqual([r["supported"] for r in rows], [True, True, False, False])
        self.assertEqual(len((await self.job("entities", cursor=rows[1]["key"]))["rows"]), 2)
        for i in range(10, 52):
            self.add(f"sensor.s{i}", i)
        first = await self.job("entities")
        self.assertEqual(len(first["rows"]), 24)
        second = await self.job("entities", cursor=first["next"])
        self.assertEqual(len(first["rows"] + second["rows"]), 46)
        self.assertIsNone(second["next"])
        self.user.is_active = False
        self.assertFalse((await self.job("devices"))["ok"])

    async def test_discovery_and_dispatch_validate_exact_saved_binding(self):
        row = self.rows["light.desk"]
        member = {"entity": row.entity_id, "key": row.id, "control": True}
        async def valid():
            return (await self.job("verify", members=[member]))["ok"]
        self.assertTrue(await valid())
        self.assertTrue(module.bound_entity(self.hass, self.dev, member))
        self.control = False
        self.assertFalse(await valid())
        member["control"] = False
        self.assertTrue(await valid())
        # Same entity ID on a different device, or reused after deletion, gets no grant.
        row.device_id = "f" * 32
        self.assertFalse(await valid())
        self.assertFalse(module.bound_entity(self.hass, self.dev, member))
        row.device_id, row.id = self.dev, "1" * 32
        self.assertFalse(module.bound_entity(self.hass, self.dev, member))
        row.id, row.disabled_by = member["key"], "user"
        self.assertFalse(await valid())
        row.disabled_by = None
        self.d.disabled_by = "user"
        self.assertFalse(await valid())


if __name__ == "__main__":
    unittest.main()
