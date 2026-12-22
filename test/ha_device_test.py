"""Exercise the HA registry worker with representative native registry entries and permissions."""
import importlib.util
import json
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
        self.d = NS(id=self.dev, name_by_user=None, name="Стол", disabled_by=None, area_id="desk")
        self.devices = {self.dev: self.d}
        self.rooms = {key: NS(id=key, name=name) for key, name in
                      {"desk": "Кабинет", "hall": "Прихожая", "private": "Скрытая"}.items()}
        self.states = {
            "light.desk": NS(state="on", attributes={"friendly_name": "not exported", "brightness": 125}),
            "sensor.temperature": NS(state="22.4", attributes={"unit_of_measurement": "°C", "secret_key": "redacted"}),
            "switch.private": NS(state="on", attributes={}),
        }
        self.read_states = []
        self.rows = {}
        self.user = NS(is_active=True, permissions=NS(check_entity=self.allowed))
        self.control = True
        self.own = NS(data={"user_id": "mcp"})

        async def auth(uid):
            self.assertEqual(uid, "mcp")
            return self.user

        def read_state(entity):
            self.read_states.append(entity)
            return self.states.get(entity)

        self.hass = NS(auth=NS(async_get_user=auth), states=NS(get=read_state))
        dreg = NS(async_get=self.devices.get)
        ereg = NS(async_get=self.rows.get, entities=self.rows)
        self.dr, self.er = dreg, ereg
        helpers = NS(area_registry=NS(async_get=lambda _: NS(async_get_area=self.rooms.get)),
                     device_registry=NS(async_get=lambda h: dreg),
                     entity_registry=NS(async_get=lambda h: ereg,
                     async_entries_for_device=lambda r, d, include_disabled_entities:
                         [e for e in self.rows.values() if e.device_id == d]))
        self.helpers = helpers
        self.enterContext(patch.dict(sys.modules, {"homeassistant.helpers": helpers}))
        self.add("light.desk", 1)
        self.add("sensor.temperature", 2, area="hall")
        self.add("camera.room", 3)
        self.add("switch.disabled", 4, disabled="user")
        self.add("switch.private", 5, area="private")

    def add(self, entity, i, disabled=None, area=None, device=None):
        self.rows[entity] = NS(entity_id=entity, id=f"{i:032x}", name=None, original_name=entity,
                               device_id=device or self.dev, disabled_by=disabled, area_id=area)

    def allowed(self, entity, kind):
        return entity != "switch.private" and (kind == "read" or self.control)

    async def job(self, view, **kw):
        return await module.registry_job(self.hass, self.own, {"view": view, "device": self.dev, **kw})

    async def test_paged_scope_and_read_control(self):
        self.assertEqual((await self.job("devices"))["rows"],
                         [{"key": self.dev, "label": "Стол", "unassigned": False, "rooms": [
                             {"key": "desk", "label": "Кабинет"}, {"key": "hall", "label": "Прихожая"}]}])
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

    async def test_registry_preview_minimizes_state_and_resolves_unassigned(self):
        standby = "9" * 32
        self.devices[standby] = NS(id=standby, name_by_user="Резерв", name="override", disabled_by=None, area_id=None)
        self.add("switch.standby", 6, device=standby)
        self.add("binary_sensor.assigned", 7, device=standby, area="hall")
        self.add("sensor.too_long", 8)
        self.states["sensor.too_long"] = NS(state="x"*200, attributes={"unit_of_measurement": "ю"*28, "secret": "hidden"})
        devs = (await self.job("devices"))["rows"]
        self.assertEqual(self.read_states, [])  # Devices, search and room filters never fetch states.
        self.assertEqual(devs[0], {"key": standby, "label": "Резерв", "unassigned": True, "rooms": [
            {"key": "hall", "label": "Прихожая"}]})
        rows = {r["entity"]: r for r in (await self.job("entities"))["rows"]}
        self.assertEqual(rows["light.desk"]["room"], {"key": "desk", "label": "Кабинет"})
        self.assertEqual(rows["sensor.temperature"]["room"], {"key": "hall", "label": "Прихожая"})
        self.assertEqual(rows["light.desk"]["state"], "on")
        self.assertEqual((rows["sensor.temperature"]["state"], rows["sensor.temperature"]["unit"]), ("22.4", "°C"))
        self.assertEqual(len(rows["sensor.too_long"]["state"]), 80)
        self.assertEqual(len(rows["sensor.too_long"]["unit"]), 24)
        self.assertNotIn("switch.private", rows)
        self.assertNotIn("state", rows["switch.disabled"])
        self.assertNotIn("state", rows["camera.room"])
        self.assertEqual(self.read_states, ["light.desk", "sensor.temperature", "sensor.too_long"])
        self.assertNotIn("secret", json.dumps(rows))
        self.assertNotIn("brightness", json.dumps(rows))

        # HA builds that provide effective-area helpers may inherit from a parent device.
        self.helpers.device_registry.async_get_effective_area_id = lambda _, d: d.area_id or "hall"
        self.helpers.entity_registry.async_get_effective_area_id = lambda _, e: e.area_id or self.devices[e.device_id].area_id or "hall"
        devs = (await self.job("devices"))["rows"]
        self.assertFalse(devs[0]["unassigned"])
        result = await module.registry_job(self.hass, self.own, {"view": "entities", "device": standby})
        self.assertTrue(all(r["room"]["key"] == "hall" for r in result["rows"]))
        self.assertTrue(all("state" not in r for r in result["rows"]))

    def test_inventory_pages_stay_under_the_worker_byte_limit(self):
        rooms=[{"key": str(i), "label": "🏡"*80} for i in range(32)]
        rows=[{"key": f"{i:032x}", "rooms": rooms} for i in range(1, 4)]
        page=module._page(rows, "")
        self.assertEqual(page, {"rows": rows[:1], "next": rows[0]["key"]})
        self.assertLess(len(json.dumps(page)), 65_000)
        self.assertEqual(module._page(rows, page["next"])["rows"], rows[1:2])

    async def test_registry_state_load_is_page_bounded_and_verify_only_replies_for_members(self):
        for i in range(10, 1060):
            self.add(f"sensor.large_{i:04d}", i)
        first = await self.job("entities")
        self.assertEqual(len(first["rows"]), 24)
        self.assertLessEqual(len(self.read_states), 24)
        seen = first["rows"][:]
        next_key = first["next"]
        while next_key is not None:
            part = await self.job("entities", cursor=next_key)
            next_key = part["next"]
            seen.extend(part["rows"])
        self.assertEqual(len({r["key"] for r in seen}), 1054)
        self.assertEqual(len(self.read_states), 1052)  # all supported/readable entries exactly once

        member = self.rows["sensor.temperature"]
        grants = [{"key": member.id, "entity": member.entity_id, "control": False}]
        self.assertEqual(await self.job("verify", members=grants), {"ok": True})  # earlier app format
        member.name = "Температура воздуха"
        result = await self.job("verify", members=grants, include_room=True)
        self.assertEqual(result, {"ok": True, "rows": [
            {"key": member.id, "entity": member.entity_id, "room": "Прихожая", "entity_label": "Температура воздуха"}
        ]})
        member.area_id = None
        self.assertEqual((await self.job("verify", members=grants, include_room=True))["rows"][0]["room"], "Кабинет")
        denied = await self.job("verify", members=grants * 49, include_room=True)
        self.assertFalse(denied["ok"])
        self.assertFalse((await self.job("verify", members=grants*129))["ok"])

    async def test_verify_keeps_original_and_renamed_labels_only_for_granted_selection(self):
        sensor = self.rows["sensor.temperature"]
        sensor.name, sensor.original_name = "Температура воздуха", "Temperature"
        self.rows["switch.private"].original_name = "Private name"
        self.rows["camera.room"].original_name = "Unselected name"
        choice = {"key": sensor.id, "entity": sensor.entity_id, "control": False}
        legacy = await self.job("verify", members=[choice], include_room=True)
        self.assertNotIn("entity_original_name", legacy["rows"][0])

        flags = {"include_room": True, "include_original_name": True}
        result = await self.job("verify", members=[choice], **flags)
        self.assertEqual(result["rows"], [{
            "key": sensor.id, "entity": "sensor.temperature", "room": "Прихожая",
            "entity_label": "Температура воздуха", "entity_original_name": "Temperature",
        }])
        self.assertNotIn("Unselected name", json.dumps(result))
        private = self.rows["switch.private"]
        self.assertEqual(await self.job("verify", members=[choice, {"key": private.id, "entity": private.entity_id}],
                                        **flags), {"ok": False})
        self.assertEqual(self.read_states, [])
        sensor.name = None
        row = (await self.job("verify", members=[choice], **flags))["rows"][0]
        self.assertEqual(row["entity_label"], "Temperature")
        self.assertIsNone(row["entity_original_name"])  # No duplicate alias.

    async def test_worst_case_name_batches_fit_the_existing_bridge_envelope(self):
        self.rooms["desk"].name = "🏠" * 80
        members = []
        for i in range(10, 31):
            entity = "binary_sensor." + "x" * 98 + str(i)
            self.add(entity, i)
            row = self.rows[entity]
            row.name, row.original_name = "💡" * 80, "🌡" * 80
            members.append({"key": row.id, "entity": entity})
        flags = {"include_room": True, "include_original_name": True}
        result = await self.job("verify", members=members[:20], **flags)
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["rows"]), 20)
        self.assertTrue(all(row["entity_label"] == "💡" * 80 and row["entity_original_name"] == "🌡" * 80
                            and row["room"] == "🏠" * 80 for row in result["rows"]))
        frame = {"result": {"token": "a" * 36, **result}, "initial": False, "full": True,
                 "protocol": {"major": 1, "version": "0.12.0", "features": ["ha-device-registry-v1"]}}
        self.assertLess(len(json.dumps(frame).encode()), 65_536)
        self.assertEqual(await self.job("verify", members=members, **flags), {"ok": False})

    async def test_display_name_falls_back_to_authorized_ha_state_only(self):
        sensor = self.rows["sensor.temperature"]
        self.states[sensor.entity_id].attributes["friendly_name"] = "Температура воздуха"
        state_only = {"key": sensor.id, "entity": sensor.entity_id, "control": False}
        reply = await self.job("verify", members=[state_only], include_room=True)
        self.assertEqual(reply["rows"][0]["entity_label"], "Температура воздуха")
        self.assertNotIn("secret", json.dumps(reply))
        private = self.rows["switch.private"]
        self.states[private.entity_id].attributes["friendly_name"] = "Нельзя раскрывать"
        denied = await self.job("verify", members=[{"key": private.id, "entity": private.entity_id}], include_room=True)
        self.assertEqual(denied, {"ok": False})
        self.assertNotIn(private.entity_id, self.read_states)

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
