"""Owner-only HA registry discovery and validation for explicit device grants."""
from __future__ import annotations

from collections import defaultdict
import json
import re

REGISTRY_ID = re.compile(r"[a-f0-9]{32}")
ENTITY = re.compile(r"(light|switch|fan|input_boolean|sensor|binary_sensor)\.[a-z0-9_]{1,100}")
WRITABLE = {"light", "switch", "fan", "input_boolean"}
PAGE_SIZE = 24
PAGE_BYTES = 56_000  # The paired worker accepts less than 64 KiB including its result envelope.


def _device_enabled(d):
    return d is not None and d.disabled_by is None


def _matches(dr, er, device, member):
    """Match immutable registry identity as well as current device and entity ID."""
    if not isinstance(member, dict):
        return False
    name, ident = member.get("entity"), member.get("key")
    if not isinstance(name, str) or not ENTITY.fullmatch(name):
        return False
    if not isinstance(ident, str) or not REGISTRY_ID.fullmatch(ident):
        return False
    row = er.async_get(name)
    return bool(_device_enabled(dr.async_get(device)) and row and row.device_id == device
                and row.id == ident and row.disabled_by is None)


def bound_entity(hass, device, member):
    from homeassistant.helpers import device_registry as dr, entity_registry as er

    return isinstance(device, str) and bool(REGISTRY_ID.fullmatch(device)) and _matches(
        dr.async_get(hass), er.async_get(hass), device, member
    )


def _page(rows, cursor):
    page = []
    size = 0
    for row in sorted((r for r in rows if r["key"] > cursor), key=lambda r: r["key"]):
        # The worker uses ASCII-escaped JSON. Bound by bytes as well as row count.
        cost = len(json.dumps(row)) + 2
        if page and (len(page) == PAGE_SIZE or size + cost > PAGE_BYTES):
            return {"rows": page, "next": page[-1]["key"]}
        if cost > PAGE_BYTES:
            return {"ok": False}
        page.append(row)
        size += cost
    return {"rows": page, "next": None}


def _room(ar, area_id):
    area = ar.async_get_area(area_id) if area_id else None
    return {"key": area.id, "label": area.name[:80]} if area else None


def _snapshot(hass, entity):
    state = hass.states.get(entity)
    if state is None:
        return {}
    # Do not expose the State object, attributes, context, or history to the picker.
    def safe(text, limit):
        return " ".join(text[:limit].split()) if isinstance(text, str) else ""
    value = safe(state.state, 80)
    unit = safe(state.attributes.get("unit_of_measurement"), 24)
    return {**({"state": value} if value else {}), **({"unit": unit} if unit else {})}


async def registry_job(hass, entry, job):
    """Run on the already-paired worker; not a public MCP inventory tool."""
    from homeassistant.helpers import area_registry as areas, device_registry as devices, entity_registry as entities

    user = await hass.auth.async_get_user(entry.data["user_id"])
    if not user or not user.is_active:
        return {"ok": False}
    mode, device, cursor = job.get("view"), job.get("device"), job.get("cursor", "")
    if not isinstance(cursor, str) or cursor and not REGISTRY_ID.fullmatch(cursor):
        return {"ok": False}
    dr, er = devices.async_get(hass), entities.async_get(hass)
    can = user.permissions.check_entity
    if mode in ("devices", "entities"):
        ar = areas.async_get(hass)
        device_area = getattr(devices, "async_get_effective_area_id", None)
        entity_area = getattr(entities, "async_get_effective_area_id", None)

        def home_area(d):
            return device_area(hass, d) if device_area else d.area_id

        def entity_room(e, inherited):
            area = entity_area(hass, e) if entity_area else e.area_id or inherited
            return _room(ar, area)

    if mode == "devices":
        accessible = defaultdict(list)
        for e in er.entities.values():
            if e.device_id and can(e.entity_id, "read"):
                accessible[e.device_id].append(e)
        rows = []
        for key, entries in accessible.items():
            d = dr.async_get(key)
            if not _device_enabled(d) or not REGISTRY_ID.fullmatch(d.id):
                continue
            area = home_area(d)
            assigned = _room(ar, area)
            rooms = {assigned["key"]: assigned} if assigned else {}
            unassigned = False
            for e in entries:
                if room := entity_room(e, area):
                    rooms[room["key"]] = room
                else:
                    unassigned = True
            rows.append({"key": d.id, "label": (d.name_by_user or d.name or d.id)[:80],
                         "rooms": sorted(rooms.values(), key=lambda r: r["key"]), "unassigned": unassigned})
        return {"ok": True, **_page(rows, cursor)}
    if not isinstance(device, str) or not REGISTRY_ID.fullmatch(device) or not _device_enabled(d := dr.async_get(device)):
        return {"ok": False}
    if mode == "entities":
        rows = []
        area = home_area(d)
        for e in entities.async_entries_for_device(er, device, include_disabled_entities=True):
            if e.device_id != device or not REGISTRY_ID.fullmatch(e.id) or not can(e.entity_id, "read"):
                continue
            supported = e.disabled_by is None and bool(ENTITY.fullmatch(e.entity_id))
            rows.append({"key": e.id, "entity": e.entity_id, "label": (e.name or e.original_name or e.entity_id)[:80],
                         "supported": supported, "control": supported and e.entity_id.split(".")[0] in WRITABLE
                         and can(e.entity_id, "control"), "room": entity_room(e, area),
                         **(_snapshot(hass, e.entity_id) if supported else {})})
        return {"ok": True, **_page(rows, cursor)}
    if mode == "verify":
        members = job.get("members")
        if not isinstance(members, list) or not 1 <= len(members) <= 128:
            return {"ok": False}
        for m in members:
            if not _matches(dr, er, device, m) or not can(m["entity"], "read"):
                return {"ok": False}
            if m.get("control") and (m["entity"].split(".")[0] not in WRITABLE or not can(m["entity"], "control")):
                return {"ok": False}
        return {"ok": True}
    return {"ok": False}
