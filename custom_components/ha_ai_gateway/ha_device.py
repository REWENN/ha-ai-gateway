"""Owner-only HA registry discovery and validation for explicit device grants."""
from __future__ import annotations

import re

REGISTRY_ID = re.compile(r"[a-f0-9]{32}")
ENTITY = re.compile(r"(light|switch|fan|input_boolean|sensor|binary_sensor)\.[a-z0-9_]{1,100}")
WRITABLE = {"light", "switch", "fan", "input_boolean"}
PAGE_SIZE = 24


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
    after = sorted((r for r in rows if r["key"] > cursor), key=lambda r: r["key"])
    return {"rows": after[:PAGE_SIZE], "next": after[PAGE_SIZE - 1]["key"] if len(after) > PAGE_SIZE else None}


async def registry_job(hass, entry, job):
    """Run on the already-paired worker; not a public MCP inventory tool."""
    from homeassistant.helpers import device_registry as devices, entity_registry as entities

    user = await hass.auth.async_get_user(entry.data["user_id"])
    if not user or not user.is_active:
        return {"ok": False}
    mode, device, cursor = job.get("view"), job.get("device"), job.get("cursor", "")
    if not isinstance(cursor, str) or cursor and not REGISTRY_ID.fullmatch(cursor):
        return {"ok": False}
    dr, er = devices.async_get(hass), entities.async_get(hass)
    can = user.permissions.check_entity
    if mode == "devices":
        accessible = {e.device_id for e in er.entities.values() if e.device_id and can(e.entity_id, "read")}
        rows = ({"key": d.id, "label": (d.name_by_user or d.name or d.id)[:80]}
                for key in accessible if _device_enabled(d := dr.async_get(key)) and REGISTRY_ID.fullmatch(d.id))
        return {"ok": True, **_page(rows, cursor)}
    if not isinstance(device, str) or not REGISTRY_ID.fullmatch(device) or not _device_enabled(dr.async_get(device)):
        return {"ok": False}
    if mode == "entities":
        rows = []
        for e in entities.async_entries_for_device(er, device, include_disabled_entities=True):
            if e.device_id != device or not REGISTRY_ID.fullmatch(e.id) or not can(e.entity_id, "read"):
                continue
            supported = e.disabled_by is None and bool(ENTITY.fullmatch(e.entity_id))
            rows.append({"key": e.id, "entity": e.entity_id, "label": (e.name or e.original_name or e.entity_id)[:80],
                         "supported": supported, "control": supported and e.entity_id.split(".")[0] in WRITABLE
                         and can(e.entity_id, "control")})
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
