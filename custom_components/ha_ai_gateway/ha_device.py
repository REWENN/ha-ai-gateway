"""Owner-only HA registry discovery and validation for explicit device grants."""
from __future__ import annotations

from collections import defaultdict
from operator import itemgetter
import json
import re

REGISTRY_ID = re.compile(r"[a-f0-9]{32}")
ENTITY = re.compile(r"(light|switch|fan|input_boolean|sensor|binary_sensor)\.[a-z0-9_]{1,100}")
WRITABLE = {"light", "switch", "fan", "input_boolean"}
PAGE_SIZE = 24
PAGE_BYTES = 56_000  # The paired worker accepts less than 64 KiB including its result envelope.
# At most three 80-character labels in each row, even when ASCII-escaped.
NAME_BATCH_MAX = 20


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


def _page(items, cursor, key=itemgetter("key"), render=None):
    page = []
    size = 0
    for item in sorted((x for x in items if key(x) > cursor), key=key):
        if len(page) == PAGE_SIZE:
            return {"rows": page, "next": page[-1]["key"]}
        row = render(item) if render else item
        # The worker uses ASCII-escaped JSON. Bound by bytes as well as row count.
        cost = len(json.dumps(row)) + 2
        if page and size + cost > PAGE_BYTES:
            return {"rows": page, "next": page[-1]["key"]}
        if cost > PAGE_BYTES:
            return {"ok": False}
        page.append(row)
        size += cost
    return {"rows": page, "next": None}


def _room(ar, area_id):
    area = ar.async_get_area(area_id) if area_id else None
    return {"key": area.id, "label": area.name[:80]} if area else None


def _entity_text(value):
    return " ".join(value[:80].split()) if isinstance(value, str) else ""


def _entity_label(entity):
    return _entity_text(entity.name) or _entity_text(entity.original_name) or entity.entity_id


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
        def device_row(pair):
            d, entries = pair
            area = home_area(d)
            assigned = _room(ar, area)
            rooms = {assigned["key"]: assigned} if assigned else {}
            unassigned = False
            for e in entries:
                if room := entity_room(e, area):
                    rooms[room["key"]] = room
                else:
                    unassigned = True
            return {"key": d.id, "label": (d.name_by_user or d.name or d.id)[:80],
                    "rooms": sorted(rooms.values(), key=lambda r: r["key"]), "unassigned": unassigned}

        eligible = ((d, entries) for key, entries in accessible.items()
                    if _device_enabled(d := dr.async_get(key)) and REGISTRY_ID.fullmatch(d.id))
        return {"ok": True, **_page(eligible, cursor, lambda p: p[0].id, device_row)}
    if not isinstance(device, str) or not REGISTRY_ID.fullmatch(device) or not _device_enabled(d := dr.async_get(device)):
        return {"ok": False}
    if mode == "entities":
        area = home_area(d)

        def entity_row(e):
            supported = e.disabled_by is None and bool(ENTITY.fullmatch(e.entity_id))
            return {"key": e.id, "entity": e.entity_id, "label": _entity_label(e),
                    "supported": supported, "control": supported and e.entity_id.split(".")[0] in WRITABLE
                    and can(e.entity_id, "control"), "room": entity_room(e, area),
                    **(_snapshot(hass, e.entity_id) if supported else {})}

        eligible = (e for e in entities.async_entries_for_device(er, device, include_disabled_entities=True)
                    if e.id > cursor and e.device_id == device and REGISTRY_ID.fullmatch(e.id) and can(e.entity_id, "read"))
        return {"ok": True, **_page(eligible, cursor, lambda e: e.id, entity_row)}
    if mode == "verify":
        members = job.get("members")
        # Per-frame limit only: the app verifies an arbitrary selection in successive batches.
        # Keep accepting 128 in a frame for earlier compatible app builds.
        if not isinstance(members, list) or not 1 <= len(members) <= 128:
            return {"ok": False}
        include_room = job.get("include_room") is True
        include_original = include_room and job.get("include_original_name") is True
        if include_room and len(members) > (NAME_BATCH_MAX if include_original else 48):
            return {"ok": False}
        if include_room:
            ar = areas.async_get(hass)
            device_area = getattr(devices, "async_get_effective_area_id", None)
            effective = getattr(entities, "async_get_effective_area_id", None)
            inherited = device_area(hass, d) if device_area else d.area_id
        checked = []
        for m in members:
            if not _matches(dr, er, device, m) or not can(m["entity"], "read"):
                return {"ok": False}
            if m.get("control") and (m["entity"].split(".")[0] not in WRITABLE or not can(m["entity"], "control")):
                return {"ok": False}
            if include_room:
                e = er.async_get(m["entity"])
                area = effective(hass, e) if effective else e.area_id or inherited
                room = _room(ar, area)
                row = {"key": m["key"], "entity": m["entity"], "room": room["label"] if room else None}
                label = _entity_label(e)
                if not label or label == e.entity_id:
                    # Some integrations supply a display name only on the HA state. Look
                    # it up last and only for this already verified, readable selection.
                    state = hass.states.get(e.entity_id)
                    display = state.attributes.get("friendly_name") if state else None
                    label = _entity_text(display) or label
                row["entity_label"] = label if label and label != e.entity_id else None
                if include_original:
                    # Only the verified registry entry may supply the search alias.
                    original = _entity_text(e.original_name)
                    row["entity_original_name"] = original if original and original not in (label, e.entity_id) else None
                elif row["entity_label"]:
                    # Keep earlier apps' 48 worst-case rows under the bridge envelope.
                    while len(json.dumps(row)) > 1250 and row["entity_label"]:
                        row["entity_label"] = row["entity_label"][:-1]
                    row["entity_label"] = row["entity_label"].rstrip() or None
                checked.append(row)
        return {"ok": True, **({"rows": checked} if include_room else {})}
    return {"ok": False}
