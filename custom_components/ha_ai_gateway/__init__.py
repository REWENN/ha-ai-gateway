"""Read-only HA AI Gateway tools for Home Assistant's MCP server."""

from __future__ import annotations

import re
import ssl
from pathlib import Path

import aiohttp
import probatio

from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import config_validation as cv, llm
from homeassistant.helpers.aiohttp_client import async_get_clientsession

DOMAIN = "ha_ai_gateway"
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
BASE = "https://local-ai-gateway:8444/v1"
CHECKS = ("service", "disk", "inodes", "memory", "cpu", "uptime", "failed", "https")


def _tls(directory: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=str(directory / "server.crt"))
    context.load_cert_chain(directory / "client.crt", directory / "client.key")
    return context


def _allowed(context, user_id):
    return bool(user_id and context.platform == "mcp_server" and context.context
                and context.context.user_id == user_id)


class GatewayTool(llm.Tool):
    integration = DOMAIN
    annotations = llm.ToolAnnotations(
        read_only=True, destructive=False, idempotent=True, open_world=True
    )
    name = "ha_ai_gateway__targets"
    description = "List permitted server IDs and read-only checks in HA AI Gateway."

    def __init__(self, tls, user_id):
        self.tls = tls
        self.user_id = user_id

    def request(self, args):
        if args:
            raise ValueError
        return "GET", "/targets"

    async def async_call(self, hass, tool_input, llm_context):
        if not _allowed(llm_context, self.user_id):
            return llm.ToolResult(data={"error": "forbidden"}, error=True)
        try:
            method, path = self.request(tool_input.tool_args)
        except (ValueError, TypeError, KeyError):
            return llm.ToolResult(data={"error": "invalid_arguments"}, error=True)

        try:
            async with async_get_clientsession(hass).request(
                method, BASE + path, ssl=self.tls, allow_redirects=False,
                headers={"X-Gateway-Request": "1"}, timeout=aiohttp.ClientTimeout(total=25)
            ) as response:
                if response.status not in (200, 403, 429, 502):
                    raise ValueError
                if not 0 < (response.content_length or 0) <= 65536:
                    raise ValueError
                data = await response.json()
                if method == "GET" and isinstance(data, list):
                    data = {"targets": data}
                if not isinstance(data, dict):
                    raise ValueError
                return llm.ToolResult(data=data, error=response.status != 200)
        except (aiohttp.ClientError, TimeoutError, ValueError):
            return llm.ToolResult(data={"error": "gateway_unavailable"}, error=True)


class CheckTool(GatewayTool):
    name = "ha_ai_gateway__check"
    description = (
        "Run one read-only server diagnostic. Use ha_ai_gateway__targets to find "
        "target IDs and allowed checks. service checks the configured systemd unit. "
        "Return the request UUID with the result."
    )
    parameters = probatio.Schema({
        probatio.Required("target", description="Exact target ID from the catalog"): str,
        probatio.Required("action", description="One allowed diagnostic: " + ", ".join(CHECKS)): str,
    })

    def request(self, args):
        if set(args) != {"target", "action"} or args["action"] not in CHECKS:
            raise ValueError
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", args["target"]):
            raise ValueError
        return "POST", f"/check/{args['target']}/{args['action']}"


class GatewayAPI(llm.API):
    def __init__(self, hass, tls, user_id):
        super().__init__(hass=hass, id=DOMAIN, name="HA AI Gateway")
        self.user_id = user_id
        self.tools = [GatewayTool(tls, user_id), CheckTool(tls, user_id)]

    async def async_get_api_instance(self, llm_context):
        visible = _allowed(llm_context, self.user_id)
        return llm.APIInstance(
            api=self, llm_context=llm_context, api_prompt="",
            tools=list(self.tools) if visible else [],
        )


async def async_setup_entry(hass, entry):
    try:
        tls = await hass.async_add_executor_job(_tls, Path(hass.config.path(DOMAIN)))
    except OSError as err:
        raise ConfigEntryNotReady("Check HA AI Gateway certificates") from err
    api = GatewayAPI(hass, tls, entry.data["user_id"])
    entry.async_on_unload(llm.async_register_api(hass, api))


async def async_unload_entry(hass, entry):
    """Home Assistant runs the registered unload callback."""
