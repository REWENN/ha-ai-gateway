"""Bind diagnostics to one active Home Assistant account."""

from http.client import HTTPException
from pathlib import Path

import probatio

from homeassistant.config_entries import ConfigFlow, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers.selector import (
    BooleanSelector, SelectSelector, SelectSelectorConfig, TextSelector, TextSelectorConfig, TextSelectorType,
)

from . import DOMAIN, _credentials
from .pairing import enroll


class GatewayFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return GatewayOptions()

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        errors = {}
        users = [u for u in await self.hass.auth.async_get_users()
                 if u.is_active and not u.system_generated]
        directory = Path(self.hass.config.path(DOMAIN))
        if user_input is not None:
            user = next((u for u in users if u.id == user_input.get("user_id")), None)
            if user is None:
                errors["user_id"] = "invalid_user"
            else:
                code = (user_input.get("code") or "").strip()
                data = {"user_id": user.id}
                try:
                    if code:
                        data["host"] = await self.hass.async_add_executor_job(enroll, directory, code)
                        data["paired"] = True
                    elif not await self.hass.async_add_executor_job((directory / "client.key").exists):
                        raise ValueError
                    await self.hass.async_add_executor_job(_credentials, directory)
                except (OSError, ValueError, HTTPException, KeyError, TypeError):
                    errors["code"] = "pair_failed"
                else:
                    return self.async_create_entry(title="HA AI Gateway", data=data)
        choices = [{"value": u.id, "label": (u.name or "HA") + " · " + u.id[-6:]} for u in users]
        return self.async_show_form(
            step_id="user", errors=errors,
            data_schema=probatio.Schema({
                probatio.Required("user_id"): SelectSelector(SelectSelectorConfig(options=choices)),
                probatio.Optional("code"): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            }),
        )


class GatewayOptions(OptionsFlow):
    async def async_step_init(self, user_input=None):
        entry = self.config_entry
        errors = {}
        if user_input is not None:
            if user_input.get("full_access") is not True:
                return self.async_create_entry(title="", data={"full_access": False})
            user = await self.hass.auth.async_get_user(entry.data["user_id"])
            if user and user.is_active and user.is_admin:
                return await self.async_step_confirm()
            errors["base"] = "admin_required"
        return self.async_show_form(
            step_id="init", errors=errors, data_schema=probatio.Schema({
                probatio.Required("full_access", default=entry.options.get("full_access", False)): BooleanSelector()
            }),
        )

    async def async_step_confirm(self, user_input=None):
        if user_input is not None:
            return self.async_create_entry(title="", data={"full_access": True})
        return self.async_show_form(step_id="confirm", data_schema=probatio.Schema({}))
