"""Bind diagnostics to one active Home Assistant account."""

import probatio

from homeassistant.config_entries import ConfigFlow, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers.selector import BooleanSelector

from . import DOMAIN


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
        if user_input is not None:
            user = await self.hass.auth.async_get_user(user_input["user_id"])
            if user and user.is_active and not user.system_generated:
                return self.async_create_entry(title="HA AI Gateway", data={"user_id": user.id})
            errors["user_id"] = "invalid_user"
        return self.async_show_form(
            step_id="user", errors=errors,
            data_schema=probatio.Schema({probatio.Required("user_id"): str}),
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
