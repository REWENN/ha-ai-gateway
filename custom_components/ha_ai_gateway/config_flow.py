"""Bind diagnostics to one active Home Assistant account."""

import probatio

from homeassistant.config_entries import ConfigFlow

from . import DOMAIN


class GatewayFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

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
