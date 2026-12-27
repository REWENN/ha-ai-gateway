# HA AI Gateway 0.12.0 · English guide

[Русская инструкция](INSTALL.md) · [Устройства](DEVICES.md) · [MCP](MCP.md)

The custom integration provides tools through Home Assistant’s MCP server. The companion app runs checks, stores connection details and shows requests for approval. Install both components on the same Home Assistant OS system. You need administrator access, Core 2026.12 or later, and an amd64 or aarch64 machine.

## Install and pair

1. Install the integration from [Marketplace](https://my.home-assistant.io/redirect/marketplace_repository/?owner=REWENN&repository=ha-ai-gateway&category=integration) or [HACS](https://my.home-assistant.io/redirect/hacs_repository/?owner=REWENN&repository=ha-ai-gateway&category=integration). If asked for a custom repository, select **Integration** and use `https://github.com/REWENN/ha-ai-gateway`. Restart Home Assistant Core.
2. [Add the app repository](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FREWENN%2Fha-ai-gateway) or add the same URL under **Settings → Apps → App store → Repositories**. Install HA AI Gateway. Enable start on boot, start the app and open the web UI.
3. Choose **English** or **Русский** at the top of the page. The app starts in Russian for Russian browsers and English otherwise. Your selection is saved in this browser when local storage is available. HA’s integration dialogs follow the language in your HA profile.
4. Select **Generate code** and copy the one-time code. Within five minutes, [open integration setup](https://my.home-assistant.io/redirect/config_flow_start/?domain=ha_ai_gateway), paste the code and select the HA account used by your MCP client. Keep pairing codes, passwords and keys out of chat. The HA administrator who generates the code owns the app dashboard.
5. Open **Devices → Add device**, choose **Home Assistant entity**, enter a name and a unique MCP ID such as `office_temp`, then paste a real sensor ID from HA. Leave **Read only** selected, save and click **Test connection**.

### Manual installation

For a clean local installation, use the packaged `ha-ai-gateway-0.12.0.zip` under [Release assets](https://github.com/REWENN/ha-ai-gateway/releases/tag/0.12.0). Verify the SHA-256 checksum before extracting. Copy `config/custom_components/ha_ai_gateway` to `/config/custom_components/ha_ai_gateway` and `addons/ai_gateway` to `/addons/ai_gateway`. Restart Core, reload the app store and install the local app. Continue from step 3. Local copies require manual updates. Use one installation method per component.

## Connect an MCP client

In HA, open **Settings → System → AI → Model Context Protocol** and select the **HA AI Gateway** tool set for the main URL. Start with read-only access. Copy the main URL from HA into a client supporting Streamable HTTP and authorize it using the same HA user. The client needs network access to that URL. Keep the app’s internal ports private.

Refresh the tool list in the client and try this request.

> Use ha_ai_gateway__targets to list my devices, then use ha_ai_gateway__check to read office_temp. Do not make any changes.

An empty catalog means you can reach the gateway. Add a device or check its visibility. If the gateway tools are missing, verify the tool set, MCP user and client permissions. If the panel reports a version mismatch, update both components and restart Core.

## Choose permissions

| Mode | What the assistant can do |
| --- | --- |
| Read only | Run the checks exposed for that device. HA administration stays closed on a read-only Home Assistant card. |
| Approval required | Propose a change. Review the exact target, command or parameters in **Requests**. Approve or reject within ten minutes. |
| Direct access | With global full access enabled and the linked administrator authorized, run the operations enabled on that card without approval. |

To allow requests, enable write-capable MCP tools for the intended client. Global full access in the integration is separate from the per-device settings. Review other clients linked to that account before enabling it.

- **Home Assistant**. Administration covers integrations, community packages, apps, configuration files, automations, dashboards, backups and Core restarts. Full administration can install code and affect devices with separate card restrictions. Some providers require interactive sign-in.
- **Linux and NAS**. Set the SSH host, port and username. Verify the host public key over a trusted channel. A full SSH session allows arbitrary commands with the login’s privileges. Choose an expiry. Automatic restoration requires a key and explicit opt-in. Disconnect from the card to revoke restoration.
- **Keenetic**. Use the web interface hostname without a path, a trusted HTTPS certificate and a dedicated account. HTTP is available only for a private LAN IPv4 address and leaves traffic unencrypted. Use `router`, `firmware`, `interfaces`, `clients`, `wifi`, `mesh` and `vpn` to check status. In approval mode, review one CLI line at a time. Full CLI access allows any command available to the account. Keep a fallback connection before changing network settings.
- **Websites and APIs**. Choose a read-only endpoint. Checks report TLS and HTTP status. The response body stays out of MCP.

Use `ha_ai_gateway__request` for approval and `ha_ai_gateway__status` with the request UUID to check progress. Only use `ha_ai_gateway__execute` when the catalog explicitly allows the requested action. Verify outcomes before retrying interrupted operations. Data returned by devices and files can contain sensitive or misleading content. Treat it as untrusted.

## Updates and recovery

Back up the app data and HA configuration. Keep backups private. Stored device passwords can be unencrypted, and SSH activity includes command text. Close full sessions and resolve requests before maintenance. Update both components, restart the app and Core, then check a read-only device. Preserve app data, certificates and keys. Pair again only if necessary.

For an early build already labeled 0.12.0, the version number alone may not trigger an update. Refresh the repository, rebuild the app from the published source and redownload the integration at the release tag. For a local installation, replace the two code directories from the release package. Verify that the language selector appears.
