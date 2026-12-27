<img src="ai_gateway/logo.png" width="320" alt="HA AI Gateway">

# HA AI Gateway for Home Assistant

Ask your assistant how much disk space is left on your NAS, what the temperature is at home, or whether your web server is responding. If a change is needed, the assistant can propose it. You can review the parameters and decide whether to approve it in Home Assistant.

We built HA AI Gateway to manage home infrastructure from a single conversation. The gateway stores connection credentials locally. Your MCP client does not need your SSH keys or device passwords. The assistant can discover available devices and invoke tools through [Home Assistant's native MCP server](https://www.home-assistant.io/integrations/mcp_server/). Results return to your MCP client. Desktop Commander is optional.

**Version 0.12.0** · [Latest release](https://github.com/REWENN/ha-ai-gateway/releases/latest) · [Changelog](ai_gateway/CHANGELOG.md)

[English setup guide](GUIDE.md) · [Инструкция на русском](INSTALL.md) · [Screenshots](#screenshots)

**English and Russian** are built in. Use the language selector in the pairing screen or device dashboard. The dashboard remembers your choice in the browser.

## Screenshots

Review a proposed dashboard change before it runs. All screenshots use fictional devices and example data.

![Home Assistant approval request for a Garden dashboard](docs/images/approval.png)

| Devices and permissions | Keenetic router settings |
| --- | --- |
| [![Device dashboard](docs/images/devices.png)](docs/images/devices.png) | [![Keenetic router settings](docs/images/router.png)](docs/images/router.png) |

[Pairing screen](docs/images/pairing.png) · [Панель на русском](docs/images/devices-ru.png)

## Install without a ZIP file

You need Home Assistant OS on amd64 or aarch64, Home Assistant Core 2026.12 or later, and administrator access. Install matching versions of both components.

1. **Install the integration.** It adds the MCP tools. Open [Marketplace](https://my.home-assistant.io/redirect/marketplace_repository/?owner=REWENN&repository=ha-ai-gateway&category=integration) or [HACS](https://my.home-assistant.io/redirect/hacs_repository/?owner=REWENN&repository=ha-ai-gateway&category=integration), install the integration and restart Home Assistant.
2. **Install the app.** It runs checks and displays approval requests. [Add the repository to the Home Assistant app store](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FREWENN%2Fha-ai-gateway), find **HA AI Gateway**, install it, start it and open its web interface.
3. **Pair the components.** Copy the one-time code from the app and [open the integration setup](https://my.home-assistant.io/redirect/config_flow_start/?domain=ha_ai_gateway). Enter the code within five minutes and select the MCP user.
4. **Verify the connection.** Add a Home Assistant entity such as a temperature sensor in the dashboard. Keep it in read-only mode. Select the **HA AI Gateway** tool set for the main MCP URL and connect your client with the same user account.

[Installation and pairing](GUIDE.md#install-and-pair) · [Device permissions](GUIDE.md#choose-permissions) · [Connect a chat client](GUIDE.md#connect-an-mcp-client) · [Русская документация](INSTALL.md)

[Dynamic DNS for the Home Assistant outbound SSH address](remote/SOURCE_DDNS.md) helps the gateway confirm a new home IP address with your VPS. The wizard in the device card guides you through the process and tests connectivity without making changes. It leaves the firewall and fallback access intact. If the app and integration support different features, the dashboard shows which component needs an update.

## What you can ask your assistant

| Request | How it works |
| --- | --- |
| “Check disk space and memory on my NAS.” | Connect to a Linux server or NAS over SSH using a key or password. You can also check CPU load, uptime, systemd services, errors and free inodes. |
| “When does the website certificate expire?” | Check HTTPS connectivity, certificate expiry and response time. For API checks you can configure a path and Basic or Bearer authentication. |
| “Read the temperature and suggest turning on the fan.” | Add the sensor and the fan. Choose the permitted fan actions and require approval. |
| “Prepare a change to an automation.” | Enable administrative requests on the Home Assistant card. Available operations depend on the native HA tools. The dashboard shows the proposed tool call and parameters before you decide. |
| “Update a test file.” | Install the [remote handler](ai_gateway/DOCS.md) on your server and allow specific files or commands. Review the old and proposed text in the request. |

Start with “Show my HA AI Gateway devices and available checks. Do not change anything.” Then name the device and the check you want to run.

## Manage Home Assistant from MCP

Version 0.12.0 adds direct KeeneticOS router support. Add a **Keenetic · RCI** device in the gateway to inspect router status, firmware, interfaces, clients, Wi-Fi, Mesh and VPN. Choose read-only checks, owner approval for each CLI command, or full CLI access with the configured account. See the [device guide](DEVICES.md) and [MCP examples](MCP.md).

Version 0.11.0 exposes seven tools under `ha_ai_gateway__` for integrations, Marketplace or HACS, Supervisor apps, configuration files, automations, dashboards and system maintenance. Ask the assistant to call `help` on the relevant tool first. Clients with a cached tool list can use `ha_ai_gateway__ha_tools` and `ha_ai_gateway__ha_call` as described in the [MCP guide](MCP.md). External sign-in and provider consent can still require a browser.

**Before upgrading**, review the Home Assistant card. With full administration enabled, every MCP client linked to that administrator can install third-party code, modify configuration files and restart Core immediately. Choose approval mode to review individual requests. Back up before making changes and keep secrets out of tool inputs and logs.

## Who approves changes?

Read-only access is the default. In **Require approval in HA** mode, the owner can approve a single call or reject it in the app. Requests expire after ten minutes. In **Without confirmation** mode, permitted operations run immediately when the global full-access switch is on.

**Set up each new server once.** Enter the username and select a key or password. Checks, named operations and full sessions share one account by default. The server account determines operating system privileges. The gateway limits which actions are available through MCP. For a separate maintenance login, open **Configure → Advanced SSH settings → Separate accounts**. Existing servers retain their separate login settings after an upgrade.

**Full access · SSH** permits arbitrary commands with the selected account's privileges for 15 minutes, one hour, or until manually disabled. Check-specific permissions do not limit this mode. Home Assistant administration is configured separately and may affect entities outside your device cards. Keep passwords out of chat messages and command text.

Key-based sessions set to **Until manually disabled** can optionally reopen after Core or the app restarts. This is off by default. Reconnection requires the global switch, unchanged credentials and a confirmed source address when DDNS is configured. Clients must fetch a fresh session ID. Closing the session manually cancels restoration. The **Check sudo** button tests `sudo -n id -u` without changing server permissions.

## Supported clients and models

**The gateway does not require an OpenAI API key.** Select a model in your preferred client. The client must be able to connect to Home Assistant's MCP server, and the model must support tool calls. The gateway does not run models or send requests to model providers.

| Client | Verification status |
| --- | --- |
| ChatGPT / Dot | Earlier versions of the gateway were tested with a sensor read, SSH diagnostics, an approval request and a command on a test SSH server. |
| [Claude and Claude Code](https://www.home-assistant.io/integrations/mcp_server/#example-claude) | Home Assistant documents how to connect both clients to MCP. Neither has been tested with this gateway yet. |
| [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/) | Supports remote MCP servers over HTTP. Not yet tested with this gateway. |
| Local models through [Open WebUI](https://docs.openwebui.com/features/tools/mcp/) | The client supports MCP and requires a model with tool calling. Individual models have not been tested with this gateway. |

**All clients connected as the same Home Assistant user share that user's permissions.** If you grant full SSH access, every one of those clients can use it. Choose trusted clients and start in read-only mode.

[Connect another client and verify access](MCP.md#проверка-клиента)

## Project layout

- `ai_gateway/gateway.mjs` provides standalone diagnostics and adapters for HTTPS, SSH and the existing pilot.
- `ai_gateway/server.mjs` serves the Home Assistant Ingress dashboard and a separate agent server. The agent server is disabled by default.
- `ai_gateway/client.mjs` is a client for a Node.js 24 container, including environments with Desktop Commander.
- `custom_components/ha_ai_gateway` contains the HA Core integration, access switch and mutual TLS channel.
- `ai_gateway/DOCS.md` covers installation, settings, limitations and shutdown.
- `test/` contains tests that run without access to production servers. The project contains no private keys or real addresses belonging to the owner.

## Try the CLI without Home Assistant

Run these commands from the project root with Node.js 24. No external npm dependencies are required. The first command lists targets. The second sends a single HTTPS HEAD request to example.org.

```sh
node ai_gateway/gateway.mjs targets.example.json
node ai_gateway/gateway.mjs targets.example.json website https
```

After the configuration file, pass a target ID and one operation from the catalog. Local CLI exit codes are 0 for success, 1 for a warning, 2 for an error, 3 for denied access and 4 for a busy target. SSH requires OpenSSH and a prepared `/config` directory. The example configuration uses a fictional SSH server.

## Tests

To regenerate the screenshots with demo data, set `HAIG_SCREENSHOTS=1` and run `node --test test/language.ui.mjs` with Playwright and Chromium installed. The test serves the app templates on loopback.

For an end-to-end pairing test, install Python's `cryptography` package and Node.js 24, then run `python -B test/pair_test.py`. The test uses temporary certificates and loopback connections.

```sh
node --test test/*.test.mjs
```

Run `python -B test/ha_device_test.py` to check the device registry and immutable bindings. For an end-to-end form test, install Playwright in your development environment with `npm install --no-save playwright` and `npx playwright install chromium`. Run `node --test test/device-picker.ui.mjs`. It opens the real Ingress interface on loopback with a test registry and does not contact your installed Home Assistant instance.

For isolated permission tests, install `probatio==0.13.0` in a separate Python 3.12+ environment and run `python -B test/access_test.py`. These tests simulate the Home Assistant API.

Run the mutual TLS checks separately in PowerShell 7.4+ with `./test/with-tls.ps1`. The script creates temporary certificates, runs servers on loopback and removes the test files afterward. It leaves the system trust store unchanged.

For SSH integration tests, run `node --test test/ssh.integration.mjs` with `ssh2@1.17.0` available. This dependency is only needed for tests. For an end-to-end check from the client through mutual TLS to OpenSSH, install the test dependency with `npm install --no-save --ignore-scripts ssh2@1.17.0` and run `./test/with-tls.ps1 -WithSsh`.

## Linux tests

Run `python3 -B test/remote_test.py` in a disposable directory to test the server component. These tests do not require access to SSH, Home Assistant or live data.
