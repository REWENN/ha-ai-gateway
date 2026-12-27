# HA AI Gateway

Use Home Assistant’s MCP server to check devices, SSH servers, websites and Keenetic routers. Review proposed changes in the dashboard before they run.

1. Install the matching custom integration and restart Home Assistant Core.
2. Start this app, open its web UI and select **Generate code**. Enter the code in [integration setup](https://my.home-assistant.io/redirect/config_flow_start/?domain=ha_ai_gateway) within five minutes and select your MCP user.
3. Add a temperature sensor in **Read only** mode, test the connection and select the HA AI Gateway tool set in HA’s MCP settings.

The language selector offers English and Russian. Keep full access off until you have reviewed each device’s permissions. Full access can allow software installation, configuration changes or arbitrary router commands. A full SSH session is a separate permission.

[English guide](https://github.com/REWENN/ha-ai-gateway/blob/main/GUIDE.md) · [Screenshots](https://github.com/REWENN/ha-ai-gateway#screenshots)

## Русский

Проверяйте домашние серверы, сайты и устройства из чата с ИИ-ассистентом. Шлюз связывает ваш MCP-клиент с Home Assistant. Вы выбираете доступные устройства и решаете, какие изменения можно выполнить.

## Что умеет приложение

- Проверяет диски, память и службы Linux или NAS по SSH. По умолчанию достаточно одного логина и ключа или пароля. Раздельные учётные записи доступны в расширенных настройках SSH.
- Проверяет HTTPS, срок сертификата сайта и ответ API.
- Читает датчики HA и управляет выбранными светильниками, вентиляторами и переключателями.
- Показывает заявки на изменения и администрирование HA. Сверьте параметры и подтвердите или отклоните действие в течение 10 минут.
- По вашему разрешению открывает отдельный SSH-сеанс. Вся история команд доступна в панели в пределах последних 200 событий.

## Первый запуск

1. Установите [интеграцию в Marketplace](https://my.home-assistant.io/redirect/marketplace_repository/?owner=REWENN&repository=ha-ai-gateway&category=integration) или [через HACS](https://my.home-assistant.io/redirect/hacs_repository/?owner=REWENN&repository=ha-ai-gateway&category=integration) и перезапустите Home Assistant. У приложения и интеграции должна совпадать версия.
2. Запустите приложение, откройте веб-интерфейс и скопируйте код. [Настройте интеграцию](https://my.home-assistant.io/redirect/config_flow_start/?domain=ha_ai_gateway), указав код и пользователя MCP.
3. Добавьте датчик в разделе «Устройства» и нажмите «Проверить связь». В настройках MCP выберите набор HA AI Gateway и для начала оставьте «Только чтение».
4. В подключённом чате попросите показать каталог устройств и прочитать датчик.

У каждого устройства свои права. Общий переключатель полного доступа по умолчанию выключен. Для обычных проверок он не нужен.

[Пошаговая установка](https://github.com/REWENN/ha-ai-gateway/blob/main/INSTALL.md) · [Подключение чата](https://github.com/REWENN/ha-ai-gateway/blob/main/MCP.md) · [Устройства и права](https://github.com/REWENN/ha-ai-gateway/blob/main/DEVICES.md)
