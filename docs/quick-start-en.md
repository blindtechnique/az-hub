# AZ Hub quick start

AZ Hub manages OpenVPN, WireGuard, AmneziaWG and VLESS clients on an AntiZapret server. The console and Telegram bot use Russian. The commands in this guide and on the [website](index.html#start) install `main`. The repository README follows the branch you are reading.

Try AZ Hub **1.8.0** in the [bot](demo.html), [console](console.html) and [connection page](connect.html) demos. Keep both backups and the recovery instructions off the server. Once the data directory has migrated, the updater blocks switching back to 1.5.1 or earlier.

The optional [WhatsApp calls component](console.md#звонки-whatsapp) uses a separate signed `calls-4` package. The installer skips it by default. Check compatibility before enabling it. Switching services can interrupt connections. Keep your existing OpenVPN subnet and DCO settings.

## Before you start

Use an IPv4-accessible server with SSH and a working provider console. Ubuntu 24.04 on amd64 is recommended. Run the commands as root. Keep an existing SSH session open and store backups outside the server. If AZ Hub is already installed, follow the [update guide](update.md) instead of cloning over it.

## AntiZapret is already installed

For standalone AmneziaWG on a host with stock WireGuard enabled, see [AWG 2.0 and 3.1 without AZ Hub services](adminpanel.md#отдельный-awg-для-сторонней-панели). Manage those profiles with `az-awg`. The commands below start the full AZ Hub installer.

```bash
apt-get update && apt-get install -y git &&
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh
```

Review the components and port changes before accepting. A service restart may interrupt connections.

To install a specific release, follow the [tag and commit verification instructions](installation.md#установка-по-тегу) in Russian.

## New server

The base installation changes networking and disables IPv6. It cannot be fully rolled back automatically. Check IPv4 SSH access and the provider console first.

```bash
apt-get update && apt-get install -y git &&
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh --install-base
```

After the base installation and reboot, reconnect over IPv4 and verify AntiZapret. Then run the AZ Hub installer.

```bash
cd /root/az-hub && bash install.sh
```

## Upgrading AZ Hub

Keep both archives, all parts and `restore.txt` off the server. Store the password separately. Automatic server backups use a separate password. Check the [update guide](update.md#обновление) and [backup guide](hub-backup.md#какой-пароль-понадобится) before switching servers.

## First client

Run `az-hub` as root. Select **Клиенты** (Clients) → **Создать клиента** (Create client). In Telegram, use `/start` if you installed the optional bot. **Назад** means Back, **Отмена** means Cancel. Treat configuration files, subscription URLs and QR codes as credentials.

## Client access and support

- **Telegram self-service** is off by default. As the bot owner, enable **Компоненты → Клиентское меню**. Invite an existing client from their card and verify their numeric Telegram ID before confirming. Enable public requests for first access separately. Once sharing is confirmed, `/my` and the connection page follow the same card permissions. Older links retain narrower permissions until you review and confirm the change. [Client menu guide](client-menu.md).
- **Keyboard and support.** In `/start` or `/my`, press **Показать клавиатуру** for role-specific shortcuts. Use `/keyboard` to toggle them. Clients can ask for help in `/my`. One administrator handles each conversation at a time and can refer it to a senior administrator or the owner.
- **INCY** can import VLESS and AmneziaWG as one subscription. Allow Happ and INCY for VLESS without HWID binding and INCY for AWG on the same connection page. You can leave `.conf` and JSON downloads off. The subscription itself contains the AWG key. Select one profile at a time and keep its DNS and routes. **AmneziaVPN** imports keys separately and has its own permission. [App and sharing settings](clients.md#incy-и-amneziavpn).
- **Telegram proxy.** Install and maintain MTProxyL yourself. Connect the existing installation from [Components](console.md#подключить-существующий-mtproxyl), then grant access on the client card. Review the domain warning before changing Selfmask.
- **AntiZapret updates.** Compare the [AZ Hub installation](console.html) and an [adopted installation](console.html?base=adopt) under **Обновление и канал → Обновление AntiZapret**. Download protection, staged DNS rules and the WARP reconnect switch are available only for bases installed by AZ Hub.

[Russian manual](README.md) · [Backup and recovery](hub-backup.md) · [Private security reports](https://github.com/blindtechnique/az-hub/security/advisories/new)
