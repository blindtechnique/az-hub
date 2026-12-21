# AZ Hub quick start

AZ Hub manages OpenVPN, WireGuard, AmneziaWG and VLESS clients on an AntiZapret server. The console and Telegram bot use Russian. The default commands use the stable `main` branch.

The current stable release is **1.5.1**. The [bot](demo.html), [console](console.html) and [connection page](connect.html) demos also preview **1.6.0** features under development in `alpha`. There is no separate stable 1.6.0 release planned. Use a test server for `alpha`. Once it has migrated its data directory, the updater blocks switching back to 1.5.1 or earlier.

## Before you start

Use an IPv4-accessible server with SSH and a working provider console. Ubuntu 24.04 on amd64 is recommended. Run the commands as root. Keep an existing SSH session open and store backups outside the server. If AZ Hub is already installed, follow the [update guide](update.md) instead of cloning over it.

## AntiZapret is already installed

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

## Testing the alpha features

- **Telegram self-service** is off by default. As the bot owner, enable **Компоненты → Клиентское меню**. Invite an existing client from their card and verify their numeric Telegram ID before confirming. The client can then use `/my`. File downloads, access to the connection link and public requests for first access each have their own permissions. [Client menu guide](client-menu.md).
- **INCY** can import VLESS and AmneziaWG as one subscription. Publish both on the same connection page, allow the Happ/INCY subscription without HWID binding and allow the AmneziaWG configuration file. Select one profile at a time and keep its DNS and routes. **AmneziaVPN** imports each key separately. [App and sharing settings](clients.md#incy-и-amneziavpn).

[Russian manual](README.md) · [Backup and recovery](hub-backup.md) · [Private security reports](https://github.com/blindtechnique/az-hub/security/advisories/new)
