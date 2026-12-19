# AZ Hub quick start

AZ Hub manages OpenVPN, WireGuard, AmneziaWG and VLESS clients on an AntiZapret server. The console and Telegram bot use Russian. The default commands use the stable `main` branch.

## Before you start

Use an IPv4-accessible server with SSH and a working provider console. Ubuntu 24.04 on amd64 is recommended. Run the commands as root. Keep an existing SSH session open and store backups outside the server. If AZ Hub is already installed, follow the [update guide](update.md) instead of cloning over it.

## AntiZapret is already installed

```bash
apt-get update && apt-get install -y git &&
git clone --branch main --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub &&
cd /root/az-hub && bash install.sh
```

Review the components and port changes before accepting. A service restart may interrupt connections.

### Install a specific release

For a first installation on an existing AntiZapret server, use this block instead of the previous one to install exactly v1.5.0. Use a fresh directory. If the commit check fails, the installer will not run.

```bash
apt-get update && apt-get install -y git &&
git clone --depth 1 --branch v1.5.0 --single-branch https://github.com/blindtechnique/az-hub.git /root/az-hub-1.5.0 &&
cd /root/az-hub-1.5.0 &&
test "$(git rev-parse HEAD)" = a493b501f5ed9fb7302860455828fb905925bc06 &&
git switch -c main &&
bash install.sh
```

The v1.5.0 installer reads the branch name. Creating a local `main` branch keeps the verified commit checked out and selects published stable releases for future updates.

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

## Upgrading to 1.5.0

Keep both archives, all parts and `restore.txt` off the server. Store the password separately. Automatic server backups use a separate password. Check the [migration steps](update.md#переход-с-121-на-150) and [backup guide](hub-backup.md#какой-пароль-понадобится) before switching servers.

## First client

Run `az-hub` as root. Select **Клиенты** (Clients) → **Создать клиента** (Create client). In Telegram, use `/start` if you installed the optional bot. **Назад** means Back, **Отмена** means Cancel. Treat configuration files, subscription URLs and QR codes as credentials.

[Russian manual](README.md) · [Backup and recovery](hub-backup.md) · [Private security reports](https://github.com/blindtechnique/az-hub/security/advisories/new)
