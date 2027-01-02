#!/usr/bin/python3 -IB
"""Retire AZ Hub. Never recursively delete a tree, execute a saved shell config or flush a ruleset."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import sqlite3
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import urlsplit

SRC = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(SRC / "overlay/bin"), str(SRC / "vless")]
import az_access
import az_backup as backup
import az_clients as clients
import az_kmod
import az_paths
import az_ovpn_events as events
import az_ovpn_speed as speed
import safe_update
from awg_archive import require

# Use the reviewed templates shipped with this command even on older installations.
sys.path.remove(str(backup.VLESS_CODE))

SYSTEM = Path("/etc/systemd/system")
DEST = Path("/opt/antizapret-awg")
BIN = Path("/usr/local/bin")
STORE = Path("/var/backups/az-hub")
PENDING = STORE / ".uninstall-pending"
QUEUES = Path("/run/az-hub/speed/owned")
AWG = {"2": ("antizapret-awg", "vpn-awg"), "3": ("antizapret-awg3", "vpn-awg3"),
       "31": ("az-awg31", "vpn-awg31")}
CONFIRM = "REMOVE AZ HUB"


class RemovalHub(backup.Hub):
    @contextlib.contextmanager
    def locked(self):
        # A periodic traffic poll may hold a writer lock for a fraction of a
        # second. Retry acquisition only, never repeat the operation itself.
        deadline = time.monotonic() + 8
        with contextlib.ExitStack() as stack:
            while True:
                try:
                    stack.enter_context(super().locked())
                    break
                except backup.BackupBusy as exc:
                    if time.monotonic() >= deadline:
                        raise ValueError("Сервер занят. Дождитесь окончания операции и повторите удаление.") from exc
                    time.sleep(0.25)
            yield


def run(*cmd, data=None):
    result = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=100)
    require(not result.returncode, "Ошибка команды " + " ".join(cmd))
    return result.stdout.strip()


def exists(path):
    return path.is_symlink() or path.exists()


def safe(path):
    require(path.is_absolute() and path.parent.resolve() == path.parent and ".." not in path.parts,
            f"Небезопасный путь {path}")


def stamp(path):
    safe(path)
    if path.is_symlink():
        return "link:" + os.readlink(path)
    require(path.is_file() and path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o022,
            f"Проверьте владельца и права {path}")
    return backup.digest(path)


def inventory(root):
    data = clients.inspect(root)
    require(not data["issues"], "Неполная инвентаризация клиентов. Проверьте диагностику AZ Hub")
    groups = clients.load(az_paths.data(root / "opt/antizapret-awg") / clients.STORE.name)
    cards = clients.cards(data, groups)
    stock, layer = [], []
    for row in data["records"]:
        target = stock if row["source"].split("/")[0] in ("wg", "openvpn") else layer
        target.append((row["source"], row["name"], row["ref"]))
    for key, group in groups.items():
        modes = (group.get("access") or {}).get("disabled_modes", [])
        if not (clients.closed(group) or modes or group.get("connections") or group.get("deleting")):
            continue
        profiles = cards.get(key, {}).get("profiles", [])
        require(len(profiles) == len(group["refs"]), "Не все ограниченные профили найдены")
        for row in profiles:
            if row["source"].split("/")[0] in ("wg", "openvpn"):
                require(not clients.closed(group) and not group.get("deleting") and
                        not set(clients.disabled_modes(group, row)).intersection(clients.profile_modes(row)),
                        "Сначала решите вопрос блокировки штатного клиента " + row["name"])
    for directory in ("ccd", "ccd2"):
        for path in (root / "etc/openvpn/server" / directory).glob("*"):
            require(not az_access.owned(path), "Активен запрет OpenVPN " + path.name)
    return dict(stock=sorted(stock), layer=sorted(layer),
                cards=sorted((k, v["revision"]) for k, v in cards.items()),
                shares=sum(bool(item.get("share")) for item in groups.values()))


class Plan:
    def __init__(self):
        self.files = {}
        self.units = {}
        self.ovpn = []
        self.interfaces = []
        self.web = False
        self.vless = False
        self.queues = []
        self.notes = []
        self.mutable = []
        self.clients = {}
        self.stock_files = {}

    def add(self, path, *expected, mutable=False):
        if not exists(path):
            return
        value = stamp(path)
        require(not path.is_symlink(), f"Вместо файла обнаружена символьная ссылка {path}")
        require(not expected or path.read_bytes() in [
            e.encode() if isinstance(e, str) else e for e in expected],
            f"Файл изменён или чужой {path}. Не удаляйте его вручную. Сверьте с версией установки.")
        if mutable:
            self.mutable.append(str(path))
        else:
            self.files[str(path)] = value

    def link(self, path, target):
        if exists(path):
            if path.is_symlink() and Path(os.path.normpath(path.parent / os.readlink(path))) == target:
                self.files[str(path)] = stamp(path)
            else:
                self.notes.append(f"Сохранить сторонний файл {path}")

    def unit(self, name, *expected):
        path = SYSTEM / name
        if exists(path):
            self.add(path, *expected)
            if "@." not in name:
                self.units[name] = str(path)

    def common(self):
        import az_bot_runtime
        for name in az_bot_runtime.UNITS:
            if name == az_bot_runtime.TRANSPORT:
                current = SYSTEM / name
                if exists(current):
                    require(current.is_file() and not current.is_symlink() and
                            az_bot_runtime.matches((SRC / "bot" / name).read_text(), current.read_text()),
                            f"Проверьте изменённую службу {current}")
                    self.unit(name, current.read_bytes())
            else:
                template = (SRC / "overlay/systemd" / name).read_bytes()
                if name == "az-hub-reader@.service":
                    # Exact template before volatile timing counters, never a partial policy.
                    previous = template.replace(b"RuntimeDirectory=az-hub/metrics\nRuntimeDirectoryMode=0700\n"
                                                b"RuntimeDirectoryPreserve=yes\n", b"")
                    self.unit(name, template, previous)
                else:
                    self.unit(name, template)
        for path in sorted((SRC / "bot").glob("awg-*.*")):
            if path.suffix in (".service", ".timer"):
                current = SYSTEM / path.name
                if path.name == "awg-stats.service":
                    # The AWG layer uses its venv. Standalone tools use system Python.
                    template = path.read_bytes()
                    self.unit(path.name, template, az_paths.system_stats_unit(template))
                elif path.name == "awg-bot.service" and not current.is_symlink() and current.is_file():
                    service = current.read_bytes()
                    require(az_bot_runtime.matches(path.read_text(), service.decode("utf-8", "replace")),
                            f"Проверьте изменённую службу {current}")
                    self.unit(path.name, service)
                else:
                    self.unit(path.name, path.read_bytes())
        for ext, text in az_access.timer_units().items():
            self.unit(az_access.UNIT + "." + ext, text)
        for path in az_access.code_dropins(SYSTEM):
            policy = az_access.existing_policy(path)
            if policy is not None:
                self.add(path, policy)
        for ext, text, legacy in zip((".service", ".timer"), safe_update.recovery_units(),
                                     safe_update.recovery_units(legacy=True)):
            self.unit(safe_update.WATCH + ext, text, legacy)
        for dev in events.TUNNELS:
            if exists(events.dropin(dev)) or exists(speed.dropin(dev)):
                self.add(events.dropin(dev), events.settings(dev))
                self.add(speed.dropin(dev), *(speed.override(p) for p in speed.PROGRAMS))
                self.ovpn.append(f"openvpn-server@{dev}.service")
        self.add(speed.DISABLED, speed.OPT_OUT)
        if not speed.old_hook(speed.HOOK):
            self.add(speed.HOOK, speed.CLIENT)
        else:
            self.add(speed.HOOK)
        self.unit(speed.UNIT + ".socket", speed.LISTENER, speed.OLD_LISTENER)
        self.unit(speed.UNIT + "@.service", speed.WORKER, speed.OLD_WORKER)

    def exports(self, folder, service, server):
        """Retire only exports belonging to this server and one of its peers."""
        keys = {backup.awg.field(block, "PublicKey")
                for block in re.split(r"(?mi)^\s*\[Peer\]", server)[1:]}
        public = None
        for path in sorted(folder.glob("*-am.conf")):
            safe(path)
            require(path.name.startswith(service + "-") and not path.is_symlink(),
                    f"Неизвестный файл клиента {path}")
            self.add(path)
            text = path.read_text()
            public = public or backup.awg.pubkey(server)
            require(backup.awg.field(text, "PublicKey") == public and backup.awg.pubkey(text) in keys,
                    f"Не подтверждена принадлежность профиля {path}")
            stem = path.name.removesuffix("-am.conf")
            for suffix in (".vpn", ".png", "-vpn.png", ".conf.png", ".vpn.png"):
                extra = folder / (stem + suffix)
                if exists(extra):
                    require(not extra.is_symlink() and extra.is_file(), f"Проверьте файл {extra}")
                    with extra.open("rb") as stream:
                        prefix = b"vpn://" if suffix == ".vpn" else b"\x89PNG\r\n\x1a\n"
                        require(stream.read(len(prefix)) == prefix, f"Неизвестный формат {extra}")
                    self.add(extra)

    def awg(self, hub):
        tree = SRC / "overlay/systemd"
        reintegrate = "antizapret.service.d/awg-reintegrate.conf"
        self.add(SYSTEM / reintegrate, (tree / reintegrate).read_bytes())
        if not hub.awg:
            return
        safe(hub.etc / "services.env")
        config = backup.awg.env(hub.etc / "services.env")
        require(config.get("MODE") == "parallel", "Неизвестная схема AWG. Проверьте services.env")
        names, (slots, _, kmod) = backup.layout(hub.etc)
        require(slots, "Не найдены интерфейсы AZ Hub")
        for slot in slots:
            for (service, iface, port, _), expected in zip(backup.awg.interfaces(config, slot), AWG[slot]):
                require(iface == expected, "Неизвестный интерфейс AWG")
                path = hub.etc / (iface + ".conf")
                text = path.read_text()
                require(backup.awg.field(text, "ListenPort") == config[port] and
                        not re.search(r"(?im)^\s*(?:PreUp|PreDown|PostUp|PostDown|SaveConfig|DNS)\s*=", text),
                        f"Нестандартные команды или порт в {path}")
                if slot == "2" or kmod == "1":
                    name = f"awg-quick@{iface}.service"
                    self.units[name] = "/usr/lib/systemd/system/awg-quick@.service"
                    self.add(SYSTEM / (name + ".d/override.conf"),
                             (tree / "awg-quick@.service.d/override.conf").read_bytes())
                else:
                    name = f"awg3@{iface}.service"
                    self.unit("awg3@.service", (tree / "awg3@.service").read_bytes())
                    require(str(SYSTEM / "awg3@.service") in self.files, "Нет шаблона AWG 3")
                    self.units[name] = str(SYSTEM / "awg3@.service")
                    require(backup.awg.env(path.with_suffix(".env")).get("NAT") == "0",
                            "Не подтверждён режим AntiZapret для " + iface)
                self.exports(hub.dest / "clients" / service, service, text)
                self.interfaces.append(iface)
                if Path("/sys/class/net", iface).exists():
                    key = backup.awg.field(text, "PrivateKey")
                    require(run("awg", "pubkey", data=key + "\n") == run("awg", "show", iface, "public-key")
                            and active(name), "Не подтверждён владелец интерфейса " + iface)
        for name in sorted(names):
            self.add(hub.etc / name)
        self.notes.append("Сохранить общие пакеты, модуль ядра и настройки Knot без подтверждённого авторства")

    def https(self, hub):
        import https_socket
        import page_setup as page
        import units
        import network
        for path, data, _ in https_socket.artifacts(SYSTEM):
            self.add(path, data)
        self.add(*safe_update.legacy_https_drop(SYSTEM))
        if hub.v.exists():
            self.vless = True
            for name, body in units.units(backup.read(hub.v)).items():
                legacy = body.replace("feed.py --wait-ready", "feed.py").replace("OnBootSec=2s", "OnBootSec=8s")
                legacy = legacy.replace("Wants=network-online.target\nAfter=network-online.target antizapret.service",
                                        "After=antizapret.service") if name == "az-vless-sync.service" else legacy
                self.unit(name, body, legacy)
            if network.OWNER.exists():
                network.owned()
            else:
                require(not any(network.present()), "Не подтверждён владелец сети VLESS")
            self.link(BIN / "az-vless", Path("/opt/antizapret-vless/current/manage.py"))
            require(str(BIN / "az-vless") in self.files, "Не подтверждена команда az-vless")
            current = Path("/opt/antizapret-vless/current")
            if exists(current):
                require(current.is_symlink() and current.resolve().parent == current.parent and
                        current.resolve().name.startswith("release-"), "Проверьте каталог VLESS")
                self.files[str(current)] = stamp(current)
            for name in ("state.json", "server.json", "feed.json", "reserved.json", "active.json", "resolv.conf"):
                self.add(hub.v.parent / name, mutable=True)
        for path in SYSTEM.glob("az-vless-*"):
            if path.suffix in (".service", ".socket", ".timer"):
                require(str(path) in self.files, f"Неизвестная служба {path.name}")
        require(not exists(SYSTEM / "az-vless.service") or self.vless, "Не найдены настройки VLESS")
        self.unit(page.SOCKET, page.SOCKET_UNIT)
        self.unit("az-hub-page@.service", page.SERVICE)
        if hub.page.exists():
            policy = backup.read(hub.page)
            require(policy == {"enabled": False} or isinstance(policy.get("managed"), bool),
                    "Неизвестный формат страницы")
            self.add(hub.page)
        for name in ("appearance.json", "geo-mode", "geo-period", "no-geo"):
            self.add(hub.page.parent / name)
        if str(SYSTEM / page.SOCKET) in self.files:
            # Remove generated web assets only if identical. Preserve custom branding.
            for path, (content, _) in page.files({"managed": False}).items():
                if path.parent != page.APP or not path.is_file():
                    continue
                managed = page.https.SITE.exists() and page.BASE.exists()
                if path.suffix == ".conf" and not managed:
                    continue  # An external nginx may still include the snippets.
                if managed and path.name == "nginx.conf":
                    self.add(path, content, page.GUIDE_INCLUDE, content + b"\n" + page.GUIDE_INCLUDE)
                elif path.read_bytes() == content:
                    self.add(path, content)
        if not (hub.page.exists() or self.vless or (page.BASE.exists() and page.SOCKET in self.units)):
            return
        if page.BASE.exists() and page.https.SITE.exists():
            base = page.BASE.read_text().strip()
            host = urlsplit(base).hostname
            require(host and base.startswith("https://"), "Проверьте адрес подписки")
            body = page.https.SITE.read_bytes()
            page.managed_site(base, body)
            self.add(page.https.SITE, body)
            front, _ = page.page_style.front_plan(host, False)
            if front is not None:
                self.add(page.page_style.FRONT, front)
            self.add(page.BASE)
            self.add(page.https.SITE.with_name("az-http.conf"),
                     *page.http_sites(host))
            # managed_guide also installs a standalone home page without /connect/.
            home = (SRC / "vless/home-nginx.conf").read_bytes()
            self.add(page.LOCATION, home, (SRC / "vless/page-nginx.conf").read_bytes() + b"\n" + home)
            self.add(page.BASE.parent / "guard/standalone.conf",
                     "if (!-f /etc/systemd/system/az-vless-feed.socket) { return 404; }\n")
            self.add(Path("/etc/letsencrypt/renewal-hooks/deploy/az-nginx"),
                     "#!/bin/sh\nset -eu\n/usr/sbin/nginx -t\n/usr/bin/systemctl reload nginx\n")
            run("nginx", "-t")
            self.web = True
        elif hub.page.exists() and backup.read(hub.page).get("managed"):
            raise ValueError("Не найден управляемый сайт nginx")
        else:
            self.notes.append("Проверьте внешние настройки HTTPS. Они останутся без изменений")

    def tools(self, hub):
        for name, file in (("awg-client", "client-awg.sh"), ("awg-doctor", "awg-doctor.sh"),
                           ("awg-backup", "awg-backup.sh"), ("awg-obfuscation", "awg-obfuscation.sh"),
                           ("az-hub", "az_schedule.py")):
            self.link(BIN / name, DEST / file)
        if not (hub.awg or hub.v.exists() or hub.reg.exists() or hub.page.exists()
                or str(SYSTEM / "awg-bot.service") in self.files or (DEST / ".layer-rev").is_file()):
            return
        for hook in az_kmod.hooks(SYSTEM.parent.parent):
            if exists(hook):
                expected, _ = az_kmod.hook_spec(hook)
                if not hook.is_symlink() and hook.is_file() and hook.read_bytes() == expected:
                    self.add(hook, expected)
                else:
                    self.notes.append(f"Сохранить сторонний файл {hook}")
        updater = BIN / "az-awg2-update"
        if exists(updater):
            if stamp(updater) in (backup.digest(SRC / "update.sh"),
                                  "de3d908ad9b4792256dbc56b04709eaec03fd05854b8c6888292cd0987f9a7f1"):
                self.add(updater)
            else:
                self.notes.append(f"Сохранить изменённый {updater}")
        self.data_files(hub)
        # A page-only install uses just a small subset of the shared helpers.
        if not (hub.awg or hub.v.exists() or hub.reg.exists() or (DEST / ".layer-rev").is_file()
                or str(SYSTEM / "awg-bot.service") in self.files):
            for name in ("az_paths.py", "az_identity.py", *az_paths.REGISTRY_MODULES, *az_paths.MT_DELIVERY_MODULES,
                         "az_clients.py", "az_access.py",
                         "az_quota.py", "az_speed.py", "az_queues.py", "az_ovpn_speed.py", "az_vless_speed.py",
                         "az_share.py", "az_router.py"):
                path = DEST / name
                source = SRC / "overlay/bin" / path.name
                if path.is_file() and path.read_bytes() == source.read_bytes():
                    self.add(path, source.read_bytes())
            return
        for path in sorted(set(safe_update.rollback.targets(DEST)) | {DEST / "hub_update.py"}):
            if (path.is_relative_to(DEST) and path != DEST / az_paths.MARKER
                    and not (path.parent == DEST and az_paths.managed(path.name))):
                self.add(path)

    def data_files(self, hub):
        state = az_paths.data(DEST)
        if state != DEST:
            marker = DEST / az_paths.MARKER
            require(marker.stat().st_mode & 0o777 == 0o600, f"Проверьте права {marker}")
            self.add(marker, b"1\n")
        for path in (hub.reg, state / "access-status.json", state / "expiry.tsv", hub.db):
            self.add(path, mutable=True)
        # Never move an entire data directory. Exported profiles are checked
        # against peers separately. Keep undo vaults, unrelated files and
        # writer locks in place. SQLite sidecars are collected after stop.
        if state.exists():
            for path in sorted(state.iterdir()):
                name = path.name
                if (not az_paths.managed(name) or name == "clients" or name.startswith(".before-restore-")
                        or name.endswith(".lock") or name.startswith("stats.db-") or str(path) in self.mutable):
                    continue
                self.add(path)

    def dependencies(self):
        if str(SYSTEM / "awg3@.service") in self.files:
            for option in ("list-units", "list-unit-files"):
                rows = run("systemctl", option, "--all", "--plain", "--no-legend", "--no-pager", "awg3@*.service")
                for row in rows.splitlines():
                    unit = row.split()[0]
                    require(unit == "awg3@.service" or unit in self.units, "Шаблон AWG 3 нужен " + unit)
        for name in self.ovpn:
            if active(name):
                for key in ("BoundBy", "ConsistsOf", "PropagatesStopTo", "RequiredBy"):
                    require(not run("systemctl", "show", name, "-p", key, "--value"),
                            "От OpenVPN зависят другие службы. Проверьте " + name)
        for name, source in self.units.items():
            properties = dict(line.split("=", 1) for line in run(
                "systemctl", "show", name, "-p",
                "FragmentPath,DropInPaths,RequiredBy,BoundBy,ConsistsOf,PropagatesStopTo,NeedDaemonReload"
            ).splitlines())
            require(properties["FragmentPath"] == source and properties["NeedDaemonReload"] == "no",
                    "Проверьте загруженную службу " + name)
            for path in properties["DropInPaths"].split():
                require(path in self.files, "Сторонняя настройка службы " + path)
            for key in ("RequiredBy", "BoundBy", "ConsistsOf", "PropagatesStopTo"):
                for other in properties.get(key, "").split():
                    require(other in self.units, f"От {name} зависит {other}")
        for path in sorted(SYSTEM.glob("*.*/*")):
            if path.parent.suffix in (".wants", ".requires") and path.name in self.units:
                require(path.is_symlink() and path.resolve() == Path(self.units[path.name]).resolve(),
                        f"Проверьте запуск {path}")
                self.files[str(path)] = stamp(path)


def active(unit):
    return run("systemctl", "show", "-p", "ActiveState", "--value", unit) in ("active", "activating", "reloading")


def check_awg_mode(hub):
    """Old installs share WireGuard interfaces or redirects with stock AntiZapret."""
    if not hub.awg:
        return
    path = hub.etc / "services.env"
    require(not path.is_symlink(), "Ссылка вместо services.env")
    stamp(path)
    config = backup.awg.env(path)
    mode = config.get("MODE")
    if mode == "parallel":
        return
    if mode is None and (config.get("AZ_IFACE"), config.get("VPN_IFACE")) == ("antizapret", "vpn"):
        mode = "replace"
    require(mode in ("keep", "replace"), "Неизвестная схема AWG. Проверьте services.env")
    reason = ("AmneziaWG заменяет штатный WireGuard. Изменятся порт и адрес AWG."
              if mode == "replace" else "AmneziaWG использует порты перенаправления WireGuard. Изменится порт AWG.")
    raise ValueError(f"Старая установка AWG ({mode}). {reason}\n"
                     "1. Сохраните вне VPS снимок сервера и текущие конфиги.\n"
                     "2. В каталоге проекта выполните bash install.sh --migrate и подтвердите переход в parallel.\n"
                     "3. Проверьте штатный WireGuard. Для продолжения работы AWG выдайте обновлённые конфиги.\n"
                     "4. Повторите bash install.sh --uninstall --plan. Удаление не начато.")


def discover(hub):
    for path in (hub.code / az_paths.TRANSFER, safe_update.JOURNAL / "pending.json", hub.v.parent / "pending.json",
                 hub.etc / ".restore-in-progress", hub.etc / ".migrate-in-progress",
                 Path("/var/lib/az-hub/recovery/state.json"), SYSTEM / "awg-resume.service"):
        require(not exists(path), f"Сначала завершите установку, обновление или восстановление ({path})")
    check_awg_mode(hub)
    result = Plan()
    result.common()
    result.awg(hub)
    result.https(hub)
    result.tools(hub)
    if not result.files and not result.mutable:
        return result
    require(hub.awg or hub.v.exists() or hub.page.exists() or hub.style.exists() or hub.reg.exists(),
            "Для этой неполной установки нельзя создать штатный архив AZ Hub")
    result.clients = inventory(hub.root)
    for path in (hub.root / "etc/wireguard/antizapret.conf", hub.root / "etc/wireguard/vpn.conf",
                 hub.root / "etc/openvpn/easyrsa3/pki/index.txt"):
        if path.is_file():
            result.stock_files[str(path)] = backup.digest(path)
    result.dependencies()
    if "table inet az_hub_access" in run("nft", "list", "tables").splitlines():
        raise ValueError("Активны правила ограничения доступа az_hub_access. Проверьте блокировки")
    result.queues = sorted(p.stem for p in QUEUES.glob("*.json"))
    for name in result.queues:
        require(re.fullmatch("[0-9a-f]{20}", name), "Неизвестная очередь скорости")
    for unit in ("az-hub-scheduled-backup.service", "az-hub-prune.service", "az-hub-update.service"):
        require(not active(unit), "Дождитесь завершения " + unit)
    hook = Path("/root/antizapret/custom-up.sh")
    if result.interfaces and hook.is_file() and b"awg-reintegrate" in hook.read_bytes():
        require(hook.read_bytes().count(HOOK) == 1, "Проверьте изменённый хук custom-up.sh")
        result.add(hook)
    return result


HOOK = ("\n# AntiZapret-AWG: самовосстановление слоя AmneziaWG после обновления\n"
        "/opt/antizapret-awg/awg-reintegrate.sh >/dev/null 2>&1 &\n").encode()
CUSTOM = Path("/root/antizapret/custom-up.sh")


def verify(folder, password=""):
    import az_stock
    import restore_guide
    receipt = folder / "restore.txt"
    hashes = [stamp(receipt)]
    for name, digest, count in restore_guide.read(receipt).values():
        path = folder / name
        require(count == 1 and stamp(path) == digest, f"Не совпала SHA256 {name}")
        with tempfile.TemporaryDirectory() as tmp:
            plain = az_stock.open_stock(path, Path(tmp), password)
            with tarfile.open(plain, "r:gz") as archive:
                require(archive.next() is not None, "Пустой архив " + name)
        hashes.append(digest)
    return hashes


def summary(plan):
    print("AZ Hub · предварительный план удаления")
    if not plan.clients:
        print("Активных компонентов AZ Hub не найдено.")
        return
    for category, label in (("stock", "Сохранятся WG и OpenVPN AntiZapret"),
                            ("layer", "Отключатся AWG и VLESS")):
        rows = plan.clients[category]
        print(f"{label} · профилей {len(rows)}")
        for source, name, _ in rows:
            print("  ", name, "·", source)
    if plan.vless or "az-hub-page.socket" in plan.units:
        print("Прекратят работу подписки и страницы AZ Hub. Общих ссылок ·", plan.clients["shares"])
    print("Сроки, квоты, скорость и автоудаление AZ Hub перестанут действовать для штатных клиентов.")
    print("Остановить службы и таймеры")
    for unit in sorted(plan.units):
        print("  ", unit)
    if plan.ovpn:
        print("Снять обработчики OpenVPN. Подключения к активным экземплярам ненадолго прервутся")
        print("  ", ", ".join(plan.ovpn))
    if plan.web:
        print("Перечитать nginx после проверки. Сертификаты сохранятся.")
    print("Снять очереди скорости ·", len(plan.queues))
    if str(CUSTOM) in plan.files:
        print("Снять только отмеченный вызов AZ Hub из custom-up.sh")
    for note in plan.notes:
        print(note)
    print("Перенос файлов AZ Hub в", STORE, "·", len(plan.files) + len(plan.mutable))
    print("Перед подтверждением будут созданы архивы AntiZapret и AZ Hub с инструкцией restore.txt.")
    print("Базы, ключи и клиентские данные сохранятся. Штатный AntiZapret не переустанавливается.")


def change_hook(path, saved):
    import shutil
    data = path.read_bytes()
    require(data.count(HOOK) == 1, "Изменился custom-up.sh")
    shutil.copy2(path, saved)
    with saved.open("rb") as copy:
        os.fsync(copy.fileno())
    safe_update.sync_dir(saved.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data.replace(HOOK, b"", 1))
        os.fchown(tmp.fileno(), path.stat().st_uid, path.stat().st_gid)
        tmp.flush()
        shutil.copystat(path, tmp.name)
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


def relocate(directory, files):
    for name, expected in files.items():
        path = Path(name)
        saved = directory / path.relative_to("/")
        safe(saved)
        require(stamp(path) == expected and not exists(saved), f"Изменён файл {path}")
        saved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path == CUSTOM:
            change_hook(path, saved)
        else:
            path.rename(saved)
        safe_update.sync_dir(saved.parent)
        safe_update.sync_dir(path.parent)


def restore_files(directory, files):
    for name, expected in reversed(list(files.items())):
        path = Path(name)
        saved = directory / path.relative_to("/")
        safe(saved)
        if not exists(saved):
            continue
        require(stamp(saved) == expected, f"Изменена сохранённая копия {name}")
        safe(path)
        if path == CUSTOM:
            if stamp(path) == expected:
                continue
            require(stamp(path) == hashlib.sha256(saved.read_bytes().replace(HOOK, b"", 1)).hexdigest(),
                    "Сохраните изменения custom-up.sh перед откатом")
        else:
            require(not exists(path), f"Откат не перезапишет новый файл {path}")
        saved.rename(path)
        safe_update.sync_dir(path.parent)


def refresh(state):
    run("systemctl", "daemon-reload")
    if state["web"]:
        run("nginx", "-t")
        if active("nginx.service"):
            run("systemctl", "reload", "nginx.service")
    if state["ovpn"]:
        run("systemctl", "restart", *state["ovpn"])
        require(all(active(u) for u in state["ovpn"]), "Проверьте OpenVPN")


def finish(folder, label):
    path = folder.with_name(label + "-" + os.urandom(4).hex())
    folder.rename(path)
    safe_update.sync_dir(path.parent)
    print("Журнал и сохранённые файлы", path)


def recover(folder, state):
    restore_files(folder / "files", state["files"])
    run("systemctl", "daemon-reload")
    if state["running"]:
        run("systemctl", "start", *state["running"])
    refresh(state)
    finish(folder, "rollback")


def protected(plan):
    import host_guard
    before = host_guard.snapshot()
    feed = (host_guard.FEED_SOCKET in plan.units and before.get("feed")
            and str(SYSTEM / "az-vless-feed@.service") in plan.files)
    if feed:
        before["ports"].pop("tcp " + host_guard.FEED_ADDRESS, None)
    before["units"] = [name for name in before["units"] if name not in plan.units
                       and not (feed and host_guard.FEED_REQUEST.fullmatch(name))]
    # verify() also checks socket activation independently of the unit and port
    # lists. Keep those checks for every listener outside the verified plan.
    for field, unit, _ in host_guard.ACTIVATED:
        if unit in plan.units:
            keys = before.pop(field, None)
            if keys:
                for key in ([keys] if isinstance(keys, str) else keys):
                    before["ports"].pop(key, None)
    # Preserve stock DNS, SSH, WG/OpenVPN and other applications. The web
    # listeners of the managed server, Xray and AWG may legitimately disappear.
    ports = {"tcp": set(), "udp": set()}
    for iface in plan.interfaces:
        if Path("/sys/class/net", iface).exists():
            ports["udp"].add(run("awg", "show", iface, "listen-port"))
    if plan.web:
        for name in ("az-http.conf", "az-tls.conf", "az-hub-public.conf"):
            path = Path("/etc/nginx/conf.d") / name
            if str(path) in plan.files:
                ports["tcp"].update(re.findall(r"(?m)^\s*listen (\d+)\b", path.read_text()))
    before["ports"] = {k: v for k, v in before["ports"].items()
                       if k.rsplit(":", 1)[-1] not in ports.get(k.split()[0], set())}
    return before


def apply(plan, folder, hub):
    import host_guard
    before = protected(plan)
    running = [n for n in plan.units if active(n) and not n.endswith(("-sync.service", "-stats.service",
                                                                   "-expire.service", "-access.service"))]
    state = dict(running=running, web=plan.web,
                 ovpn=[u for u in plan.ovpn if active(u)], files=plan.files.copy())
    journal = folder / "journal.json"
    backup.awg.atomic(journal, json.dumps(state).encode())
    try:
        # Release writer locks before any restart. VLESS net-up and stats take the same locks.
        with hub.locked():
            check_filesystem(plan)
            require(vars(discover(hub)) == vars(plan), "План изменился. Просмотрите его заново")
            folder.rename(PENDING)
            safe_update.sync_dir(STORE)
            # Keep the last handlers available until their sockets and timers are stopped.
            sources = [u for u in plan.units if u.endswith((".timer", ".socket")) or u == "awg-bot.service"]
            if sources:
                run("systemctl", "stop", *sources)
            workers = [u for u in plan.units if u not in sources and u.startswith(("awg-stats", "awg-expire",
                       "az-hub-access", "az-vless-sync", "awg-reintegrate", safe_update.WATCH))]
            if workers:
                run("systemctl", "stop", *workers)
            require(inventory(Path("/")) == plan.clients, "Изменились клиенты после подтверждения")
            if plan.queues or (QUEUES.parent / "boot.json").exists():
                import az_queues
                with az_queues.network_lock():
                    az_queues.boot_release(set())
                    for key in plan.queues:
                        az_queues.detach(key)
            require(not list(QUEUES.glob("*.json")), "Изменились очереди скорости")
            targets = [u for u in plan.units if u not in sources + workers]
            if targets:
                run("systemctl", "stop", *targets)
            if plan.vless:
                import network
                if network.OWNER.exists():
                    network.down()
                require(not any(network.present()), "Проверьте остановку сети VLESS")
            require(not any(Path("/sys/class/net", i).exists() for i in plan.interfaces),
                    "Не все интерфейсы AZ Hub остановлены")
            require(not any(active(u) for u in plan.units), "Остались работающие службы AZ Hub")
            for name in [*plan.mutable, *(str(hub.db) + ext for ext in ("-wal", "-shm", "-journal") if str(hub.db) in plan.mutable)]:
                path = Path(name)
                if exists(path):
                    state["files"][name] = stamp(path)
            backup.awg.atomic(PENDING / journal.name, json.dumps(state).encode())
            safe_update.sync_dir(PENDING)
            relocate(PENDING / "files", state["files"])
        refresh(state)
        host_guard.verify(before)
        if plan.web:
            import https_reinstall
            state["nginx_after"] = https_reinstall.signature()
            backup.awg.atomic(PENDING / journal.name, json.dumps(state).encode())
            safe_update.sync_dir(PENDING)
        for name, digest in plan.stock_files.items():
            require(backup.digest(Path(name)) == digest, f"Изменились данные AntiZapret {name}")
    except BaseException as error:
        if not PENDING.exists():
            raise
        print("Удаление прервано. Возвращаю перемещённые файлы и службы.")
        try:
            recover(PENDING, state)
        except Exception as failure:
            raise ValueError(f"{error}\nНе удалось завершить откат. {failure}") from failure
        raise
    finish(PENDING, "uninstall")
    print("AZ Hub отключён и удалён. Проверены штатные службы, порты и DNS.")


def confirm(phrase):
    return input("Для подтверждения введите " + phrase + " и нажмите Enter\n> ") == phrase


def check_filesystem(plan):
    # Rollback also renames the saved custom-up.sh back into place. Check its
    # filesystem too, even though saving that particular file uses copy2().
    destination = next(p for p in (STORE, *STORE.parents) if p.exists())
    device = destination.stat().st_dev
    for name in [*plan.files, *plan.mutable]:
        require(Path(name).lstat().st_dev == device,
                f"Архив и {name} на разных файловых системах. Перенос остановлен")


def main(args):
    import az_stock
    require(os.geteuid() == 0, "Нужен root")
    safe(PENDING)
    if exists(STORE):
        require(STORE.is_dir() and STORE.stat().st_uid == os.getuid() and not STORE.stat().st_mode & 0o077,
                f"Проверьте права на {STORE}")
    if exists(PENDING):
        require(args.rollback, "Незавершённое удаление")
        safe(PENDING / "journal.json")
        require(not (PENDING / "journal.json").is_symlink() and PENDING.stat().st_uid == 0 and not PENDING.stat().st_mode & 0o077, "Проверьте журнал отката")
        stamp(PENDING / "journal.json")
        state = backup.read(PENDING / "journal.json")
        print("Вернуть файлы и запустить ранее активные службы из", PENDING)
        if sys.stdin.isatty() and confirm("RESTORE AZ HUB"):
            recover(PENDING, state)
            return
        raise ValueError("Откат отменён")
    require(not args.rollback, "Нет незавершённого удаления")
    for marker in ("whatsapp.json", "whatsapp-pending.json"):
        require(not exists(Path("/var/lib/az-hub/components") / marker),
                "Сначала отключите «Звонки WhatsApp» в Компонентах или завершите откат")
    hub = RemovalHub(Path("/"))
    plan = discover(hub)
    summary(plan)
    if not plan.clients:
        return
    check_filesystem(plan)
    if args.plan:
        return
    require(sys.stdin.isatty(), "Удаление требует интерактивного терминала. Для просмотра используйте --plan")
    az_stock.private_directory(STORE)
    check_filesystem(plan)
    try:
        password = az_stock.password()
        folder = backup.bundle(hub, password)
    except backup.BackupBusy as exc:
        raise ValueError("Штатная копия занята. Повторите после завершения операции AntiZapret.") from exc
    hashes = verify(folder, password)
    print("Оба архива проверены. Скопируйте комплект за пределы сервера до подтверждения.")
    if not confirm(CONFIRM):
        print("Удаление отменено. Резервные копии сохранены.")
        return
    require(verify(folder, password) == hashes, "Изменились архивы или инструкция")
    require(vars(discover(hub)) == vars(plan), "План изменился. Просмотрите его заново")
    stage = Path(tempfile.mkdtemp(prefix=".uninstall-", dir=STORE))
    apply(plan, stage, hub)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Безопасное удаление AZ Hub", allow_abbrev=False)
    options = cli.add_mutually_exclusive_group()
    options.add_argument("--plan", action="store_true", help="Только показать план")
    options.add_argument("--rollback", action="store_true", help="Отменить прерванное удаление")
    os.umask(0o077)
    try:
        # A directory lock avoids creating a lock file in the read-only plan.
        fd = os.open("/run", os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        main(cli.parse_args())
    except (KeyboardInterrupt, EOFError):
        sys.exit("Операция прервана")
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error, subprocess.SubprocessError, tarfile.TarError) as exc:
        if exists(PENDING):
            print("Для возврата файлов выполните из копии проекта bash install.sh --uninstall --rollback",
                  file=sys.stderr)
        sys.exit("Остановлено. " + str(exc))
