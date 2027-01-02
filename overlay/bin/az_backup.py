#!/usr/bin/python3
"""AZ-Hub data backup. Never install code, certificates or stock services from a snapshot."""
import argparse
import contextlib
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import awg_archive as awg
from awg_archive import require, atomic, copy, log
import az_clients as registry
import az_paths
from az_stock import BackupBusy, reserve_backup

PROJECT = "AZ-Hub"
FORMAT = "AZ-Hub backup format=1"
ROOTS = {"hub", "awgstate", "amneziawg"}
ROOT = Path("/")
VLESS_CODE = Path("/opt/antizapret-vless/current")
# Load the recovery kit's renderer with its matching static templates before
# preferring the installed VLESS modules. Xray only ships the renderer.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "vless"))
import page_style
sys.path.insert(0, str(VLESS_CODE))


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def contents(path):
    if path.is_dir():
        return {p.relative_to(path): digest(p) for p in path.rglob("*") if p.is_file()}
    return digest(path) if path.is_file() else None


def db_copy(source, target):
    require(not source.is_symlink() and not target.is_symlink(), "Ссылка вместо базы")
    with contextlib.closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
        with contextlib.closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            require(dst.execute("PRAGMA quick_check").fetchall() == [("ok",)], "Повреждена база статистики")


def empty_db(path, *, accounts=frozenset(), after_start=False):
    """Only a checkpoint of these exact VLESS credentials can be disposable."""
    wal, shm, journal = (Path(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal"))
    if any(p.is_symlink() or (p.exists() and not p.is_file()) for p in (path, wal, shm, journal)):
        return False
    if not path.exists():
        # A read-only query can leave a zero-byte WAL and its shared-memory
        # index. Neither contains transactions. Never overwrite an orphaned log.
        return all(not log.exists() or not log.stat().st_size for log in (wal, journal))
    registered = set()
    cursors = set()
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            if name.startswith("sqlite_") or name == "geoip":
                continue
            # Old rollbacks checkpointed the retiring users after restoring
            # SQLite. Before starting Xray those rows must all be inactive.
            if accounts and name == "vless_clients":
                for client, uid, active in db.execute("SELECT name,identity,active FROM vless_clients"):
                    if active != 0 and not (after_start and active == 1):
                        return False
                    registered.add((client, uid))
                continue
            if accounts and name == "vless_cursor":
                for email, uid, up, down in db.execute("SELECT email,identity,up,down FROM vless_cursor"):
                    client, _, mode = email.partition("@")
                    if up != 0 or down != 0 or mode not in ("az", "vpn"):
                        return False
                    cursors.add((client, uid))
                continue
            require(re.fullmatch(r"\w+", name), "Неизвестная таблица статистики")
            if db.execute(f'SELECT 1 FROM "{name}" LIMIT 1').fetchone():
                return False
    return cursors <= registered and (not registered or registered == accounts)


def reset_moved_counters(db_path, config):
    """The new AWG interfaces start at zero. Keep history and unrelated peers."""
    if not config.is_dir():
        return
    peers = set()
    for iface in layout(config)[1][1]:
        text = (config / (iface + ".conf")).read_text()
        for block in re.split(r"(?im)^\s*\[Peer\]", text)[1:]:
            peers.add(awg.field(block, "PublicKey"))
    with contextlib.closing(sqlite3.connect(db_path)) as db, db:
        fields = {r[1] for r in db.execute("PRAGMA table_info(totals)")}
        if {"pubkey", "last_rx", "last_tx"} <= fields:
            db.executemany("UPDATE totals SET last_rx=0,last_tx=0 WHERE pubkey=?", [(k,) for k in peers])


def layout(etc):
    plan = awg.env(etc / "services.env")
    slots = awg.layers(etc, plan)
    names = {"services.env", "server_host"}
    network = {}
    for slot in slots:
        suffix = "" if slot == "2" else slot
        names.update("obfuscation" + suffix + ext for ext in (".env", ".meta"))
        for _, iface, port, subnet in awg.interfaces(plan, slot):
            names.update(iface + ext for ext in (".conf", ".v3", ".env"))
            network[iface] = (plan[port], plan[subnet], plan.get(port[:-4] + "DNS"))
    return names, (slots, network, plan.get("KMOD3", "0"))


class Hub:
    def __init__(self, root):
        self.root = root
        self.code = root / "opt/antizapret-awg"
        self.dest = az_paths.data(self.code)
        self.reg = self.dest / registry.STORE.name
        self.templates = self.dest / "connection-templates.json"
        self.db = self.dest / "stats.db"
        self.etc = root / "etc/amnezia/amneziawg"
        self.v = root / "etc/antizapret-vless/state.json"
        self.page = root / "etc/az-hub/page.json"
        self.style = self.page.with_name("appearance.json")
        self.key = root / az_paths.BACKUP_KEY
        self.store = root / "var/backups/az-hub"

    @property
    def awg(self):
        return (self.etc / "services.env").is_file()

    @contextlib.contextmanager
    def locked(self):
        with contextlib.ExitStack() as stack:
            def lock(path):
                require(not path.is_symlink(), "Ссылка вместо блокировки")
                handle = stack.enter_context(path.open("a"))
                reserve_backup(handle)
                return handle
            lock(self.root / "run/az-hub-backup.lock")
            components = self.root / "var/lib/az-hub/components"
            # The component worker checks our lock under its own reservation.
            # Do not create a component directory on installations without it.
            try:
                fd = os.open(components / "whatsapp.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except FileNotFoundError:
                fd = None
            if fd is not None:
                reserve_backup(stack.enter_context(os.fdopen(fd, "rb")))
            require(not os.path.lexists(components / "whatsapp-pending.json"),
                    "Сначала завершите откат компонента «Звонки WhatsApp». Дождитесь автоматического восстановления. Если оно не завершилось, проверьте службы и выполните по SSH python3 -IB /opt/antizapret-awg/az_calls.py --recover. Не удаляйте журнал отката.")
            require(not os.path.lexists(self.code / az_paths.TRANSFER) and az_paths.data(self.code) == self.dest,
                    "Сначала завершите перенос данных AZ Hub и повторите операцию")
            if self.page.parent.exists():
                lock(self.style.with_suffix(".lock"))
            if self.dest.exists():
                lock(self.reg.with_suffix(".actions.lock"))
            if any(os.path.lexists(self.root / "var/lib/az-hub" / sub / "card-move.json")
                   for sub in ("", "node-control")):
                # The action lock is held. Never snapshot, restore or uninstall
                # an intermediate state where a profile may exist on neither VPS.
                import az_move
                require(az_move.journal(self.root)["phase"] in az_move.IDLE,
                        "Сначала завершите перенос карточки через az-hub --move-vps")
            lock(self.root / "run/az-vless.lock")
            require(not (self.v.parent / "pending.json").exists() and
                    not (self.etc / ".restore-in-progress").exists() and
                    not (self.root / "var/lib/az-awg2-update/pending.json").exists(),
                    "Сначала завершите предыдущее обновление или восстановление")
            self.writers = [lock(self.root / "run/antizapret-awg.lock")]
            if self.dest.exists():
                self.writers.append(lock(self.reg.with_suffix(".lock")))
            yield

    def writer_state(self):
        names = layout(self.etc)[0] if self.awg else set()
        return (contents(self.reg), contents(self.dest / "clients"), contents(self.dest / "expiry.tsv"),
                {name: contents(self.etc / name) for name in names})

    def run_vless(self, operation, *args):
        # reserve(), systemd net-up and the traffic writer acquire the AWG lock
        # themselves. Keep VLESS serialized, including during compensation.
        for handle in reversed(self.writers):
            fcntl.flock(handle, fcntl.LOCK_UN)
        try:
            operation(*args)
        finally:
            for handle in self.writers:
                fcntl.flock(handle, fcntl.LOCK_EX)

    def snapshot(self, stage, credentials=False):
        data = stage / "hub"
        data.mkdir(parents=True)
        require(self.awg or self.v.exists() or self.page.exists() or self.style.exists() or self.reg.exists(),
                "Не найдены компоненты AZ-Hub")
        if self.awg:
            awg.snapshot(stage, self.etc, self.dest, hub_only=True, include=layout(self.etc)[0])
        registry.load(self.reg)
        if self.templates.exists():
            import az_templates
            try:
                catalog = az_templates.read_items(self.templates)
            except (OSError, ValueError, RecursionError):
                log("Шаблоны подключений не прошли проверку. Копия сохранится без шаблонов.")
            else:
                if catalog:
                    atomic(data / self.templates.name, az_templates.packed(dict(version=1, items=catalog)).encode())
        if (self.root / "var/lib/az-hub/components/mt-users.json").is_file():
            import az_mt_store as mt
            try:
                hints = mt.export_references(self.root)
            except (OSError, ValueError, TypeError, KeyError, RecursionError):
                # The optional manager must never make the VPN backup unavailable.
                log("Не удалось сверить привязки MTProxyL. Архив сохранится без подсказок прокси.")
            else:
                if hints:
                    atomic(data / mt.REFERENCES, json.dumps(hints).encode())
        contact = self.style.with_name("support-url")
        if os.path.lexists(contact):
            try:
                address = page_style.normalize_contact(page_style.contact_file(contact))
            except (OSError, ValueError):
                log("Проверьте ссылку поддержки. Архив сохранится без неё.")
            else:
                atomic(data / contact.name, (address + "\n").encode())
        for path in (self.reg, self.v, self.page, self.style, self.page.with_name("no-geo"),
                     self.page.with_name("geo-mode"), self.page.with_name("geo-period"),
                     self.code / ".layer-rev", self.code / ".layer-branch"):
            if path.exists():
                copy(path, data / path.name)
        if self.v.exists():
            saved = read(self.v)
            if any(u.get("device_binding") for u in saved.get("users", {}).values()):
                import manage
                manage.p.validate(saved)
                saved = manage.binding_snapshot(saved, self.root / "var/lib/az-hub-hwid")
                (data / self.v.name).write_bytes(manage.encode(saved))
        if credentials:
            copy(self.dest / "bot.env", data / "bot.env")
        if self.db.exists():
            db_copy(self.db, data / self.db.name)
        import recovery_info
        recovery_info.save(self, stage)
        (stage / "MANIFEST").write_text(FORMAT + "\n" + str(int(time.time())) + "\n")
        az_paths.prepare_backup_key(self.root, create=os.environ.get("AZ_HUB_RESTRICTED_WORKER") != "archive")
        awg.seal(stage, self.key, PROJECT, create_key=False)
        files = list(stage.rglob("*"))
        require(len(files) < 100000 and sum(f.stat().st_size for f in files) <= awg.LIMIT,
                "Архив превышает лимит распаковки")

    def publish(self, stage, target=None):
        if target is None:
            self.store.mkdir(mode=0o700, parents=True, exist_ok=True)
            require(not self.store.is_symlink() and not self.store.stat().st_mode & 0o077,
                    "Каталог копий должен быть закрыт для других пользователей")
            target = self.store / (time.strftime("hub-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".tar.gz")
        result = awg.publish(stage, target, True)
        print("SHA256", digest(result), flush=True)
        print(result, flush=True)
        return result

    def awg_plan(self, stage, args):
        config = stage / "amneziawg"
        require(self.awg == config.exists(), "Сначала подготовьте те же компоненты AWG")
        if not self.awg:
            return None
        names, network = layout(self.etc)
        saved_network = layout(config)[1]
        for iface, (port, subnet, _) in saved_network[1].items():
            log(f"Архив AWG · {iface} · UDP {port} · {subnet}.0/24")
        require(saved_network == network and all(p.name in names for p in config.iterdir()),
                "Не совпадают интерфейсы, версии, порты или сети AWG")
        unchanged = all(contents(config / name) == contents(self.etc / name) for name in names)
        if args.migrate:
            unchanged &= all(contents(stage / awg.STATE / name) == contents(self.dest / name)
                             for name in ("clients", "expiry.tsv"))
            for iface in network[1]:
                current = (self.etc / (iface + ".conf")).read_text()
                require(not re.search(r"(?im)^\s*\[Peer\]", current), "На цели уже есть клиенты AWG")
            require(not any((self.dest / "clients").glob("*/*-am.conf")), "На цели есть файлы клиентов AWG")
        opts = SimpleNamespace(hub_only=True, file=args.file, plan=True, telegram=False,
                               accept_clients=args.migrate, preserve_clients=not args.migrate,
                               restore_bot=False, replace_layers=False, legacy_services=None,
                               local_endpoints=False, rewrite_endpoints=False, expired_awg={})
        awg.apply(stage, self.etc, self.dest, opts)
        if unchanged:
            log("AWG совпадает. Перезапуск не нужен.")
            return None
        log("При применении интерфейсы AWG переподключатся.")
        from az_restore_guard import Guard
        opts.restore_guard = Guard(self.root, "awg")
        return opts

    def vless_plan(self, data, args):
        saved = data / self.v.name
        require(saved.exists() == self.v.exists(), "Сначала подготовьте тот же компонент VLESS")
        if not saved.exists():
            return None
        import manage
        require(manage.STATE == self.v, "Проверьте установку VLESS")
        current, new = manage.read(), read(saved)
        manage.p.validate(new)
        for key in ("host", "base", "port", "xhttp_port", "tls_port", "shared_443", "az", "vpn", "fake", "transit"):
            require(current.get(key) == new.get(key), "Сначала согласуйте настройку VLESS " + key)
        if args.migrate:
            require(not current["users"], "На цели уже есть клиенты VLESS")
            if not args.keep_links:
                for user in new["users"].values():
                    user.pop("legacy_links", None)
                    user["token"] = secrets.token_hex(32)
        else:
            # Keep live credentials, revocations, quotas and per-client options together.
            if new["users"] != current["users"]:
                log("VLESS изменился после копирования. Сохраняются текущие ключи, ссылки и ограничения.")
            known = {ref for g in registry.load(self.reg).values() for ref in g["refs"]}
            if any(manage.device_ref(new["users"][name]) in known
                   and manage.device_ref(current["users"][name]) not in known
                   for name in current["users"].keys() & new["users"].keys()):
                log("Внимание. Пара UUID VLESS изменилась вне карточки. Проверьте ограничения. "
                    "Для сверки по местной копии используйте отдельный план --relink-vless ИМЯ.")
            new["users"] = current["users"]
            for key in ("subscription_key", "private", "public", "sid", "old_ids", "next_ids", "sni", "old_sni"):
                require(current.get(key) == new.get(key), "Изменилась защита VLESS. Проверьте отдельный план az-vless restore")
            require(manage.p.listeners(current) == manage.p.listeners(new), "Изменились входы VLESS")
            report = manage.restore_report(current, new)
            require(not any(report.values()) and current["private"] == new["private"],
                    "Откат изменит доступ VLESS. Проверьте отдельный план az-vless restore")
        atomic(saved, manage.encode(new))
        opts = SimpleNamespace(cmd="restore", file=saved, plan=True, accept_clients=args.migrate, active_only=False)
        manage.main(opts)
        if new == current:
            log("VLESS совпадает. Перезапуск не нужен.")
            return None
        log("Будет применена конфигурация VLESS. Возможно переподключение.")
        users = manage.traffic_snapshot(new, "", {})["users"]
        return opts, current, frozenset((name, user["identity"]) for name, user in users.items())

    def page_plan(self, data, args):
        saved = data / self.page.name
        require(saved.exists() == self.page.exists(), "Сначала подготовьте страницу подключения")
        if not saved.exists() and not (data / self.style.name).exists():
            return None
        style = page_style
        policy = read(self.page) if self.page.exists() else {}
        if saved.exists():
            for key in ("enabled", "managed", "base"):
                require(policy.get(key) == read(saved).get(key), "Не совпадает настройка страницы " + key)
        if not policy.get("base") and (data / self.style.name).exists():
            policy = style.home_policy()
            require(policy.get("base") and (style.HOME.parent / "home-nginx.conf").is_file(),
                    "Сначала подготовьте заглушку через bash install.sh --home")
        require(not self.style.is_symlink() and style.CONFIG == self.style, "Проверьте путь оформления")
        old = style.read()
        new = style.validate(read(data / self.style.name)) if (data / self.style.name).exists() else dict(style.DEFAULT)
        require(not new["public"] or new["site"], "Проверьте шаблон главной страницы")
        if new == old:
            return None
        if new["public"] and (new["public"], new["site"]) != (old["public"], old["site"]):
            style.landing(new)  # Reject a missing template during the plan, before any changes.
        log("Оформление изменится. Публичная главная " + ("включена" if new["public"] else "выключена"))
        return policy, urlsplit(policy.get("base", "")).hostname or "", old, new

    def cards_plan(self, data, args):
        current = registry.load(self.reg)
        saved = registry.load(data / self.reg.name)
        if not args.migrate and not args.recover_cards:
            log("Сохраняются текущие карточки, ссылки, права и квоты.")
            return None
        require(not current, "Реестр назначения должен быть пустым")
        if not args.migrate:
            require(not os.path.lexists(self.reg),
                    "Реестр существует. Даже пустой реестр может означать, что все карточки удалены.")
        if not args.keep_links:
            for group in saved.values():
                group.pop("share", None)
                group["public"] = []
                group["generation"] = secrets.token_hex(12)
        log(f"Карточек {len(saved)}, общих ссылок {sum('share' in g for g in saved.values())}, "
            f"публичных описаний {sum(bool(g['public']) for g in saved.values())}")
        return saved

    def publish_cards(self, groups):
        if not groups:
            return
        import az_share
        inventory = registry.inspect(self.root)
        known = {row["ref"] for row in inventory["records"]}
        for group in groups.values():
            missing = registry.missing_refs(group, known)
            if missing:
                require(not group["public"] and not group.get("share"),
                        "У публичной карточки отсутствуют исходные профили")
                log(f"Недоступных привязок в закрытой карточке {len(missing)}. По имени не объединяю.")
            grant = group.get("share")
            if grant:
                # Withdrawing the last dedicated router key leaves a dormant
                # address. Nothing can be resolved until a new explicit grant.
                if (grant.get("items") == [] and "router_policy" in group
                        and not group["router_policy"]["devices"]):
                    continue
                # A paused VLESS account has no published feed. Its immutable
                # reference and page digest are checked again on every request.
                # Still validate every available file against its original grant.
                check = dict(group)
                # Check the original grant's source files, including those hidden
                # by a newer delivery policy. Restore the original group below.
                check.pop("wg_delivery", None)
                # This private copy never reaches disk. Disabled VLESS modes
                # may have no live feed until access is resumed.
                check.pop("connections", None)
                check.pop("access", None)
                check.pop("budget", None)
                disabled = registry.disabled_modes(group, "vless")
                paused = registry.closed(group)
                # Retain the original capability. Only skip the expired AWG
                # member if its exact key is still absent on the target.
                expired = set(group.get("expired_awg", {})) - known
                if paused or disabled or expired:
                    items = [i for i in grant["items"]
                             if not (i["ref"] in expired and i["fmt"] in ("awg", az_share.KEENETIC))
                             and (i["fmt"] != "vless" or
                                  (not paused and len(disabled) < 2 and i["mode"] not in disabled))]
                    if not items:
                        continue
                    check["share"] = dict(grant, items=items)
                resolved = az_share.resolve(self.root, grant["token"], bool(grant.get("standalone")), groups={"check":check})
                require(resolved and len(json.loads(resolved[1])["bundles"]) == len(check["share"]["items"]),
                        "Не подтверждены все права старой страницы. Повторите без --keep-links")
        self.dest.mkdir(parents=True, exist_ok=True, mode=0o700)
        restricted = any(g.get("speed") or g.get("access") or g.get("connections")
                         or g.get("budget",{}).get("limit") for g in groups.values())
        if restricted:
            registry.access_module().ensure_timer(self.root)
        registry.save(self.reg, groups)
        if restricted and self.root == Path("/"):
            registry.access_module().wake()

    def sample_restored_stats(self, database):
        # We already own both the AWG and VLESS locks. Running quota-poll
        # as a subprocess would deadlock and could write to the real DB.
        if self.root != Path("/"):
            return
        import awg_stats
        require(not awg_stats.poll(fast=True, staging=database),
                "Не удалось сверить текущие счётчики OpenVPN")
        if self.v.exists():
            import manage
            snapshot = manage.traffic_snapshot(manage.read(), *manage.quota_sample())
            awg_stats.ingest_vless(snapshot, staging=database)

    def _catalog_and_hints(self, data, cards):
        catalog = None
        if cards is not None and (data / self.templates.name).is_file():
            import az_templates
            if self.templates.exists() or self.templates.is_symlink():
                log("Сохраняются текущие шаблоны подключений.")
            else:
                items = az_templates.read_items(data / self.templates.name)
                catalog = az_templates.packed(dict(version=1, items=items)).encode()
                log(f"Будут восстановлены шаблоны подключений · {len(items)}.")
        hints = frozenset()
        if cards is not None and (data / "mt-references.json").is_file():
            import az_mt_store as mt
            hints = mt.references(data / mt.REFERENCES)
            log(f"Подсказок о прежних привязках MTProxyL — {len(hints)}. "
                "Ключи и права прокси не переносятся. Привязку подтвердите в карточке вручную.")
        return catalog, hints

    def _local_settings_plan(self, data, args):
        """Keep local consent and record the precise bytes to restore on failure."""
        privacy = self.page.with_name("no-geo")
        disable_geo = (data / "no-geo").exists() and not privacy.exists()
        period_file = privacy.with_name("geo-period")
        contact = self.style.with_name("support-url")
        saved_support = None
        if args.migrate and not os.path.lexists(contact) and (data / contact.name).exists():
            saved_support = page_style.normalize_contact(page_style.contact_file(data / contact.name))
            log("Перенос публичной ссылки поддержки на страницу подключения")
        saved_period = None
        if args.migrate and not period_file.exists() and (data / "geo-period").exists():
            saved_period = (data / "geo-period").read_bytes().strip()
            require(saved_period in (b"daily", b"weekly", b"monthly", b"off"), "Неизвестный период геобазы")
            log("Перенос расписания геобазы")
        mode_file = privacy.with_name("geo-mode")
        previous_mode = mode_file.read_bytes() if mode_file.exists() else None
        saved_mode = (data / "geo-mode").read_bytes().strip() if (data / "geo-mode").exists() else b"local"
        # A migration must never transfer consent to disclose clients' IPs.
        new_mode = None
        if saved_mode not in (b"local", b"https") and (previous_mode or b"").strip() != b"off":
            new_mode = b"off\n"
        elif args.migrate and (previous_mode or b"").strip() == b"https":
            new_mode = b"local\n"
        if new_mode:
            log("Геолокация после переноса — " + new_mode.decode().strip())
        if disable_geo:
            log("Поиск сети и города по IP будет отключён, как в архиве.")
        selected = new_mode if new_mode is not None else previous_mode
        if (not disable_geo and not privacy.exists() and os.environ.get("AZ_GEO_LOOKUP") != "0"
                and (selected is None or selected.strip() == b"local")):
            geo = self.root / "var/lib/az-hub/geo"
            try:
                folder = (geo / "current").read_text().strip()
                ready = re.fullmatch(r"db-[a-zA-Z0-9_-]+", folder) and all(
                    (geo / folder / f"GeoLite2-{kind}.mmdb").stat().st_size for kind in ("City", "ASN"))
            except (OSError, UnicodeError):
                ready = False
            if not ready:
                log("Локальные геобазы в архив не входят. После восстановления их можно скачать "
                    "в боте через Информация → Геолокация → Обновить сейчас или по SSH командой "
                    "python3 -IB /opt/antizapret-awg/az_geo.py update")
        edits = []
        if saved_support:
            edits.append((contact, (saved_support + "\n").encode(), None))
        if saved_period:
            edits.append((period_file, saved_period + b"\n", None))
        if new_mode:
            edits.append((mode_file, new_mode, previous_mode))
        if disable_geo:
            edits.append((privacy, b"", None))
        return edits

    def _apply_local_settings(self, undo, catalog, edits, style_plan):
        if catalog is not None:
            require(not self.templates.exists() and not self.templates.is_symlink(),
                    "Шаблоны изменились. Проверьте план повторно.")
            atomic(self.templates, catalog)
            undo.callback(self.templates.unlink)
        for target, content, previous in edits:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if previous is None:
                require(not os.path.lexists(target),
                        "Ссылка поддержки изменилась. Проверьте план повторно." if target.name == "support-url"
                        else "Параметры геолокации изменились. Проверьте план повторно.")
            else:
                require(not target.is_symlink() and target.read_bytes() == previous,
                        "Параметры геолокации изменились. Проверьте план повторно.")
            atomic(target, content)
            if previous is None:
                undo.callback(target.unlink)
            else:
                undo.callback(atomic, target, previous)
        if style_plan:
            policy, host, old, new = style_plan
            page_style.publish(policy, host, old, new)
            undo.callback(page_style.publish, policy, host, new, old)

    def _restore_database(self, before):
        original = before / "hub" / self.db.name
        if original.exists():
            db_copy(original, self.db)
        else:
            self.remove_new_db()

    def _restore_vless(self, undo, vless, args, transfer, access_before, before):
        from az_job_limits import check_manager
        import manage
        restore, previous, accounts = vless

        def undo_vless():
            self.run_vless(manage.apply, previous)
            # The final checkpoint runs with the writer locks released.
            # Recheck under lock and keep any traffic seen during undo.
            if transfer and args.migrate and accounts and empty_db(self.db, accounts=accounts):
                self._restore_database(before)

        check_manager()
        restore.plan = False
        self.run_vless(manage.main, restore)
        undo.callback(undo_vless)
        require(self.writer_state() == access_before and not (self.etc / ".restore-in-progress").exists(),
                "Во время запуска VLESS изменились AWG или карточки. Повторите проверку плана")
        if transfer:
            require(empty_db(self.db, accounts=accounts, after_start=True),
                    "Во время запуска VLESS появилась статистика. Перезапись запрещена")

    def _restore_statistics(self, stage, args, cards, stats, vless, undo, before):
        self.dest.mkdir(parents=True, exist_ok=True, mode=0o700)
        if args.migrate:
            reset_moved_counters(stats, stage / "amneziawg")
        elif args.recover_stats and not cards:
            groups = registry.load(self.reg)
            if any(g.get("budget", {}).get("limit") for g in groups.values()):
                adjusted = registry.quota_module().reconcile_restore(
                    self.root, groups, registry.inspect(self.root, with_peer_keys=True),
                    stats, self.sample_restored_stats)
                if adjusted:
                    log(f"Расход квоты сохранён. Профилей с поправкой счётчика — {adjusted}.")
        # The rescue snapshot and live quota sample can take time.
        # Do not arm a rollback that would overwrite a newer ledger.
        require(empty_db(self.db, accounts=vless[2] if vless else frozenset(), after_start=bool(vless)),
                "Во время восстановления появилась статистика. Перезапись запрещена")
        undo.callback(self._restore_database, before)
        db_copy(stats, self.db)

    def _restore_cards(self, args, cards, opts, hints, undo):
        if hints:
            import az_mt_store as mt
            target = self.root / mt.HINTS
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            require(target.parent.resolve() == target.parent, "Проверьте каталог данных AZ Hub")
            if not os.path.lexists(target):
                atomic(target, json.dumps(sorted(hints)).encode())
                undo.callback(target.unlink, missing_ok=True)
            else:
                log("Сохранены прежние подсказки MTProxyL на сервере.")
        if cards and opts:
            # Both the plan and the final pass may prune expired
            # peers. Only retire their exact original references.
            for (service, pubkey), deadline in opts.expired_awg.items():
                match = re.fullmatch(r"(antizapret|vpn)(3|31)?", service)
                require(match and 0 < deadline <= time.time(), "Проверьте срок AWG в архиве")
                ref = registry.fingerprint(f"awg{match[2] or '2'}/{match[1]}", pubkey)
                for group in cards.values():
                    if ref in group["refs"]:
                        group.setdefault("expired_awg", {})[ref] = deadline
        if cards:
            require(not registry.load(self.reg) and (args.migrate or not os.path.lexists(self.reg)),
                    "Во время восстановления изменились карточки. Перезапись запрещена")
            self.publish_cards(cards)

    def restore(self, stage, args):
        if not args.apply:
            return self._restore(stage, args)
        import az_metrics
        with az_metrics.measure(self.root, "restore"):
            return self._restore(stage, args)

    def _restore(self, stage, args):
        data = stage / "hub"
        if getattr(args, "map_host", None):
            require(args.migrate, "Замена адреса доступна только при переносе")
            import recovery_info
            recovery_info.remap(stage, recovery_info.mapping(args.map_host), self.code, args.keep_links)
        require((stage / "MANIFEST").read_text().splitlines()[0] == FORMAT and data.is_dir(),
                "Неподдерживаемый формат AZ-Hub")
        cards = self.cards_plan(data, args)
        catalog, hints = self._catalog_and_hints(data, cards)
        stats = data / self.db.name
        require(not args.recover_stats or stats.exists(), "В копии нет статистики")
        transfer = (args.migrate or args.recover_stats) and stats.exists()
        edits = self._local_settings_plan(data, args)
        vless = self.vless_plan(data, args)
        if transfer:
            # Only migration verifies an empty registry AND no live VLESS users.
            retry_accounts = vless[2] if args.migrate and vless else frozenset()
            require(empty_db(self.db, accounts=retry_accounts),
                    "На цели есть история статистики. Перезапись запрещена")
            with contextlib.closing(sqlite3.connect(stats.as_uri() + "?mode=ro", uri=True)) as db:
                require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "Повреждена статистика")
            log("Статистика переносится на пустую цель.")
        style_plan = self.page_plan(data, args)
        opts = self.awg_plan(stage, args)
        if args.migrate:
            log("Переезд вернёт ключи из архива, включая отозванные позднее.")
            log("Вернутся ссылки и открытые описания!" if args.keep_links else
                "Ссылки VLESS будут заменены, общие страницы закрыты, описания приватны.")
        if not transfer:
            log("Сохраняются накопленный трафик и история статистики.")
        log("Бот, сертификаты и штатный AntiZapret останутся без изменений.")
        if not args.apply:
            log("Только план. При применении права страниц повторно проверяются по восстановленным профилям.")
            return
        require(not args.migrate or args.accept_clients, "Для переезда подтвердите --accept-clients")
        if not any((cards, catalog, transfer, style_plan, opts, vless, edits, hints)):
            log("Изменений нет.")
            return
        from az_job_limits import check_manager
        check_manager()
        access_before = self.writer_state() if opts or vless or cards else None
        before = stage.parent / "before"
        self.snapshot(before)
        log("Страховочная копия на сервере")
        from az_schedule import server_password
        os.environ["BACKUP_PASS"] = server_password(self.root / "var/lib/az-hub-schedules")
        try:
            rescue = self.publish(before)
        finally:
            os.environ.pop("BACKUP_PASS", None)
        try:
            with contextlib.ExitStack() as undo:
                check_manager()
                require((access_before is None or self.writer_state() == access_before)
                        and (not vless or read(self.v) == vless[1]),
                        "Ключи или карточки изменились во время копирования. Проверьте план повторно.")
                if transfer:
                    require(empty_db(self.db, accounts=retry_accounts),
                            "Во время восстановления появилась статистика. Перезапись запрещена")
                self._apply_local_settings(undo, catalog, edits, style_plan)
                if vless:
                    self._restore_vless(undo, vless, args, transfer, access_before, before)

                def finish():
                    # AWG must still be able to roll back when a later check fails.
                    check_manager()
                    if transfer:
                        self._restore_statistics(stage, args, cards, stats, vless, undo, before)
                    check_manager()
                    self._restore_cards(args, cards, opts, hints, undo)

                if opts:
                    opts.plan = False
                    awg.apply(stage, self.etc, self.dest, opts, finish=finish)
                else:
                    finish()
                undo.pop_all()
        except BaseException:
            log(f"Восстановление не завершено. Проверьте службы, Доктор и сообщения отката. Копия {rescue}")
            raise
        log("Восстановление завершено. Проверьте Доктор и подключения.")

    def remove_new_db(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            Path(str(self.db) + suffix).unlink(missing_ok=True)


def scheduled_bundle(hub, keep=7):
    """Only rotate complete sets created in the scheduler's private namespace."""
    import az_stock
    import shutil
    store = hub.store
    dest = store / "scheduled"
    receipts = store / ".stock-issued"
    for path in (store, dest, receipts):
        az_stock.private_directory(path)
    with tempfile.TemporaryDirectory(dir=dest) as work:
        try:
            hub.store = Path(work)
            from az_schedule import server_password
            kit = bundle(hub, server_password(hub.root / "var/lib/az-hub-schedules"))
            for receipt in (hub.store / ".stock-issued").iterdir():
                (receipts / receipt.name).touch(mode=0o600)
            target = dest / kit.name
            kit.rename(target)
        finally:
            hub.store = store
    old = [p for p in dest.iterdir() if p != target and re.fullmatch(r"set-\d{8}-\d{6}-[a-f0-9]{8}", p.name)
           and not p.is_symlink() and (p / "restore.txt").is_file()]
    for path in sorted(old, key=lambda p: p.stat().st_mtime, reverse=True)[keep - 1:]:
        shutil.rmtree(path)
    print(target)
    return target


def old_update_context(lock=Path("/run/az-hub-components.lock")):
    """1.2 update_install passes its existing components lock but no --for-update."""
    if sys.stdin.isatty() or os.environ.get("BACKUP_PASS"):
        return False
    project = Path(__file__).resolve().parents[2]
    if project.name != "repo" or not project.parent.name.startswith("az-hub-update-"):
        return False
    for fd in Path("/proc/self/fd").iterdir():
        with contextlib.suppress(OSError):
            if fd.samefile(lock) and re.search(r"\bFLOCK\s+ADVISORY\s+WRITE\b", Path("/proc/self/fdinfo", fd.name).read_text()):
                return True
    return False


def sync_path(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def bundle(hub, password=None, *, old_update=False):
    import az_stock
    import restore_guide
    require(not os.path.lexists(hub.root / "var/lib/az-hub/components/whatsapp-pending.json"),
            "Сначала завершите откат компонента «Звонки WhatsApp». Дождитесь автоматического восстановления. Если оно не завершилось, проверьте службы и выполните по SSH python3 -IB /opt/antizapret-awg/az_calls.py --recover. Не удаляйте журнал отката.")
    az_stock.private_directory(hub.store)
    lock = Path(os.environ.get("AWG_CLIENT_SH_LOCK", str(hub.root / "run/antizapret-client.lock")))
    password = password or az_stock.password()
    stock, stock_hash = az_stock.export(hub.root / "root/antizapret", hub.store, lock, password)
    print("Копия AntiZapret", stock, flush=True)
    # Keep both originals available independently, including after a partial failure.
    os.environ["BACKUP_PASS"] = password
    archive = execute(hub, parser().parse_args(["backup", "--encrypt"]))
    names = {"stock": stock.name, "hub": archive.name}
    if old_update:
        # Only the transition set uses this order of suffixes. The old validator
        # enumerates *.tar.gz. Never give the native installer an encrypted backup-*.
        names = {k: v.removesuffix(".tar.gz.enc").replace("backup-", "stock-", 1) + ".enc.tar.gz"
                 for k, v in names.items()}
    records = {"stock": (names["stock"], stock_hash, 1), "hub": (names["hub"], digest(archive), 1)}
    versions = []
    rev = hub.code / ".layer-rev"
    if rev.is_file():
        versions.append("AZ Hub · " + time.strftime("%Y%m%d%H%M", time.gmtime(rev.stat().st_mtime)))
    xray = hub.root / "opt/antizapret-vless/current/xray"
    if xray.is_file():
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            output = subprocess.check_output([xray, "version"], text=True, timeout=3)
            if match := re.match(r"Xray ([\w.-]+)", output):
                versions.append("Xray · " + match[1])
    guide = restore_guide.render(records, [], "\n".join(versions))
    target = hub.store / ("set-" + archive.name[4:].removesuffix(".tar.gz.enc"))
    with tempfile.TemporaryDirectory(dir=hub.store) as tmp:
        folder = Path(tmp) / "complete"
        folder.mkdir(mode=0o700)
        for kind, src in (("stock",stock), ("hub",archive)):
            os.link(src, folder / names[kind])
            # A hard link alone does not persist the archive's data. The
            # updater can lose power as soon as this bundle is returned.
            sync_path(folder / names[kind])
        with (folder / "restore.txt").open("x", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(guide)
            out.flush()
            os.fsync(out.fileno())
        sync_path(folder)
        folder.rename(target)
        sync_path(hub.store)
    print("Сохраните все три файла вне VPS. На новом сервере положите их в /root.")
    print(target)
    return target


def parser():
    cli = argparse.ArgumentParser(description="Резервная копия данных AZ-Hub")
    sub = cli.add_subparsers(dest="action", required=True)
    kit = sub.add_parser("bundle", help="AntiZapret, AZ Hub и restore.txt в отдельном каталоге")
    mode = kit.add_mutually_exclusive_group()
    mode.add_argument("--scheduled", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--for-update", action="store_true", help=argparse.SUPPRESS)
    sub.add_parser("guide", help="Подготовить инструкцию для Telegram")
    save = sub.add_parser("backup")
    save.add_argument("file", nargs="?", type=Path)
    save.add_argument("--encrypt", action="store_true", help="Совместимость со старыми командами. Новые копии всегда зашифрованы")
    save.add_argument("--include-bot", action="store_true", help="Сохранить bot.env только в зашифрованной копии")
    restore = sub.add_parser("restore", description="Без --apply выполняется только проверка")
    restore.add_argument("file", type=Path)
    mode = restore.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--apply", action="store_true")
    restore.add_argument("--migrate", action="store_true", help="Перенос на подготовленный пустой сервер")
    restore.add_argument("--map-host", action="append", default=[], metavar="OLD=NEW",
                         help="Заменить домен или IPv4 в выдаче AZ-Hub при переезде. Можно повторять")
    restore.add_argument("--sha256", help="Доверенная контрольная сумма с исходного сервера")
    restore.add_argument("--accept-clients", action="store_true", help="Подтвердить возврат архивных ключей")
    restore.add_argument("--keep-links", action="store_true", help="При переносе вернуть ссылки и публикации")
    restore.add_argument("--extract-bot", type=Path, help="Только извлечь bot.env в новый закрытый файл")
    restore.add_argument("--recover-stats", action="store_true", help="Вернуть статистику в пустую базу")
    restore.add_argument("--recover-cards", action="store_true", help="Вернуть утраченный реестр без публикации ссылок")
    restore.add_argument("--relink-vless", metavar="NAME",
                         help="Только сопоставить заменённый профиль по местной подписанной копии")
    restore.add_argument("--confirm-relink", metavar="PLAN", help="Код из плана сопоставления VLESS")
    return cli


def execute(hub, args):
    if args.action == "bundle":
        old = not args.scheduled and not args.for_update and old_update_context()
        if args.for_update or old:
            from az_schedule import server_password
            return bundle(hub, server_password(hub.root / "var/lib/az-hub-schedules"), old_update=old)
        return scheduled_bundle(hub) if args.scheduled else bundle(hub)
    if args.action == "guide":
        import restore_guide
        sys.stdout.buffer.write(restore_guide.render(**json.load(sys.stdin.buffer)).encode())
        return
    saving = args.action == "backup"
    if not saving:
        require(not (args.keep_links or args.accept_clients or args.sha256) or args.migrate,
                "Эти параметры доступны только с --migrate")
        require(not args.migrate or re.fullmatch("[0-9a-f]{64}", args.sha256 or ""),
                "При переносе нужен доверенный --sha256 исходного архива")
    encrypted = saving or awg.encrypted_name(args.file)
    if not saving:
        require(args.confirm_relink is None or args.relink_vless is not None, "Нужен --relink-vless")
        if args.relink_vless is not None:
            require(args.relink_vless and encrypted and not (
                args.migrate or args.map_host or args.extract_bot or args.recover_stats or args.recover_cards
                or os.environ.get("AZ_HUB_RESTRICTED_WORKER")),
                "Для сопоставления нужна отдельная команда в консоли и местная зашифрованная копия")
            require(args.apply == bool(args.confirm_relink), "Сначала выполните план, затем --apply --confirm-relink КОД")
    password = os.environ.pop("BACKUP_PASS", "")
    if encrypted and not password:
        require(sys.stdin.isatty(), "Нужен пароль архива")
        password = getpass.getpass("Пароль архива: ")
        require(password and (not saving or password == getpass.getpass("Повторите пароль: ")), "Проверьте пароль")
    if saving:
        require(password.strip() and not any(c in password for c in "\r\n\0"), "Проверьте пароль")
    with tempfile.TemporaryDirectory(prefix="az-hub-") as tmp:
        stage = Path(tmp) / "snapshot"
        if saving:
            with hub.locked():
                hub.snapshot(stage, args.include_bot)
            try:
                if encrypted:
                    os.environ["BACKUP_PASS"] = password
                return hub.publish(stage, args.file)
            finally:
                os.environ.pop("BACKUP_PASS", None)
        source = args.file
        if args.migrate:
            # Hash and unpack the same private copy even if the input is replaced.
            source = Path(tmp) / ("input.tar.gz.enc" if encrypted else "input.tar.gz")
            copy(args.file, source)
            require(secrets.compare_digest(digest(source), args.sha256), "Не совпадает SHA256 исходного архива")
        try:
            if encrypted:
                os.environ["BACKUP_PASS"] = password
            if not args.migrate:
                require(hub.key.is_file() and not hub.key.is_symlink(), "Нет местного ключа подписи AZ-Hub")
            awg.unpack(source, stage, None if args.migrate else hub.key, project=PROJECT, roots=ROOTS)
        finally:
            os.environ.pop("BACKUP_PASS", None)
        if args.extract_bot:
            require(not args.apply and not args.plan and encrypted and (stage / "hub/bot.env").is_file(),
                    "Нужна зашифрованная копия с bot.env. Не указывайте --apply")
            with args.extract_bot.open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                dst.write((stage / "hub/bot.env").read_bytes())
            log("Настройки бота извлечены. Проверьте владельца и администраторов перед ручным переносом.")
            return
        with hub.locked():
            if args.relink_vless is not None:
                # The archive has already passed authentication with this host's
                # key. This action never installs files or restores permissions.
                import az_vless_relink
                return az_vless_relink.run(hub, stage / "hub", args.relink_vless, args.confirm_relink)
            hub.restore(stage, args)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        args = parser().parse_args()
        require(os.geteuid() == 0, "Нужен root")
        execute(Hub(ROOT), args)
    except BackupBusy:
        print("Идёт другая операция. Повторите позже.", file=sys.stderr)
        retryable = args.action == "backup" or (
            args.action == "bundle" and (args.scheduled or args.for_update))
        sys.exit(os.EX_TEMPFAIL if retryable else 1)
    except BlockingIOError:
        sys.exit("Идёт другая операция. Повторите позже.")
    except ValueError as exc:
        sys.exit(str(exc))
    except Exception as exc:
        sys.exit("Проверьте компоненты, архив и права доступа (" + type(exc).__name__ + ")")
