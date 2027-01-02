"""Root side of the isolated bot's archive socket. No caller-supplied paths or commands."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE/"bot" if (HERE/"bot").is_dir() else HERE.parents[1]/"bot"))
import archive_core as core
import az_schedule
import az_audit
import az_reports
import az_paths
import hub_update
import message_format
import restore_guide
import telegram_store
from az_bot_components import manager
from az_bot_limits import Authorize, Outcome, confirmed, grant
from az_bot_reader import Payload, unique_fields, versions

LEGACY = "/usr/local/bin/awg-backup"
LOCK = "/run/antizapret-client.lock"
SOURCES = {"hub": ("hub",), "stock": ("stock",), "both": ("stock", "hub"),
           "awg": ("awg",), "resume": (), "first": ("stock",)}
RECOVERY = {"plan", "apply", "forget"}
JOBS = {"claim", "current", "finish", "report"}
ARCHIVES = {"hub", "stock"}


def require(ok: object) -> None:
    if not ok:
        raise ValueError


def validate(req: Payload) -> None:
    require(type(req) is dict)
    if "password" in req:
        require(req.get("op") in ("key-save","make") and not req.get("job") and core.valid_password(req["password"]))
    require(req.keys() - {"password"} == {"actor","op","kind","arg","job","stamp","token","sizes"})
    actor, op, kind, arg, job, stamp, token, sizes = (req[k] for k in
        ("actor","op","kind","arg","job","stamp","token","sizes"))
    require(type(actor) is int and 0 < actor < 2**52 and type(sizes) is dict)
    require(all(type(s) is str for s in (op,kind,arg,job,stamp,token)))
    require(not stamp or re.fullmatch("[0-9a-f]{64}", stamp))
    require(not job or re.fullmatch("[0-9a-f]{24}:[0-9]{1,12}", job))
    if op in ("plan","apply"):
        require(kind in SOURCES and not (kind == "first" and op == "apply"))
        require(not job and not arg and not stamp and set(sizes) == set(SOURCES[kind]))
        require(all(type(v) is int and 0 < v <= core.MAX_ARCHIVE for v in sizes.values()))
        require(re.fullmatch("[0-9a-f]{64}", token) if op == "apply" else not token)
        return
    require(not token and not sizes)
    if op in JOBS:
        require(job and not kind and (arg in ("ok","error") if op == "finish" else not arg))
    elif op in ("schedule","preview"):
        require(not job and kind in az_schedule.LABELS)
        if op == "preview":
            require(kind == "report" and arg in ("daily","weekly"))
        elif arg:
            az_schedule.periods(kind, arg)
    elif op in ("key-save", "key-status", "key-remove"):
        require(not (job or kind or arg) and ("password" in req) == (op == "key-save"))
    elif op == "make":
        require(kind in ARCHIVES and (not arg or (arg == "store" and not job)))
    elif op == "guide":
        require(not kind and len(arg) <= 4096)
    else:
        require(op in ("due","permit","forget") and not arg and not kind and (op == "permit" or not job))


def checksum(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def credential(uid: int, value: bytes, encrypt: bool) -> bytes:
    # Bind the machine-protected blob to its intended Telegram recipient.
    cmd = ["/usr/bin/systemd-creds", "--name=az-backup-" + str(uid)]
    cmd += ["--with-key=host", "encrypt"] if encrypt else ["decrypt"]
    return subprocess.run([*cmd, "-", "-"], input=value, capture_output=True,
                          timeout=12, check=True).stdout


def run(
    args: list[str], timeout: int = 300, *, password: str | None = None, role: str | None = None,
) -> tuple[int, str, str]:
    proc = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                          text=True, env={"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                          "HOME":"/root", "AWG_CLIENT_SH_LOCK":LOCK,
                                          **({"AZ_HUB_RESTRICTED_WORKER":"archive"}
                                             if os.environ.get("AZ_HUB_RESTRICTED_WORKER") == "archive" else {}),
                                          **({"AZ_HUB_JOB_ROLE":role} if role is not None else {}),
                                          **({"BACKUP_PASS":password} if password else {})})
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


class Worker:
    def __init__(self, root: Path, req: Payload) -> None:
        validate(req)
        self.root, self.req = root, req
        self.uid, self.op, self.kind = req["actor"], req["op"], req["kind"]
        self.code = root / "opt/antizapret-awg"
        self.base = az_paths.data(self.code)
        self.store = root/"var/backups/az-hub"
        self.boot = root/"proc/sys/kernel/random/boot_id"
        self.resume = self.store/f".resume-{self.uid}.tar.gz"
        self.tasks = az_schedule.Schedules(root/"var/lib/az-hub-schedules")
        self.epoch = grant(root, self.uid)
        privileged = ((self.op == "make" and req["arg"] == "store")
                      or self.op in RECOVERY or self.op in ("preview", "report")
                      or (self.op == "schedule" and self.kind != "personal"))
        self.delegation = manager(root, self.uid) if privileged else None
        self.stamp = hashlib.sha256(json.dumps([self.uid, self.epoch]).encode()).hexdigest()
        self.authorize()

    def authorize(self) -> None:
        if (self.req["stamp"] and self.req["stamp"] != self.stamp) or grant(self.root, self.uid) != self.epoch:
            raise PermissionError
        ids = telegram_store.configured_ids(self.base)
        if not ids or self.uid not in ids:
            raise PermissionError
        if self.op == "due" and self.uid != ids[0]:
            raise PermissionError
        if self.delegation is not None and manager(self.root, self.uid) != self.delegation:
            raise PermissionError
        if self.req["job"] and self.op not in ("claim","finish"):
            self.job()

    def bundle(self, *args: object) -> list[str]:
        return ["/usr/bin/python3", "-IB", str(self.code/"components.pyz"), *map(str, args)]

    def key(self) -> bytes | None:
        with self.tasks.connect() as db:
            row = db.execute("SELECT credential FROM archive_keys WHERE uid=?", (self.uid,)).fetchone()
        return row[0] if row else None

    def change_key(self) -> Payload:
        if self.op == "key-status":
            return dict(saved=bool(self.key()))
        save = self.op == "key-save"
        with az_audit.action(self.root, self.uid, "password" if save else "erase"):
            if save:
                raw = self.req["password"].encode()
                blob = credential(self.uid, raw, True)
                require(blob and credential(self.uid, blob, False) == raw)
            with self.tasks.connect() as db:
                self.authorize()
                if save:
                    db.execute("INSERT OR REPLACE INTO archive_keys VALUES (?,?)", (self.uid, blob))
                else:
                    db.execute("DELETE FROM archive_keys WHERE uid=?", (self.uid,))
        return dict(saved=save)

    def password(self) -> str:
        if "password" in self.req:
            return self.req["password"]
        blob = self.key()
        if not blob:
            raise core.RecoveryNotice("Задайте личный пароль в разделе «Бэкап» или используйте SSH.")
        secret = credential(self.uid, blob, False).decode()
        require(core.valid_password(secret))
        return secret

    def make(self, kind: str, outgoing: Path | None = None) -> tuple[Path, str]:
        cmd = core.backup_command(self.bundle, kind, outgoing)
        password = (az_schedule.server_password(self.tasks.directory)
                    if self.op == "apply" else self.password())
        for delay in (0, .25, .5, 1, 2):
            if delay:
                time.sleep(delay)
            self.authorize()
            rc, out, _ = run(cmd, password=password)
            if rc != os.EX_TEMPFAIL:
                break
        path, digest = core.backup_info(kind, rc, out, outgoing or self.store)
        require(digest and checksum(path) == digest)
        return path, digest

    def send(self, conn: socket.socket) -> None:
        if self.req["arg"] == "store":
            path, digest = self.make(self.kind)
            try:
                self.authorize()
            except PermissionError:
                path.unlink(missing_ok=True)
                raise
            core.send_header(conn, dict(name=path.name, digest=digest, stamp=self.stamp, size=path.stat().st_size))
            return
        # Both scheduled and manual Telegram transfers are temporary, even on failure.
        path, digest = self.make(self.kind, self.tmp)
        self.authorize()
        size = path.stat().st_size
        require(0 < size <= core.MAX_ARCHIVE)
        import az_bot_outbound
        # Register parts as we stream, without rereading the archive or holding it in RAM.
        count = (size + core.ARCHIVE_PART - 1) // core.ARCHIVE_PART
        part = hashlib.sha256()
        sent = 0
        parts: list[tuple[str, str]] = []
        with path.open("rb") as stream:
            core.send_header(conn, dict(name=path.name, digest=digest, stamp=self.stamp, size=size))
            conn.settimeout(30)
            while block := stream.read(min(256 * 1024, core.ARCHIVE_PART - sent % core.ARCHIVE_PART)):
                # The peer may have blocked on a previous chunk while the
                # operator was removed, re-added or the scheduled job cancelled.
                try:
                    self.authorize()
                except Exception:
                    # No second JSON header inside a partial archive.
                    conn.shutdown(socket.SHUT_WR)
                    raise
                part.update(block)
                sent += len(block)
                if sent == size or sent % core.ARCHIVE_PART == 0:
                    index = len(parts) + 1
                    name = path.name if count == 1 else f"{path.name}.part{index:03}"
                    caption = core.archive_caption(core.LABEL[self.kind], path.name, index, count, digest)
                    parts.append(az_bot_outbound.document(name, part.hexdigest(), caption))
                    part = hashlib.sha256()
                if sent == size:
                    self.authorize()
                    require(len(parts) == count)
                    az_bot_outbound.issue(self.root, self.uid, "archive", parts, self.req["job"])
                conn.sendall(block)

    def job(self) -> Payload:
        generation, stamp = self.req["job"].split(":")
        with self.tasks.connect() as db:
            row = db.execute("SELECT * FROM jobs WHERE generation=? AND stamp=? AND uid=?",
                             (generation, int(stamp), self.uid)).fetchone()
        require(row and row["status"] == "запуск без подтверждения")
        require(row["kind"] in ("personal","report"))
        if row["kind"] == "report":
            require(self.op in JOBS)
            ids = telegram_store.configured_ids(self.base)
            if not ids or self.uid not in hub_update.managers(self.base, ids[0], ids):
                raise PermissionError
        else:
            require(self.op != "report")
        return dict(row)

    @staticmethod
    def job_id(job: Payload) -> str:
        return job["generation"] + ":" + str(job["stamp"])

    def schedule(self) -> Payload:
        op, kind, arg = self.op, self.kind, self.req["arg"]
        if op == "due":
            ids = telegram_store.configured_ids(self.base)
            require(ids and ids[0] == self.uid)
            self.tasks.reconcile(set(ids), ids[0], hub_update.managers(self.base, ids[0], ids))
            return dict(jobs=[dict(uid=j["uid"], kind=j["kind"], job=self.job_id(j))
                              for j in self.tasks.due(False)][:128])
        if op == "schedule":
            target = 0 if kind == "vps" else self.uid
            if arg:
                self.authorize()
                with az_audit.action(self.root, self.uid, kind, value=arg):
                    if kind == "vps" and arg != "off":
                        az_schedule.server_password(self.tasks.directory)
                    self.tasks.change(kind, target, arg, authorize=self.authorize)
            text = self.tasks.describe(kind, target)
            if kind == "personal" and not self.key():
                text += "\n⚠️ Для отправки сохраните пароль в разделе «Бэкап»."
            return dict(text=text)
        if op == "claim":
            for j in self.tasks.due(False):
                if j["uid"] == self.uid and self.job_id(j) == self.req["job"]:
                    if j["kind"] == "report":
                        ids = telegram_store.configured_ids(self.base)
                        require(ids and self.uid in hub_update.managers(self.base, ids[0], ids))
                    return dict(claimed=self.tasks.claim(j), kind=j["kind"])
            return dict(claimed=False)
        if op == "current":
            return dict(current=True)
        if op == "finish":
            self.tasks.finish(self.job(), arg == "ok")
            return dict(saved=True)
        if op == "preview":
            period = arg
            stamp = az_schedule.slot("report", period, int(time.time()) // 86400 * 86400 + az_schedule.HOURS["report"]*3600)
        else:
            j = self.job()
            period, stamp = j["period"], j["stamp"]
        return dict(text=az_reports.report(self.tasks, period, stamp, root=self.root, view=message_format))

    def guide(self) -> Payload:
        records, missing = json.loads(self.req["arg"], object_pairs_hook=unique_fields)
        require(type(records) is dict and records.keys() <= ARCHIVES and type(missing) is list)
        require(len(missing) <= 2 and set(missing) <= ARCHIVES)
        for k, item in records.items():
            require(type(item) is list and len(item)==3 and type(item[2]) is int)
            restore_guide.validate(k, *item)
        return dict(text=restore_guide.render(records, missing, versions(self.root)["text"]))

    def clear_resume(self) -> None:
        self.resume.unlink(missing_ok=True)
        self.resume.with_suffix(".boot").unlink(missing_ok=True)

    def restore(self, paths: dict[str, Path]) -> Payload:
        # The bot holds the Telegram upload. Every attempt gets a new root-owned
        # snapshot, and confirmation is bound to the exact bytes and preview.
        if self.kind == "resume":
            if self.resume.with_suffix(".boot").read_text() == self.boot.read_text():
                raise core.RecoveryNotice("Сначала дождитесь перезагрузки и проверьте восстановление AntiZapret.")
            require(not self.resume.is_symlink() and self.resume.is_file())
            paths["hub"] = self.resume
        originals = paths.copy()
        for kind, path in originals.items():
            if core.sealed(path):
                import awg_archive
                directory = self.tmp / ("open-" + kind)
                directory.mkdir(mode=0o700)
                os.environ["BACKUP_PASS"] = self.password()
                try:
                    paths[kind] = awg_archive.decrypt(path, directory)
                except (ValueError, subprocess.CalledProcessError):
                    raise core.RecoveryNotice("Проверьте пароль и целостность архива. Для другого пароля используйте SSH.") from None
                finally:
                    os.environ.pop("BACKUP_PASS", None)
                require(core.archive_type(paths[kind]) == kind)
        hashes = {k:checksum(p) for k,p in paths.items()}
        request = dict(kind=self.kind, delegation=self.delegation,
                       hashes={k:checksum(p) for k,p in originals.items()})

        def prepare(
            root: Path, intent: Payload, previous: dict[str, str] | None, authorize: Authorize | None,
            directory: Path | None,
        ) -> Outcome:
            plans = {}
            for kind, path in paths.items():
                cmd = core.plan_command(kind, path, self.bundle, LEGACY)
                # Only preview is safe to retry. Older component bundles report
                # lock contention as exit 1 with a fixed final stderr line.
                for delay in (0, .25, .5, 1, 2):
                    if delay:
                        time.sleep(delay)
                    if authorize:
                        authorize()
                    self.authorize()
                    rc, out, err = run(cmd)
                    self.authorize()
                    if kind != "hub" or not rc or err.splitlines()[-1:] != ["Идёт другая операция. Повторите позже."]:
                        plans[kind] = core.plan_text(kind, rc, out, err)
                        break
                else:
                    raise core.RecoveryNotice("Идёт другая операция. Повторите проверку плана через несколько секунд.")
            if not previous:
                return dict(plans=plans), plans
            if previous != plans:
                raise core.RecoveryNotice("План изменился. Откройте восстановление заново.")

            def check() -> None:
                if authorize is None:
                    raise PermissionError
                authorize()
                self.authorize()

            from az_job_limits import delegation
            check()
            if self.delegation is None:
                raise PermissionError
            role = delegation(self.uid, self.delegation)
            if "stock" in paths:
                if self.kind == "both":
                    if self.resume.exists():
                        raise core.RecoveryNotice("Сначала завершите или отмените предыдущий перенос AZ-Hub.")
                    self.make("hub")
                    check()
                rc, digest, _ = run(self.bundle("stock-backup","stage",paths["stock"]))
                require(not rc and digest == hashes["stock"])
                check()
                if self.kind == "both":
                    core.remember(self.resume, originals["hub"], self.boot)
                check()
                rc, _, _ = run(core.stock_command(self.bundle, digest, LOCK, role=role), timeout=30)
                if rc:
                    raise core.RecoveryNotice("Запуск не подтверждён. Проверьте az-hub-stock-restore.timer перед повтором.")
            else:
                cmd = (self.bundle("hub-backup","restore",paths["hub"],"--apply") if "hub" in paths else
                       core.legacy_command(LEGACY, paths["awg"]))
                if "hub" in paths and os.environ.get("AZ_HUB_RESTRICTED_WORKER") == "archive":
                    from az_job_limits import restore_command
                    cmd = restore_command(paths["hub"])
                check()
                rc, _, _ = run(cmd, timeout=900, role=role)
                if rc:
                    raise core.RecoveryNotice("Завершение не подтверждено. Проверьте Доктор и журнал до повтора.")
                if self.kind == "resume":
                    self.clear_resume()
            return dict(saved=True)

        if self.kind == "first":
            preview = prepare(self.root, request, None, None, None)
            if not isinstance(preview, tuple):
                raise ValueError
            return preview[0]
        return confirmed(self.root, "archives", self.uid, request, self.req["token"], prepare)

    def execute(self, conn: socket.socket) -> None:
        paths = {}
        # A separate job cannot see this unit's PrivateTmp. Share only a new
        # root-only scratch directory, never a path supplied by the frontend.
        shared = (self.op == "apply" or (self.op == "make" and self.kind == "stock"))
        scratch = self.root / "run/az-hub" if shared and os.environ.get("AZ_HUB_RESTRICTED_WORKER") == "archive" else None
        with tempfile.TemporaryDirectory(prefix="az-recovery-", dir=scratch) as tmp:
            self.tmp = Path(tmp)
            for kind in SOURCES[self.kind] if self.op in ("plan","apply") else ():
                path = Path(tmp)/(kind+".tar.gz")
                core.receive(conn, path, self.req["sizes"][kind])
                paths[kind] = path
            require(not conn.recv(1))
            self.authorize()
            if self.op == "make":
                with az_audit.action(self.root, self.uid, "scheduled" if self.req["job"] else self.kind):
                    return self.send(conn)
            if self.op.startswith("key-"):
                result = self.change_key()
            elif self.op in RECOVERY:
                lock = self.root/"run/az-hub/archives.lock"
                with lock.open("a") as guard:
                    fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.authorize()
                    if self.op == "forget":
                        self.clear_resume()
                        result = dict(saved=True)
                    else:
                        result = self.restore(paths)
            elif self.op == "guide":
                result = self.guide()
            elif self.op == "permit":
                result = dict(valid=True)
            else:
                result = self.schedule()
            self.authorize()
            if self.op in ("report", "guide", "current"):
                import az_bot_outbound as outbound
                from telegram_policy import background, buttons
                if self.op == "current":
                    errors = [("", background(core.JOB_FAILED))]
                    if self.job()["kind"] == "personal" and not self.key():
                        errors.append(("", background(core.NO_PASSWORD, buttons([[("🔐 Пароль бэкапов", "archive:key")]]))))
                    outbound.issue(self.root, self.uid, "job-error", errors, self.req["job"])
                elif self.op == "report":
                    outbound.issue(self.root, self.uid, "report",
                                   [("", background(message_format.headings(result["text"]), mode="HTML"))], self.req["job"])
                else:
                    records = json.loads(self.req["arg"])[0]
                    filename = "restore.txt" if set(records) == {"stock", "hub"} else "instructions.txt"
                    outbound.issue(self.root, self.uid, "archive",
                                   [outbound.document(filename, outbound.sha(result["text"]),
                                                      core.guide_caption(filename))], self.req["job"])
            core.send_header(conn, dict(result, stamp=self.stamp))


def serve(conn: socket.socket, uid: int, root: Path = Path("/")) -> None:
    if conn.family != socket.AF_UNIX or uid <= 0:
        return
    _, peer, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if peer != uid:
        return
    conn.settimeout(15)
    try:
        worker = Worker(root, core.header(conn, object_pairs_hook=unique_fields))
        worker.execute(conn)
        return
    except core.RecoveryNotice as exc:
        error = {"error":"review", "message":str(exc)}
    except Exception:
        # Never forward CLI stderr, archive content, client names or paths.
        error = {"error":"unavailable"}
    try:
        core.send_header(conn, error)
    except OSError:
        pass


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve(accepted, pwd.getpwnam("az-hub-bot").pw_uid)
