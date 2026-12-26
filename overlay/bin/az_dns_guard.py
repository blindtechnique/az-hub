"""Install RPZ files through the existing Knot watchers. Embedded in managed parse.sh."""
from contextlib import contextmanager
import fcntl
import filecmp
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import sys
import tempfile
import time

KNOT = Path("/etc/knot-resolver")
ZONES = {"deny": 1, "deny2": 2, "deny3": 3, "proxy": 1, "warp": 1, "warp2": 2}
LABELS = {1: "AntiZapret", 2: "VPN", 3: "Proxy"}

# Knot 5 reloads each RPZ in a cqueues coroutine. Its default parser makes a
# separate FFI allocation per owner, then forces a full GC in the DNS loop.
# Use the same scanner and the same policy lookup. For AntiZapret's root
# zones collect the two generated CNAME actions directly from wire data.
# Leave custom RRs (including their precedence) to the native parser.
# Build against the staging file first. The one-shot hook only hands the
# completed table to the existing watcher, retaining its original action
# (including the configured STUB address). Never throw from the watcher
# on a bad candidate: that would break all subsequent reloads of this RPZ.
# Record counts alone do not bound a turn when the worker is throttled
# or descheduled. Check elapsed time in small chunks, keeping the previous
# maximum batch sizes even on older cqueues without a monotonic clock.
PACE = """
local cq = require('cqueues')
local now = cq.monotime
local deadline = now and now() + 0.003
local function pace(n, batch)
    if n % batch == 0 or (deadline and now() >= deadline) then
        cq.sleep(0.001)
        if now then deadline = now() + 0.003 end
    end
end
"""

# LuaJIT marks a whole table in a single GC step. Split large generated
# zones by wire name length so a step need not traverse a million entries.
# Knot's normal exact and wildcard lookups still use the full binary key.
RULES = """
local function new_rules(count)
    if count <= 65536 then return require('table.new')(0, count) end
    local buckets = {}
    local function put(_, key, rule)
        local length = #key
        local bucket = buckets[length]
        if not bucket then
            bucket = {}
            buckets[length] = bucket
        end
        bucket[key] = rule
    end
    local function get(_, key)
        local bucket = buckets[#key]
        if bucket then return bucket[key] end
    end
    return setmetatable({}, {__index=get, __newindex=put})
end
"""

ARM = PACE + RULES + """
local index = 1
local name, parser = debug.getupvalue(policy.rpz, index)
assert(name == 'rpz_parse' and type(parser) == 'function')
local z = require('zonefile')
local ffi = require('ffi')
local kres = require('kres')
local env = getfenv(parser)
assert(type(z.new) == 'cdata' and type(cq.sleep) == 'function' and not env.az_loading)
assert(worker.az_rpz and worker.az_rpz.status == 'ready')
local job = {id='TOKEN', status='loading'}
local function build(action, file)
    local scan = z.new()
    local count = 0
    local fast = FAST
    local rules = new_rules(fast and RECORDS or 0)
    local pass = kres.str2dname('rpz-passthru.')
    local root = string.char(0)
    local reader = setmetatable({
        open = function(_, path) return scan:open(path) end,
        parse = function()
            while true do
                if count % 128 == 0 then pace(count, 1024) end
                local ok, err = scan:parse()
                if not ok then
                    assert(not err and scan.state == 'ZS_STATE_EOF' and count == RECORDS)
                    return false
                end
                count = count + 1
                if not fast or scan.r_type ~= kres.type.CNAME then return true end
                local dest = scan.r_data_length == 1 and root or ffi.string(scan.r_data, scan.r_data_length)
                ffi.C.knot_dname_to_lower(scan.r_owner)
                local key = ffi.string(scan.r_owner, scan.r_owner_length)
                if dest == pass then rules[key] = policy.PASS
                else assert(dest == root) rules[key] = action end
            end
        end
    }, {__index = function(_, k) return scan[k] end})
    local owner = coroutine.running()
    local scope = setmetatable({az_loading=true}, {__index=env})
    scope.require = function(key)
        if key == 'zonefile' and coroutine.running() == owner then
            return {new=function() return reader end}
        end
        return require(key)
    end
    scope.collectgarbage = function(...)
        if owner == coroutine.running() and select('#', ...) == 0 then return end
        return collectgarbage(...)
    end
    setfenv(parser, scope)
    local ok, custom = pcall(parser, action, file)
    setfenv(parser, env)
    assert(ok and type(custom) == 'table' and count == RECORDS)
    if not fast then return custom end
    local n = 0
    for key, rule in pairs(custom) do
        rules[key] = rule
        n = n + 1
        if n % 128 == 0 then pace(n, 1024) end
    end
    return rules
end
local function prepare()
    local apply
    local rules = build(function(...) return apply(...) end, '/etc/knot-resolver/STAGED')
    local _, current = debug.getupvalue(policy.rpz, index)
    assert(worker.az_rpz == job and current == parser)
    local function dispatch(action, file)
        if file ~= '/etc/knot-resolver/ZONE.rpz' then return parser(action, file) end
        debug.setupvalue(policy.rpz, index, parser)
        apply = action
        job.status = 'ready'
        return rules
    end
    event.after(5000, function()
        if job.status == 'armed' then
            local _, active = debug.getupvalue(policy.rpz, index)
            if active == dispatch then debug.setupvalue(policy.rpz, index, parser) end
            job.status = 'expired'
        end
    end)
    debug.setupvalue(policy.rpz, index, dispatch)
    job.status = 'armed'
end
worker.az_rpz = job
worker.coroutine(function() if not pcall(prepare) then job.status = 'failed' end end)
return job.id
"""

# The stock scanner logs a syntax error and would install the parsed prefix.
# Validate the actual staging file in the same resolver before publication.
CHECK = PACE + """
local name, parser = debug.getupvalue(policy.rpz, 1)
assert(name == 'rpz_parse' and type(parser) == 'function' and not getfenv(parser).az_loading)
assert(type(debug.setupvalue) == 'function' and type(require('table.new')) == 'function')
local previous = worker.az_rpz
assert(not previous or previous.status == 'ready' or previous.status == 'failed' or previous.status == 'expired')
local z = require('zonefile')
assert(type(z.new) == 'cdata' and type(cq.sleep) == 'function')
local job = {id='TOKEN', status='checking'}
local function verify()
    local scan = z.new()
    assert(scan:open('/etc/knot-resolver/STAGED'))
    local ffi = require('ffi')
    local kres = require('kres')
    local pass = kres.str2dname('rpz-passthru.')
    local fast = true
    local count = 0
    while true do
        local ok, err = scan:parse()
        if not ok then
            assert(not err and scan.state == 'ZS_STATE_EOF')
            break
        end
        count = count + 1
        if count == 1 then assert(scan.r_type == kres.type.SOA and scan.r_owner_length == 1) end
        if scan.r_type == kres.type.SOA then
            if count ~= 1 or scan.r_owner_length ~= 1 then fast = false end
        elseif scan.r_type == kres.type.CNAME and scan.r_data_length ~= 1 then
            local dest = ffi.string(scan.r_data, scan.r_data_length)
            if dest ~= pass then fast = false end
        end
        if count % 128 == 0 then pace(count, 4096) end
    end
    job.info = (fast and 'Y' or 'N') .. tostring(count)
end
worker.az_rpz = job
worker.coroutine(function() job.status = pcall(verify) and 'ready' or 'failed' end)
return job.id
"""


class Unavailable(RuntimeError):
    """Fixed diagnostics only. Never echo control replies or zone contents."""


def control(instance: int, command: str) -> str:
    request = " ".join(line.strip() for line in command.splitlines()).encode("ascii")
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(9)
        conn.connect(f"/run/knot-resolver/control/{instance}")
        conn.sendall(request + b"\n")
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            reply = stream.read(512)
    match = re.fullmatch(rb"> ([A-Za-z0-9]+)\r?\n> ?", reply)
    if not match:
        raise Unavailable("неожиданный ответ Knot Resolver")
    return match[1].decode("ascii")


def start(instance: int, script: str) -> str:
    token = secrets.token_hex(16)
    if control(instance, script.replace("TOKEN", token)) != token:
        raise Unavailable("Knot Resolver не принял задание")
    return token


def wait(instance: int, token: str, expected: str = "ready") -> None:
    until = time.monotonic() + 120
    while time.monotonic() < until:
        result = control(instance, f"local j=worker.az_rpz return j and j.id=='{token}' and j.status or 'lost'")
        if result == expected:
            return
        if result not in ("armed", "checking", "loading"):
            raise Unavailable("не подтверждена загрузка RPZ")
        time.sleep(0.15)
    raise Unavailable("истекло время ожидания RPZ")


def regular(path: Path) -> os.stat_result:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o7022:
        raise Unavailable("проверьте права файлов DNS")
    return info


def relative_path(zone: str, staged: Path) -> str:
    relative = str(staged.relative_to(KNOT))
    if zone not in ZONES or not re.fullmatch(rf"\.az-rpz-[a-z0-9_]+/{zone}\.rpz(?:\.old)?", relative):
        raise Unavailable("неверный путь RPZ")
    return relative


def validate(zone: str, staged: Path) -> str:
    relative = relative_path(zone, staged)
    instance = ZONES[zone]
    token = start(instance, CHECK.replace("STAGED", relative))
    wait(instance, token)
    info = control(instance, f"local j=worker.az_rpz return j and j.id=='{token}' and j.info or 'lost'")
    if not re.fullmatch(r"[YN][0-9]{1,8}", info) or (info[1:] == "0" and zone != "warp2"):
        raise Unavailable("не подтверждена проверка RPZ")
    return info


def identity(path: Path) -> tuple[int, ...]:
    st = regular(path)
    return st.st_dev, st.st_ino, st.st_mode, st.st_gid, st.st_size, st.st_mtime_ns


def publish(zone: str, path: Path, info: str, expected: tuple[int, ...]) -> None:
    relative = relative_path(zone, path)
    if not re.fullmatch(r"[YN][0-9]{1,8}", info):
        raise Unavailable("неверное число записей RPZ")
    instance = ZONES[zone]
    script = ARM.replace("ZONE", zone).replace("FAST", "true" if info.startswith("Y") else "false")
    token = start(instance, script.replace("RECORDS", info[1:]).replace("STAGED", relative))
    wait(instance, token, "armed")
    target = KNOT / (zone + ".rpz")
    if identity(target) != expected:
        raise Unavailable("файл RPZ изменился во время подготовки")
    path.replace(target)
    wait(instance, token)


def clear_cache() -> None:
    for instance, label in LABELS.items():
        count = control(instance, "return tostring(cache.clear().count)")
        if not count.isdecimal():
            raise Unavailable("не подтверждена очистка кэша")
        print(f"{label} DNS cache cleared: {count} entries", flush=True)


@contextmanager
def locked():
    home = Path.cwd()
    proof = home / ".az-hub-managed"
    regular(proof)
    if (home != Path("/root/antizapret") or KNOT.resolve() != KNOT or
            proof.read_bytes() != f"AZ Hub v1 {home.stat().st_ino} install\n".encode()):
        raise Unavailable("не подтверждена установка AZ Hub")
    for folder in (home, home / "result", KNOT):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise Unavailable("проверьте права каталогов DNS")
    lock = os.open(home, os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(lock)


def refresh(work: Path, clear: bool) -> None:
    changed = []
    for zone in ZONES:
        source = Path("result") / (zone + ".rpz")
        regular(source)
        target = KNOT / source.name
        expected = identity(target)
        info = target.stat()
        if filecmp.cmp(source, target, shallow=False):
            continue
        staged = work / target.name
        with source.open("rb") as src, staged.open("xb") as dst:
            shutil.copyfileobj(src, dst)
            os.fchown(dst.fileno(), -1, info.st_gid)
            os.fchmod(dst.fileno(), stat.S_IMODE(info.st_mode))
            dst.flush()
            os.fsync(dst.fileno())
        changed.append((zone, validate(zone, staged), expected))

    applied = []
    try:
        for zone, info, expected in changed:
            name = zone + ".rpz"
            old = work / (name + ".old")
            if identity(KNOT / name) != expected:
                raise Unavailable("файл RPZ изменился во время подготовки")
            os.link(KNOT / name, old)
            applied.append((zone, identity(work / name)))
            publish(zone, work / name, info, expected)
            print(f"AZ_RPZ: {name} OK", flush=True)
        if clear:
            clear_cache()
    except (OSError, Unavailable):
        for zone, installed in reversed(applied):
            old = work / (zone + ".rpz.old")
            target = KNOT / (zone + ".rpz")
            if (work / target.name).exists():  # Failed before rename.
                continue
            try:
                if identity(target) != installed:
                    raise Unavailable("файл RPZ изменился после загрузки")
                publish(zone, old, validate(zone, old), installed)
            except (OSError, Unavailable):
                # Never trigger the original blocking watcher on a second
                # failure. Keep the backup under an unwatched name instead.
                print(f"AZ_RPZ: проверьте откат {zone}.rpz", file=sys.stderr)
                if old.exists():
                    try:
                        old.replace(KNOT / (work.name + "-" + old.name))
                    except OSError:
                        print(f"AZ_RPZ: не сохранена копия {zone}.rpz", file=sys.stderr)
        raise


def main(clear: str) -> None:
    try:
        with locked(), tempfile.TemporaryDirectory(dir=KNOT, prefix=".az-rpz-") as name:
            work = Path(name)
            work.chmod(0o755)
            refresh(work, clear == "y" and float(Path("/proc/uptime").read_text().split()[0]) >= 61)
    except (OSError, Unavailable, ValueError) as exc:
        reason = str(exc) if isinstance(exc, Unavailable) else "проверьте службу Knot Resolver и файлы RPZ"
        sys.exit("AZ_RPZ_FAILED: " + reason)
