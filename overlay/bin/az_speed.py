"""Live per-card rate changes on dedicated IFBs prepared by the network backend."""
import hashlib
import json
import os
import tempfile
import re
import subprocess
import time
from pathlib import Path


def parse(value):
    """Integer Mbit/s. A single positive value means symmetric shaping."""
    if value == "0":
        return (0, 0)
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,4}(?:/[1-9][0-9]{0,4})?", value):
        raise ValueError("Введите скорость в Мбит/с, например 20 или 20/5. Для безлимита введите 0.")
    down, _, up = value.partition("/")
    pair = int(down), int(up or down)
    if max(pair) > 10000:
        raise ValueError("Допустимая скорость от 1 до 10000 Мбит/с")
    return pair


def run(*args, data=None):
    try:
        return subprocess.run(args, input=data, text=True, capture_output=True, check=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Не удалось проверить или изменить очередь скорости") from exc


def identity(card):
    refs = sorted(row["ref"] for row in card["profiles"])
    if not refs or card.get("missing") or card.get("deleting"):
        raise ValueError("Проверьте состав карточки")
    return hashlib.sha256(":".join(refs).encode()).hexdigest()


DIRECTORY = Path("/run/az-hub/speed")
VLESS_DEV = "azvl-host"


def publish(card, down, up):
    """Called by the classifier only after routing every profile into its own IFBs.

    The caller owns the registry action lock and has assigned both device aliases.
    Never claim an existing, unlabelled interface.
    """
    key = card["id"]
    if not re.fullmatch("[a-f0-9]{20}", key) or down == up:
        raise ValueError("Неверная карточка или очередь")
    info = {"profiles": identity(card)}
    for side, dev in (("down", down), ("up", up)):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", dev):
            raise ValueError("Неверное имя интерфейса")
        index = int((Path("/sys/class/net") / dev / "ifindex").read_text())
        q, = [v for v in json.loads(run("tc", "-j", "qdisc", "show", "dev", dev)) if v.get("root")]
        current((dev, index, q["handle"], "az-hub:" + key + ":" + side))
        info[side] = [dev, index, q["handle"]]
    DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=DIRECTORY, delete=False) as out:
        temp = Path(out.name)
        try:
            out.write(json.dumps(info).encode())
            out.flush()
            os.replace(temp, DIRECTORY / (key + ".json"))
        finally:
            temp.unlink(missing_ok=True)


def binding(root, card):
    # Never run host traffic control when inspecting a backup or an alternate root.
    if root != Path("/") or not re.fullmatch("[a-f0-9]{20}", card["id"]):
        return None
    path = DIRECTORY / (card["id"] + ".json")
    if not path.exists():
        return None
    if path.is_symlink() or path.stat().st_uid or path.stat().st_mode & 0o022:
        raise ValueError("Проверьте права привязки скорости")
    info = json.loads(path.read_bytes())
    if not isinstance(info, dict) or info.get("profiles") != identity(card):
        raise ValueError("Состав профилей изменился")
    endpoints = []
    for side in ("down", "up"):
        dev, ix, handle = info[side]
        if (not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", dev) or type(ix) is not int or ix <= 0
                or not re.fullmatch("[a-f0-9]{1,4}:", handle)):
            raise ValueError("Неверная привязка очереди")
        alias = "az-hub:" + card["id"] + ":" + side
        endpoints.append((dev, ix, handle, alias))
    if endpoints[0][0] == endpoints[1][0]:
        raise ValueError("Нужны отдельные очереди для двух направлений")
    return tuple(endpoints)


def check_link(endpoint):
    dev, ix, _, alias = endpoint
    path = Path("/sys/class/net") / dev
    if int((path / "ifindex").read_text()) != ix or (path / "ifalias").read_text().strip() != alias:
        raise ValueError("Привязка скорости изменилась")


def current(endpoint, snapshot=None):
    dev, ix, handle, _ = endpoint
    check_link(endpoint)
    if snapshot is None:
        link, = json.loads(run("ip", "-j", "-d", "link", "show", "dev", dev))
        root, = [q for q in json.loads(run("tc", "-j", "qdisc", "show", "dev", dev)) if q.get("root")]
    else:
        link, root = snapshot[0][dev], snapshot[1][dev]
    if link["ifindex"] != ix or link["linkinfo"]["info_kind"] != "ifb" or "UP" not in link["flags"]:
        raise ValueError("Нет выделенной очереди скорости")
    if root["kind"] != "cake" or root["handle"] != handle:
        raise ValueError("Очередь скорости заменена")
    raw = root["options"]["bandwidth"]
    if raw == "unlimited":
        return 0
    if type(raw) is not int or not 0 <= raw <= 1250000000 or raw % 125000:
        raise ValueError("Неизвестный формат скорости")
    return raw // 125000


def snapshot():
    """Read shared state once under the network lock. Mutations still verify live endpoints."""
    links = json.loads(run("ip", "-j", "-d", "link", "show", "type", "ifb"))
    roots = json.loads(run("tc", "-j", "qdisc", "show"))
    return ({v["ifname"]:v for v in links}, {v["dev"]:v for v in roots if v.get("root")})


def rates(endpoints):
    return tuple(map(current, endpoints))


def status(root, card):
    try:
        endpoints = binding(root, card)
        if endpoints:
            down, up = rates(endpoints)
            return dict(speed=dict(down=down, up=up))
    except (OSError, KeyError, TypeError, ValueError):
        return dict(speed_warning=True)
    return {}


def schedule(previous, target, measured):
    """Shrink the active rate geometrically. Never raise a ceiling during a cut."""
    start = [min(old or 10000, max(0, rate)) if new else 0
             for old, new, rate in zip(previous, target, measured)]
    # 28 steps at 120 ms kept the existing TCP sessions flowing in the load test.
    count = 28 if any(s > 2 * t for s, t in zip(start, target)) else 1
    for step in range(1, count+1):
        fraction = 1 - step/count
        yield tuple(round(t * (s/t)**fraction) if s > 2*t else t for s,t in zip(start, target))


def write_rates(endpoints, old, new):
    lines = []
    for endpoint, before, rate in zip(endpoints, old, new):
        if before == rate:
            continue
        check_link(endpoint)
        dev, _, handle, _ = endpoint
        value = f"bandwidth {rate}mbit" if rate else "unlimited"
        lines.append(f"qdisc change dev {dev} root handle {handle} cake {value}")
    if lines:
        run("tc", "-batch", "-", data="\n".join(lines)+"\n")


def sample(endpoints):
    def counters():
        return [int((Path("/sys/class/net") / dev / "statistics/tx_bytes").read_text())
                for dev, *_ in endpoints]
    first = counters()
    start = time.monotonic()
    time.sleep(.16)
    last = counters()
    elapsed = time.monotonic()-start
    return [(b-a)/125000/elapsed for a,b in zip(first,last)]


def apply(endpoints, old, target):
    if old == target:
        return
    shrinking = any(b and (not a or a > 2*b) for a, b in zip(old, target))
    measured = sample(endpoints) if shrinking else (0, 0)
    previous = old
    try:
        for step in schedule(old, target, measured):
            write_rates(endpoints, previous, step)
            previous = step
            if step == target:
                break
            time.sleep(.12)
        if rates(endpoints) != target:
            raise ValueError("Скорость не подтверждена")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        # A tc batch can change the first direction and fail on the second.
        errors = []
        for endpoint, rate in zip(endpoints, old):
            try:
                write_rates([endpoint], [current(endpoint)], [rate])
                if current(endpoint) != rate:
                    errors.append(endpoint[0])
            except (OSError, ValueError, TypeError, KeyError):
                errors.append(endpoint[0])
        if errors:
            raise ValueError("Не удалось вернуть прежнюю скорость. Проверьте очереди.") from exc
        raise ValueError("Изменение отменено. Прежняя скорость восстановлена.") from exc


def reconcile(changes):
    """Bound parallel rate changes so one slow transition cannot delay every other card."""
    if not changes:
        return set()
    from concurrent.futures import ThreadPoolExecutor

    def change(item):
        key, (endpoints, target) = item
        try:
            apply(endpoints, rates(endpoints), target)
        except (OSError, ValueError, TypeError, KeyError, IndexError):
            return key
        return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        return set(filter(None, pool.map(change, changes.items())))


def policy(data):
    if (not isinstance(data, dict) or set(data) != {"down", "up"}
            or any(type(v) is not int or not 1 <= v <= 10000 for v in data.values())):
        raise ValueError("Повреждён лимит скорости")
    return data["down"], data["up"]


def desired(group):
    normal = policy(group["speed"]) if group.get("speed") else (0, 0)
    q = group.get("budget", {})
    cap = q.get("throttle")
    if cap and q.get("limit") and q["used"] >= q["limit"]:
        return tuple(min(n or cap, cap) for n in normal)
    return normal


def queue_card(card, group):
    """Match the saved IFB identity without restoring expired peers as traffic targets."""
    if not group or not group.get("expired_awg") or card.get("missing") or card.get("deleting"):
        return card
    present = {row["ref"] for row in card["profiles"]}
    registered = set(group["refs"])
    if (not present or len(present) != len(card["profiles"])
            or present | set(group["expired_awg"]) != registered):
        return card
    return dict(id=card["id"], profiles=[dict(ref=ref) for ref in sorted(registered)])


def details(root, card, rule, *, group=None):
    import az_queues as queues
    if root != Path("/"):
        return {}
    live = status(root, queue_card(card, group))
    if rule or card.get("budget", {}).get("throttle"):
        down, up = desired(dict(speed=rule, budget=card.get("budget", {})))
        rule = dict(down=down, up=up)
        try:
            path = queues.file(card["id"])
            if live.get("speed") != rule or (path.exists() and json.loads(path.read_bytes()).get("partial")):
                return dict(speed=rule, speed_warning=True)
        except (OSError, ValueError, TypeError, AttributeError):
            return dict(speed=rule, speed_warning=True)
    if not live.get("speed"):
        reason = queues.unavailable(card)
        if reason or live.get("speed_warning"):
            return dict(live, speed_unavailable=reason or "Проверьте состояние очередей скорости на сервере.")
        return dict(speed=dict(down=0, up=0))
    return live


def change(root, card, value, confirm, groups, interfaces, save):
    import az_queues as queues
    import az_access
    target = parse(value)
    key = card["id"]
    stored = groups.get(key, {}).get("speed")
    managed = root == Path("/") and queues.file(key).exists()
    budget = groups.get(key, {}).get("budget", {})
    keep = target[0] or budget.get("throttle")
    actual = desired(dict(speed=dict(down=target[0], up=target[1]) if target[0] else None, budget=budget))
    clearing = managed and not keep
    owner = queue_card(card, groups.get(key))
    endpoints = None if clearing else binding(root, owner)
    targets = []
    if not endpoints and not clearing and not (stored and not keep):
        if root != Path("/"):
            raise ValueError("Ограничитель скорости не подготовлен для этой карточки")
        targets = queues.selectors(card, interfaces, {}, preview=True)
    if managed and keep:
        targets = queues.selectors(card, interfaces, {}, preview=True)
        if not queues.healthy(owner, targets):
            raise ValueError("Состав очередей изменился. Дождитесь сверки скорости.")
    old = rates(endpoints) if endpoints else policy(stored) if stored else (0, 0)
    token = hashlib.sha256(json.dumps([card["revision"], endpoints, old, target, targets, stored, managed]).encode()).hexdigest()
    if not confirm:
        plan = dict(confirm=token, profiles=[r["ref"] for r in card["profiles"]],
                    down=target[0], up=target[1], id=key)
        if target[0] and not managed and any(r.get("source") == "vless" for r in card["profiles"]):
            plan["warning"] = "Первый лимит VLESS действует на новые соединения. Для уже открытых переподключите клиент."
        return plan
    if token != confirm:
        raise ValueError("Состав карточки или скорость изменились. Откройте карточку заново.")
    if target[0]:
        az_access.ensure_timer(root)
    if endpoints:
        apply(endpoints, old, actual)
    elif keep:
        targets = queues.selectors(card, interfaces, {})
        queues.provision(owner, targets, actual, smooth=True)
    group = groups.setdefault(key, dict(refs=[p["ref"] for p in card["profiles"]], description="", public=[]))
    if target[0]:
        group["speed"] = dict(down=target[0], up=target[1])
    else:
        group.pop("speed", None)
    try:
        save()
    except (OSError, ValueError, TypeError):
        if endpoints:
            apply(endpoints, actual, old)
        elif keep:
            queues.detach(key)
        raise
    if clearing:
        queues.detach(key)
    return dict(id=key, saved=True, down=target[0], up=target[1])
