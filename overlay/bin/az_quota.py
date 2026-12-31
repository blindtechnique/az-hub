"""Card quotas consume deltas from AZ Hub's existing cumulative statistics."""
import contextlib
from dataclasses import dataclass, field
import time
from datetime import datetime, timezone, timedelta
import fcntl
import re
import secrets
import sqlite3
import subprocess
import sys
from pathlib import Path

import az_clients as hub

GIB = 1024**3
MAX = 2**63-1


def amount(value):
    match = re.fullmatch(r"([0-9]{1,10})(?:[.,]([0-9]{1,9}))?", value.strip())
    if not match:
        raise ValueError("Введите объём в ГБ, например 12,5")
    fraction = match[2] or ""
    n = int(match[1])*GIB + int(fraction or 0)*GIB//10**len(fraction)
    if n > MAX:
        raise ValueError("Слишком большой объём")
    return n


PERIODS = ("day", "week", "month")


def bounds(period, now):
    day = datetime.fromtimestamp(now, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "month":
        start = day.replace(day=1)
        end = (start + timedelta(days=32)).replace(day=1)
    else:
        start = day - timedelta(days=day.weekday() if period == "week" else 0)
        end = start + timedelta(days=7 if period == "week" else 1)
    return start.date().isoformat(), int(end.timestamp())


def public(q):
    result = {k:q[k] for k in ("limit","used","period","base_limit","next_reset","throttle") if k in q}
    result["exhausted"] = bool(q["limit"] and q["used"] >= q["limit"])
    if q.get("throttle"):
        result["slowed"] = result["exhausted"]
    return result


def validate(q):
    if (not isinstance(q,dict) or any(type(q.get(k)) is not int or q[k]<0 for k in ("limit","used"))
            or ("throttle" in q and (not q["limit"] or type(q["throttle"]) is not int or not 1 <= q["throttle"] <= 10000))
            or ({"period","base_limit","next_reset"}.intersection(q) and
                (q.get("period") not in PERIODS or type(q.get("next_reset")) is not int
                 or not 0 < q["next_reset"] <= 253402300799 or type(q.get("base_limit")) is not int
                 or not 0 < q["base_limit"] <= q["limit"]))
            or q["limit"]>MAX or not isinstance(q.get("marks"),dict)
            or not isinstance(q.get("vless"),dict)
            or any(not re.fullmatch("[0-9a-f]{64}",r) or type(n) is not int or n<0 for r,n in q["marks"].items())
            or any(not re.fullmatch("[0-9a-f]{64}",r) or not isinstance(uid,str)
                   or not re.fullmatch("[0-9a-f]{64}",uid) for r,uid in q["vless"].items())):
        raise ValueError("Повреждена общая квота")
    cursors = q.get("ovpn", {})
    if not isinstance(cursors, dict) or not cursors.keys() <= q["marks"].keys():
        raise ValueError("Повреждена привязка счётчиков OpenVPN")
    for rows in cursors.values():
        if not isinstance(rows, dict) or any(
                not re.fullmatch("[0-9a-f]{64}", token) or not isinstance(row, list) or len(row) != 4
                or not isinstance(row[2], str) or not re.fullmatch("[0-9]{0,20}", row[2])
                or any(type(n) is not int or not 0 <= n <= MAX for n in (row[0], row[1], row[3]))
                for token, row in rows.items()):
            raise ValueError("Повреждён счётчик сеанса OpenVPN")


def sample(root, *, checkpoint=True):
    if root != Path("/"):
        return
    try:
        args = [sys.executable,"-IB",str(root/"opt/antizapret-awg/awg_stats.py"),"quota-poll"]
        if checkpoint:
            args.append("--checkpoint")
        subprocess.run(args,
                       timeout=24,check=True,capture_output=True)
    except (OSError,subprocess.SubprocessError):
        raise ValueError("Нет свежего снимка трафика. Проверьте сборщик статистики") from None


def totals(root, groups, inventory, *, starts=None, recent=None, database=None, cursors=None, display_only=False):
    """Read one consistent snapshot. Resolve even recently removed keys from their saved identifiers."""
    wanted = {r for g in groups.values() for r in g["refs"]}
    identities = {r:uid for g in groups.values() for r,uid in g["budget"]["vless"].items()}
    identities.update({r["ref"]:r["traffic_id"] for r in inventory["records"] if r["source"]=="vless"})
    sums = {}
    path = database or root/hub.STORE.parent/"stats.db"
    try:
        # A read-only feed cannot create WAL sidecars for an idle database.
        # Keep quota enforcement on its normal live transaction.
        reader = (hub.stats_reader(path) if display_only else
                  contextlib.closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)))
        with reader as db:
            if not display_only:
                db.execute("BEGIN")
            keys = inventory.get("peer_keys")
            if keys is None:
                keys = hub.inspect(root, with_peer_keys=True)["peer_keys"]
            def period_bytes(ref, pk):
                if starts and ref in starts:
                    recent[ref], = db.execute("SELECT coalesce(sum(rx+tx),0) FROM daily WHERE pubkey=? AND day BETWEEN ? AND ?",
                                              (pk, *starts[ref])).fetchone()
            for ref in wanted.intersection(keys):
                period_bytes(ref, keys[ref])
                row = db.execute("SELECT rx_life+tx_life FROM totals WHERE pubkey=?", (keys[ref],)).fetchone()
                if row:
                    sums[ref] = row[0]
            current = {row["ref"] for row in inventory["records"]}
            # An externally removed peer may still have a final snapshot awaiting billing.
            missing = wanted - current - identities.keys()
            if missing:
                sources = [layer+"/"+mode for layer in ("wg","awg2","awg3","awg31") for mode in ("antizapret","vpn")]
                for pk,n in db.execute("SELECT pubkey,rx_life+tx_life FROM totals WHERE pubkey NOT LIKE 'ovpn:%'"):
                    for source in sources:
                        ref = hub.fingerprint(source,pk)
                        if ref in missing:
                            sums[ref] = n
                            period_bytes(ref, pk)
            ovpn = {row["ref"] for row in inventory["records"] if row["source"] == "openvpn"}
            if cursors is not None and wanted.intersection(ovpn | missing):
                from awg_stats import ovpn_checkpoints
                cursors.update(ovpn_checkpoints(db, wanted.intersection(ovpn | missing), int(time.time())))
            for ref in wanted.intersection(ovpn | missing):
                row = db.execute("""SELECT sum(rx_life+tx_life) FROM ovpn_owner
                                    JOIN totals USING(pubkey) WHERE ref=?""", (ref,)).fetchone()
                if starts and ref in starts:
                    recent[ref], = db.execute("""SELECT coalesce(sum(rx+tx),0) FROM ovpn_owner
                        JOIN daily USING(pubkey) WHERE ref=? AND day BETWEEN ? AND ?""", (ref,*starts[ref])).fetchone()
                if row[0] is not None:
                    sums[ref] = row[0]
            for ref in wanted.intersection(identities):
                n, = db.execute("SELECT sum(up+down) FROM vless_daily WHERE identity=?", (identities[ref],)).fetchone()
                if starts and ref in starts:
                    recent[ref], = db.execute("SELECT coalesce(sum(up+down),0) FROM vless_daily WHERE identity=? AND day BETWEEN ? AND ?",
                                              (identities[ref],*starts[ref])).fetchone()
                if n is not None:
                    sums[ref] = n
            # Restore offsets belong to this database only. Never add them to
            # reported traffic, daily rows or the stored amount already used.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='quota_offsets'").fetchone():
                for ref, carry in db.execute("SELECT ref, carry FROM quota_offsets"):
                    if ref in wanted:
                        if type(carry) is not int or carry < 0:
                            raise ValueError("Повреждена поправка счётчика общей квоты")
                        sums[ref] = sums.get(ref, 0) + carry
    except sqlite3.Error:
        raise ValueError("Не удалось прочитать счётчики общей квоты. Проверьте stats.db") from None
    return sums,identities


def add_offsets(db, gaps):
    db.execute("CREATE TABLE IF NOT EXISTS quota_offsets (ref TEXT PRIMARY KEY, carry INTEGER NOT NULL CHECK(carry>=0))")
    db.executemany("INSERT INTO quota_offsets VALUES (?,?) ON CONFLICT(ref) DO UPDATE SET carry=carry+excluded.carry", gaps)


def reconcile_restore(root, groups, inventory, database, sample_live):
    """Align an explicitly restored empty DB to the surviving registry, under writer locks."""
    active = {k:g for k,g in groups.items() if g.get("budget", {}).get("limit")}
    marks = {ref:g["budget"]["marks"].get(ref, 0) for g in active.values() for ref in g["refs"]}
    if not any(marks.values()):
        return 0
    # Older archives can predate disconnect accounting. Upgrade the staging
    # copy only, before reading ownership or seeding paid session cursors.
    from awg_stats import init_db
    init_db(path=database)
    sums, _ = totals(root, active, inventory, database=database)
    if not any(mark > sums.get(ref, 0) for ref, mark in marks.items()):
        return 0
    # Restore paid OpenVPN sessions BEFORE sampling live counters. Otherwise
    # a retry after recovery is charged again, and an unbilled tail can be
    # swallowed by the gap left by unrelated, already closed sessions.
    now = int(time.time())
    recovered = {}
    rows = []
    for group in active.values():
        for ref, sessions in group["budget"].get("ovpn", {}).items():
            if ref not in group["refs"] or marks[ref] <= sums.get(ref, 0):
                continue
            for token, cursor in sessions.items():
                if cursor[3] >= now - 172800:
                    rows.append(("quota:" + ref + ":" + token, *cursor))
                    recovered[ref] = marks[ref] - sums.get(ref, 0)
    if rows:
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            db.executemany("INSERT OR REPLACE INTO ovpn_sessions VALUES(?,?,?,?,?)", rows)
            add_offsets(db, recovered.items())
    # A running interface can replay bytes since the archive. Bring cursors
    # up to date first, then bridge only the remaining gap for each credential.
    sample_live(database)
    sums, _ = totals(root, active, inventory, database=database)
    gaps = [(ref, mark - sums.get(ref, 0)) for ref, mark in marks.items() if mark > sums.get(ref, 0)]
    if gaps:
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            add_offsets(db, gaps)
    return len(recovered) + len(gaps)


def account(root,groups,inventory,*,baseline=(),rollover=True):
    active = {k:g for k,g in groups.items() if g.get("budget",{}).get("limit")}
    if not active:
        return False
    now = int(time.time())
    if not rollover:
        # Keep the old watermark until the first successful sample of the new period.
        active = {k:g for k,g in active.items() if g["budget"].get("next_reset",now+1)>now}
        if not active:
            return False
    due = {k:bounds(g["budget"]["period"],now) for k,g in active.items()
           if g["budget"].get("next_reset",now+1) <= now}
    today = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    starts = {r:(start,today) for k,(start,_) in due.items() for r in active[k]["refs"]}
    recent = {}
    cursors = {}
    sums,ids = totals(root, active, inventory, starts=starts, recent=recent, cursors=cursors)
    changed = False
    for key,group in active.items():
        q = group["budget"]
        marks = {r:q["marks"][r] for r in group["refs"] if r in q["marks"]}
        vless = {r:ids[r] for r in group["refs"] if r in ids}
        sessions = {r:rows for r,rows in q.get("ovpn", {}).items() if r in marks and r not in sums}
        if key in due:
            q.update(limit=q["base_limit"],used=0,next_reset=due[key][1])
            changed = True
        used = q["used"]
        for ref in group["refs"]:
            if ref not in sums:
                continue
            current = sums[ref]
            previous = marks.get(ref,0)
            rows = q.get("ovpn", {}).get(ref) if current < previous else cursors.get(ref)
            if rows:
                sessions[ref] = rows
            if ref not in baseline:
                delta = max(0,current-previous)
                # Clip the first delta after downtime to this UTC period only.
                used += min(delta,recent[ref]) if ref in recent else delta
            # Lifetime totals already handle daemon restarts. A temporarily older
            # database snapshot must not both refund and then charge the same bytes.
            marks[ref] = max(previous,current)
        if sessions != q.get("ovpn", {}):
            if sessions:
                # Never persist an invalid cursor from an older database.
                validate(dict(q, marks=marks, ovpn=sessions))
                q["ovpn"] = sessions
            else:
                q.pop("ovpn", None)
            changed = True
        if (marks,vless,used)!=(q["marks"],q["vless"],q["used"]):
            q.update(marks=marks,vless=vless,used=used)
            changed = True
    return changed


def _signature(group):
    q = group["budget"]
    return hub.fingerprint(group.get("client_id"), group.get("generation"), group["refs"],
                           q["limit"], q["used"], q.get("next_reset"))


def checked_at(report, key, group):
    """Only attest to the measured card. Never infer freshness from the ACL heartbeat."""
    receipt = report.get("quota")
    if not isinstance(receipt, dict) or not group.get("budget", {}).get("limit"):
        return None
    stamp = receipt.get("time")
    cards = receipt.get("cards")
    if (type(stamp) is int and 0 < stamp <= time.time() and isinstance(cards, dict)
            and cards.get(key) == _signature(group)):
        return stamp
    return None


def near_limit(budget, advance, seconds):
    """One extra tick for active transfers within one ordinary poll plus jitter."""
    left = budget["limit"] - budget["used"]
    return (left > 0 and advance >= 4096
            and (left <= 256 * 1024 or left * max(1, seconds) <= advance * 15))


@dataclass(repr=False)
class Cycle:
    """A single access pass. None of the inventory or scheduling hints goes into the registry."""
    groups: dict | None = None
    inventory: dict | None = None
    interfaces: dict = field(default_factory=dict)
    receipt: dict | None = None
    urgent: bool = False
    vless_hold: bool = False

    def observe(self, before, previous):
        now = int(time.time())
        stamp = previous.get("time")
        elapsed = now - stamp if type(stamp) is int and stamp < now else 10
        present = {row["ref"] for row in self.inventory["records"]}
        signatures = {}
        for key, used in before.items():
            group = self.groups[key]
            q = group["budget"]
            if not hub.missing_refs(group, present):
                signatures[key] = _signature(group)
            if not self.urgent and not hub.closed(group, now):
                self.urgent = near_limit(q, q["used"] - used, elapsed)
        self.receipt = dict(time=now, cards=signatures)


def refresh(root, path, *, cycle=None, previous=None):
    """Never race a device transaction while it temporarily releases the registry lock."""
    errors = []
    try:
        sample(root, checkpoint=False)
    except ValueError as exc:
        errors.append(str(exc))
    with path.with_suffix(".actions.lock").open("a") as actions, path.with_suffix(".lock").open("a") as lock:
        try:
            fcntl.flock(actions,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return errors
        fcntl.flock(lock,fcntl.LOCK_EX)
        groups = hub.load(path)
        try:
            inventory = hub.inspect(root, with_peer_keys=True,
                                    interfaces=cycle.interfaces if cycle is not None else None)
            if cycle is not None:
                before = {k:g["budget"]["used"] for k,g in groups.items() if g.get("budget", {}).get("limit")}
            if account(root,groups,inventory,rollover=not errors):
                hub.save(path,groups)
        except ValueError as exc:
            errors.append(str(exc))
        else:
            if cycle is not None:
                cycle.groups, cycle.inventory = groups, inventory
    # Only the private in-memory snapshot is used below. Let the next
    # operator edit proceed before hashing the public quota state.
    if cycle is not None and not errors:
        cycle.observe(before, previous or {})
    return errors


def change(root,groups,inventory,card,value,confirm):
    key = card["id"]
    old = groups.get(key,{}).get("budget",{})
    limit,used = old.get("limit",0),old.get("used",0)
    options = {k:old[k] for k in ("period","base_limit","next_reset","throttle") if k in old}
    if value.startswith(("period-","slow-")) or value=="block":
        if not limit:
            raise ValueError("Сначала задайте объём квоты")
        if value=="block":
            options.pop("throttle",None)
        elif value.startswith("slow-"):
            if not re.fullmatch(r"slow-[1-9][0-9]{0,4}",value) or int(value[5:])>10000:
                raise ValueError("Введите скорость от 1 до 10000 Мбит/с")
            options["throttle"] = int(value[5:])
        else:
            period = value[7:]
            if period=="off":
                for field in ("period","base_limit","next_reset"):
                    options.pop(field,None)
            elif period in PERIODS:
                options.update(period=period,base_limit=options.get("base_limit",limit),
                               next_reset=bounds(period,time.time())[1])
            else:
                raise ValueError("Неизвестный период квоты")
    elif value=="reset":
        used = 0
    elif value.startswith("+"):
        extra = amount(value[1:])
        if not limit or not extra or limit+extra>MAX:
            raise ValueError("Пополнение доступно для действующего лимита. Укажите положительный объём")
        limit += extra
    else:
        limit = amount(value)
        if not limit:
            options.clear()
        elif "period" in options:
            options["base_limit"] = limit
    token = hub.fingerprint("budget",key,card["revision"],value,options)[:24]
    result = dict(public(dict(limit=limit,used=used,**options)),id=key,
                  remaining=max(0,limit-used) if limit else None,profiles=card["profiles"])
    if not confirm:
        return dict(result,confirm=token)
    if not secrets.compare_digest(confirm,token):
        raise ValueError("Карточка изменилась. Откройте квоту заново")
    hub.access_module().ensure_timer(root)
    group = groups.setdefault(key,dict(refs=[r["ref"] for r in card["profiles"]],description="",public=[]))
    group["generation"] = secrets.token_hex(12)
    if not limit and not used:
        group.pop("budget",None)
    elif limit and old.get("limit") and value != "reset":
        group["budget"] = dict(limit=limit,used=used,marks=old["marks"],vless=old["vless"],**options)
        if old.get("ovpn"):
            group["budget"]["ovpn"] = old["ovpn"]
    else:
        group["budget"] = dict(limit=limit,used=used,marks={},vless={},**options)
        if limit:
            account(root,{key:group},inventory,baseline=group["refs"])
    return dict(result,saved=True)
