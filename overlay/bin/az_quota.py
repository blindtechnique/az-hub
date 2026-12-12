"""Card quotas consume deltas from AZ Hub's existing cumulative statistics."""
import contextlib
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


def validate(q):
    if (not isinstance(q,dict) or any(type(q.get(k)) is not int or q[k]<0 for k in ("limit","used"))
            or q["limit"]>MAX or not isinstance(q.get("marks"),dict)
            or not isinstance(q.get("vless"),dict)
            or any(not re.fullmatch("[0-9a-f]{64}",r) or type(n) is not int or n<0 for r,n in q["marks"].items())
            or any(not re.fullmatch("[0-9a-f]{64}",r) or not isinstance(uid,str)
                   or not re.fullmatch("[0-9a-f]{64}",uid) for r,uid in q["vless"].items())):
        raise ValueError("Повреждена общая квота")


def sample(root, *, checkpoint=True):
    if root != Path("/"):
        return
    try:
        args = [sys.executable,"-IB",str(root/hub.STORE.parent/"awg_stats.py"),"quota-poll"]
        if checkpoint:
            args.append("--checkpoint")
        subprocess.run(args,
                       timeout=24,check=True,capture_output=True)
    except (OSError,subprocess.SubprocessError):
        raise ValueError("Нет свежего снимка трафика. Проверьте сборщик статистики") from None


def totals(root, groups, inventory):
    """Read one consistent snapshot. Resolve even recently removed keys from their saved identifiers."""
    wanted = {r for g in groups.values() for r in g["refs"]}
    identities = {r:uid for g in groups.values() for r,uid in g["budget"]["vless"].items()}
    identities.update({r["ref"]:r["traffic_id"] for r in inventory["records"] if r["source"]=="vless"})
    sums = {}
    path = root/hub.STORE.parent/"stats.db"
    try:
        with contextlib.closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2)) as db:
            db.execute("BEGIN")
            keys = inventory.get("peer_keys")
            if keys is None:
                keys = hub.inspect(root, with_peer_keys=True)["peer_keys"]
            for ref in wanted.intersection(keys):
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
            ovpn = {row["ref"] for row in inventory["records"] if row["source"] == "openvpn"}
            for ref in wanted.intersection(ovpn | missing):
                row = db.execute("""SELECT sum(rx_life+tx_life) FROM ovpn_owner
                                    JOIN totals USING(pubkey) WHERE ref=?""", (ref,)).fetchone()
                if row[0] is not None:
                    sums[ref] = row[0]
            for ref in wanted.intersection(identities):
                n, = db.execute("SELECT sum(up+down) FROM vless_daily WHERE identity=?", (identities[ref],)).fetchone()
                if n is not None:
                    sums[ref] = n
    except sqlite3.Error:
        raise ValueError("Не удалось прочитать счётчики общей квоты. Проверьте stats.db") from None
    return sums,identities


def account(root,groups,inventory,*,baseline=()):
    active = {k:g for k,g in groups.items() if g.get("budget",{}).get("limit")}
    if not active:
        return False
    sums,ids = totals(root,active,inventory)
    changed = False
    for group in active.values():
        q = group["budget"]
        marks = {r:q["marks"][r] for r in group["refs"] if r in q["marks"]}
        vless = {r:ids[r] for r in group["refs"] if r in ids}
        used = q["used"]
        for ref in group["refs"]:
            if ref not in sums:
                continue
            current = sums[ref]
            previous = marks.get(ref,0)
            if ref not in baseline:
                used += max(0,current-previous)
            # Lifetime totals already handle daemon restarts. A temporarily older
            # database snapshot must not both refund and then charge the same bytes.
            marks[ref] = max(previous,current)
        if (marks,vless,used)!=(q["marks"],q["vless"],q["used"]):
            q.update(marks=marks,vless=vless,used=used)
            changed = True
    return changed


def refresh(root,path):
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
            if account(root,groups,hub.inspect(root, with_peer_keys=True)):
                hub.save(path,groups)
        except ValueError as exc:
            errors.append(str(exc))
    return errors


def change(root,groups,inventory,card,value,confirm):
    key = card["id"]
    old = groups.get(key,{}).get("budget",{})
    limit,used = old.get("limit",0),old.get("used",0)
    if value=="reset":
        used = 0
    elif value.startswith("+"):
        extra = amount(value[1:])
        if not limit or not extra or limit+extra>MAX:
            raise ValueError("Пополнение доступно для действующего лимита. Укажите положительный объём")
        limit += extra
    else:
        limit = amount(value)
    token = hub.fingerprint("budget",key,card["revision"],value)[:24]
    result = dict(id=key,limit=limit,used=used,remaining=max(0,limit-used) if limit else None,
                  exhausted=bool(limit and used>=limit),profiles=card["profiles"])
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
        old["limit"] = limit
    else:
        group["budget"] = dict(limit=limit,used=used,marks={},vless={})
        if limit:
            account(root,{key:group},inventory,baseline=group["refs"])
    return dict(result,saved=True)
