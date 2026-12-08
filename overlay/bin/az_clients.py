"""AZ Hub client metadata and read-only protocol inventory."""
import argparse
import hashlib
import json
import re
import secrets
from pathlib import Path

SAFE_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,128}")


def fingerprint(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def inspect(root, *, quota_state=None):
    root = Path(root).resolve()
    etc = root / "etc"
    rows, issues, sources = [], [], []
    identities = set()

    def read(path):
        try:
            if not path.resolve().is_relative_to(root):
                issues.append(f"outside-root:{path.name}")
                return None
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError, RuntimeError):
            issues.append(f"unreadable:{path.name}")
            return None

    def add(source, name, identity, **extra):
        if not SAFE_NAME.fullmatch(name) or name in (".", ".."):
            issues.append(f"unnamed:{source}")
            name = None
        ref = fingerprint(source, identity)
        if ref in identities:
            issues.append(f"duplicate:{source}")
            return
        identities.add(ref)
        rows.append(dict(source=source, name=name, ref=ref, **extra))

    deadlines = {}
    for line in (read(root / "opt/antizapret-awg/expiry.tsv") or "").splitlines():
        fields = line.split("\t")
        if len(fields) != 3 or not re.fullmatch(r"[0-9]{1,12}", fields[2]):
            issues.append("invalid:expiry")
            continue
        key = tuple(fields[:2])
        if key in deadlines:
            issues.append("duplicate:expiry")
        deadlines[key] = int(fields[2])

    def peers(path, source, stock=False, required=False, version=None, service=None):
        text = read(path)
        if text is None:
            if required:
                issues.append(f"missing:{source}")
            return
        sources.append(source)
        name = ""
        inside = False
        for raw in text.splitlines():
            line = raw.strip()
            if stock and line.startswith("# Client = "):
                name = line.partition("=")[2].strip()
            elif line.lower() == "[peer]":
                if inside:
                    issues.append(f"incomplete:{source}")
                inside = True
                if not stock:
                    name = ""
            elif inside and not stock and line.startswith("# ") and "=" not in line and not name:
                name = line[2:].strip()
            elif inside and re.match(r"(?i)^publickey\s*=", line):
                key = line.partition("=")[2].strip()
                if key:
                    extra = {} if stock else dict(version=version, expires=deadlines.pop((name, service), 0))
                    add(source, name, key, **extra)
                else:
                    issues.append(f"incomplete:{source}")
                inside, name = False, ""
        if inside:
            issues.append(f"incomplete:{source}")

    for mode in ("antizapret", "vpn"):
        peers(etc / "wireguard" / (mode + ".conf"), "wg/" + mode, stock=True)

    awg = etc / "amnezia/amneziawg"

    def settings(name):
        # Never source administrator-provided shell files.
        values = {}
        for line in (read(awg / name) or "").splitlines():
            key, sep, value = line.strip().partition("=")
            if sep:
                values[key] = value.strip().strip("'\"")
        return values

    env = settings("services.env")
    primary = settings("obfuscation3.env")
    versions = {"2": "2.0", "3": ("3.1" if primary.get("AWG_RandomTrailers") == "on"
                                  else "3.0" if primary else "3.x"), "31": "3.1"}
    for suffix, layer, az, vpn in (("", "2", "antizapret-awg", "vpn-awg"),
                                   ("3", "3", "antizapret-awg3", "vpn-awg3"),
                                   ("31", "31", "az-awg31", "vpn-awg31")):
        for prefix, mode, default in (("AZ", "antizapret", az), ("VPN", "vpn", vpn)):
            iface = env.get(prefix + suffix + "_IFACE", default)
            source = "awg" + layer + "/" + mode
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface):
                issues.append(f"invalid-interface:{source}")
                continue
            peers(awg / (iface + ".conf"), source, required=env.get("LAYER" + layer) == "1",
                  version=versions[layer], service=mode + suffix)

    if deadlines:
        issues.append("unmatched:expiry")

    index = read(etc / "openvpn/easyrsa3/pki/index.txt")
    if index is not None:
        sources.append("openvpn")
        issuer = read(etc / "openvpn/easyrsa3/pki/ca.crt")
        if not issuer:
            issues.append("missing:openvpn-ca")
        for line in index.splitlines():
            fields = line.split("\t")
            if (len(fields) != 6 or fields[0] not in ("V", "R", "E") or not fields[3]
                    or not re.fullmatch(r"(?:\d{12}|\d{14})Z", fields[1])):
                issues.append("invalid:openvpn")
                continue
            cn = re.search(r"(?:^|/)CN=([^/]+)", fields[5])
            name = cn[1] if cn else ""
            if name != "antizapret-server":
                add("openvpn", name, [issuer, fields[3]], certificate_record=fields[0], serial=fields[3], expires=fields[1])

    state = read(etc / "antizapret-vless/state.json")
    if state is not None:
        try:
            users = json.loads(state)["users"]
            if not isinstance(users, dict):
                raise ValueError
            sources.append("vless")
            for name, user in users.items():
                if not isinstance(user, dict) or not all(isinstance(user.get(k), str) and user[k] for k in ("az", "vpn")):
                    issues.append("invalid:vless-client")
                    continue
                if type(user.get("expires")) is not int:
                    issues.append("invalid:vless-client")
                    continue
                quota = user.get("quota", {})
                if not isinstance(quota, dict) or type(quota.get("limit", 0)) is not int:
                    issues.append("invalid:vless-quota")
                    continue
                pair = [user["az"], user["vpn"]]
                identity = hashlib.sha256((json.dumps(pair, indent=2) + "\n").encode()).hexdigest()
                # Volatile usage must never invalidate registry confirmations or page links.
                if quota_state is not None:
                    used = [quota.get(k, 0) for k in ("up", "down")]
                    limit = quota.get("limit", 0)
                    quota_state[identity] = (bool(limit and sum(used) >= limit)
                                             if all(type(n) is int and n >= 0 for n in used) else None)
                add("vless", name, pair, traffic_id=identity, expires=user["expires"],
                    limit_bytes=quota.get("limit", 0))
        except (ValueError, TypeError, KeyError):
            issues.append("invalid:vless")

    by_name = {}
    for row in sorted(rows, key=lambda r: (r["name"] or "", r["source"], r["ref"])):
        if row["name"]:
            by_name.setdefault(row["name"], []).append(row["ref"])
    return dict(sources=sources, records=rows, issues=issues,
                same_name={k: v for k, v in by_name.items() if len(v) > 1})


def summary(data):
    counts = dict.fromkeys(data["sources"], 0)
    for row in data["records"]:
        counts[row["source"]] += 1
    return dict(counts=counts, total=len(data["records"]), matching_names=len(data["same_name"]),
                issues=data["issues"])


def compare(before, after):
    left, right = ({row["ref"]: row for row in data["records"]} for data in (before, after))
    return dict(missing=len(left.keys() - right.keys()), added=len(right.keys() - left.keys()),
                changed=sum(left[key] != right[key] for key in left.keys() & right.keys()),
                missing_sources=sorted(set(before["sources"]) - set(after["sources"])),
                new_sources=sorted(set(after["sources"]) - set(before["sources"])))



STORE = Path("opt/antizapret-awg/client-registry.json")


def load(path):
    if path.is_symlink():
        raise ValueError("Проверьте путь к реестру")
    if not path.exists():
        return {}
    data = json.loads(path.read_bytes())
    if data["version"] != 1 or not isinstance(data["groups"], dict):
        raise ValueError("Неизвестный формат реестра")
    seen = set()
    for key, group in data["groups"].items():
        refs = group["refs"]
        if (not re.fullmatch("[0-9a-f]{20}", key) or not isinstance(refs, list) or not refs
                or not all(re.fullmatch("[0-9a-f]{64}", ref) for ref in refs)
                or len(set(refs)) != len(refs) or seen.intersection(refs)
                or not isinstance(group["description"], str)
                or not isinstance(group["public"], list) or not set(group["public"]) <= set(refs)):
            raise ValueError("Повреждена карточка клиента")
        seen.update(refs)
    return data["groups"]


def save(path, groups):
    import os
    import tempfile
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(json.dumps(dict(version=1, groups=groups), ensure_ascii=False).encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def service(row):
    origin, _, mode = row["source"].partition("/")
    if origin == "wg":
        return "vanilla"
    if origin.startswith("awg"):
        return mode + {"awg2": "", "awg3": "3", "awg31": "31"}[origin]
    return "ovpn" if origin == "openvpn" else origin


def label(row):
    origin, _, mode = row["source"].partition("/")
    title = {"wg": "WireGuard / AWG 1.5", "openvpn": "OpenVPN", "vless": "VLESS"}.get(
        origin, "AWG " + row.get("version", ""))
    return title + ({"vpn": " · VPN", "antizapret": " · AntiZapret"}.get(mode, ""))


def cards(inventory, groups):
    owners = {ref: key for key, group in groups.items() for ref in group["refs"]}
    result = {}
    for row in inventory["records"]:
        ref = row["ref"]
        key = owners.get(ref, ref[:20])
        # A detached/missing original member may later return after "forget".
        # Its former ID still belongs to the group, so give it a separate card.
        while ref not in owners and key in groups:
            key = fingerprint("separate", key, ref)[:20]
        if ref not in owners and key in result:
            raise ValueError("Конфликт идентификаторов")
        meta = groups.get(key, {})
        card = result.setdefault(key, dict(id=key, description=meta.get("description", ""),
                                           public=meta.get("public", []), shared=bool(meta.get("share")), profiles=[]))
        card["profiles"].append(dict(row, service=service(row), label=label(row)))
    for key, card in result.items():
        names = sorted({r["name"] for r in card["profiles"] if r["name"]}, key=lambda s: (s.casefold(), s))
        card["names"] = names
        card["name"] = " / ".join(names) or "Без имени"
        card["missing"] = len(groups.get(key, {}).get("refs", card["profiles"])) - len(card["profiles"])
        card["revision"] = fingerprint(card, groups.get(key, {}).get("generation"))
    return result


def change(groups, view, op, key, arg="", confirm=""):
    """Preview first. The digest binds confirmation to the exact inputs and membership."""
    if key not in view:
        raise ValueError("Карточка изменилась. Откройте список заново")
    card = view[key]
    refs = [r["ref"] for r in card["profiles"]]
    if card["missing"] and op not in ("describe", "hide", "forget"):
        raise ValueError("Часть профилей недоступна. Проверьте источники перед изменением")
    if card["missing"] and op != "forget":
        refs = groups[key]["refs"]
    note = card["description"]
    target = None
    public = []
    if op == "describe":
        note = arg.strip()
        if len(note) > 400 or any(ord(ch) < 32 and ch != "\n" for ch in note):
            raise ValueError("Описание должно содержать не более 400 символов")
    elif op == "publish":
        public = [r["ref"] for r in card["profiles"] if r["source"] == "vless"]
        if card["shared"]:
            public = list(refs)
        if not note or not public:
            raise ValueError("Нужны описание и страница подключения")
    elif op == "merge":
        target = view.get(arg)
        if not target or key == arg or target["missing"]:
            raise ValueError("Выберите другую доступную карточку")
        refs += [r["ref"] for r in target["profiles"]]
        note = "\n".join(dict.fromkeys(x for x in (note, target["description"]) if x))
        if len(note) > 400:
            raise ValueError("Сократите описания перед объединением")
    elif op == "detach":
        if len(refs) < 2 or arg not in refs:
            raise ValueError("Выберите профиль из объединённой карточки")
        refs.remove(arg)
    elif op not in ("hide", "forget"):
        raise ValueError("Неизвестное действие")
    token = fingerprint(op, key, arg, card["revision"], target and target["revision"])[:24]
    share = groups.get(key, {}).get("share")
    keep = op in ("describe", "publish", "hide")
    revoke = not keep and bool(share or target and target["shared"])
    plan = dict(action=op, client=key, description=note, visible=bool(public), confirm=token,
                revoke_shared=revoke,
                profiles=card["profiles"] + (target["profiles"] if target else []))
    if not confirm:
        return plan
    if confirm != token:
        raise ValueError("План изменился. Проверьте его заново")
    if target:
        groups.pop(arg, None)
    if op == "detach":
        groups[secrets.token_hex(10)] = dict(refs=[arg], description="", public=[])
    groups[key] = dict(refs=refs, description=note, public=public, generation=secrets.token_hex(12))
    if keep and share:
        groups[key]["share"] = share
    return dict(saved=True, id=key)


def traffic(root, card):
    """Match counters by credential, even after reissuing the same technical name."""
    import sqlite3
    import time
    import contextlib
    path = Path(root) / STORE.parent / "stats.db"
    result = {}
    if not path.is_file():
        return result
    try:
        with contextlib.closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            today = time.strftime("%Y-%m-%d", time.gmtime())
            tables = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

            def address(ip, seen):
                geo = (db.execute("SELECT isp,city FROM geoip WHERE ip=?", (ip,)).fetchone()
                       if "geoip" in tables else None)
                return dict(ip=ip, seen=seen, location=" · ".join(filter(None, geo or ())))

            profiles = {row["ref"]: row for row in card["profiles"]}
            for ref, row in profiles.items():
                if row["source"] != "vless":
                    continue
                uid = row["traffic_id"]
                info = {}
                if "vless_daily" in tables:
                    up, down, du, dd = db.execute("""
                        SELECT sum(up),sum(down),sum(CASE WHEN day=? THEN up ELSE 0 END),
                               sum(CASE WHEN day=? THEN down ELSE 0 END)
                        FROM vless_daily WHERE identity=?""", (today, today, uid)).fetchone()
                    if up is not None:
                        info.update(total=up+down, up=up, down=down, today_up=du, today_down=dd)
                if "vless_last" in tables:
                    last = db.execute("SELECT ip,seen FROM vless_last WHERE identity=? AND seen>0", (uid,)).fetchone()
                    if last and last[0]:
                        info["recent"] = [address(*last)]
                if info:
                    result[ref] = info
            sources = {r["source"] for r in profiles.values() if "/" in r["source"]}
            if not sources or "totals" not in tables:
                return result
            for pk, rx, tx, hs, endpoint in db.execute("SELECT pubkey,rx_life,tx_life,last_handshake,endpoint FROM totals"):
                for source in sources:
                    ref = fingerprint(source, pk)
                    if ref not in profiles:
                        continue
                    # Show the client's perspective. Server RX is the client's upload.
                    up, down = rx or 0, tx or 0
                    info = dict(total=up+down, up=up, down=down, handshake=hs or 0,
                                online=bool(hs and 0 <= time.time()-hs < 180))
                    if "daily" in tables:
                        du, dd = db.execute("SELECT rx,tx FROM daily WHERE pubkey=? AND day=?",
                                            (pk, today)).fetchone() or (0, 0)
                        info.update(today_up=du or 0, today_down=dd or 0)
                    ip = (endpoint or "").rsplit(":", 1)[0].strip("[]")
                    recent = [address(ip, hs or 0)] if ip and ip != "(none)" else []
                    if "connections" in tables:
                        for old, ts in db.execute("SELECT ip,ts FROM connections WHERE pubkey=? "
                                                  "ORDER BY ts DESC,rowid DESC LIMIT 12", (pk,)):
                            if old and all(a["ip"] != old for a in recent):
                                recent.append(address(old, ts))
                            if len(recent) >= 5:
                                break
                    info.update(recent=recent, ip=recent[0]["ip"] if recent else "",
                                location=recent[0]["location"] if recent else "")
                    result[ref] = info
    except sqlite3.Error:
        pass
    return result


def attach(groups, view, key, arg, confirm):
    """Bind only the newly created service. Existing grants retain their exact scope."""
    card = view.get(key)
    name, svc = json.loads(arg)
    if not card or card["missing"] or name not in card["names"]:
        raise ValueError("Карточка изменилась. Выберите клиента заново.")
    matches = [(owner, r) for owner, other in view.items() for r in other["profiles"]
               if r["service"] == svc and r["name"] == name and r.get("certificate_record", "V") == "V"]
    token = fingerprint("attach", card["revision"], name, svc)[:24]
    if not confirm:
        if matches:
            raise ValueError("Профиль уже существует. Для связи с другой карточкой используйте «Объединить».")
        return dict(confirm=token)
    sources = [r["source"] for _, r in matches]
    valid = (len(sources) == 1 if svc != "vanilla" else
             sorted(sources) == ["wg/antizapret", "wg/vpn"])
    if confirm != token or not valid or any(owner == key or owner in groups for owner, _ in matches):
        raise ValueError("Не удалось однозначно определить новый профиль. Проверьте карточки.")
    group = groups.setdefault(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    group["refs"].extend(r["ref"] for _, r in matches)
    group["generation"] = secrets.token_hex(12)
    return dict(saved=True, id=key)


def request(root, op, key="", arg="", confirm=""):
    import fcntl
    path = Path(root) / STORE
    def execute():
        quotas = {}
        inventory = inspect(root, quota_state=quotas if op == "show" else None)
        groups = load(path)
        view = cards(inventory, groups)
        if op == "list":
            return dict(clients=sorted(view.values(), key=lambda c: (c["name"].casefold(), c["id"])),
                        issues=inventory["issues"])
        if op == "show":
            if key not in view:
                raise ValueError("Карточка недоступна")
            for row in view[key]["profiles"]:
                if row["source"] == "vless":
                    row["exhausted"] = quotas.get(row["traffic_id"])
            return dict(view[key], traffic=traffic(root, view[key]))
        if op == "attach":
            result = attach(groups, view, key, arg, confirm)
            if confirm:
                save(path, groups)
            return result
        if op in ("options", "share", "link", "unshare", "repair-quic"):
            import sys
            here = str(Path(__file__).resolve().parent)
            if here not in sys.path:
                sys.path.insert(0, here)
            import az_share
            if op == "repair-quic":
                count = az_share.repair_quic(Path(root).resolve(), groups, inventory)
                if count:
                    save(path, groups)
                return dict(repaired=count)
            # Revocation must still work after the last underlying peer disappears.
            if op == "unshare" and key not in view and groups.get(key, {}).get("share"):
                view[key] = dict(id=key, profiles=[], revision=fingerprint(groups[key]))
            if key not in view:
                raise ValueError("Откройте карточку заново")
            plan = az_share.issue(Path(root).resolve(), groups, view[key], op, arg, confirm, inventory["issues"])
        else:
            plan = change(groups, view, op, key, arg, confirm)
        if confirm:
            save(path, groups)
        return plan
    if not confirm and op != "repair-quic":
        return execute()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return execute()


def main():
    import sys
    parser = argparse.ArgumentParser(description="Карточки AZ Hub. Для записи повторите команду с --confirm из плана.")
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("action", choices=["list", "show", "merge", "detach", "describe", "publish", "hide", "forget", "options", "share", "link", "unshare", "request"])
    parser.add_argument("id", nargs="?", default="")
    parser.add_argument("value", nargs="?", default="")
    parser.add_argument("--confirm", default="")
    args = parser.parse_args()
    try:
        data = (json.load(sys.stdin) if args.action == "request" else
                dict(op=args.action, key=args.id, arg=args.value, confirm=args.confirm))
        result = request(args.root, **data)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if type(exc) is ValueError else "Не удалось прочитать или сохранить реестр"
        print(json.dumps(dict(error=message), ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
