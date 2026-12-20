"""AZ Hub client metadata and read-only protocol inventory."""
import argparse
import contextlib
import hashlib
import json
import re
import secrets
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_identity
import az_paths

SAFE_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,128}")


def fingerprint(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def exhausted(group):
    q = group.get("budget", {})
    return bool(q.get("limit") and q["used"] >= q["limit"])


def needs_speed(group):
    return bool(group.get("speed") or group.get("budget", {}).get("throttle"))


def effective(group):
    rule = group.get("access")
    if exhausted(group) and not group["budget"].get("throttle"):
        return dict(rule or {"until":0}, paused=True)
    return rule


def profile_modes(row):
    """Mode names are independent of protocol and interface names."""
    origin, _, tunnel = row["source"].partition("/")
    if origin in ("vless", "openvpn"):
        return ("az", "vpn")
    if tunnel in ("antizapret", "vpn"):
        return ("az" if tunnel == "antizapret" else "vpn",)
    raise ValueError("Нет обработчика режимов для " + origin)


def speed_module():
    import sys
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import az_speed
    return az_speed


def quota_module():
    access_module()
    import az_quota
    return az_quota


def closed(group, now=None):
    import time
    rule = effective(group) or {}
    end = rule.get("until", 0)
    return bool(rule.get("paused") or (end and end <= (time.time() if now is None else now)))


def access_module():
    import sys
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import az_access
    return az_access


def inspect(root, *, quota_state=None, interfaces=None, with_peer_keys=False):
    root = Path(root).resolve()
    etc = root / "etc"
    rows, issues, sources = [], [], []
    identities = set()
    peer_keys = {}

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
        if with_peer_keys and "/" in source:
            peer_keys[ref] = identity

    deadlines = {}
    for line in (read(root / STORE.parent / "expiry.tsv") or "").splitlines():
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
        if interfaces is not None:
            interfaces[source] = (path.stem, text)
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
                binding = user.get("device_binding")
                if binding and rows and rows[-1]["ref"] == fingerprint("vless", pair):
                    nonce = binding["nonce"]
                    if not re.fullmatch("[0-9a-f]{64}", nonce):
                        raise ValueError
                    bound = binding.get("digest") or (root / "var/lib/az-hub-hwid" / nonce).is_file()
                    rows[-1]["hwid"] = "bound" if bound else "waiting"
                    rows[-1]["binding_revision"] = fingerprint(nonce)
        except (ValueError, TypeError, KeyError):
            issues.append("invalid:vless")

    by_name = {}
    for row in sorted(rows, key=lambda r: (r["name"] or "", r["source"], r["ref"])):
        if row["name"]:
            by_name.setdefault(row["name"], []).append(row["ref"])
    return dict(sources=sources, records=rows, issues=issues,
                **({"peer_keys": peer_keys} if with_peer_keys else {}),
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



STORE = az_paths.data(Path("/opt/antizapret-awg")).relative_to("/") / "client-registry.json"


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
        if "access" in group:
            rule = group["access"]
            if (not isinstance(rule, dict) or set(rule)-{"disabled_modes"} != {"until", "paused"}
                    or rule.get("disabled_modes", []) not in ([], ["az"], ["vpn"], ["az","vpn"])
                    or type(rule["paused"]) is not bool or type(rule["until"]) is not int
                    or not 0 <= rule["until"] <= 253402300799):
                raise ValueError("Повреждён срок доступа")
        if (type(group.get("temporary", False)) is not bool
                or group.get("temporary") and not group.get("access", {}).get("until")
                or group.get("deleting") and not group.get("temporary")):
            raise ValueError("Повреждён срок удаления")
        if "speed" in group:
            speed_module().policy(group["speed"])
        if "budget" in group:
            quota_module().validate(group["budget"])
        rules = group.get("wg_delivery", {})
        if not isinstance(rules, dict) or not set(rules) <= set(refs):
            raise ValueError("Повреждены правила выдачи WG/AWG")
        for rule in rules.values():
            if (not isinstance(rule, dict) or type(rule.get("conf")) is not bool
                    or not isinstance(rule.get("apps"), list)
                    or not all(app in ("wg", "awg", "amnezia") for app in rule["apps"])):
                raise ValueError("Повреждены правила выдачи WG/AWG")
        validate_devices(group)
        seen.update(refs)
    az_identity.prepare(data["groups"])
    return data["groups"]


def save(path, groups):
    import os
    import tempfile
    az_identity.prepare(groups)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(json.dumps(dict(version=1, groups=groups), ensure_ascii=False).encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


@contextlib.contextmanager
def writer(path):
    import fcntl
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.with_suffix(".actions.lock").open("a") as actions, path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(actions, fcntl.LOCK_EX)
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield lock


def register_issued(root, card):
    """Pin the exact newly issued console profile before adding any policy."""
    path = root / STORE
    key = card["id"]
    with writer(path):
        groups = load(path)
        current = cards(inspect(root), groups).get(key)
        if key in groups or not current or current["revision"] != card["revision"] or len(current["profiles"]) != 1:
            raise ValueError("Новый профиль изменился. Откройте карточку заново")
        groups[key] = az_identity.issued([current["profiles"][0]["ref"]])
        save(path, groups)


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
        if groups.get(key, {}).get("retired") and row.get("certificate_record") in ("R","E"):
            continue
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
    # An expired last peer must not hide a device awaiting cleanup.
    for key, meta in groups.items():
        if meta.get("devices") and key not in result:
            result[key] = dict(id=key, description=meta["description"], public=meta["public"],
                               shared=bool(meta.get("share")), profiles=[])
    reserved = {g["client_id"] for g in groups.values() if "client_id" in g}
    reserved.update(d["device_id"] for g in groups.values() for d in g.get("devices", {}).values()
                    if "device_id" in d)
    for key, card in result.items():
        meta = groups.get(key, {})
        if "access" in meta:
            card["access"] = meta["access"]
        if meta.get("temporary"):
            card["temporary"] = True
            card["delete_at"] = meta["access"]["until"] + 3*86400
        if meta.get("deleting"):
            card["deleting"] = True
        # Preserve the digest of plans issued by a pre-UUID bot or CLI.
        devices = meta.get("devices", {})
        card["devices"] = {did: {k: v for k, v in device.items() if k != "device_id"}
                           for did, device in devices.items()}
        card["device_limit"] = meta.get("device_limit", 0)
        owners_by_key = {ref: did for did,d in card["devices"].items() for ref in d["refs"]}
        for row in card["profiles"]:
            if row["ref"] in owners_by_key:
                row["device"] = owners_by_key[row["ref"]]
            elif row["source"].partition("/")[0] in ("wg", "awg2", "awg3", "awg31"):
                row["wg_delivery"] = True
        names = sorted({r["name"] for r in card["profiles"] if r["name"] and "device" not in r}, key=lambda s: (s.casefold(), s))
        card["names"] = names
        card["name"] = " / ".join(names) or meta.get("owner_name") or "Без имени"
        card["missing"] = len(groups.get(key, {}).get("refs", card["profiles"])) - len(card["profiles"])
        budget = meta.get("budget", {})
        # Polling changes usage constantly. Only changes of policy or access
        # invalidate the administrator's pending confirmation.
        card["revision"] = fingerprint(card, meta.get("generation"),budget.get("limit",0),exhausted(meta))
        if meta.get("speed"):
            card["revision"] = fingerprint(card["revision"], meta["speed"])
        if budget:
            card["budget"] = quota_module().public(budget)
            if budget.get("throttle"):
                card["normal_speed"] = meta.get("speed",dict(down=0, up=0))
            if budget.get("period") or budget.get("throttle"):
                card["revision"] = fingerprint(card["revision"], *(budget.get(k) for k in
                                                ("period","next_reset","base_limit","throttle")))
        client = card["client_id"] = az_identity.client_id(key, meta)
        if key not in groups and client in reserved:
            raise ValueError("Повтор постоянного идентификатора в реестре AZ Hub")
        for did, device in card["devices"].items():
            device["device_id"] = az_identity.device_id(client, did, devices[did])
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
        if target.get("deleting"):
            raise ValueError("Удаление уже началось")
        if target.get("temporary") and not card.get("temporary"):
            raise ValueError("Откройте временную карточку первой или сначала отключите автоудаление")
        if card.get("access") != target.get("access") and not (card.get("temporary") and not target.get("access")):
            raise ValueError("Перед объединением задайте обеим карточкам одинаковую дату и состояние паузы")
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
    if op == "forget" and not card["missing"]:
        raise ValueError("Отсутствующих профилей больше нет. Обновите карточку")
    if op == "forget" and card.get("access"):
        raise ValueError("Нельзя отвязать отсутствующие профили с общим ограничением")
    owners = [x for x in (card, target) if x and (x.get("devices") or x.get("device_limit"))]
    if len(owners) > 1:
        raise ValueError("У обеих карточек свои устройства или лимиты. Проверьте их перед объединением")
    metadata = groups.get(owners[0]["id"], {}) if owners else {}
    if any(not set(d["refs"]) <= set(refs) for d in metadata.get("devices", {}).values()):
        raise ValueError("Для ключей устройства используйте меню «Устройства»")
    managed = {ref for d in metadata.get("devices", {}).values() for ref in d["refs"]}
    if not set(refs) - managed:
        raise ValueError("Оставьте исходный профиль в карточке, пока в ней есть устройства")
    token = fingerprint(op, key, arg, card["revision"], target and target["revision"])[:24]
    share = groups.get(key, {}).get("share")
    keep = op in ("describe", "publish", "hide")
    revoke = not keep and bool(share or target and target["shared"])
    plan = dict(action=op, client=key, description=note, visible=bool(public), confirm=token,
                revoke_shared=revoke, delete_at=card.get("delete_at"),
                profiles=card["profiles"] + (target["profiles"] if target else []))
    rate = groups.get(key, {}).get("speed")
    other = groups.get(arg, {}).get("speed") if target else None
    if rate and other and rate != other:
        raise ValueError("Перед объединением задайте одинаковые лимиты скорости")
    if (target or op == "detach") and (rate or other):
        plan["speed_policy"] = rate or other
    owner_budget = groups.get(key,{}).get("budget")
    other_budget = groups.get(arg,{}).get("budget") if target else None
    if op=="merge" and (owner_budget or other_budget):
        if (owner_budget or {}).get("limit") and (other_budget or {}).get("limit") and any(
                owner_budget.get(k) != other_budget.get(k) for k in ("period","throttle")):
            raise ValueError("Перед объединением выберите одинаковый период и действие после исчерпания квоты")
        primary = owner_budget if (owner_budget or {}).get("limit") else other_budget or owner_budget
        plan["budget_merge"] = quota_module().public(dict(primary,
            used=sum(q["used"] for q in (owner_budget,other_budget) if q)))
    if target and any(needs_speed(groups.get(k,{})) for k in (key,arg)):
        speed_module()
        import az_queues
        if not az_queues.eligible(card) or not az_queues.eligible(target):
            raise ValueError("Сначала снимите ограничение скорости для объединения разных протоколов")
    if op=="detach" and (owner_budget or {}).get("limit"):
        plan["pause_detached"] = True
    if not confirm:
        return plan
    if confirm != token:
        raise ValueError("План изменился. Проверьте его заново")
    delivery = dict(groups.get(key, {}).get("wg_delivery", {}))
    if target:
        delivery.update(groups.get(arg, {}).get("wg_delivery", {}))
        groups.pop(arg, None)
    policy = {"access": card["access"]} if "access" in card else {}
    if rate or other:
        policy["speed"] = rate or other
    if card.get("temporary"):
        policy["temporary"] = True
    if op == "detach":
        separated = dict(az_identity.issued([arg]), **policy)
        if arg in delivery:
            separated["wg_delivery"] = {arg: delivery.pop(arg)}
        if plan.get("pause_detached"):
            separated["access"] = dict(policy.get("access", {"until":0}), paused=True)
        groups[secrets.token_hex(10)] = separated
    if owner_budget or other_budget:
        q = dict(owner_budget if (owner_budget or {}).get("limit") else other_budget or owner_budget)
        if target:
            q["used"] = plan["budget_merge"]["used"]
        for field in ("marks","vless","ovpn"):
            q[field] = {r:v for original in (owner_budget,other_budget) if original
                        for r,v in original.get(field, {}).items() if r in refs}
        policy["budget"] = q
    groups[key] = dict(groups.get(key, {}) if keep else {}, refs=refs, description=note, public=public, generation=secrets.token_hex(12))
    groups[key]["client_id"] = card["client_id"]
    groups[key].update(policy)
    if delivery:
        groups[key]["wg_delivery"] = {ref: delivery[ref] for ref in refs if ref in delivery}
    for field in ("devices", "device_limit", "owner_name"):
        if field in metadata:
            groups[key][field] = metadata[field]
    if keep and share:
        groups[key]["share"] = share
    return dict(saved=True, id=key)


def missing_peer_labels(root, card, group):
    """Identify a historical peer by its original credential; names only narrow the search."""
    import sqlite3
    missing = set(group.get("refs", [])) - {r["ref"] for r in card["profiles"]}
    names = card["names"]
    if not missing or not names:
        return []
    path = (Path(root) / STORE.parent / "stats.db").resolve()
    versions = {"wg": "", "awg2": "2.0", "awg3": "3.0/3.1", "awg31": "3.1"}
    labels = []
    try:
        with stats_reader(path) as db:
            for name in names:
                for pk, in db.execute("SELECT pubkey FROM peers WHERE name=?", (name,)):
                    for kind, version in versions.items():
                        for mode in ("antizapret", "vpn"):
                            source = f"{kind}/{mode}"
                            ref = fingerprint(source, pk)
                            if ref in missing:
                                labels.append(label(dict(source=source, version=version)))
                                missing.remove(ref)
    except (OSError, sqlite3.Error):
        return []  # Do not publish a label from a changing snapshot.
    return sorted(labels)


@contextlib.contextmanager
def stats_reader(path):
    """Read live WAL first. A sealed mount cannot create SQLite sidecars on idle databases."""
    import sqlite3
    path = Path(path).resolve()
    uri = path.as_uri() + "?mode=ro"
    def idle_version():
        stamp = path.stat()
        if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal", "-shm")):
            raise sqlite3.OperationalError("Active SQLite sidecars")
        return stamp.st_dev, stamp.st_ino, stamp.st_size, stamp.st_mtime_ns, stamp.st_ctime_ns

    with contextlib.ExitStack() as stack:
        def connect(url):
            return stack.enter_context(contextlib.closing(sqlite3.connect(url, uri=True, timeout=.5)))
        live = connect(uri)
        try:
            live.execute("BEGIN")
            live.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            if code not in (sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY):
                raise
            live.close()
            # Never ignore a WAL, even if it appeared during the read.
            version = idle_version()
            yield connect(uri + "&immutable=1")
            if idle_version() != version:
                raise sqlite3.OperationalError("Statistics changed during snapshot")
        else:
            yield live


def mark_online(root, cards, peer_keys):
    """Use a single read-only snapshot for the list. Never probe Xray per card."""
    import sqlite3
    import time
    path = Path(root) / STORE.parent / "stats.db"
    if not path.is_file():
        return
    now = int(time.time())
    wg, ovpn, vless = set(), set(), set()
    try:
        with stats_reader(path) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "totals" in tables:
                wg = {r[0] for r in db.execute(
                    "SELECT pubkey FROM totals WHERE last_handshake BETWEEN ? AND ?", (now-179, now))}
                if "ovpn_owner" in tables:
                    ovpn = {r[0] for r in db.execute(
                        "SELECT ref FROM ovpn_owner JOIN totals USING(pubkey) WHERE last_handshake BETWEEN ? AND ?",
                        (now-89, now))}
            if "vless_last" in tables:
                # A negative observation advances checked but retains the previous IP and seen.
                vless = {r[0] for r in db.execute(
                    "SELECT identity FROM vless_last WHERE checked=seen AND checked BETWEEN ? AND ?", (now-89, now))}
                # The address poll rotates through eight identities per minute.
                # A newer byte delta also covers a short session between polls.
                if "vless_daily" in tables:
                    days = tuple(time.strftime("%Y-%m-%d", time.gmtime(t)) for t in (now-19, now))
                    vless.update(r[0] for r in db.execute("""
                        SELECT identity FROM vless_daily LEFT JOIN vless_last USING(identity)
                        WHERE day IN (?,?) AND activity BETWEEN ? AND ? AND activity > coalesce(checked,0)
                        """, (*days, now-19, now)))
    except (OSError, sqlite3.Error):
        return
    for card in cards:
        card["online"] = any(
            peer_keys.get(p["ref"]) in wg
            or (p.get("certificate_record") == "V" and p["ref"] in ovpn)
            or (p["source"] == "vless" and p.get("traffic_id") in vless)
            for p in card["profiles"])


def traffic(root, card, peer_keys=None):
    """Match counters by credential, even after reissuing the same technical name."""
    import sqlite3
    import time
    path = Path(root) / STORE.parent / "stats.db"
    result = {}
    if not path.is_file():
        return result
    try:
        with stats_reader(path) as db:
            today = time.strftime("%Y-%m-%d", time.gmtime())
            tables = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

            import sys
            here = str(Path(__file__).resolve().parent)
            if here not in sys.path:
                sys.path.insert(0, here)

            def address(ip, seen):
                location = ""
                if (Path(here)/"az_geo.py").is_file():
                    import az_geo
                    geo = az_geo.lookup(ip, db, cached_only=True, config=Path(root)/"etc/az-hub")
                    location = " · ".join(filter(None, (geo["isp"], geo["city"])))
                return dict(ip=ip, seen=seen, location=location)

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
            if {"ovpn_owner","totals","daily"} <= tables:
                for ref,row in profiles.items():
                    if row["source"]!="openvpn":
                        continue
                    up,down,du,dd = db.execute("""
                        SELECT sum(t.rx_life),sum(t.tx_life),sum(d.rx),sum(d.tx)
                        FROM ovpn_owner o JOIN totals t ON t.pubkey=o.pubkey
                        LEFT JOIN daily d ON d.pubkey=t.pubkey AND d.day=? WHERE o.ref=?""",(today,ref)).fetchone()
                    if up is None:
                        continue
                    recent = []
                    if "connections" in tables:
                        for ip,ts in db.execute("""SELECT ip,max(ts) FROM connections JOIN ovpn_owner USING(pubkey)
                                WHERE ref=? AND ip<>'' GROUP BY ip ORDER BY max(ts) DESC LIMIT 5""",(ref,)):
                            recent.append(address(ip,ts))
                    result[ref] = dict(total=up+down,up=up,down=down,today_up=du or 0,today_down=dd or 0,recent=recent)
            if "totals" not in tables:
                return result
            if peer_keys is None:
                peer_keys = inspect(root, with_peer_keys=True)["peer_keys"]
            for ref in profiles.keys() & peer_keys.keys():
                pk = peer_keys[ref]
                counters = db.execute("SELECT rx_life,tx_life,last_handshake,endpoint FROM totals WHERE pubkey=?",
                                      (pk,)).fetchone()
                if counters is None:
                    continue
                rx, tx, hs, endpoint = counters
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
    except (OSError, sqlite3.Error):
        return {}
    return result


def check_profile_speed(group, svc):
    if needs_speed(group) and svc == "ovpn":
        speed_module()
        import az_ovpn_speed
        if not az_ovpn_speed.configured():
            raise ValueError("Сначала настройте ограничитель скорости OpenVPN")
    if needs_speed(group) and svc == "vless":
        speed_module()
        import az_vless_speed
        if not az_vless_speed.configured():
            raise ValueError("Сначала обновите модуль VLESS")


def attach(groups, view, key, arg, confirm):
    """Bind only the newly created service. Existing grants retain their exact scope."""
    card = view.get(key)
    name, svc = json.loads(arg)
    if not card or card["missing"] or name not in card["names"]:
        raise ValueError("Карточка изменилась. Выберите клиента заново.")
    check_profile_speed(groups.get(key, {}), svc)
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



DEVICE_OPS = ("device-add", "device-limit", "device-rename", "device-issue", "device-revoke", "device-hwid", "device-clean", "device-recover")
DEVICE_SERVICES = ("antizapret", "vpn", "antizapret31", "vpn31", "antizapret3", "vpn3", "vless", "ovpn")


def validate_devices(group):
    devices = group.get("devices", {})
    cap = group.get("device_limit", 0)
    if type(cap) is not int or not 0 <= cap <= 999 or not isinstance(devices, dict) or (cap and len(devices) > cap):
        raise ValueError("Повреждён лимит устройств")
    seen = set()
    for did, device in devices.items():
        refs = device["refs"]
        if (not re.fullmatch("[a-f0-9]{12}", did) or not device["label"]
                or not isinstance(refs, list) or not set(refs) <= set(group["refs"])
                or seen.intersection(refs) or len(set(refs)) != len(refs)):
            raise ValueError("Повреждена привязка устройства")
        seen.update(refs)


def device_command(root, argv, expected=""):
    import subprocess
    if Path(root).resolve() != Path("/"):
        raise ValueError("Выпуск и отзыв доступны только в установленной системе")
    # Old helpers reject this leading option before any credential mutation.
    try:
        cmd = ["/usr/local/bin/" + argv[0], "--device-key", expected or "new", *argv[1:]]
        if argv[0] == "az-vless":
            from az_job_limits import vless_command
            cmd = vless_command(cmd[1:])
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=100)
        match = re.search(rb"^AZ_DEVICE_REF=([a-f0-9]{64})$", proc.stdout, re.M)
        return match[1].decode() if match else None
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Команда протокола не завершилась успешно. Проверьте Доктор и карточку перед повтором.") from None


def device_action(root, path, groups, view, op, key, arg, confirm, lock, authorize=None):
    """The outer action lock serializes registry writers, including backup.
    Release the inner registry lock before taking any protocol lock.
    """
    import fcntl
    card = view.get(key)
    if not card:
        raise ValueError("Откройте карточку заново")
    group = groups.setdefault(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    devices = group.setdefault("devices", {})
    cap = group.get("device_limit", 0)
    did, _, value = arg.partition(" ")
    device = devices.get(did)
    rows = [r for r in card["profiles"] if device and r["ref"] in device["refs"]]
    if op not in ("device-add", "device-limit") and not device:
        raise ValueError("Устройство не найдено")
    if device and any(r["name"] != "azd" + did or r["service"] not in DEVICE_SERVICES for r in rows):
        raise ValueError("Изменились ключи или имена. Проверьте карточку")
    pending = device.get("pending") if device else None
    if pending and op not in ("device-recover", "device-limit", "device-add"):
        raise ValueError("Сначала проверьте незавершённый выпуск в карточке устройства")
    recovered = None
    if op in ("device-clean", "device-revoke") and not set(group["refs"]) - set(device["refs"]):
        raise ValueError("Сначала добавьте основной профиль")
    if op == "device-recover":
        if not pending:
            raise ValueError("Нет незавершённого выпуска")
        matches = [(owner,r) for owner,other in view.items() for r in other["profiles"]
                   if r["name"] == "azd"+did and r["service"] == pending]
        if len(matches) > 1 or (matches and matches[0][0] in groups):
            raise ValueError("Профиль уже привязан. Проверьте карточки вручную")
        if matches:
            check_profile_speed(group, pending)
            recovered = matches[0][1]["ref"]
            if pending == "ovpn" and access_module().router_certificate(root, "azd"+did)["ref"] != recovered:
                raise ValueError("Сертификат роутера изменился")
            title = (f"После прерванного выпуска найден {pending} · azd{did} · {recovered[:16]}. "
                     "Привязать этот ключ? Подтвердите только если это нужный профиль.")
        else:
            title = "Ключ не найден. Очистить отметку о выпуске? Это не отзывает доступ. Сначала проверьте службу."
    elif op == "device-clean":
        missing = set(device["refs"]) - {r["ref"] for r in rows}
        if not missing:
            raise ValueError("Все ключи на месте")
        title = (f"Отвязать отсутствующие записи ({len(missing)}) от устройства {device['label']}? "
                 "Это не отзывает доступ. Подтвердите, только если эти ключи уже удалены или истекли.")
    elif op in ("device-add", "device-rename"):
        value = (arg if op == "device-add" else value).strip()
        if not 1 <= len(value) <= 48 or not value.isprintable():
            raise ValueError("Введите название от 1 до 48 символов")
        if any(d["label"].casefold() == value.casefold() for i, d in devices.items()
               if op == "device-add" or i != did):
            raise ValueError("Такое устройство уже есть")
        if op == "device-add" and cap and len(devices) >= cap:
            raise ValueError("Лимит исчерпан. Отзовите устройство или увеличьте лимит")
        title = ("Добавить устройство " if op == "device-add" else "Новое название устройства · ") + value
    elif op == "device-limit":
        if not re.fullmatch("[0-9]{1,3}", arg) or 0 < int(arg) < len(devices):
            raise ValueError("Введите 0 или число от количества зарегистрированных устройств до 999")
        title = "Лимит устройств · " + (str(int(arg)) if int(arg) else "без ограничений")
    elif op == "device-issue":
        parts = value.split()
        if len(parts) != 3:
            raise ValueError("Укажите протокол, срок и вариант")
        svc, ttl, preset = parts
        check_profile_speed(group, svc)
        name = "azd" + did
        if svc not in DEVICE_SERVICES or card["missing"] or any(
                r["name"] == name and r["service"] == svc for other in view.values() for r in other["profiles"]):
            raise ValueError("Профиль занят или недоступен")
        if svc == "ovpn":
            if ttl != "3650" or preset != "default":
                raise ValueError("Для роутера используется общий срок карточки")
            access_module().router_certificate(root, name, new=True)
            cmd = ["ovpn", "add", name]
        elif svc == "vless":
            if not re.fullmatch("[0-9]{1,4}", ttl) or preset != "default":
                raise ValueError("Укажите срок VLESS в днях")
            cmd = ["az-vless", "add", name, "--days", ttl]
        else:
            if not re.fullmatch("0|[1-9][0-9]{0,3}[mhd]", ttl) or preset not in ("default","testa","testb","testc"):
                raise ValueError("Проверьте срок и вариант AWG")
            cmd = ["awg-client", "add", name, svc]
            if ttl != "0":
                cmd.extend(["--ttl", ttl])
            if preset != "default":
                cmd.extend(["--client-preset", preset])
        if svc == "ovpn":
            title = (f"Отдельный ключ OpenVPN UDP · {device['label']}\n"
                     "Сертификат на 3650 дней. Срок доступа, режимы, квота и скорость общие с карточкой. "
                     "Состав выданных ссылок не изменится.")
        else:
            protocol = "VLESS" if svc == "vless" else "AmneziaWG · " + ("AntiZapret" if svc.startswith("anti") else "Полный VPN")
            title = (f"Новый ключ · {device['label']} · {protocol} ({svc}) · " +
                     ("бессрочно" if ttl == "0" else ttl + (" дн." if svc == "vless" else "")) +
                     "\nОбщий срок, пауза и лимит трафика действуют и на это устройство.")
        if svc not in ("vless", "ovpn"):
            title += "\n" + {"default":"Стандартный", "testa":"Имитация QUIC", "testb":"Имитация DNS",
                             "testc":"Случайный пакет"}[preset]
    elif op == "device-hwid":
        vl = next((r for r in rows if r["service"] == "vless"), None)
        if not vl or value not in ("bind", "reset", "off"):
            raise ValueError("Нужен профиль VLESS")
        title = {"bind":"Привязать подписки VLESS к первому X-HWID", "reset":"Сбросить привязку и принять первый новый X-HWID",
                 "off":"Разрешить обновление подписок без HWID"}[value]
        title += "\n" + device["label"] + ". Без заголовка приложение не обновит защищённую подписку. Скачанные ключи продолжат работать."
    else:
        if len(rows) != len(device["refs"]):
            # Missing records may indicate a broken installation. Never claim revocation.
            raise ValueError("Часть ключей отсутствует. Проверьте службы и восстановите доступ к профилям")
        title = "Отозвать устройство " + device["label"] + " и удалить его ключи (" + str(len(rows)) + ")? Вернуть их этой кнопкой нельзя."
    token = fingerprint(op, key, arg, card["revision"], recovered)[:24]
    if not confirm:
        return dict(confirm=token, title=title)
    if confirm != token:
        raise ValueError("План изменился. Откройте карточку заново")

    if authorize:
        authorize()

    def commit():
        if not group["refs"]:
            raise ValueError("Нельзя оставить карточку без основного профиля")
        group["generation"] = secrets.token_hex(12)
        validate_devices(group)
        save(path, groups)

    def forget_key(ref):
        for refs in (device["refs"], group["refs"], group["public"]):
            if ref in refs:
                refs.remove(ref)
        group.get("wg_delivery", {}).pop(ref, None)
        grant = group.get("share")
        if grant:
            grant["items"] = [item for item in grant["items"] if item["ref"] != ref]
            if not grant["items"]:
                del group["share"]

    def invoke(cmd, expected=""):
        # Check before each irreversible step. Finish recording a completed
        # step even if permission is withdrawn while its helper is running.
        if authorize:
            authorize()
        fcntl.flock(lock, fcntl.LOCK_UN)
        try:
            if cmd[0] == "ovpn":
                import subprocess
                try:
                    receipt = access_module().router_command(root, cmd[2], expected, authorize)
                except (OSError, subprocess.SubprocessError) as exc:
                    raise ValueError("Проверьте сертификат и незавершённый выпуск OpenVPN") from exc
            else:
                receipt = device_command(root, cmd, expected)
        finally:
            fcntl.flock(lock, fcntl.LOCK_EX)
        return inspect(root)["records"], receipt

    if op == "device-limit":
        group["device_limit"] = int(arg)
        did = ""
    elif op == "device-add":
        did = secrets.token_hex(6)
        if any(did in g.get("devices", {}) for g in groups.values()) or any(
                r["name"] == "azd" + did for c in view.values() for r in c["profiles"]):
            raise ValueError("Повторите регистрацию")
        group["owner_name"] = card["name"]
        devices[did] = dict(label=value, refs=[], device_id=az_identity.new_id())
    elif op == "device-rename":
        device["label"] = value
    elif op == "device-clean":
        for ref in missing:
            forget_key(ref)
    elif op == "device-recover":
        if recovered:
            group["refs"].append(recovered)
            device["refs"].append(recovered)
        device.pop("pending")
    elif op == "device-issue":
        device["pending"] = svc
        commit()
        records, receipt = invoke(cmd)
        found = [r["ref"] for r in records if r["name"] == name and service(r) == svc]
        if found != [receipt] or any(found[0] in g["refs"] for g in groups.values()):
            raise ValueError("Проверьте отдельный профиль " + name + ". Автоматическая привязка невозможна")
        device.pop("pending")
        group["refs"].extend(found)
        device["refs"].extend(found)
    elif op == "device-hwid":
        invoke(["az-vless", "device-binding", vl["name"], value], vl["ref"])
    else:
        for row in rows:
            cmd = (["az-vless", "delete", row["name"]] if row["service"] == "vless" else
                   ["ovpn", "del", row["name"]] if row["service"] == "ovpn" else
                   ["awg-client", "del", row["name"], row["service"]])
            if row.get("certificate_record") in ("R","E"):
                records = inspect(root)["records"]
            else:
                records, _ = invoke(cmd, row["ref"])
            retained = next((r for r in records if r["ref"] == row["ref"]), None)
            if retained and retained.get("certificate_record") in ("R","E"):
                # EasyRSA keeps the revoked serial. Hide that exact record only.
                groups[secrets.token_hex(10)] = dict(refs=[row["ref"]], description="", public=[], retired=True)
            elif retained:
                raise ValueError("Ключ остался в реестре протокола. Проверьте Доктор")
            forget_key(row["ref"])
            commit()
        del devices[did]
        did = ""
    commit()
    return dict(saved=True, id=key, device=did)

def speed_sync(root):
    import fcntl
    if root != Path("/"):
        raise ValueError("Для применения скорости нужен корень установленной системы")
    path = root / STORE
    if not path.exists():
        if (Path("/run/az-hub/speed/owned")).exists():
            raise ValueError("Реестр недоступен. Сохраняю очереди скорости")
        return []
    with path.with_suffix(".actions.lock").open("a") as actions, path.with_suffix(".lock").open("a") as lock:
        try:
            for stream in (actions, lock):
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return ["Сверка скорости отложена до завершения операции"]
        groups = load(path)
        if not any(needs_speed(g) for g in groups.values()) and not any(
                Path("/run/az-hub/speed/owned").glob("*.json")) and not any(
                Path("/run/az-hub-ovpn-speed").glob("limited-*")) and not Path(
                "/run/az-hub/speed/boot.json").exists():
            return []
        speed_module()
        import az_queues
        interfaces = {}
        view = cards(inspect(root, interfaces=interfaces), groups)
        import az_ovpn_speed
        snapshots = az_ovpn_speed.snapshots()
        with az_queues.network_lock():
            az_ovpn_speed.refresh_limits(groups, view)
            az_ovpn_speed.prune(snapshots)
            failed = az_queues.sync(groups, view, interfaces)
        return ["Скорость не подтверждена для карточек: " + ", ".join(failed)] if failed else []


def request(root, op, key="", arg="", confirm="", *, authorize=None, wake=None, short_ref=False, list_presence=False):
    path = Path(root) / STORE
    root = Path(root).resolve()
    if op == "access-prune":
        return access_module().prune(Path(root).resolve())
    if op == "access-sync":
        return access_module().scheduled_sync(root, speed_sync)
    if op == "speed-boot":
        if root != Path("/"):
            raise ValueError("Защита запуска доступна только на установленной системе")
        speed_module()
        import az_queues
        return dict(protected=az_queues.boot_start(load(path)))
    if op == "speed-sync":
        return dict(errors=speed_sync(root))
    sync_access = op in ("access", "budget")

    def execute(lock=None):
        nonlocal sync_access
        quotas = {}
        interfaces = {} if op == "speed" or (op == "budget" and arg.startswith("slow-")) else None
        inventory = inspect(root, interfaces=interfaces, quota_state=quotas if op == "show" else None,
                            with_peer_keys=(op == "show" or bool(confirm) or (op == "list" and list_presence)))
        groups = load(path)
        if confirm and op in ("device-issue", "device-recover", "device-revoke", "device-clean"):
            group = groups.get(key, {})
            sync_access = bool(group.get("access") or group.get("budget", {}).get("limit"))
        # Recheck after quota sampling, inventory and waiting for both registry locks.
        if authorize:
            authorize()
        if confirm and op in ("budget","merge","detach","forget","device-clean","device-revoke"):
            affected = {k:g for k,g in groups.items() if k==key or (op=="merge" and k==arg)}
            try:
                changed = quota_module().account(root,affected,inventory)
            except ValueError:
                # A missing stats database must not prevent release or revocation.
                if not ((op=="budget" and arg=="0") or op=="device-revoke"):
                    raise
            else:
                if changed:
                    save(path,groups)
        view = cards(inventory, groups)
        if op == "list":
            if list_presence:
                mark_online(root, view.values(), inventory["peer_keys"])
            return dict(clients=sorted(view.values(), key=lambda c: (c["name"].casefold(), c["id"])),
                        issues=inventory["issues"])
        if op == "show":
            if key not in view:
                raise ValueError("Карточка недоступна")
            for row in view[key]["profiles"]:
                if row["source"] == "vless":
                    row["exhausted"] = quotas.get(row["traffic_id"])
            info = access_module().status(path, key) if (path.parent / "access-status.json").exists() or "access" in view[key] or view[key].get("budget",{}).get("limit") else {}
            if root == Path("/"):
                info.update(speed_module().details(root, view[key], groups.get(key, {}).get("speed")))
            if view[key]["missing"]:
                info["missing_labels"] = missing_peer_labels(root, view[key], groups[key])
            return dict(view[key], mode_access=True, traffic=traffic(root, view[key], inventory["peer_keys"]), **info)
        if groups.get(key, {}).get("deleting"):
            raise ValueError("Удаление уже началось. Проверьте журнал az-hub-prune.service")
        def save_policy():
            # The speed backend uses this callback inside its rollback guard.
            if authorize:
                authorize()
            save(path, groups)

        if op == "speed":
            if key not in view:
                raise ValueError("Откройте карточку заново")
            module = speed_module()
            if root == Path("/") and confirm:
                import az_queues
                with az_queues.network_lock():
                    import az_ovpn_speed
                    if authorize:
                        authorize()
                    result = module.change(root, view[key], arg, confirm, groups, interfaces, save_policy)
                    az_ovpn_speed.refresh_limits(groups, view)
                    return result
            return module.change(root, view[key], arg, confirm, groups, interfaces, save_policy)
        if op == "budget":
            if key not in view:
                raise ValueError("Откройте карточку заново")
            result = quota_module().change(root,groups,inventory,view[key],arg,confirm)
            if root == Path("/") and arg.startswith("slow-"):
                speed_module()
                import az_queues
                az_queues.selectors(view[key], interfaces, {}, preview=True)
                if confirm:
                    with az_queues.network_lock():
                        if authorize:
                            authorize()
                        if az_queues.sync(groups, view, interfaces, only={key}):
                            raise ValueError("Не удалось подготовить ограничение скорости. Проверьте подключения и свободную память.")
                        try:
                            save_policy()
                        except (OSError,ValueError,TypeError):
                            az_queues.sync(load(path), view, interfaces, only={key})
                            raise
                        import az_ovpn_speed
                        az_ovpn_speed.refresh_limits(groups, view)
                        return result
            if confirm:
                save_policy()
            return result
        if op == "access":
            if key not in view:
                raise ValueError("Откройте карточку заново")
            result = access_module().change(Path(root).resolve(), groups, view[key], arg, confirm)
            if confirm:
                save_policy()
            return result
        if op in ("attach", "device-issue", "share", "share-keep", "link") and closed(groups.get(key, {})):
            raise ValueError("Сначала возобновите доступ в карточке")
        if op in DEVICE_OPS:
            return device_action(root, path, groups, view, op, key, arg, confirm, lock, authorize)
        if op == "attach":
            result = attach(groups, view, key, arg, confirm)
            if confirm:
                save(path, groups)
            return result
        if op in ("options", "share", "share-keep", "link", "unshare", "repair-quic", "wg-policy", "wg-native-files"):
            import sys
            here = str(Path(__file__).resolve().parent)
            if here not in sys.path:
                sys.path.insert(0, here)
            import az_share
            if op == "wg-native-files":
                # Private local export for the admin's existing stock WG download.
                result = {}
                for row in inventory["records"]:
                    if (row["name"] != arg or row["source"] not in ("wg/antizapret", "wg/vpn")
                            or not az_share.allowed(row, inventory["issues"])):
                        continue
                    mode = "az" if row["source"] == "wg/antizapret" else "vpn"
                    try:
                        _, raw, _ = az_share.source(root, row, "wg", mode, {})
                    except az_share.ERRORS:
                        continue
                    result[mode] = raw.decode("utf-8")
                return result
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
            if op == "wg-policy":
                plan = az_share.wg_policy(root, groups, view[key], arg, confirm, inventory["issues"])
            else:
                plan = az_share.issue(Path(root).resolve(), groups, view[key], op, arg, confirm, inventory["issues"])
        else:
            baseline = set()
            if op=="merge" and confirm and arg in view and key in view:
                for item in (view[key],view[arg]):
                    if not item.get("budget",{}).get("limit"):
                        baseline.update(r["ref"] for r in item["profiles"])
            # Resolve the isolated reader's display ID in the same inventory
            # that supplies the plan and its revision. CLI uses full references.
            value = arg
            if short_ref:
                if op != "detach" or not re.fullmatch("[0-9a-f]{20}", arg):
                    raise ValueError("Профиль изменился")
                matches = [r["ref"] for r in view.get(key, {}).get("profiles", []) if r["ref"].startswith(arg)]
                if len(matches) != 1:
                    raise ValueError("Профиль изменился")
                value = matches[0]
            plan = change(groups, view, op, key, value, confirm)
            if baseline and groups[key].get("budget",{}).get("limit"):
                quota_module().account(root,{key:groups[key]},inventory,baseline=baseline)
        if confirm:
            if authorize:
                authorize()
            save(path, groups)
        return plan
    if op=="merge" and confirm and any(g.get("budget",{}).get("limit") for k,g in load(path).items() if k in (key,arg)):
        quota_module().sample(root)
    if op=="budget" and confirm and arg!="0":
        quota_module().sample(root)
    if not confirm and op != "repair-quic":
        return execute()
    with writer(path) as lock:
        result = execute(lock)
    if root == Path("/") and op in ("merge","detach","forget","attach","device-clean","device-revoke","device-issue","device-recover"):
        warnings = speed_sync(root)
        if warnings:
            result["speed_warnings"] = warnings
    if root == Path("/") and sync_access:
        (wake or access_module().wake)()
    return result


def identities(root):
    """Local handles mapped to portable IDs. No keys, URLs or Telegram data."""
    groups = load(root / STORE)
    inventory = inspect(root)
    view = cards(inventory, groups)
    result = {}
    for key in sorted(view.keys() | groups.keys()):
        group = groups.get(key, {})
        if group.get("retired"):
            continue
        result[key] = dict(client_id=az_identity.client_id(key, group),
                           devices={did: dev["device_id"] for did, dev in group.get("devices", {}).items()},
                           missing=view[key]["missing"] if key in view else len(group["refs"]))
    return dict(server_id=az_identity.server_id(root), clients=result, issues=len(inventory["issues"]))


def main():
    parser = argparse.ArgumentParser(description="Карточки AZ Hub. Для записи повторите команду с --confirm из плана.")
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("action", choices=["speed-boot", "speed-sync", "speed", "budget", "access", "access-sync", "access-prune", "list", "show", "merge", "detach", "describe", "publish", "hide", "forget", "options", "share", "share-keep", "link", "unshare", "wg-policy", "request", *DEVICE_OPS])
    parser.add_argument("id", nargs="?", default="")
    parser.add_argument("value", nargs="?", default="", help="speed: Мбит/с, например 20, 20/5 (скачивание/отдача), 0 (без лимита). budget: ГБ, +ГБ, reset, 0 (без лимита), period-day, period-week, period-month, period-off, slow-2, block. access: mode-vpn-off, mode-vpn-on, mode-az-off, mode-az-on, pause, resume, unlimited, temporary:7 (удаление через 3 дня после срока), retain (отменить удаление), 30m, 6h, +30 (дни) или ГГГГ-ММ-ДД включительно, UTC")
    parser.add_argument("--confirm", default="")
    args = parser.parse_args()
    try:
        data = (json.load(sys.stdin) if args.action == "request" else
                dict(op=args.action, key=args.id, arg=args.value, confirm=args.confirm))
        if args.action == "request" and isinstance(data, dict) and data.get("op") == "list":
            data["list_presence"] = True
        if args.action != "request" and args.confirm:
            import az_audit
            with az_audit.console(args.root, args.action, args.id, args.value):
                result = request(args.root, **data)
        else:
            result = request(args.root, **data)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if result.get("errors"):
            return 1
    except (OSError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if type(exc) is ValueError else "Не удалось прочитать или сохранить реестр"
        print(json.dumps(dict(error=message), ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
