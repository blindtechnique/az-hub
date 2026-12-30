"""Read the installed protocols without changing credentials or the registry."""
import hashlib
import json
from pathlib import Path
import re

from az_identity import Record
from az_registry_store import STORE

SAFE_NAME = re.compile(r"[A-Za-z0-9_.@-]{1,128}")


def fingerprint(*parts: object) -> str:
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def inspect(root: Path | str, *, quota_state: dict[str, bool | None] | None = None,
            interfaces: dict[str, tuple[str, str]] | None = None, with_peer_keys: bool = False) -> Record:
    root = Path(root).resolve()
    etc = root / "etc"
    rows: list[Record] = []
    issues: list[str] = []
    sources: list[str] = []
    identities: set[str] = set()
    peer_keys: dict[str, str] = {}
    initial_vless: dict[str, str] = {}

    def read(path: Path) -> str | None:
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

    def add(source: str, name: str, identity: str | list[str | None], **extra: object) -> None:
        if not SAFE_NAME.fullmatch(name) or name in (".", ".."):
            issues.append(f"unnamed:{source}")
            display_name = None
        else:
            display_name = name
        ref = fingerprint(source, identity)
        if ref in identities:
            issues.append(f"duplicate:{source}")
            return
        identities.add(ref)
        rows.append(dict(source=source, name=display_name, ref=ref, **extra))
        if with_peer_keys and "/" in source and isinstance(identity, str):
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

    def peers(path: Path, source: str, stock: bool = False, required: bool = False,
              version: str | None = None, service: str = "") -> None:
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

    def settings(name: str) -> dict[str, str]:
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
                # A raw az-vless add may precede the first card mutation.
                # Project only its initial one-mode restriction, never credentials.
                rule = user.get("hub_access")
                for disabled in ("vpn", "az"):
                    if rule == dict(until=0, paused=False, disabled_modes=[disabled]):
                        initial_vless[fingerprint("vless", pair)] = disabled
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

    by_name: dict[str, list[str]] = {}
    for row in sorted(rows, key=lambda r: (r["name"] or "", r["source"], r["ref"])):
        if row["name"]:
            by_name.setdefault(row["name"], []).append(row["ref"])
    return dict(sources=sources, records=rows, issues=issues,
                **({"peer_keys": peer_keys} if with_peer_keys else {}),
                **({"initial_vless": initial_vless} if initial_vless else {}),
                same_name={k: v for k, v in by_name.items() if len(v) > 1})


def summary(data: Record) -> Record:
    counts = dict.fromkeys(data["sources"], 0)
    for row in data["records"]:
        counts[row["source"]] += 1
    return dict(counts=counts, total=len(data["records"]), matching_names=len(data["same_name"]),
                issues=data["issues"])


def compare(before: Record, after: Record) -> Record:
    left, right = ({row["ref"]: row for row in data["records"]} for data in (before, after))
    return dict(missing=len(left.keys() - right.keys()), added=len(right.keys() - left.keys()),
                changed=sum(left[key] != right[key] for key in left.keys() & right.keys()),
                missing_sources=sorted(set(before["sources"]) - set(after["sources"])),
                new_sources=sorted(set(after["sources"]) - set(before["sources"])))
