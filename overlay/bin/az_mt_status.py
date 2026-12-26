"""Read-only MTProxyL component details. Never source manager files or invoke its scripts."""
from pathlib import Path
import re
import subprocess
import tomllib

import az_mtproxyl as proxy

_NFT = proxy.BASE / "nft-rules.conf"
_INSTANCES = Path("etc/mtproxyl-zapret2/instances")
_ZAP = "mtproxyl-zapret2.service"
_SYN = "mtproxyl-syn-limit.service"
_NGINX = "mtproxyl-pq-nginx.service"
_KEYS = re.compile(r"ZAPRET2_(?:APPLIED|SERVICE_ENABLED|PROFILE|PORT|EXTRA_PORTS)"
                   r"|NFT_(?:ENABLED|MODE|PORT|EXTRA_COUNT|EXTRA_[0-9]{1,3}_PORT)"
                   r"|IOS_FIX_ENABLED|IOS2_(?:FIX_ENABLED|EXTERNAL_PORT)|MEKO_OPT_APPLIED")
_MODES = {"classic": "Classic", "smart": "Smart", "smart_dec2026": "Smart 12.2026"}
_UNKNOWN = "не удалось проверить"


def _read(root: Path, path: Path) -> str:
    try:
        parent = root
        for part in path.parts[:-1]:
            parent /= part
            proxy._trusted(parent, directory=True)
        return proxy._read(root / path, 128 << 10).decode()
    except FileNotFoundError:
        return ""


def _rules(root: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in _read(root, _NFT).splitlines():
        key, _, raw = line.partition("=")
        if not _KEYS.fullmatch(key):
            continue
        match = re.fullmatch(r"""(['"]?)([a-zA-Z0-9.,_:-]*)\1""", raw)
        if key in result or not match:
            raise ValueError
        result[key] = match[2]
    return result


def _units(root: Path, port: int) -> dict[str, str]:
    units = (_ZAP, f"mtproxyl-zapret2@{port}.service", _SYN, _NGINX)
    text = proxy._query(root, "/usr/bin/systemctl", "show", "--property=Id,LoadState,ActiveState", *units)
    result = {}
    for item in text.strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in item.splitlines() if "=" in line)
        unit = fields.get("Id", "")
        if unit in units:
            result[unit] = "absent" if fields.get("LoadState") == "not-found" else fields.get("ActiveState", "")
    return result


def _contains(ports: str, port: int) -> bool:
    for part in ports.split(","):
        if not part:
            continue
        m = re.fullmatch(r"([0-9]{1,5})(?:[-:]([0-9]{1,5}))?", part)
        if not m or not 1 <= int(m[1]) <= int(m[2] or m[1]) <= 65535:
            raise ValueError
        if int(m[1]) <= port <= int(m[2] or m[1]):
            return True
    return False


def _state(active: str, configured: bool, applies: bool, profile: str = "") -> str:
    if active == "active":
        if not applies:
            return "служба активна для другого порта"
        detail = "служба активна" if configured else "служба активна · настройки не подтверждены"
    elif active in ("inactive", "failed", "absent"):
        if not configured or not applies:
            return "ошибка службы" if active == "failed" else "служба не запущена"
        detail = "включён в настройках · служба не работает"
    else:
        return _UNKNOWN
    return detail + (" · " + profile if profile else "")


def _zapret(root: Path, port: int, units: dict[str, str], cfg: dict[str, str]) -> str:
    unit = f"mtproxyl-zapret2@{port}.service"
    instance = _read(root, _INSTANCES / str(port) / "profile").strip()
    if units.get(unit) == "active" or (instance and units.get(_ZAP) != "active"):
        active, enabled, applies, profile = units.get(unit, ""), bool(instance), True, instance
    else:
        active = units.get(_ZAP, "")
        enabled = "true" in (cfg.get("ZAPRET2_SERVICE_ENABLED"), cfg.get("ZAPRET2_APPLIED"))
        ports = (cfg.get("ZAPRET2_PORT") or str(port)) + "," + cfg.get("ZAPRET2_EXTRA_PORTS", "")
        applies, profile = _contains(ports, port), cfg.get("ZAPRET2_PROFILE", "")
    return _state(active, enabled, applies, profile if re.fullmatch(r"v[0-9]{1,2}(?:\.[0-9]{1,2})?", profile) else "")


def _limiter(port: int, units: dict[str, str], cfg: dict[str, str]) -> str:
    count = int(cfg.get("NFT_EXTRA_COUNT", "0"))
    if not 0 <= count <= 999:
        raise ValueError
    ports = [cfg.get("NFT_PORT") or str(port)]
    ports.extend(cfg.get(f"NFT_EXTRA_{i}_PORT", "") for i in range(1, count + 1))
    if cfg.get("IOS2_FIX_ENABLED") == "true":
        ports.append(cfg.get("IOS2_EXTERNAL_PORT", ""))
    return _state(units.get(_SYN, ""), cfg.get("NFT_ENABLED") == "true", _contains(",".join(ports), port),
                  _MODES.get(cfg.get("NFT_MODE", ""), ""))


def details(root: Path, info: proxy.Snapshot) -> str:
    """Only for the administrator's status screen, never a dependency of user operations."""
    try:
        units = _units(root, info.port)
    except (OSError, ValueError, subprocess.SubprocessError):
        units = {}
    lines = []
    try:
        doc = tomllib.loads(proxy._read(root / info.config).decode())
        mask = doc.get("censorship", {}).get("mask")
        if type(mask) is bool:
            lines.append("Маскировка · " + ("включена" if mask else "выключена"))
        if doc["general"]["modes"].get("secure") is True:
            lines.append("Secure (dd) · включён")
        if units.get(_NGINX) == "active":
            lines.append("nginx Selfmask · служба активна")
        # Show the selected mode only. A setting cannot prove what a live
        # TLS endpoint negotiates or whether a public certificate is valid.
        saved = _read(root, proxy.BASE / "selfmask-manager.conf")
        if "SELFMASK_ENABLED='true'" in saved.splitlines():
            modes = {"selfsigned": "самоподписанный", "letsencrypt": "Let's Encrypt", "external": "внешний"}
            options = re.findall(r"^SELFMASK_CERT_MODE='([a-z]+)'$", saved, re.M)
            if len(options) == 1 and options[0] in modes:
                lines.append("Сертификат в настройках · " + modes[options[0]])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        lines.append("Настройки маскировки · " + _UNKNOWN)
    zap = syn = _UNKNOWN
    try:
        cfg = _rules(root)
        zap = _zapret(root, info.port, units, cfg)
        syn = _limiter(info.port, units, cfg)
        flags = [label for key, label in (("IOS_FIX_ENABLED", "iOS v1"), ("IOS2_FIX_ENABLED", "iOS v2"),
                                          ("MEKO_OPT_APPLIED", "MEKO")) if cfg.get(key) == "true"]
        if flags:
            lines.append("В настройках · " + ", ".join(flags))
    except (OSError, ValueError):
        zap = syn = _UNKNOWN
    lines.extend(["Zapret2 · " + zap, "SYN-лимитер · " + syn])
    return "\n".join(lines)
