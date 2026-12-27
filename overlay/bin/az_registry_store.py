"""Registry file format, locking and optional policy backends."""
from collections.abc import Iterator
import contextlib
import json
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import TextIO

import az_identity
import az_connections
from az_identity import Record
import az_paths

STORE = az_paths.data(Path("/opt/antizapret-awg")).relative_to("/") / "client-registry.json"
_MODULE_DIR = str(Path(__file__).resolve().parent)


def _ensure_module_path() -> None:
    # Isolated CLI callers can restore sys.path between lazy imports.
    if _MODULE_DIR not in sys.path:
        sys.path.insert(0, _MODULE_DIR)


def speed_module() -> ModuleType:
    _ensure_module_path()
    import az_speed
    return az_speed


def quota_module() -> ModuleType:
    access_module()
    import az_quota
    return az_quota


def access_module() -> ModuleType:
    _ensure_module_path()
    import az_access
    return az_access


def validate_devices(group: Record) -> None:
    devices = group.get("devices", {})
    cap = group.get("device_limit", 0)
    if type(cap) is not int or not 0 <= cap <= 999 or not isinstance(devices, dict) or (cap and len(devices) > cap):
        raise ValueError("Повреждён лимит устройств")
    seen: set[str] = set()
    for did, device in devices.items():
        refs = device["refs"]
        if (not re.fullmatch("[a-f0-9]{12}", did) or not device["label"]
                or not isinstance(refs, list) or not set(refs) <= set(group["refs"])
                or seen.intersection(refs) or len(set(refs)) != len(refs)):
            raise ValueError("Повреждена привязка устройства")
        seen.update(refs)


def missing_refs(group: Record, present: set[str]) -> set[str]:
    """Keep retired identities reserved, but only expect peers not revoked by the TTL timer."""
    return set(group["refs"]).difference(present, group.get("expired_awg", {}))


def _validate_expiry(group: Record) -> None:
    if "expired_awg" not in group:
        return
    expired = group["expired_awg"]
    if (not isinstance(expired, dict) or not expired.keys() <= set(group["refs"])
            or any(type(end) is not int or not 0 < end < 10**12 for end in expired.values())):
        raise ValueError("Повреждена отметка об истечении срока AWG")


def load(path: Path) -> dict[str, Record]:
    if path.is_symlink():
        raise ValueError("Проверьте путь к реестру")
    if not path.exists():
        return {}
    data = json.loads(path.read_bytes())
    if data["version"] != 1 or not isinstance(data["groups"], dict):
        raise ValueError("Неизвестный формат реестра")
    # Resolve optional providers once per read, but validate every saved policy.
    speed = quota = None
    seen: set[str] = set()
    for key, group in data["groups"].items():
        refs = group["refs"]
        if (not re.fullmatch("[0-9a-f]{20}", key) or not isinstance(refs, list) or not refs
                or not all(re.fullmatch("[0-9a-f]{64}", ref) for ref in refs)
                or len(set(refs)) != len(refs) or seen.intersection(refs)
                or not isinstance(group["description"], str)
                or not isinstance(group["public"], list) or not set(group["public"]) <= set(refs)):
            raise ValueError("Повреждена карточка клиента")
        _validate_expiry(group)
        if "connections" in group:
            az_connections.validate(group["connections"])
        if "access" in group:
            rule = group["access"]
            if (not isinstance(rule, dict) or set(rule)-{"disabled_modes"} != {"until", "paused"}
                    or rule.get("disabled_modes", []) not in ([], ["az"], ["vpn"], ["az","vpn"])
                    or type(rule["paused"]) is not bool or type(rule["until"]) is not int
                    or not 0 <= rule["until"] <= 253402300799):
                raise ValueError("Повреждён срок доступа")
        if group.get("deleting") == "manual":
            if (group.get("temporary") or not group.get("access", {}).get("paused")
                    or group.get("share") or group.get("telegram_anchor")):
                raise ValueError("Повреждено незавершённое удаление клиента")
        elif ("delete_binding" in group or type(group.get("deleting", False)) is not bool
              or group.get("deleting") and not group.get("temporary")):
            raise ValueError("Повреждён срок удаления")
        if (type(group.get("temporary", False)) is not bool
                or group.get("temporary") and not group.get("access", {}).get("until")):
            raise ValueError("Повреждён срок удаления")
        if "speed" in group:
            if speed is None:
                speed = speed_module()
            speed.policy(group["speed"])
        if "budget" in group:
            if quota is None:
                quota = quota_module()
            quota.validate(group["budget"])
        rules = group.get("wg_delivery", {})
        if not isinstance(rules, dict) or not set(rules) <= set(refs):
            raise ValueError("Повреждены правила выдачи WG/AWG")
        for rule in rules.values():
            if (not isinstance(rule, dict) or type(rule.get("conf")) is not bool
                    or not isinstance(rule.get("apps"), list)
                    or type(rule.get("incy", False)) is not bool
                    or not all(app in ("wg", "awg", "amnezia") for app in rule["apps"])):
                raise ValueError("Повреждены правила выдачи WG/AWG")
        import az_registry_page
        az_registry_page.validate(group)
        validate_devices(group)
        seen.update(refs)
    az_identity.prepare(data["groups"])
    return data["groups"]


def check_proxy_detach(root: Path, key: str, client: str, *, pruning: bool = False) -> None:
    """Do not strand an active, policy-controlled credential on removal of its card."""
    if not (root / "var/lib/az-hub/components/mt-policies.json").is_file():
        return
    import az_mt_store as mt
    rows = mt.with_policy(mt.read(root, mt.BINDINGS), mt.read(root, mt.POLICIES))
    for row in rows.values():
        policy = row.get("policy", {})
        if row["client"] == client and policy.get("card") == key:
            if pruning and policy["state"] in ("held", "manual"):
                return
            raise ValueError("Сначала проверьте MTProxyL в удаляемой карточке. "
                             "Приостановите прокси или отзовите ключ, затем отключите правила карточки.")


def save(path: Path, groups: dict[str, Record]) -> None:
    import os
    import tempfile
    for group in groups.values():
        import az_registry_page
        az_registry_page.validate(group)
        _validate_expiry(group)
        if "connections" in group:
            az_connections.validate(group["connections"])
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
def writer(path: Path, *, blocking: bool = True) -> Iterator[TextIO]:
    import fcntl
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.with_suffix(".actions.lock").open("a") as actions, path.with_suffix(".lock").open("a") as lock:
        flags = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
        fcntl.flock(actions, flags)
        fcntl.flock(lock, flags)
        yield lock
