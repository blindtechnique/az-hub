"""VLESS part of an offline card move between compatible AZ Hub nodes.

The coordinator holds the registry writer, drains sessions and stages destination
policy and traffic before admission. Only one side may admit the credentials.
"""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Iterator

import az_move_traffic

Record = dict[str, Any]
STATE = Path("etc/antizapret-vless/state.json")
HWID = Path("var/lib/az-hub-hwid")
LIVE = Path("/")
CONFLICT = "Профили VLESS или привязки HWID изменились после проверки"


def _require(ok: object, reason: str = CONFLICT) -> None:
    if not ok:
        raise ValueError(reason)


@contextmanager
def _locked(root: Path) -> Iterator[tuple[Any, Record]]:
    # Never load executable Python from a transferred snapshot or a data root.
    module = Path("/opt/antizapret-vless/current") if root == LIVE else Path(__file__).resolve().parents[2] / "vless"
    if not sys.path or sys.path[0] != str(module):
        sys.path.insert(0, str(module))
    import manage as m
    path = root / STATE
    _require(root.resolve() == root and path.resolve() == path and path.is_file(), "Проверьте установку VLESS")
    if root == LIVE:
        _require(Path(m.__file__).resolve().parent == module.resolve() and m.STATE == path,
                 "Загружена другая версия VLESS")
    lock_path = root / "run/az-vless.lock"
    lock_path.parent.mkdir(mode=0o755, exist_ok=True)
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "a") as lock:
        # The sync timer stays armed for crash recovery during the transfer.
        m.speed_lock(lock, timeout=5.0)
        _require(not (path.parent / "pending.json").exists(), "Завершите восстановление VLESS")
        c = json.loads(path.read_bytes())
        m.p.validate(c)
        if root == LIVE:
            _require(m.applied(c), "Сначала синхронизируйте действующий VLESS")
        yield m, c


def _context(root: Path, m: Any, c: Record) -> str:
    # Preserve the exact TLS/REALITY, subscription signing, port and DNS
    # context. Only a digest of those settings leaves the server.
    cfg = {k: v for k, v in c.items() if k not in ("users", "policy_revision", "sid_due", "key_due")}
    routes = m.p.routes((root / "etc/wireguard/ips").read_text(), c["fake"])
    return hashlib.sha256(m.encode([cfg, routes])).hexdigest()


def _digest(root: Path, nonce: str) -> str | None:
    _require(re.fullmatch("[a-f0-9]{64}", nonce))
    path = root / HWID / nonce
    _require(path.resolve() == path and not path.is_symlink())
    if not path.exists():
        return None
    _require(path.is_file() and path.stat().st_size == 64)
    digest = path.read_bytes().decode("ascii")
    _require(re.fullmatch("[a-f0-9]{64}", digest))
    return digest


def _unique(m: Any, c: Record) -> dict[str, str]:
    # Also reserve the disabled URLs: they may be enabled again later.
    paths: dict[str, str] = {}
    nonces: set[str] = set()
    for name, user in c["users"].items():
        if rule := user.get("device_binding"):
            _require(rule["nonce"] not in nonces, "Привязка HWID уже принадлежит другому устройству")
            nonces.add(rule["nonce"])
        urls = ["/" + user["token"], *(m.mobile_path(c, user, k) for k in m.LINK_KEYS)]
        _require(len(set(urls)) == len(urls) and paths.keys().isdisjoint(urls), "Конфликт ссылок VLESS")
        paths.update(dict.fromkeys(urls, name))
    return paths


def _snapshot(root: Path, m: Any, c: Record, names: list[str]) -> Record:
    _require(names and all(re.fullmatch(m.p.NAME, name) for name in names))
    folded = {name.lower() for name in names}
    _require(len(folded) == len(names))
    found = {name for name in c["users"] if name.lower() in folded}
    if not found:
        return {}
    _require(found == set(names))
    _unique(m, c)
    users = {name: deepcopy(c["users"][name]) for name in names}
    bindings = {}
    for user in users.values():
        if q := user.get("quota"):
            # Host-local invocation/counters must never be replayed as bytes.
            q.update(run="0" * 32, raw=[0] * 4)
        if rule := user.get("device_binding"):
            digest = _digest(root, rule["nonce"])
            if digest:
                _require(rule.get("digest", digest) == digest)
                bindings[rule["nonce"]] = digest
    return dict(users=users, bindings=bindings, compatibility=_context(root, m, c))


def export(root: Path, names: list[str]) -> Record:
    with _locked(root) as (m, c):
        return _snapshot(root, m, c, names)


def _validate(root: Path, m: Any, c: Record, names: list[str], payload: Record) -> dict[str, str]:
    _require(set(payload) == {"users", "bindings", "compatibility"})
    _require(payload["compatibility"] == _context(root, m, c),
             "Не совпадают настройки VLESS, ключи подписок или маршруты AntiZapret")
    users, bindings = payload["users"], payload["bindings"]
    _require(isinstance(users, dict) and users.keys() == set(names) and isinstance(bindings, dict))
    merged = dict(c, users={**c["users"], **users})
    m.p.validate(merged)
    paths = _unique(m, merged)
    nonces = set()
    for user in users.values():
        if q := user.get("quota"):
            _require(q["run"] == "0" * 32 and q["raw"] == [0] * 4)
        if rule := user.get("device_binding"):
            nonce = rule["nonce"]
            nonces.add(nonce)
            local = _digest(root, nonce)
            _require(local is None or bindings.get(nonce) == local)
            if nonce in bindings:
                _require(isinstance(bindings[nonce], str) and re.fullmatch("[a-f0-9]{64}", bindings[nonce])
                         and rule.get("digest", bindings[nonce]) == bindings[nonce])
    _require(bindings.keys() <= nonces)
    return paths


def check(root: Path, names: list[str], payload: Record, *, incoming_pages: set[str] | None = None,
          resident_pages: set[str] | None = None) -> None:
    with _locked(root) as (m, c):
        if names:
            current = _snapshot(root, m, c, names)
            _require(not current or current == payload)
            paths = _validate(root, m, c, names, payload)
        else:
            _require(payload == {"users": {}} and incoming_pages)
            paths = _unique(m, c)
        if root != LIVE and not (incoming_pages or resident_pages):
            return
        prospective = deepcopy(c)
        prospective["users"].update(deepcopy(payload["users"]))
        if root == LIVE:
            m.verify_accounts()
            m.quota_sample()
            files = m.build(prospective, m.net.discover(prospective), m.XR)
            _require(m.hot_generation(prospective, files, False) and m.net.healthy(prospective),
                     "Проверьте сеть и возможность обновления VLESS без перезапуска")
            if m.options.MANAGED.exists() and any(u.get("device_binding") for u in payload["users"].values()):
                guard = root / "etc/az-subscription/guard/hub-device.conf"
                _require(b"include /etc/az-subscription/guard/*.conf;" in m.subscription_port.SITE.read_bytes()
                         and guard.is_file() and guard.read_bytes() == b"proxy_set_header X-HWID $http_x_hwid;\n",
                         "Проверьте передачу HWID на принимающей ВМ")
        else:
            files = m.build(prospective, [prospective["fake"]], None, verify=False)
        if incoming_pages or resident_pages:
            # feed.Feed resolves VLESS paths before delegating bare tokens to AZ Hub.
            # Only compare opposite sides, including generated per-page downloads.
            selected = set(names)
            downloads = json.loads(files[m.FEED]).get("downloads", {})
            generated = ((url, paths[item["page"]]) for url, item in downloads.items())
            for path, owner in chain(paths.items(), generated):
                grants = resident_pages if owner in selected else incoming_pages
                _require(not grants or path.removeprefix("/") not in grants, "Конфликт ссылок страницы и VLESS")


def checkpoint(root: Path) -> None:
    """Persist the final history and personal quotas before planning the move."""
    with _locked(root) as (m, c):
        if root != LIVE:
            return
        before = deepcopy(c)
        sample = m.record_traffic(c)
        m.access.collect_quotas(c, lambda: sample)
        if c != before:
            m.apply(c, periodic=True)


def _install_binding(root: Path, m: Any, nonce: str, digest: str) -> None:
    # Match the first-writer-wins semantics of feed.bind_once. No unbound
    # subscription may be published before its original digest is durable.
    path = root / HWID / nonce
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(digest.encode("ascii"))
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            _require(_digest(root, nonce) == digest)
        m.durable(path)


def _rebase(m: Any, users: Record, sample: tuple[str, dict[str, int]]) -> None:
    for name, user in users.items():
        if q := user.get("quota"):
            cursor = m.meter(name, q["limit"], sample)
            q.update(run=cursor["run"], raw=cursor["raw"])


def replace(root: Path, names: list[str], expected: Record, desired: Record) -> None:
    """Remove or admit only the selected profiles. Refuse in-place rewrites."""
    with _locked(root) as (m, c):
        current = _snapshot(root, m, c, names)
        _require(current == expected or current == desired)
        _require(not expected or not desired or expected == desired)
        if desired or expected:
            _validate(root, m, c, names, desired or expected)
        if current != desired:
            if desired:
                users = deepcopy(desired["users"])
                c["users"].update(users)
                if root == LIVE:
                    m.project_access(c)
                    _require(users == desired["users"], "Проверьте права VLESS в реестре назначения")
                    sample = m.quota_sample()
                    _rebase(m, users, sample)
                    az_move_traffic.rebase(root, users, sample)
                for nonce, digest in desired["bindings"].items():
                    _install_binding(root, m, nonce, digest)
            else:
                if root == LIVE:
                    sampled = deepcopy(c)
                    m.access.collect_quotas(sampled, m.quota_sample)
                    _require(_snapshot(root, m, sampled, names) == current, "Изменился расход VLESS")
                for name in names:
                    del c["users"][name]
            if root == LIVE:
                m.apply(c)
            else:
                m.write(root / STATE, m.encode(c))
            saved = json.loads((root / STATE).read_bytes())
            _require(_snapshot(root, m, saved, names) == desired)
        if root == LIVE:
            # Also verify a retry after the previous writer exited between
            # publishing state and recording a successful handoff.
            m.verify_accounts()
        if expected and not desired:
            for user in expected["users"].values():
                if rule := user.get("device_binding"):
                    nonce = rule["nonce"]
                    digest = _digest(root, nonce)
                    if digest is None:
                        continue
                    # A first HWID claim racing withdrawal must block the
                    # transfer instead of opening a fresh grant on the peer.
                    _require(expected["bindings"].get(nonce) == digest)
                    path = root / HWID / nonce
                    path.unlink()
                    m.durable(path)
