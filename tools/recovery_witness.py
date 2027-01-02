#!/usr/bin/env python3
"""Offline operator witness. Run on a trusted third machine, never on a participating VPS."""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import stat
import sys
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_paths
import az_registry_store


def select_layout(root: Path) -> None:
    # The registry imports STORE once. Select the offline layout before importing
    # any consumers. Never import code from a replicated or mounted filesystem.
    code = root / az_paths.PROGRAM.relative_to("/")
    if not root.is_absolute() or root == Path("/") or code.resolve() != code:
        raise ValueError
    directory = az_paths.data(code)
    if directory.resolve() != directory:
        raise ValueError
    az_registry_store.STORE = directory.relative_to(root) / "client-registry.json"


if __name__ == "__main__":
    layout = argparse.ArgumentParser(add_help=False)
    layout.add_argument("--replica", type=Path)
    options, _ = layout.parse_known_args()
    if options.replica:
        select_layout(options.replica)

import az_recovery as recovery
import az_identity
import az_move as agent
import az_recovery_address as address

Record = dict[str, Any]


def write_new(path: Path, raw: bytes) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def generate(path: Path) -> str:
    key = Ed25519PrivateKey.generate()
    write_new(path, key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                      serialization.NoEncryption()))
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def terminal(request: Record, disk: Path) -> Record:
    """Recompute, do not accept a digest from the receiver as independent evidence."""
    route = request["route"]
    agent.require(disk.is_absolute() and disk.resolve() == disk and disk != Path("/")
                  and (disk / "var/lib/az-hub/server-id").is_file())
    agent.require(az_identity.server_id(disk) == route["source"] != az_identity.checked(route["destination"], (4,)))
    state = agent.journal(disk)
    agent.require(state["phase"] in agent.IDLE)
    payload = agent.capture(disk, route["client"])
    # A final sample may have committed between stats.db and the registry.
    # Advance only the in-memory copy, retaining offsets and the original period.
    agent.az_quota.account(disk, {payload["key"]: payload["group"]}, agent.hub.inspect(disk), rollover=False)
    agent.require(not agent.hub.closed(payload["group"]), "Доступ уже приостановлен или истёк")
    agent.require(request["purpose"] == recovery.DOMAIN and request["origins"] == address.origins(disk, payload))
    return dict(payload=payload, route=route, source_tx=state["tx"], generation=request["generation"])


def check_head(request: Record, disk: Path) -> str:
    final = terminal(request, disk)
    head = recovery.revision(final["payload"], final["source_tx"])
    agent.require(head == request["revision"], "Копия не совпала с итоговыми правами или расходом")
    return head


def sign(key: Path, request: Record, head: str, *, final: Record | None = None) -> Record:
    info = key.lstat()
    agent.require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_nlink == 1
                  and info.st_uid == os.geteuid() and head == (agent.digest(final) if final else request["revision"]))
    signer = Ed25519PrivateKey.from_private_bytes(key.read_bytes())
    body = dict(request, issued=int(time.time()), isolation="persistent", latest=head, address="exclusive")
    return dict(body=body, signature=base64.b64encode(signer.sign(recovery.encode(body))).decode())


def pack(directory: Path, final: Record) -> None:
    from cryptography.fernet import Fernet

    packet, secret = recovery.correction_paths(directory, final["generation"])
    raw = json.dumps(final, separators=(",", ":"), allow_nan=False).encode()
    agent.require(len(raw) < recovery.LIMIT - 4096)
    key = Fernet.generate_key()
    write_new(packet, Fernet(key).encrypt(raw))
    write_new(secret, key)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", type=Path)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--request", type=Path)
    parser.add_argument("--replica", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--catch-up", type=Path, help="Закрытый каталог итогового пакета и одноразового ключа")
    args = parser.parse_args()
    if args.generate:
        print(generate(args.key))
        return
    if not (args.replica and args.request and args.output):
        parser.error("Укажите --request, --replica и --output")
    agent.require(args.request.stat().st_size < 16384)
    request = json.loads(args.request.read_bytes())
    final = terminal(request, args.replica)
    update = recovery.revision(final["payload"], final["source_tx"]) != request["revision"]
    if update and not args.catch_up:
        raise SystemExit("Копия устарела. Сверьте права и расход. Для итогового пакета укажите --catch-up.")
    if update:
        print("Права и расход будут взяты целиком из итоговой реплики.")
    route = request["route"]
    ip = address.allocation(request["ip"])
    address.targets(request["origins"], ip)
    print("Основной VPS", route["source"], "→ резерв", route["destination"])
    print("Карточка", route["client"], "· IP", ip)
    print("Проверьте через независимую панель отключение и постоянную изоляцию исходного VPS,")
    print("актуальность реплики на момент отключения и исключительное назначение IP резерву.")
    print("Если хотя бы одно условие не подтверждено, прервите проверку.")
    if input("Введите ISOLATED и полный ID прежнего VPS через пробел › ") != "ISOLATED " + route["source"]:
        raise SystemExit("Отменено")
    agent.require(terminal(request, args.replica) == final)
    if update:
        proof = sign(args.key, request, agent.digest(final), final=final)
        pack(args.catch_up, final)
    else:
        proof = sign(args.key, request, request["revision"])
    write_new(args.output, recovery.encode(proof))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Подтверждение не создано. Проверьте копию диска, итоговые данные, ключ и пути.") from None
