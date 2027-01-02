"""Sealed disaster copies on the receiving node. All state changes hold the registry writer.

Snapshots are NOT admission tickets. An independent authority must attest to the
terminal accounting and policy revision, isolation and exclusive address routing.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
from typing import Any

import az_identity
import az_move as agent
import az_nodes as nodes
import az_recovery_address as address

Record = dict[str, Any]
TRUST = nodes.CATALOG.parent / "recovery-trust.json"
DOMAIN = "az-hub/recovery/1"
LIMIT = 16 * 1024**2
require = agent.require


def encode(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def setup(root: Path, source: str, public: str, ip: str) -> None:
    """Local root enrolment only. No private signing material or arbitrary hooks on either VPS."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    target = az_identity.server_id(root)
    require(source != target and az_identity.checked(source, (4,)))
    require(re.fullmatch("[0-9a-f]{64}", public) and int(public, 16))
    require(not os.path.lexists(root / TRUST), "Доверие уже настроено. Ключ копий нельзя заменять.")
    config = dict(source=source, destination=target, ip=address.allocation(ip), public=public,
                  encryption=AESGCM.generate_key(bit_length=256).hex())
    nodes.write_private(root / TRUST, config)


def trust(root: Path) -> Record:
    cfg = nodes.read_private(root / TRUST)
    require(cfg["destination"] == az_identity.server_id(root))
    az_identity.checked(cfg["source"], (4,))
    return cfg


def folder(root: Path, *, create: bool = True) -> Path:
    base = agent.transaction_dir(root) / "recovery"
    _directory(base, create)
    if os.path.lexists(root / TRUST) and (epoch := trust(root).get("epoch")):
        base /= az_identity.checked(epoch, (4,))
        _directory(base, create)
    return base


def _directory(base: Path, create: bool) -> None:
    if create and not base.exists():
        base.mkdir(mode=0o700, exist_ok=True)
        agent.sync_dir(base.parent)
    info = base.lstat()
    require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077
            and info.st_uid == os.geteuid() and base.resolve(strict=True) == base)


def replacement(root: Path) -> Record:
    """Local only. The final sent receipt identifies the new primary, never a pasted ID."""
    cfg = trust(root)
    old, local = cfg["source"], cfg["destination"]
    state = agent.journal(root)
    require(nodes.quarantined(root, old) and state["phase"] == "sent",
            "Сначала завершите возврат на новый основной VPS.")
    route = state["route"]
    new = az_identity.checked(route["destination"], (4,))
    client = az_identity.checked(route["client"])
    require(route["source"] == local and new not in (old, local) and not nodes.quarantined(root, new))
    copies = (public(load(root, cfg, p.stem)) for p in folder(root).glob("*.sealed"))
    pending = [row for row in copies if row["phase"] != "revoked"]
    require(len(pending) == 1 and pending[0]["phase"] == "active" and pending[0]["route"]["client"] == client,
            "Остались другие копии или нет квитанции о возврате этой карточки. Доверие сохранено.")
    row = pending[0]
    require(all(g["client_id"] != client for g in agent.hub.load(root / agent.hub.STORE).values()))
    return dict(old=old, new=new, key=row["key"], confirm=agent.digest([cfg, state, row]))


def rearm(root: Path, confirm: str) -> None:
    """Caller holds both writers. Swap only the trust pointer. Existing receipts stay fenced."""
    plan = replacement(root)
    require(confirm and confirm == plan["confirm"], "План смены основного VPS устарел.")
    cfg = trust(root)
    nodes.write_private(root / TRUST, dict(cfg, source=plan["new"], epoch=az_identity.new_id()))


def slot(root: Path, client: str) -> Path:
    return folder(root) / (az_identity.checked(client) + ".sealed")


def proof_path(root: Path, client: str) -> Path:
    return root / TRUST.parent / ("fence-" + az_identity.checked(client) + ".json")


def seal(root: Path, cfg: Record, value: Record) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    route = value["route"]
    path = slot(root, route["client"])
    nonce = secrets.token_bytes(12)
    cipher = AESGCM(bytes.fromhex(cfg["encryption"]))
    # Existing Telegram page fingerprints include the original JSON field order.
    # Canonicalize only the signed manifest and AEAD context, never the customer payload.
    raw = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    blob = nonce + cipher.encrypt(nonce, raw, encode([DOMAIN, route]))
    require(len(blob) < LIMIT, "Слишком большая аварийная копия")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(blob)
            out.flush()
            os.fsync(out.fileno())
            os.replace(tmp, path)
            agent.sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def checked_file(root: Path, client: str) -> Path:
    path = folder(root, create=False) / (az_identity.checked(client) + ".sealed")
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.geteuid() and not info.st_mode & 0o077 and 28 < info.st_size < LIMIT)
    return path


def load(root: Path, cfg: Record, client: str) -> Record:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag

    route = dict(source=cfg["source"], destination=cfg["destination"], client=client)
    blob = checked_file(root, client).read_bytes()
    try:
        raw = AESGCM(bytes.fromhex(cfg["encryption"])).decrypt(blob[:12], blob[12:], encode([DOMAIN, route]))
    except InvalidTag as exc:
        raise agent.Conflict("Нарушена целостность аварийной копии") from exc
    value = json.loads(raw)
    require(value["route"] == route)
    return value


def revision(payload: Record, source_tx: str) -> str:
    # Ignore idle graph samples only. Includes budget cursors, history, HWID, grants and all credentials.
    return agent.plan_digest(dict(payload=agent.persistent(payload), source_tx=source_tx,
                                  page=agent.hub.fingerprint(payload["group"].get("share"))))


def challenge(cfg: Record, value: Record) -> Record:
    return dict(purpose=DOMAIN, route=value["route"], generation=value["generation"],
                revision=value["revision"], captured=value["captured"], origins=value["origins"], ip=cfg["ip"])


def correction_paths(folder: Path, generation: str) -> tuple[Path, Path]:
    name = "final-" + az_identity.checked(generation, (4,))
    return folder / (name + ".bin"), folder / (name + ".key")


def corrected(root: Path, value: Record, latest: str) -> None:
    """Only accept independently signed, complete replacements. Never add cumulative counters."""
    from cryptography.fernet import Fernet, InvalidToken

    packet, secret = correction_paths(folder(root), value["generation"])
    for path in (packet, secret):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and path.resolve(strict=True) == path and 0 < info.st_size < LIMIT * 2)
    require(secret.stat().st_size == 44)
    try:
        final = json.loads(Fernet(secret.read_bytes()).decrypt(packet.read_bytes()))
    except InvalidToken as exc:
        raise agent.Conflict("Проверьте итоговый пакет и его одноразовый ключ") from exc
    p = final["payload"]
    require(final["generation"] == value["generation"] and final["route"] == value["route"]
            and p["key"] == value["key"] and p["group"]["client_id"] == value["route"]["client"]
            and agent.digest(final) == latest and address.origins(root, p) == value["origins"])
    value.update(payload=p, source_tx=final["source_tx"], settled=latest)
    value.pop("route_cache", None)


def fenced(root: Path, cfg: Record, value: Record) -> str:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    path = proof_path(root, value["route"]["client"])
    require(path.exists(), "Нет независимого подтверждения изоляции и итогового расхода")
    proof = nodes.read_private(path)
    body = proof["body"]
    issued = body["issued"]
    now = int(time.time())
    latest = body["latest"]
    require(type(issued) is int and value["captured"] <= issued <= now < issued + 900
            and re.fullmatch("[a-f0-9]{64}", latest)
            and body == dict(challenge(cfg, value), issued=issued, isolation="persistent",
                             latest=latest, address="exclusive"),
            "Подтверждение устарело или расход, права, адрес и изоляция не подтверждены")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg["public"]))
        key.verify(base64.b64decode(proof["signature"], validate=True), encode(body))
    except (ValueError, InvalidSignature) as exc:
        raise agent.Conflict("Подпись подтверждения изоляции не прошла проверку") from exc
    if "settled" in value:
        require(value["settled"] == latest)
    elif latest != value["revision"]:
        require(value["phase"] == "sealed")
        corrected(root, value, latest)
    return agent.digest(body)


def public(value: Record) -> Record:
    return {k: value[k] for k in ("route", "generation", "phase", "captured", "key")}


def available(root: Path, source: str) -> bool:
    return (os.path.lexists(root / TRUST) and trust(root)["source"] == source
            and not nodes.quarantined(root, source))


def store(root: Path, message: Record, *, generation: str) -> Record:
    cfg = trust(root)
    route = message["route"]
    client = route["client"]
    require(route == dict(client=client, source=cfg["source"], destination=cfg["destination"]))
    require(not nodes.quarantined(root, route["source"]))
    path = slot(root, client)
    old = load(root, cfg, client) if os.path.lexists(path) else {}
    require(generation == old.get("generation", "") and old.get("phase") in (None, "sealed", "blocked"))
    payload = message["payload"]
    require(client == payload["group"]["client_id"] and payload["key"] == old.get("key", payload["key"]))
    state = agent.journal(root)
    require(state["phase"] in agent.IDLE and state["tx"] == message["previous"][1])
    agent.validate_target(root, payload, retry=False)
    origins = address.origins(root, payload)
    address.targets(origins, cfg["ip"])
    current = revision(payload, message["previous"][0])
    # A probe must not replace an unchanged encrypted snapshot or invalidate
    # the operator's pending proof. Check the real target before this shortcut.
    if (message.get("refresh") is True and old.get("phase") == "sealed"
            and old["revision"] == current and old["origins"] == origins
            and old.get("route_cache") == payload.get("route_cache")):
        return public(old)
    value = dict(route=route, phase="sealed", generation=az_identity.new_id(), captured=int(time.time()),
                 revision=current, key=payload["key"], origins=origins,
                 source_tx=message["previous"][0], payload=agent.persistent(payload))
    if "route_cache" in payload:
        value["route_cache"] = payload["route_cache"]
    seal(root, cfg, value)
    return public(value)


def retire(root: Path, client: str, generation: str, *, deleted: bool = False) -> Record:
    cfg = trust(root)
    value = load(root, cfg, client)
    require(value["phase"] in ("sealed", "blocked") and value["generation"] == generation)
    # A missing/retired card cannot be reanimated by a late proof or by restoring the source disk.
    if deleted:
        value.pop("payload", None)
        value.pop("route_cache", None)
    value.update(phase="revoked" if deleted else "blocked", generation=az_identity.new_id())
    seal(root, cfg, value)
    return public(value)


def incoming(value: Record) -> Record:
    if "route_cache" in value:
        return dict(value["payload"], route_cache=value["route_cache"])
    return value["payload"]


def plan(root: Path, value: Record, cfg: Record) -> Record:
    from az_move_protocol import summary
    state = agent.journal(root)
    require(value["phase"] in ("sealed", "activating"), "Копия заблокирована или уже использована")
    route = value["route"]
    require("settled" in value or value["revision"] == revision(value["payload"], value["source_tx"]))
    receipt = (value["phase"] == "activating" and state["phase"] == "received"
               and state["route"] == route and state["tx"] == value["pending_tx"])
    proof = "received" if receipt else fenced(root, cfg, value)
    p = incoming(value)
    require(address.origins(root, p) == value["origins"])
    if value["phase"] == "activating":
        previous = value["previous"]
    else:
        previous = state["tx"]
    message = dict(route=route, previous=[value["source_tx"], previous], payload=p)
    tx = agent.digest(message)
    require(value["phase"] != "activating" or value["pending_tx"] == tx)
    retry = state["phase"] == "incoming" and state["tx"] == tx
    require((state["phase"] in agent.IDLE and state["tx"] == previous)
            or (value["phase"] == "activating" and (retry or receipt)))
    if not receipt:
        require(not agent.hub.closed(p["group"]), "Доступ приостановлен, срок истёк или квота исчерпана")
        agent.validate_target(root, p, retry=retry)
        address.verify(value["origins"], cfg["ip"])
    confirm = agent.digest([value["generation"], tx, proof, state["phase"]])
    return dict(summary(message, confirm), **{"captured": value["captured"], "generation": value["generation"],
                "receipt": receipt, "corrected": "settled" in value, "previous": previous})


def promote(root: Path, client: str, confirm: str) -> Record:
    """Called under both writers. No old snapshot can re-run after the admission receipt."""
    cfg = trust(root)
    value = load(root, cfg, client)
    decision = plan(root, value, cfg)
    require(confirm and confirm == decision["confirm"], "Аварийный план изменился")
    message = dict(route=value["route"], previous=[value["source_tx"], decision["previous"]],
                   payload=incoming(value))
    tx = agent.digest(message)
    if not decision["receipt"]:
        nodes.quarantine(root, cfg["source"])
        value.update(phase="activating", previous=decision["previous"], pending_tx=tx)
        seal(root, cfg, value)
        # Reuse the normal receive journal, live-session checks, quotas, ACL, queues and validation.
        fenced(root, cfg, value)
        require(not agent.hub.closed(value["payload"]["group"]))
        agent.paired_request(root, "receive", message=message, tx=tx)
    state = agent.journal(root)
    require(state["phase"] == "received" and state["tx"] == tx and state["route"] == value["route"])
    value.pop("payload")
    value.pop("route_cache", None)
    value.update(phase="active", tx=tx)
    seal(root, cfg, value)
    if "settled" in value:
        packet, secret = correction_paths(folder(root), value["generation"])
        secret.unlink(missing_ok=True)
        packet.unlink(missing_ok=True)
    return public(value)


def fingerprint(payload: Record, source_tx: str) -> str:
    return agent.digest([revision(payload, source_tx), payload.get("route_cache")])


def request(root: Path, op: str, *, client: str = "", tx: str = "", message: Record | None = None) -> Record:
    if op in ("dr-read", "dr-match"):
        require(agent.journal(root)["phase"] in agent.IDLE)
        az_identity.checked(client)
        groups = agent.hub.load(root / agent.hub.STORE)
        if not any(row["client_id"] == client and not row.get("retired") for row in groups.values()):
            return {"retired": True}
        # Snapshot the persisted cursors. The native sampler owns live counters.
        from az_recovery_network import snapshot
        payload = snapshot(root, agent.capture(root, client, replica=True), refresh=op == "dr-read")
        if tx:
            same = tx == fingerprint(payload, agent.journal(root)["tx"])
            if same or op == "dr-match":
                return {"same": same}
        require(op == "dr-read")
        return {"payload": payload}
    if op == "dr-available":
        return {"available": available(root, client)}
    if op == "dr-address":
        from az_nodes_groups import dial_address
        require(available(root, client))
        return {"address": dial_address(trust(root)["ip"])}
    if op == "dr-verify":
        cfg = trust(root)
        value = load(root, cfg, client)
        require(value["phase"] == "sealed" and tx == value["generation"]
                and agent.journal(root)["phase"] in agent.IDLE and available(root, cfg["source"]))
        payload = incoming(value)
        agent.validate_target(root, payload, retry=False)
        require(address.origins(root, payload) == value["origins"])
        address.targets(value["origins"], cfg["ip"])
        return {"digest": fingerprint(payload, value["source_tx"])}
    if op == "dr-save" and message:
        return store(root, message, generation=tx)
    if op == "dr-release":
        cfg = trust(root)
        value = load(root, cfg, client)
        require(value["phase"] in ("sealed", "blocked") and value["generation"] == tx
                and not nodes.quarantined(root, cfg["source"]) and agent.journal(root)["phase"] in agent.IDLE)
        path = checked_file(root, client)
        path.unlink()
        agent.sync_dir(path.parent)
        return {"released": True}
    if op == "dr-block" or op == "dr-retire":
        return retire(root, client, tx, deleted=op == "dr-retire")
    if op == "dr-promote":
        return promote(root, client, tx)
    cfg = trust(root)
    if op == "dr-status" and not os.path.lexists(slot(root, client)):
        return {}
    value = load(root, cfg, client)
    if op == "dr-plan":
        return plan(root, value, cfg)
    require(op == "dr-status")
    return public(value)
