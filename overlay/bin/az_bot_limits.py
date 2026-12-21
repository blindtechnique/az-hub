"""Socket-activated writer for the isolated bot. No arbitrary CLI or file operations."""
import fcntl
import json
import os
from pathlib import Path
from typing import Any, Callable
import pwd
import re
import secrets
import socket
import stat
import sys
import time

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import az_clients
import az_connections
import az_approval
from az_bot_reader import Payload, fields, grant, serve_request, unique_fields


Authorize = Callable[[], None]
# A preview returns a public reply and private state for the one-use ticket.
# Applying the ticket returns only the public reply.
Outcome = Payload | tuple[Payload, object]
Handler = Callable[[Path, Payload, Any, Authorize | None, Path], Outcome]

MAX_REQUEST = 512
ARGUMENTS = {
    "rq-apply": r"[1-9][0-9]{0,15}:",
    "access": az_connections.MATRIX_ACTION + r"|pause|resume|unlimited|retain|mode-(az|vpn)-(on|off)|\+?[0-9]{1,5}[mh]?|[0-9]{4}-[0-9]{2}-[0-9]{2}",
    "budget": r"reset|block|period-(day|week|month|off)|slow-[1-9][0-9]{0,4}|\+?[0-9]{1,10}(?:[.,][0-9]{1,9})?",
    "speed": r"0|[1-9][0-9]{0,4}(?:/[1-9][0-9]{0,4})?",
}


def decode(raw: bytes) -> tuple[int, dict[str, str], str]:
    if not 0 < len(raw) <= MAX_REQUEST:
        raise ValueError
    req = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(req, dict) or req.keys() != {"actor", "op", "key", "arg", "confirm"}:
        raise ValueError
    actor = req.pop("actor")
    if type(actor) is not int or not 0 < actor < 2**52 or not all(isinstance(v, str) for v in req.values()):
        raise ValueError
    token = req.pop("confirm")
    if (req["op"] not in ARGUMENTS or not re.fullmatch(ARGUMENTS[req["op"]], req["arg"])
            or not re.fullmatch("[0-9a-f]{20}", req["key"]) or not re.fullmatch("(?:[0-9a-f]{64})?", token)):
        raise ValueError
    return actor, req, token


def preview(op: str, plan: Payload) -> Payload:
    if op == "budget":
        return fields(plan, "limit used exhausted slowed throttle period base_limit next_reset remaining")
    if op == "speed":
        return fields(plan, "down up warning")
    out = fields(plan, "selective_disconnect delete_at missing closed")
    out["profiles"] = [fields(row, "name label service source expires certificate_record limit_bytes exhausted")
                       for row in plan["profiles"]]
    out["access"] = fields(plan["access"], "until paused")
    out["access"]["disabled_modes"] = [m for m in ("az", "vpn") if m in plan["access"].get("disabled_modes", ())]
    out["warnings"] = list(plan["warnings"])
    if plan.get("changes"):
        out["changes"] = list(plan["changes"])
    return out


def wake_limited(directory: Path) -> None:
    # The access timer also starts the oneshot every 10s. Leave room in
    # systemd's start window for that tick and independent CLI operations.
    with (directory / "wake").open("a+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        now = time.monotonic()
        stream.seek(0)
        recent = [float(t) for t in stream.read().split() if now - float(t) < 11]
        if len(recent) >= 3:
            return
        az_clients.access_module().wake()
        stream.seek(0)
        stream.truncate()
        stream.write(" ".join(map(str, recent + [now])))


def change(root: Path, raw: bytes) -> Payload:
    actor, request, token = decode(raw)
    if request["op"] == "rq-apply":
        import az_bot_decisions
        return az_bot_decisions.change(root, actor, request, token, "limits", limits_request)
    return confirmed(root, "limits", actor, request, token, limits_request)


def limits_request(
    root: Path, request: Payload, confirm: str, authorize: Authorize | None, directory: Path,
) -> Outcome:
    if not confirm:
        plan = az_clients.request(root, **request)
        return preview(request["op"], plan), plan["confirm"]
    saved = az_clients.request(root, **request, confirm=confirm, authorize=authorize,
                               wake=lambda: wake_limited(directory))
    if not saved.get("saved") or saved["id"] != request["key"]:
        raise ValueError
    return dict(saved=True, id=request["key"])


def confirmed(
    root: Path, namespace: str, actor: int, request: Payload, token: str, handler: Handler, *,
    alternative: tuple[str, str] | None = None, ttl: int = 120,
) -> Payload:
    """The endpoint chooses the namespace and handler, never the caller."""
    epoch = grant(root, actor)
    directory = root / "run/az-hub" / namespace
    # The existing home toggle is not a component installation.
    guarded = namespace in az_approval.SCOPES and not (
        namespace == "components" and request.get("action") == "home")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError
    path = directory / str(actor)
    # One current plan per admin, as in the bot FSM. A crash may invalidate
    # a confirmation but cannot make it reusable after a successful write.
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if grant(root, actor) != epoch:
            raise PermissionError
        if not token:
            preview_result = handler(root, request, "", None, directory)
            if not isinstance(preview_result, tuple):
                raise ValueError
            result, digest = preview_result
            if grant(root, actor) != epoch:
                raise PermissionError
            ticket = secrets.token_hex(32)
            record: Payload = dict(ticket=ticket, request=request, epoch=epoch, deadline=time.monotonic() + ttl,
                          confirm=digest)
            # A single preview can offer two mutually exclusive actions. The
            # first approval consumes both tickets, including across processes.
            if alternative and result.get(alternative[1]):
                other, field = alternative
                record["alternative"] = dict(request=dict(request, op=other),
                                             confirm=result[field], ticket=secrets.token_hex(32))
                result[field] = record["alternative"]["ticket"]
            actionable = ((namespace != "update-plans" or result.get("actionable"))
                          and (namespace != "base-plans" or result.get("available")))
            if guarded and actionable:
                az_approval.prepare(root, namespace, record, result)
            path.unlink(missing_ok=True)
            with path.open("x", encoding="utf-8") as output:
                os.fchmod(output.fileno(), 0o600)
                json.dump(record, output)
            return dict(result, confirm=ticket)

        record = json.loads(path.read_text(encoding="utf-8"))
        choice = record if record["request"] == request else record.get("alternative", {})
        if choice.get("request") != request or not secrets.compare_digest(choice["ticket"], token):
            raise ValueError
        if guarded:
            az_approval.check(root, namespace, record)
        path.unlink()

        def authorize() -> None:
            if time.monotonic() >= record["deadline"] or grant(root, actor) != record["epoch"]:
                raise PermissionError
            # A role write can wait for SQLite and a restore can rebuild its
            # plan. The owner may have changed the CLI policy in the meantime.
            if guarded:
                az_approval.check(root, namespace, record)

        import az_audit
        name = request.get("op", request.get("action"))
        if name not in az_audit.LABELS:
            name = namespace if namespace in az_audit.LABELS else "settings"
        target = request.get("target") if namespace == "admin-roles" else request.get("key")
        with az_audit.action(root, actor, name, target, value=request.get("arg")):
            authorize()
            applied = handler(root, request, choice["confirm"], authorize, directory)
            if not isinstance(applied, dict):
                raise ValueError
            return applied


# Only known operator-facing validation messages may cross the socket.
# Arbitrary CLI exceptions can contain private paths or identifiers.
VALIDATION = frozenset({
    "Режим уже изменён. Обновите карточку.",
    "Карточка изменилась. Откройте подключения заново",
    "Проверьте выбранные подключения и обновите карточку",
    "Часть профилей недоступна. Проверьте их перед включением",
    "Проверьте дату", "Укажите сегодняшнюю или будущую дату UTC",
    "Введите от 1 до 36500 дней или дату ГГГГ-ММ-ДД", "Слишком большой срок",
    "Допустимая скорость от 1 до 10000 Мбит/с", "Введите скорость от 1 до 10000 Мбит/с",
    "Слишком большой объём", "Сначала задайте объём квоты",
    "Пополнение доступно для действующего лимита. Укажите положительный объём",
    "Нет свежего снимка трафика. Проверьте сборщик статистики",
    "Карточка изменилась. Откройте квоту заново", "Карточка изменилась. Повторите действие.",
    "Состав карточки или скорость изменились. Откройте карточку заново.",
})


def respond(root: Path, raw: bytes) -> Payload:
    try:
        return change(root, raw)
    except ValueError as exc:
        if str(exc) in VALIDATION:
            return dict(error="validation", message=str(exc))
        raise


def serve(conn: socket.socket, uid: int, root: Path = Path("/")) -> None:
    serve_request(conn, uid, root, respond, MAX_REQUEST)


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve(accepted, pwd.getpwnam("az-hub-bot").pw_uid)
