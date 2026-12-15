"""Isolated bot only. No local execution fallback for protocol operations."""
import asyncio
import secrets
import time

import antizapret_settings
import awg_settings
import bot_admins
import bot_jobs
import registry_reader
from bot_keyboard import back, kb

SOCKET = "/run/az-hub-bot-ipc/settings.sock"


async def call(op, value="", confirm=""):
    actor = bot_admins.request_actor()
    if not actor:
        raise PermissionError
    req = dict(actor=actor, op=op, value=value, confirm=confirm)
    slow = op in ("refresh","patch","dco") or (op=="awg" and confirm)
    try:
        result = await asyncio.to_thread(registry_reader.exchange, SOCKET, req, 5770 if slow else 340)
    except (OSError,ValueError):
        raise PermissionError("Проверьте права и состояние настройки перед повтором.") from None
    if bot_admins.request_actor()!=actor:
        raise PermissionError
    return result


async def remember(state, op, value, token):
    # The button carries a short reference, not the service or CLI ticket.
    key = secrets.token_hex(16)
    await state.update_data(protocol_pending=(bot_admins.request_actor(), op, key, value, token, time.monotonic()+120))
    return key


def approval(pending, op, key):
    if (not pending or pending[:3] != (bot_admins.request_actor(),op,key)
            or time.monotonic() >= pending[5]):
        raise PermissionError
    return pending[3:5]


async def vless(state, pending, *args):
    actor = bot_admins.request_actor()
    if args == ("settings","--certificate","status"):
        return await call("certificate")
    if args[:2]==("settings","--confirm") and len(args)==5 and args[3:]==("--admin",str(actor)):
        value, ticket = approval(pending,"vless",args[2])
        return await call("vless",value,ticket)
    if args[:1]==("settings",) and args[-2:]==("--prepare",str(actor)):
        value = list(args[1:-2])
        result = await call("vless",value)
        ticket = result.pop("confirm",None)
        if ticket:
            result["nonce"] = await remember(state,"vless",value,ticket)
        return result
    raise registry_reader.Restricted()


async def run_job(c, show, op, value, target, title, *, token=""):
    nav = kb([back(target)])
    await show(c,title,nav)
    try:
        async with bot_jobs.activity(c.bot, c.from_user.id):
            result = await call(op,value,token)
    except OSError:
        return await show(c,"Запуск или завершение не подтверждены. Проверьте результат перед повтором.",nav)
    bot_jobs.invalidate_reads()
    if op=="awg":
        version = {"2":"2.0","3":"awg3","31":"3.1"}[value[0]]
        text = awg_settings.obf_result_note(result["outcome"],version,"/var/log/awg-obf-reconf.log")
    elif not result.get("ok"):
        text = "❌ Операция не завершена. Проверьте журнал на сервере."
    elif op=="refresh":
        text = "✅ Списки обновлены."
    elif op=="patch":
        text = "✅ Готово. Клиентам может понадобиться переподключение."
    else:
        text = "✅ Готово."
    return await show(c,text,nav,stamp=True)


def handles(action):
    return action.startswith(("azcfg:","reconf:","reconf3:","obf:","parallel31:")) or action=="upd:doall"


async def handle(c, state, action, *, show, edits, input_state, is_admin, view):
    uid = c.from_user.id
    if uid!=bot_admins.request_actor():
        return
    inventory = registry_reader.features()
    pending = (await state.get_data()).get("protocol_pending")
    await state.clear()
    if action in ("azcfg:doall","upd:doall"):
        edits.pop(uid,None)
        target = "azcfg:menu" if action=="azcfg:doall" else "upd:menu"
        return await run_job(c,show,"refresh","",target,"📋 <b>Обновление списков…</b>")
    if action.startswith(("azcfg:patchset:", "azcfg:dcoset:")):
        op = "patch" if action.startswith("azcfg:patchset:") else "dco"
        val = action.split(":",2)[2]
        if val in (("0","1","2") if op=="patch" else ("y","n")):
            return await run_job(c,show,op,val,"azcfg:openvpn","🔒 <b>Применяю настройки OpenVPN…</b>")
        return
    if action.startswith("azcfg:"):
        # No privileged callable is passed to the renderer in isolated mode.
        return await antizapret_settings.menu(
            c,state,action,edits=edits,input_state=input_state,
            has_openvpn=lambda: inventory["openvpn"],show=show,start_bg_unit=None,watch_unit=None,
            log_dir=None,is_admin=is_admin,remote=call)

    target = "component:list"
    try:
        if action.startswith("obf:apply:"):
            value, ticket = approval(pending,"awg",action.split(":",2)[2])
            target = "parallel31:show" if value[0]=="31" else "component:"+value[0]
            return await run_job(c,show,"awg",value,target,"🛠 <b>Меняю профиль AWG…</b>",token=ticket)
        if ":go" in action:
            raise PermissionError

        async def prepare(version,preset,tpl,mode):
            value = [version,preset,tpl,mode]
            result = await call("awg",value)
            key = await remember(state,"awg",value,result["confirm"])
            return "obf:apply:"+key,result["count"]

        return await awg_settings.menu(
            c,action,show=show,run=None,layers_available=lambda: (inventory["awg2"],bool(inventory["third_version"])),
            primary_version=lambda: inventory["third_version"],has_parallel31=lambda: inventory["parallel31"],
            layer_client_count=None,obf_apply_cmd=None,obf_result=None,start_bg_unit=None,
            watch_unit=None,log_tail=None,log_dir=None,obf_sh=None,services_env=None,
            view=view,prepare=prepare)
    except (OSError,ValueError):
        return await show(c,"Проверьте права и откройте план заново.",kb([back(target)]))
