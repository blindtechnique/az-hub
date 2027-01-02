"""Dispatch bot operations to the installed workers, keeping the legacy CLI backend isolated."""
import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import bot_admins
import bot_components
import bot_jobs
import registry_reader


def actor_for(authorized: Callable[[int], bool]) -> int:
    actor = bot_admins.request_actor()
    if not actor or not authorized(actor):
        raise registry_reader.Restricted()
    return actor


@dataclass(frozen=True)
class Workers:
    is_admin: Callable[[int], bool]
    manager: Callable[[int], bool]
    component_bundle: Callable[[], Path]
    hub_script: Callable[[], Path]
    run: Callable[..., tuple[int, str, str]]
    vless_path: str

    async def component(self, op: str, **params: Any) -> Any:
        if registry_reader.isolated():
            actor = actor_for(self.manager)
            if (op in ("plan", "start", "status", "view", "mtproxyl", "adopt_mtproxyl", "mt_selfmask", "mt_user", "whatsapp", "doctor_fix", "ingress")
                    or (op == "appearance" and params.get("key") == "public")):
                result = await asyncio.to_thread(registry_reader.component, actor, op, **params)
                if actor_for(self.manager) != actor:
                    raise registry_reader.Restricted()
                if (op == "start" or (op == "status" and result["state"] in ("ok", "error"))
                        or (op in ("adopt_mtproxyl", "mt_selfmask", "mt_user", "whatsapp", "doctor_fix", "ingress") and params.get("confirm"))):
                    bot_jobs.invalidate_reads()
                return result
            if op not in ("appearance", "icon"):
                raise registry_reader.Restricted()
            value = params.get("value", "")
            result = await asyncio.to_thread(registry_reader.deliver, actor, op, params.get("key", ""),
                                             value if isinstance(value, str) else json.dumps(value),
                                             params["revision"] if params.get("apply") else "")
            if actor_for(self.manager) != actor:
                raise registry_reader.Restricted()
            return result
        if op in ("mtproxyl", "adopt_mtproxyl", "mt_selfmask", "mt_user", "whatsapp", "ingress"):
            raise registry_reader.Restricted()
        return await bot_components.call_installer(self.component_bundle(), op, **params)

    async def vless(self, *args: str) -> Any:
        if registry_reader.isolated() and args and args[0] != "online":
            if args == ("settings",):
                return registry_reader.features()["inputs"]
            if args in (("list", "--all"), ("list",)):
                return await registry_reader.snapshot("vless")
            return await registry_reader.vless_delivery(actor_for(self.is_admin), args)
        command = [self.vless_path, *args]
        if args and args[0] == "online":
            if registry_reader.enabled():
                return await registry_reader.vless_online(args[1])
            rc, out, err = await asyncio.to_thread(self.run, command + ["--last"], timeout=4)
            if not rc:
                return json.loads(out)
            if "--last" not in (err or ""):
                raise RuntimeError("VLESS")
            rc, out, _ = await asyncio.to_thread(self.run, command, timeout=3)
        else:
            rc, out, _ = await asyncio.to_thread(self.run, command)
        if rc:
            raise RuntimeError("VLESS")
        return json.loads(out) if out else None

    async def registry(self, op: str, key: str = "", arg: str = "", confirm: str = "") -> Any:
        if registry_reader.isolated():
            if op in ("list", "show") and not arg and not confirm:
                return await registry_reader.snapshot(op, key)
            if op in registry_reader.PROFILE_OPS or op in registry_reader.PAGE_OPS or op in ("access", "budget", "speed"):
                actor = actor_for(self.is_admin)
                try:
                    if op in registry_reader.PAGE_OPS:
                        worker = registry_reader.deliver
                    elif op in registry_reader.PROFILE_OPS:
                        worker = registry_reader.change_profile
                    else:
                        worker = registry_reader.change_limits
                    return await asyncio.to_thread(worker, actor, op, key, arg, confirm)
                finally:
                    if confirm:
                        bot_jobs.invalidate_reads()
            raise registry_reader.Restricted()
        # Notes are private. Keep them out of process arguments and error logs.
        def call() -> Any:
            env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
            # Генератор QUIC использует системный python3-cryptography.
            python = "/usr/bin/python3" if op in ("share", "share-keep", "repair-quic") else sys.executable
            proc = subprocess.run([python, "-IB", str(self.hub_script()), "request"],
                                  input=json.dumps(dict(op=op, key=key, arg=arg, confirm=confirm)),
                                  capture_output=True, text=True, timeout=900 if op.startswith("device-") or op == "client-delete" else 75 if op in ("access","budget","speed") else 15, env=env)
            data = json.loads(proc.stdout)
            if proc.returncode:
                raise ValueError(data.get("error", "Реестр недоступен"))
            return data
        try:
            return await asyncio.to_thread(call)
        finally:
            if confirm:
                bot_jobs.invalidate_reads()
