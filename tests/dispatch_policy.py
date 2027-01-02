"""Run the production gateway policy before the existing in-memory Telegram stub."""
import json

import az_bot_outbound
from telegram_policy import Policy, sha
import telegram_transport


class DispatchPolicy:
    def __init__(self, bot, root):
        async def rpc(bid, uid, op, args):
            return az_bot_outbound.respond(root, json.dumps([bid, uid, op, args]).encode())
        self.policy = Policy(bot.id, rpc)
        self.policy.username = bot._me.username
        self.codec = telegram_transport.LocalSession("unused")

    async def feed(self, dp, bot, update):
        from aiogram.types import Update
        await self.policy.observe([update])
        if telegram_transport.event_context not in dp.update.outer_middleware:
            dp.update.outer_middleware(telegram_transport.event_context)
        return await dp.feed_update(bot, Update.model_validate(update))

    async def send(self, bot, method):
        if not method.__api_method__.startswith(("send", "editMessage", "answerCallback", "delete")):
            return
        fields = {}
        upload = None
        for meta, _, val in self.codec.build_form_data(bot, method)._fields:
            if "filename" in meta:
                body = b"".join([chunk async for chunk in val])
                upload = meta["filename"], sha(body)
            else:
                fields[meta["name"]] = val
        ctx = json.loads(fields.pop("az_context"))
        try:
            await self.policy.admit(method.__api_method__, fields, upload, ctx)
        except Exception as exc:
            scope = ctx[1][0] if ctx[1] else "ordinary"
            raise AssertionError(f"Delivery refused: {method.__api_method__}, view={scope}, update={ctx[0]}") from exc
