"""Exercise real aiogram dispatch and file streaming without Telegram or a VPS."""
import asyncio
import hashlib
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from unittest.mock import patch

import aiogram
from aiogram.client.session.base import BaseSession
from aiogram.types import File, Update

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"bot"))
os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43")
import awg_bot as b
import backup_restore
import bot_schedule


class Local(BaseSession):
    def __init__(self):
        super().__init__()
        self.files = {}
        self.calls = []

    async def close(self):
        pass

    async def make_request(self, bot, method, timeout=None):
        self.calls.append(method)
        if method.__api_method__ == "sendDocument":
            doc = method.document
            self.files[doc.filename] = b"".join([part async for part in doc.read(bot)])
        if method.__api_method__ == "getFile":
            return File(file_id=method.file_id,file_unique_id="fixture",file_path=method.file_id)
        return True

    async def stream_content(self,url,**kwargs):
        yield self.files[url.rsplit("/",1)[1]]


async def main(root):
    transport = Local()
    b.bot.session = transport
    b.dp.message.filter(b.private_admin)
    b.dp.callback_query.filter(b.private_admin)
    backup_restore.HUB_ARCHIVES = root
    b.archives.component_bundle = lambda: Path(__file__)
    bot_schedule.tasks = bot_schedule.schedule.Schedules(root / "schedules")
    applied = []
    legacy = {}

    def run(cmd, timeout=0):
        if "stock-backup" in cmd or ("hub-backup" in cmd and "backup" in cmd):
            stock = "stock-backup" in cmd
            if stock:
                assert cmd[-2] == "--outgoing"
                folder = Path(cmd[-1])
            else:
                folder = Path(cmd[-1]).parent
            assert folder.name.startswith("az-outgoing-")
            path = folder / ("backup-test.tar.gz" if stock else "hub-test.tar.gz")
            with tarfile.open(path,"w:gz") as archive:
                for name in (("wireguard/key","easyrsa3/pki/ca.crt") if stock else ("hub/page.json","MANIFEST")):
                    archive.addfile(tarfile.TarInfo(name))
            legacy[path.name] = path.read_bytes()
            # The legacy upload check below uses the original pre-encryption fixture.
            path = Path(str(path)+".enc")
            path.write_bytes(backup_restore.core.MAGIC + b"encrypted-fixture")
            return 0,"SHA256 "+hashlib.sha256(path.read_bytes()).hexdigest()+"\n"+str(path),""
        assert "hub-backup" in cmd and "restore" in cmd
        assert Path(cmd[-2]).read_bytes()==transport.files["hub-test.tar.gz"]
        if cmd[-1]=="--apply":
            applied.append(True)
        return 0,"","checked"

    async def feed(data,uid=43,document=False):
        user = dict(id=uid,is_bot=False,first_name="Local")
        msg = dict(message_id=1,date=1,chat=dict(type="private",id=uid),from_user=user)
        if document:
            msg["document"] = dict(file_id=data,file_unique_id="file",file_name=data,file_size=len(transport.files[data]))
            payload = dict(message=msg)
        else:
            payload = dict(callback_query=dict(id="id",from_user=user,chat_instance="local",data=data,message=msg))
        update = Update.model_validate(dict(update_id=len(transport.calls)+1,**payload))
        await b.dp.feed_update(b.bot,update)

    def buttons():
        return [btn.callback_data for row in transport.calls[-1].reply_markup.inline_keyboard for btn in row]

    with patch.object(b.archives,"run",run), patch.object(b.archives,"versions",return_value="fixture"):
        await feed("archive:both",uid=99)
        assert not transport.calls
        await feed("archive:save")
        assert "archive:both" in buttons()
        await feed("archive:both")
        assert set(transport.files)=={"backup-test.tar.gz.enc","hub-test.tar.gz.enc","restore.txt"}
        transport.files.update(legacy)
        await feed("menu:main")
        assert "menu:service" in buttons()
        await feed("menu:service")
        assert "archive:save" in buttons() and not {"archive:restore","upd:menu"}.intersection(buttons())
        first = len(transport.calls)
        await feed("archive:restore")
        await feed("archive:load:hub")
        await feed("hub-test.tar.gz", document=True)
        assert all(m.__api_method__ == "answerCallbackQuery" for m in transport.calls[first:])
        await feed("menu:main", uid=42)
        assert "menu:service" in buttons()
        await feed("menu:service", uid=42)
        assert {"archive:restore","upd:menu"} <= set(buttons())
        await feed("archive:restore", uid=42)
        assert {"archive:load:both","archive:load:stock","archive:load:hub"} <= set(buttons())
        await feed("archive:load:hub",uid=42)
        await feed("hub-test.tar.gz",uid=42,document=True)
        confirm = next(x for x in buttons() if x.startswith("archive:apply:"))
        assert not applied
        await feed(confirm,uid=42)
        await feed(confirm,uid=42)
        assert applied==[True]
        await feed("schedule:menu")
        assert "schedule:personal" in buttons() and "schedule:vps" not in buttons()
        await feed("schedule:personal:daily")
        await feed("schedule:menu", uid=42)
        assert "schedule:vps" in buttons()
        await feed("notify:menu")
        assert "notify:set:expiry:0" in buttons() and "schedule:report" not in buttons()
        await feed("notify:threshold:custom")
        incoming = dict(message_id=5,date=1,chat=dict(type="private",id=43),
                        from_user=dict(id=43,is_bot=False,first_name="Local"),text="17%")
        await b.dp.feed_update(b.bot,Update.model_validate(dict(update_id=999,message=incoming)))
        assert "Ваш порог · 17%" in transport.calls[-1].text
        await feed("notify:menu")
        assert "Остаток · 17%" in str(transport.calls[-1].reply_markup)
        await feed("notify:set:expiry:0")
        assert "notify:set:expiry:1" in buttons()
        await feed("notify:menu", uid=42)
        assert "notify:set:expiry:0" in buttons() and "schedule:report" not in buttons()
        with patch.object(b, "stats", return_value="Топ-5"):
            await feed("menu:reports", uid=42)
        assert "schedule:report" in buttons()
        await feed("schedule:report", uid=42)
        assert "menu:reports" in buttons()
        await feed("schedule:report:both", uid=42)
        import time
        key = "a"*20
        card = dict(id=key, name="demo", profiles=[], access=dict(until=int(time.time())+600))
        async def hub(op, *args):
            return dict(clients=[card]) if op == "list" else card
        async def display(current, *, view="card"):
            assert view == "card"
            assert current == card
            return "demo", b.kb([b.back("clients:menu")])
        first = len(transport.calls)
        with patch.object(b.bot_updates, "configured_ids", return_value=[42,43]), \
                patch.object(b, "hub_call", hub), patch.object(b, "hub_card", display):
            for _ in range(2):
                await b.bot_notifications.clients(b.bot,b.ADMINS,b.OWNER,hub)
            assert [m.chat_id for m in transport.calls[first:] if m.__api_method__=="sendMessage"] == [42]
            assert buttons() == ["notify:card:"+key]
            await feed(buttons()[0], uid=42)
            assert buttons() == ["clients:menu"]
        print("Personal switches, owner reports, single notification and card navigation OK")
        transport.files.clear()
        jobs = bot_schedule.tasks.due(False, time.time() + 8 * 86400)
        assert len(jobs) == 3
        first = len(transport.calls)
        with patch.object(bot_schedule.az_reports, "report", return_value="offline report"):
            for job in jobs:
                await bot_schedule.dispatch(job, b.archives, b.ADMINS, b.OWNER)
        docs = [m.chat_id for m in transport.calls[first:] if m.__api_method__ == "sendDocument"]
        reports = [m.chat_id for m in transport.calls[first:] if m.__api_method__ == "sendMessage"]
        assert docs == [43, 43, 43] and reports == [42, 42]
        assert set(transport.files)=={"backup-test.tar.gz.enc","hub-test.tar.gz.enc","restore.txt"}
        print("Scheduled personal delivery and owner-only reports OK")
    print("aiogram",aiogram.__version__,"private dispatch, three documents, download, preview and single confirmation OK")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as work:
        asyncio.run(main(Path(work)))
