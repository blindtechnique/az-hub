"""Scheduling for operations that share server locks or export files."""
import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
from weakref import WeakKeyDictionary, WeakValueDictionary

from aiogram.exceptions import TelegramAPIError


maintenance = asyncio.Lock()
_wg_exports = WeakValueDictionary()
ACTIVITY_DELAY = 1.0
ACTIVITY_INTERVAL = 4.0


@dataclass
class _ChatActivity:
    task: asyncio.Task
    users: int = 0


_activities = {}
_reads = {}
_indicators = WeakKeyDictionary()
PRESENCE_TTL = 4.0


async def shared_read(reader, *args, presence_ref=None, actor=None):
    """Share overlapping reads. Only live indicators may outlast a request."""
    loop = asyncio.get_running_loop()
    scope = (reader, args, presence_ref, actor)
    if presence_ref:
        recent = _indicators.setdefault(loop, {})
        if scope in recent:
            return recent[scope]
    key = (loop, scope)
    task = _reads.get(key)
    # A probe can be done one loop turn before finished() publishes its value.
    if task is None or (task.done() and (not presence_ref or task.cancelled() or task.exception())):
        task = asyncio.create_task(reader(*args))
        _reads[key] = task

        def finished(done):
            # A slow probe can finish after the card is visible. Keep only a
            # successful reading for the same credentials, never access rights.
            success = not done.cancelled() and done.exception() is None
            if _reads.get(key) is done:
                del _reads[key]
                if success and presence_ref:
                    recent[scope] = done.result()
                    loop.call_later(PRESENCE_TTL, recent.pop, scope, None)

        task.add_done_callback(finished)
    return await asyncio.shield(task)


def invalidate_reads():
    """Existing waiters finish normally. Subsequent screens take a new snapshot."""
    _reads.clear()
    _indicators.clear()


async def _typing(bot, chat):
    await asyncio.sleep(ACTIVITY_DELAY)
    while True:
        try:
            await bot.send_chat_action(chat, "typing")
        except (TelegramAPIError, OSError):
            return  # A status notification is optional; the requested job continues.
        await asyncio.sleep(ACTIVITY_INTERVAL)


@asynccontextmanager
async def activity(bot, chat):
    """Share one Telegram indicator between overlapping requests in a chat."""
    key = (bot, chat)
    current = _activities.get(key)
    if current is None:
        current = _ChatActivity(asyncio.create_task(_typing(bot, chat)))
        _activities[key] = current
    current.users += 1
    try:
        yield
    finally:
        current.users -= 1
        if not current.users:
            del _activities[key]
            current.task.cancel()
            await asyncio.gather(current.task, return_exceptions=True)


def wg_export(profile):
    # Called on the dispatcher's event loop. Waiters and holders keep the lock alive.
    return _wg_exports.setdefault(profile, asyncio.Lock())


async def finish_in_thread(func, *args, **kwargs):
    """Keep the caller's lock until the worker exits, even on cancellation."""
    worker = asyncio.create_task(asyncio.to_thread(func, *args, **kwargs))
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        while not worker.done():
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not worker.cancelled():
            worker.exception()
        raise


async def diagnose(run, *args, **kwargs):
    async with maintenance:
        return await finish_in_thread(run, *args, **kwargs)
