"""Scheduling for operations that share server locks or export files."""
import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
from weakref import WeakValueDictionary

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


async def shared_read(reader, *args):
    """Share only overlapping, read-only work. Never retain completed results."""
    key = (asyncio.get_running_loop(), reader, args)
    task = _reads.get(key)
    if task is None or task.done():
        task = asyncio.create_task(reader(*args))
        _reads[key] = task

        def finished(done):
            if _reads.get(key) is done:
                del _reads[key]
            if not done.cancelled():
                done.exception()  # All waiters may have left before an error.

        task.add_done_callback(finished)
    return await asyncio.shield(task)


def invalidate_reads():
    """Existing waiters finish normally. Subsequent screens take a new snapshot."""
    _reads.clear()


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
