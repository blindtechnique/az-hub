"""Scheduling for operations that share server locks or export files."""
import asyncio
import logging
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from weakref import WeakKeyDictionary, WeakValueDictionary

from aiogram.exceptions import TelegramAPIError, TelegramBadRequest, TelegramNetworkError


maintenance = asyncio.Lock()
_wg_exports = WeakValueDictionary()
ACTIVITY_DELAY = 1.0
ACTIVITY_INTERVAL = 4.0


CARD_INTERVAL = 3.0
CARD_WINDOW = 60.0


@dataclass
class _Visit:
    uid: int
    task: asyncio.Task | None = None
    checking_until: float | None = None


_visits: dict[int, _Visit] = {}
_visit = ContextVar("card_visit", default=None)


@asynccontextmanager
async def navigation(uid: int):
    """A private chat has at most one live card, even across old menu messages."""
    visit = _Visit(uid)
    previous = _visits.get(uid)
    _visits[uid] = visit
    token = _visit.set(visit)
    try:
        if previous and previous.task:
            previous.task.cancel()
            await asyncio.gather(previous.task, return_exceptions=True)
        yield
    finally:
        _visit.reset(token)
        if visit.task is None and _visits.get(uid) is visit:
            del _visits[uid]


def current_visit(allowed=None):
    visit = _visit.get()
    return visit is None or (_visits.get(visit.uid) is visit and (allowed is None or allowed(visit.uid)))


def checking_activity():
    """Only show a pending status if the live card will be checked again."""
    visit = _visit.get()
    return visit is not None and (visit.checking_until is None or
                                  asyncio.get_running_loop().time() < visit.checking_until)


async def edit_screen(message, text, markup, allowed):
    """Retry the exact same edit once. Never rerun the handler or resend a message."""
    for attempt in range(2):
        if attempt:
            await asyncio.sleep(0.5)
            if not current_visit(allowed) or not allowed(message.chat.id):
                return False
        try:
            await message.edit_text(text, parse_mode="HTML", reply_markup=markup,
                                    disable_web_page_preview=True, request_timeout=8)
            return True
        except TelegramBadRequest as exc:
            if "message is not modified" in str(exc).lower():
                return True
            if not attempt:
                raise
            # The first edit might already be visible. No fallback send.
            break
        except (TelegramNetworkError, TimeoutError):
            continue
    logging.getLogger(__name__).warning("Telegram не подтвердил обновление экрана")
    return False


def watch_card(message, text, read, allowed):
    """Keep the original grant and reader actor. Never send a replacement message."""
    visit = _visit.get()
    if not visit or not current_visit() or visit.task or message.chat.id != visit.uid:
        return

    async def refresh(previous):
        try:
            # Leave time for a final snapshot without a permanent progress label.
            visit.checking_until = asyncio.get_running_loop().time() + CARD_WINDOW - 2 * CARD_INTERVAL
            async with asyncio.timeout(CARD_WINDOW):
                while True:
                    await asyncio.sleep(CARD_INTERVAL)
                    if not current_visit(allowed):
                        return
                    body, markup = await read()
                    if not current_visit(allowed):
                        return
                    if body != previous:
                        if not await edit_screen(message, body, markup, allowed):
                            return
                        previous = body
        except Exception:  # noqa: BLE001
            # A timeout, revoked grant, missing card or Telegram error ends this visit.
            # Do not expose private card data in error logs.
            return
        finally:
            if current_visit():
                del _visits[visit.uid]

    visit.task = asyncio.create_task(refresh(text))


async def stop_cards():
    tasks = [visit.task for visit in _visits.values() if visit.task]
    _visits.clear()
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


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
