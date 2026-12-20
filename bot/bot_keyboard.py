"""Inline keyboard buttons shared by the Telegram menus."""
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup


def match_button(text, action):
    return InlineKeyboardButton(text="🟢 " + text, callback_data=action, style="success")


def kb(rows) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [item if isinstance(item, InlineKeyboardButton) else InlineKeyboardButton(text=item[0], callback_data=item[1]) for item in row] for row in rows])


def back(cb="menu:main"):
    return [("⬅️ Назад", cb)]


def approval_hint(code):
    if not code:
        return ""
    import re
    if not re.fullmatch("[0-9a-f]{16}", code):
        raise ValueError("Неверный номер подтверждения.")
    return ("\n\n🔐 Сначала сверьте план в консоли сервера и разрешите его один раз."
            f"\n<code>az-hub --approval {code}</code>\nЗатем подтвердите здесь.")
