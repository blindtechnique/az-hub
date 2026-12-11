"""Inline keyboard buttons shared by the Telegram menus."""
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup


def match_button(text, action):
    return InlineKeyboardButton(text="🟢 " + text, callback_data=action, style="success")


def kb(rows) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [item if isinstance(item, InlineKeyboardButton) else InlineKeyboardButton(text=item[0], callback_data=item[1]) for item in row] for row in rows])


def back(cb="menu:main"):
    return [("⬅️ Назад", cb)]
