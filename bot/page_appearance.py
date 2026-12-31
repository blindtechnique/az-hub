"""Owner controls for the connection page and the public home page."""
import asyncio
import base64
import html
import io
import secrets
import time
from dataclasses import dataclass
from typing import Callable

import bot_jobs
from bot_keyboard import back, kb


STYLE_FIELDS = dict(
    heading="Заголовок страницы",
    tab="Название вкладки",
    accent="Акцентный цвет",
)


def style_values(info):
    s = info["settings"]
    return dict(
        icon="Своя" if s.get("icon") else "Стандартная",
        heading=s["heading"] or "Из подписки",
        tab=s["tab"] or "Подключение VPN",
        accent=s["accent"] or "Стандартный",
    )


def style_summary(info):
    values = style_values(info)

    def line(key):
        return STYLE_FIELDS[key] + " · " + html.escape(values[key])

    lines = [
        "🎨 <b>Страница подключения</b>",
        *(line(k) for k in ("heading", "tab", "accent")),
        "Иконка · " + values["icon"],
    ]
    return "\n".join(lines)


def contact(value):
    return "<code>" + html.escape(value) + "</code>" if value else "не задана"


def home_summary(info):
    status = "🟢 Включена" if info["settings"]["public"] else "⚪ Выключена"
    lines = [
        "🏠 <b>Заглушка</b> · " + status,
        html.escape(info["root"]),
        "",
        "При первом включении сервер случайно выберет сайт и сохранит его. Он открывается только на HTTPS 443. С REALITY можно использовать один порт, если домен сайта отличается от SNI. "
        "Имена клиентов и ссылки на подключение туда не попадут.",
    ]
    if not info["managed"]:
        lines.append(
            "Для своего nginx подключите /opt/az-hub-page/home-nginx.conf в HTTPS server на 443, "
            "только если корень сайта свободен."
        )
    return "\n".join(lines)


@dataclass(frozen=True)
class Appearance:
    bot: object
    owner: int
    private_admin: Callable
    call: Callable
    show: Callable
    input_state: object

    def owns(self, event):
        from bot_updates import managers
        return self.private_admin(event) and event.from_user.id in managers(self.owner, {self.owner, event.from_user.id})

    async def home_menu(self, c, prefix="", info=None):
        try:
            if info is None:
                info = await bot_jobs.shared_read(self.call, "appearance")
        except ValueError as exc:
            return await self.show(c, html.escape(str(exc)), kb([back("component:list")]))
        rows = []
        if self.owns(c):
            rows.append([("Выключить", "style:off") if info["settings"]["public"] else ("Включить", "style:on")])
        return await self.show(c, prefix + home_summary(info), kb(rows + [back("component:list")]))

    async def support_menu(self, c, info=None):
        prefix = ""
        if info is None:
            info = await self.call("appearance", key="support", value="")
        else:
            prefix = "✅ Сохранено. Обновите страницу в браузере.\n\n"
        current = info["support"]
        rows = [[("Изменить" if current else "Задать ссылку", "style:support-edit")]]
        if current:
            rows.append([("Убрать", "style:support-remove")])
        text = ("💬 <b>Поддержка на странице подключения</b>\nСсылка · " + contact(current)
                + "\n\nОдна кнопка для всех клиентов сервера. Без ссылки кнопка скрыта."
                "\nОбращения в /my работают отдельно.")
        return await self.show(c, prefix + text, kb(rows + [back("component:page")]))

    async def plan(self, message, state, key, value):
        target = {"public": "component:home", "support": "style:support"}.get(key, "style:menu")
        await state.clear()
        nonce = secrets.token_hex(10)
        await state.update_data(style_preview=nonce)
        try:
            info = await self.call("appearance", key=key, value=value)
        except ValueError as e:
            if (await state.get_data()).get("style_preview") != nonce:
                return
            return await message.answer(html.escape(str(e)), reply_markup=kb([back(target)]))
        if (await state.get_data()).get("style_preview") != nonce:
            return
        await state.update_data(style_pending=(nonce, time.time(), key, value, info["revision"]))
        if key == "support":
            new = info["support"]
            return await message.answer(
                "💬 <b>Поддержка на странице подключения</b>\nСейчас · " + contact(info["previous"])
                + ("\nНовая ссылка · " + contact(new) if new else "\nКнопка будет скрыта.")
                + "\n\nПрименить для всех клиентов сервера?",
                parse_mode="HTML", disable_web_page_preview=True,
                reply_markup=kb([[("Сохранить" if new else "Убрать ссылку", "style:save:" + nonce)],
                                 [("Отмена", target)]]))
        note = (
            "Сбросить оформление страницы подключения? Публичная главная останется без изменений." if key == "reset" else "Применить для всех клиентов?"
        )
        if key == "public":
            note = ("Включить" if value else "Выключить") + " заглушку на 443?"
        return await message.answer(
            (home_summary(info) if key == "public" else style_summary(info)) + "\n\n" + note,
            parse_mode="HTML",
            reply_markup=kb([[("Применить", "style:save:" + nonce)], [("Отмена", target)]]),
        )

    async def action(self, c, state, action):
        if not self.owns(c):
            return await self.show(c, "Оформление доступно владельцу и суперадминам в личном чате.", kb([back()]))
        pending = (await state.get_data()).get("style_pending")
        if action.startswith("save:") and (not pending or action != "save:" + pending[0]):
            return await self.show(c, "Подтверждение устарело. Откройте настройки заново.", kb([back("style:menu")]))
        await state.clear()
        home = action in ("on", "off") or (action.startswith("save:") and pending and pending[2] == "public")
        support = action.startswith("support") or (action.startswith("save:") and pending and pending[2] == "support")
        nav = back("component:home" if home else "style:menu")
        try:
            if action == "support":
                return await self.support_menu(c)
            if action in STYLE_FIELDS or action == "icon":
                info = await bot_jobs.shared_read(self.call, "appearance")
                current = "Сейчас · " + html.escape(style_values(info)[action]) + "\n\n"
            if action == "support-edit":
                info = await self.call("appearance", key="support", value="")
                await state.set_state(self.input_state)
                await state.update_data(style_field="support")
                return await self.show(c, "Ссылка · " + contact(info["support"]) + "\n\n"
                                       "Пришлите публичный @username или HTTPS-ссылку на поддержку."
                                       "\nЕё увидят все клиенты. Не отправляйте ссылку подключения, приглашение или ключ.",
                                       kb([back("style:support")]))
            if action == "support-remove":
                return await self.plan(c.message, state, "support", "-")
            if action.startswith("save:"):
                if not 0 <= time.time() - pending[1] <= 120:
                    raise ValueError("Подтверждение устарело. Откройте настройки заново.")
                info = await self.call(
                    "appearance", key=pending[2], value=pending[3], revision=pending[4], apply=True
                )
                bot_jobs.invalidate_reads()
                if pending[2] == "support":
                    return await self.support_menu(c, info)
                if pending[2] == "public":
                    return await self.home_menu(c, "✅ Сохранено.\n\n", info)
                prefix = "✅ Сохранено. Обновите страницу в браузере.\n\n"
            elif action in ("on", "off", "reset"):
                return await self.plan(
                    c.message, state, "reset" if action == "reset" else "public", action == "on"
                )
            elif action == "remove-icon":
                return await self.plan(c.message, state, "icon", "-")
            elif action.startswith("color:"):
                return await self.plan(c.message, state, "accent", action.split(":", 1)[1])
            elif action == "icon":
                await state.set_state(self.input_state)
                await state.update_data(style_field="icon", upload=secrets.token_hex(8))
                return await self.show(c, current + "Пришлите фото или файл PNG, JPEG или WebP до 5 МБ и 16 мегапикселей. "
                                  "Бот обрежет изображение по центру и скруглит углы. "
                                  "Для прозрачного фона отправьте PNG файлом. Перед сохранением появится превью.",
                                  kb([[("Вернуть стандартную иконку", "style:remove-icon")], nav]))
            elif action in STYLE_FIELDS:
                await state.set_state(self.input_state)
                await state.update_data(style_field=action)
                rows = []
                if action == "accent":
                    prompt = "Выберите цвет или отправьте свой код, например <code>#2563EB</code>."
                    rows = [
                        [("🟢 Зелёный", "style:color:#078562"), ("🔵 Синий", "style:color:#2563EB")],
                        [("🟣 Фиолетовый", "style:color:#7946CC"), ("🟠 Оранжевый", "style:color:#EA751D")],
                    ]
                else:
                    prompt = f"{STYLE_FIELDS[action]} · отправьте одну строку до 80 символов."
                return await self.show(c, current + prompt + "\nМинус восстанавливает исходное значение.", kb(rows + [nav]))
            else:
                info = await bot_jobs.shared_read(self.call, "appearance")
                prefix = ""
            rows = [[("Иконка страницы", "style:icon")]] + [[(STYLE_FIELDS[k], "style:" + k)] for k in STYLE_FIELDS]
            return await self.show(
                c,
                prefix + style_summary(info),
                kb(rows + [[("Сбросить оформление", "style:reset")], back("component:page")]),
            )
        except ValueError as e:
            parent = "style:support" if support and action != "support" else "component:home" if home else "component:page"
            return await self.show(c, html.escape(str(e)), kb([back(parent)]))

    async def icon(self, m, state):
        if not self.owns(m):
            return
        draft = await state.get_data()
        if draft.get("style_field") != "icon":
            return
        media = m.photo[-1] if m.photo else m.document
        nav = kb([back("style:menu")])
        if not media.file_size or media.file_size > 5 * 1024**2:
            return await m.answer("Выберите изображение до 5 МБ.", reply_markup=nav)
        try:
            buf = io.BytesIO()
            await self.bot.download(media.file_id, destination=buf, timeout=30)
            if await state.get_data() != draft:
                return
            encoded = (await asyncio.to_thread(base64.b64encode, buf.getvalue())).decode("ascii")
            icon = (await self.call("icon", value=encoded))["icon"]
            if await state.get_data() != draft:
                return
            from aiogram.types import BufferedInputFile
            await m.answer_photo(BufferedInputFile(base64.b64decode(icon), filename="icon.png"),
                                 caption="Иконка страницы подключения")
        except ValueError as e:
            if await state.get_data() != draft:
                return
            return await m.answer(html.escape(str(e)), reply_markup=nav)
        except Exception:
            # Telegram errors may include a private download URL.
            if await state.get_data() != draft:
                return
            return await m.answer("Не удалось получить изображение или показать превью. Повторите отправку.",
                                  reply_markup=nav)
        if await state.get_data() == draft:
            await self.plan(m, state, "icon", icon)

    async def text(self, m, state):
        if self.owns(m):
            key = (await state.get_data()).get("style_field")
            if key == "support":
                value = m.text.strip()
                if value in ("", "-") or len(value) > 1024:
                    return await m.answer("Пришлите публичный @username или HTTPS-ссылку до 1024 символов.",
                                          reply_markup=kb([back("style:support")]))
                return await self.plan(m, state, key, value)
            if key == "icon":
                if m.text.strip() == "-":
                    return await self.plan(m, state, key, "-")
                return await m.answer("Пришлите изображение или минус для сброса.", reply_markup=kb([back("style:menu")]))
            if key in STYLE_FIELDS:
                await self.plan(m, state, key, m.text.strip())
