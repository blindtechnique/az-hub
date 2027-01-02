"""Compute and validate VLESS install/settings plans without applying them."""
from argparse import Namespace
from collections.abc import Callable
import json
from pathlib import Path
import time

from access_policy import Config
import network as net
import options
import page_style
import profiles as p
import subscription_port


def installation(a: Namespace) -> Config:
    if getattr(a, "disconnect", False):
        p.require(not a.xray and not a.sha256, "Для --disconnect не указывайте --xray и --sha256")
        a.download = True
    if a.restore:
        p.require(a.xhttp_port is None and a.xhttp_tls_port is None and a.primary is None and a.port is None,
                  "При восстановлении входы берутся из архива")
        c: Config = json.loads(a.restore.read_bytes())
        p.validate(c)
    else:
        p.require(a.host, "Укажите --host")
        a.sni = a.sni or options.DEFAULT_SNI
        a.port = (443 if a.download else 8443) if a.port is None else a.port
        a.base = a.base or ""
        c = dict(host=a.host, sni=a.sni, port=a.port, base=a.base.rstrip("/"), title=(a.title or "").strip())
        if a.xhttp_tls_port:
            c["tls_port"] = a.xhttp_tls_port
        if a.xhttp_port:
            c["xhttp_port"] = a.xhttp_port
        if a.primary:
            c["primary"] = a.primary
        options.set_flags(c, a)
        p.require(len(c["title"]) <= 25 and (not c["title"] or c["title"].isprintable()), "Проверьте название подписки")
        p.hostname(a.host)
        p.hostname(a.sni)
        p.public_ports(c)
        if a.update_hours is not None:
            p.require(1 <= a.update_hours <= 8760, "Интервал обновления от 1 до 8760 часов")
            c["update_hours"] = a.update_hours
        c.update({k: getattr(a, k) for k in p.DEFAULTS if getattr(a, k) is not None})
        options.schedule(c, a.sid_days or 0, int(time.time()))
        options.key_schedule(c, a.key_days or 0, int(time.time()))
    return c


def describe(c: Config, a: Namespace, report: Config) -> None:
    report["xhttp_port"] = c.get("xhttp_port", 0)
    report["primary"] = p.primary(c)
    report["tls_port"] = c.get("tls_port", 0)
    report.update({k: c[k] for k in ("host", "sni", "port", "az", "vpn", "transit", "fake")})
    report.update(options.defaults(c), happ_flags=options.flags(c), update_hours=c.get("update_hours", 6),
                  titles=p.titles(dict(c, base=c.get("base", a.base))), sid_days=c.get("sid_days", 0),
                  key_days=c.get("key_days", 0), download=a.download)
    if getattr(a, "disconnect", False):
        report["selective_disconnect"] = True


def settings(c: Config, a: Namespace, binary: Path,
             build: Callable[[Config, list[str], Path], object]) -> tuple[Config, int | None, Config, bool]:
    """The caller confirms the resulting plan and owns all writes."""
    target = options.change(c, a, int(time.time()))
    https = getattr(a, "subscription_port", None)
    retained: list[int] = []
    if https is not None:
        p.require(target == c and not a.rotate_keys and not a.certificate and a.base is None,
                  "Меняйте HTTPS-порт отдельно от остальных настроек")
        target["base"], _, _, retained = subscription_port.plan(c, https)
        p.validate(target)
    page_style.check_shared(target)
    report = options.summary(target)
    if a.certificate:
        p.require(c == target and not a.rotate_keys, "Проверяйте HTTPS отдельно")
        notes: list[str] = []
        report["certificate"] = options.certificate(c, notes=notes)
        if notes:
            report.setdefault("notes", []).extend(notes)
    elif target != c or a.rotate_keys:
        if (target["port"] or target.get("xhttp_port")) and (target["sni"] != c["sni"] or not (c["port"] or c.get("xhttp_port"))):
            report["target_check"] = options.check_sni(target["sni"], target.get("old_sni", []))
        ports = [https] if https is not None else []
        if c.get("tls_port") or target.get("tls_port"):
            subscription_port.transport(dict(target, base=c["base"]) if https is not None else target, p.public_ports(c))
            if target.get("tls_port"):
                ports.append(target["tls_port"])
        extra = {"extra_ports": ports} if ports else {}
        nets = net.discover(target, check_port=set(p.public_ports(target)) - set(p.public_ports(c)), **extra)
        build(target, nets, binary)
        report.update(options.impact(c, target, a))
        if https is not None:
            report["notes"] = ["nginx сохранит HTTPS-порты " + ", ".join(map(str, retained)) + ".",
                               "Старые ссылки продолжат работать. Для новых ссылок откройте TCP " + str(https)
                               + " во внешнем firewall. Проверьте доступ с телефона."]
        report["notes"].extend(report.get("target_check", {}).get("warnings", []))
    else:
        return target, https, report, False
    return target, https, report, True
