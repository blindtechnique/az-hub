"""Compare access before a VLESS restore without applying changes."""
from argparse import Namespace
import json
import sys

from access_policy import Config, access_policy
import profiles as p
from subscription_links import LINK_KEYS, mobile_path


def withdrawn(old: Config, new: Config) -> list[str]:
    # Replacing a token also withdraws access, even when the UUIDs stay unchanged.
    return sorted(name for name, user in old.get("users", {}).items()
                  if any(new["users"].get(name, {}).get(k) != user[k] for k in ("az", "vpn", "token"))
                  or (p.active(user) and not p.active(new["users"][name]))
                  or set(p.enabled_modes(user)) - set(p.enabled_modes(new["users"][name]))
                  or (new["users"][name]["expires"] and
                      (not user["expires"] or new["users"][name]["expires"] < user["expires"])))


def restores_client(current: Config, restored: Config, name: str, user: Config) -> bool:
    old = current["users"].get(name)
    if not old or not p.active(old):
        return True
    if any(user[k] != old[k] for k in ("az", "vpn", "token")):
        return True
    if set(p.enabled_modes(user)) - set(p.enabled_modes(old)):
        return True
    if old["expires"] and (not user["expires"] or user["expires"] > old["expires"]):
        return True
    if not restored["base"]:
        return False
    if user.get("subscription_points") and old.get("subscription_points") != user["subscription_points"]:
        return True
    old_apps, old_files = p.effective_page_policy(old)
    new_apps, new_files = p.effective_page_policy(user)
    if (set(new_apps) - set(old_apps) or (new_files and not old_files)
            or (p.allow_amnezia(user) and not p.allow_amnezia(old))):
        return True
    return current["base"] != restored["base"] or any(
        mobile_path(restored, user, t) != mobile_path(current, old, t)
        for t in LINK_KEYS if restored.get("xhttp_port") or not t.startswith("xhttp-"))


def restore_report(current: Config | None, restored: Config) -> Config:
    """Compare effective access, including derived URLs. Never print credentials."""
    shared = []
    if current:
        if current["private"] != restored["private"]:
            shared.append("ключ REALITY")
        if set(p.short_ids(restored)) - set(p.short_ids(current)):
            shared.append("Short ID")
        if set(p.public_ports(restored)) - set(p.public_ports(current)):
            shared.append("порты")
        if set(p.listeners(restored)) - set(p.listeners(current)):
            shared.append("вход TCP Reality")
        if restored.get("xhttp_port") and restored.get("xhttp_port") != current.get("xhttp_port"):
            shared.append("вход XHTTP")
        if restored.get("tls_port") and restored.get("tls_port") != current.get("tls_port"):
            shared.append("вход XHTTP TLS")
        if restored.get("shared_443") != current.get("shared_443"):
            shared.append("общий HTTPS на 443")
        if {restored["sni"], *restored.get("old_sni", [])} - {current["sni"], *current.get("old_sni", [])}:
            shared.append("SNI")
    elif restored["users"]:
        shared.append("нет текущего состояния для сравнения")

    grants = [name for name, user in restored["users"].items()
              if p.active(user) and (not current or shared or restores_client(current, restored, name, user))]
    return dict(withdraw=withdrawn(current, restored) if current else [],
                grant_or_restore=sorted(grants), server_changes=shared)


def review_restore(current: Config | None, restored: Config, args: Namespace) -> Config:
    report = restore_report(current, restored)
    if current:
        # A restrictive old policy can also discard a newly issued credential.
        # Compare paused users and device/app permissions, ignoring usage cursors.
        changed = sorted(name for name, old in current["users"].items()
                         if name in restored["users"] and access_policy(old) != access_policy(restored["users"][name]))
        if changed:
            report["changed_clients"] = changed
        if any(current.get(key) != restored.get(key) for key in
               ("host", "base", "subscription_key", "port", "xhttp_port", "tls_port", "sid", "sni",
                "old_ids", "next_ids", "old_sni", "old_ports")):
            report["server_changes"].append("адреса или ключи подключения")
    if any(report.values()):
        report["warning"] = ("Архив может отменить текущие права или вернуть доступ по отозванным ссылкам, "
                             "UUID или ключам REALITY. Проверьте список клиентов и изменения сервера. "
                             "Для подтверждения добавьте --accept-clients.")
    print(json.dumps(report, ensure_ascii=False), file=sys.stderr, flush=True)
    p.require("warning" not in report or args.plan or args.accept_clients,
              "Восстановление не выполнено. Сначала проверьте --plan.")
    return report


def prepare_snapshot(c: Config, a: Namespace) -> Config:
    """Validate the saved network and preserve newer counters for the same credentials."""
    restored = json.loads(a.file.read_bytes())
    p.validate(restored)
    p.require(all(c[k] == restored[k] for k in ("az", "vpn", "fake")), "Несовместимая сеть архива")
    restored.setdefault("transit", c["transit"])
    p.require(c["transit"] == restored["transit"], "Несовместимая транзитная сеть архива")
    if a.active_only:
        restored["users"] = {k: u for k, u in restored["users"].items()
                             if k in c["users"] and p.active(u)
                             and access_policy(c["users"][k]) == access_policy(u)}
    # Do not roll back usage when restoring an older snapshot of the same account.
    for name, user in restored["users"].items():
        current = c["users"].get(name, {})
        if "quota" in current and all(current[k] == user[k] for k in p.MODES):
            user["quota"] = current["quota"]
    return restored
