# SPDX-License-Identifier: GPL-3.0-or-later
"""Produce only allowlisted status lines for awg-doctor, never raw VLESS output."""
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

STATE = Path("/etc/antizapret-vless/state.json")


def service_report(domain: str) -> None:
    units = ["az-vless-entry.socket", "az-vless.service", "az-vless-sync.timer"]
    if Path("/etc/systemd/system/az-vless-dns.service").is_file():
        units.append("az-vless-dns.service")
    try:
        with STATE.open(encoding="utf-8") as state:
            config = json.load(state)
            if config.get("port") == 0 and config.get("shared_443") not in ("on", "only", "keep"):
                units.remove("az-vless-entry.socket")
            port = int(config.get("xhttp_port", 0))
        if 1 <= port <= 65535:
            print(f"INFO|XHTTP настроен на TCP {port}")
            units.append("az-vless-xhttp.socket")
    except (OSError, ValueError, TypeError, AttributeError, OverflowError):
        pass
    for unit in units:
        active = subprocess.run(["systemctl", "is-active", "--quiet", unit], timeout=3).returncode == 0
        if unit == "az-vless-sync.timer" and not active:
            print(f"FAIL|{unit} не активен. В штатной установке этот таймер отвечает за запуск Xray.")
        else:
            print(("OK|" if active else "FAIL|") + unit + (" работает" if active else " не активен"))
    if domain:
        print("FAIL|Проверка с доменом не пройдена. Проверьте обычную диагностику, выдачу Fake IP и доступность TCP 443")
    else:
        print("FAIL|Проверка VLESS не пройдена. Подробности на сервере в az-vless doctor")


def report(data: dict, domain: str) -> None:
    print(f"OK|Вход TCP {int(data['port'])} и Xray работают" if int(data["port"]) else "INFO|TCP Reality выключен")
    if data.get("tls_port"):
        print(f"OK|XHTTP TLS · TCP {int(data.get('advertised_tls_port') or data['tls_port'])} · HTTPS и внутренний вход проверены")
    if "xhttp_port" in data:
        port = int(data["xhttp_port"])
        print(f"OK|XHTTP REALITY · TCP {port} · локальный вход работает" if port else "INFO|XHTTP REALITY выключен")
    print("OK|Состав клиентов и синхронизация проверены")
    if data.get("selective_disconnect"):
        print("OK|При блокировке Xray завершает текущие соединения клиента")
    else:
        print("INFO|Завершение текущих соединений VLESS при блокировке не подтверждено")
    az, vpn, fake = (ipaddress.IPv4Network(data[k]) for k in ("az", "vpn", "fake"))
    print("SECTION|DNS и Fake IP")
    print("OK|DNS по UDP и TCP" if data.get("dns") == "udp+tcp" else "FAIL|DNS не подтверждён")
    print(f"INFO|AntiZapret {az} · VPN {vpn}")
    print(f"INFO|Диапазон Fake IP {fake}")
    if data.get("mapping") == "tcp-ok":
        print("OK|TCP через Fake IP проверен")
    elif domain:
        print("FAIL|TCP через Fake IP не подтверждён")
    else:
        print("INFO|TCP через Fake IP не проверялся. Можно отдельно указать домен")
    warp = data.get("warp", {})
    policies = warp.get("policies", [])
    print("SECTION|WARP")
    if not policies:
        print("INFO|Политики WARP не обнаружены")
    for policy in policies:
        mode = {"az": "AntiZapret", "vpn": "VPN"}[policy["mode"]]
        print(("OK|Маршрут и NAT WARP подтверждены" if policy.get("route_and_nat")
               else "WARN|Проверьте маршрут и NAT WARP") + " · " + mode)
    if policies:
        print("INFO|Внешний IP WARP не проверялся")


def check(ctl: str, domain: str) -> None:
    args = [ctl, "doctor"] + (["--domain", domain] if domain else [])
    try:
        data = json.loads(subprocess.check_output(args, timeout=35, stderr=subprocess.DEVNULL))
    except subprocess.TimeoutExpired:
        print("FAIL|Нет ответа за 35 секунд. Повторите az-vless doctor")
    except subprocess.CalledProcessError:
        service_report(domain)
    else:
        report(data, domain)


if __name__ == "__main__":
    check(*sys.argv[1:])
