"""Inspect only the certificate paths used by AZ Hub's managed nginx templates."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import time

LIVE = Path("/etc/letsencrypt/live")
TRUST = Path("/etc/ssl/certs/ca-certificates.crt")
ISSUE = "Для нового сертификата нужны DNS-запись и TCP 80. Установка nginx и Certbot означает согласие с условиями Let's Encrypt."


@dataclass(frozen=True)
class Plan:
    token: str
    text: str
    renew: bool = False
    expires: str = ""


def _check_path(path, domain, *, secret=False):
    target = path.resolve(strict=True)
    permitted = {LIVE / domain, LIVE.parent / "archive" / domain}
    if target.parent not in permitted or path.parent.resolve() != path.parent:
        raise ValueError("Проверьте пути сертификата. Для собственного nginx используйте --external-base.")
    st = target.stat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or not 0 < st.st_size <= 1024 * 1024
            or st.st_mode & (0o007 if secret else 0o002) or st.st_mode & 0o020):
        raise ValueError("Проверьте тип, владельца и права файлов HTTPS.")


def _renewal(domain, cert, key):
    path = LIVE.parent / "renewal" / (domain + ".conf")
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 256 * 1024:
        return False
    settings = {}
    for line in path.read_text().splitlines():
        if line.strip().startswith("["):
            break
        name, sep, value = line.partition("=")
        if sep:
            settings[name.strip()] = value.strip()
    return settings.get("fullchain") == str(cert) and settings.get("privkey") == str(key)


def _end_date(pem):
    return subprocess.check_output(["/usr/bin/openssl", "x509", "-noout", "-enddate"], input=pem,
                                   stderr=subprocess.DEVNULL, timeout=5).decode("ascii").strip().removeprefix("notAfter=")


def public_expiry(domain):
    """Keep the former read-only status available even for expired certificates."""
    for name in ("fullchain.pem", "cert.pem"):
        path = LIVE / domain / name
        try:
            _check_path(path, domain)
            return _end_date(path.read_bytes())
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
            continue
    return ""


def inspect_certificate(domain):
    if (not domain or len(domain) > 253 or "." not in domain or domain.replace(".", "").isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in domain.split("."))):
        raise ValueError("Проверьте домен HTTPS.")
    folder = LIVE / domain
    cert, key = folder / "fullchain.pem", folder / "privkey.pem"
    try:
        # Distinguish an inaccessible or incomplete installation from a fresh one.
        try:
            folder.lstat()
        except FileNotFoundError:
            pass
        if not any(os.path.lexists(p) for p in (cert, key)):
            if (folder.is_symlink() or os.path.lexists(LIVE.parent / "renewal" / (domain + ".conf"))
                    or (folder.exists() and any(folder.iterdir()))):
                raise ValueError("Не найден полный комплект HTTPS. Проверьте прежний сертификат и ключ.")
            return Plan("issue", ISSUE)
        _check_path(cert, domain)
        _check_path(key, domain, secret=True)
        pem = cert.read_bytes()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key, password=lambda: b"")
        # No AIA fetching, no changes to the trust store. The first PEM is the leaf.
        cmd = ["/usr/bin/openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
               "-CAfile", TRUST, "-no-CApath", "-untrusted", cert, cert]
        result = subprocess.run(cmd, capture_output=True, timeout=6)
        if result.returncode:
            raise ValueError("Проверьте домен, срок и цепочку доверия имеющегося сертификата. Файлы сохранены.")
        end = _end_date(pem)
        days = (ssl.cert_time_to_seconds(end) - time.time()) / 86400
        managed = _renewal(domain, cert, key)
        if cert.read_bytes() != pem:
            raise ValueError("Сертификат изменился. Повторите проверку HTTPS.")
    except (OSError, RuntimeError, subprocess.SubprocessError, UnicodeError):
        raise ValueError("Проверьте доступность и соответствие сертификата и ключа HTTPS. Перезаписи не будет.") from None
    renewal = ("Найдена настройка Certbot. Проверьте certbot.timer и перечитывание nginx после продления."
               if managed else "Продление остаётся у владельца. После замены проверьте nginx -t и перечитайте nginx.")
    expires = time.strftime("%Y-%m-%d", time.gmtime(ssl.cert_time_to_seconds(end)))
    notice = " Скоро истекает." if days < 30 else ""
    token = hashlib.sha256(pem + bytes([managed])).hexdigest()
    return Plan(token, f"Найден сертификат для {domain} до {expires} UTC.{notice} "
                       "Используем его без перевыпуска. Для штатного сайта нужны nginx и свободный TCP 80. " + renewal, managed, end)


def plan(domain, expected=""):
    result = inspect_certificate(domain)
    if expected and expected != result.token:
        raise ValueError("План HTTPS изменился. Повторите проверку сертификата.")
    return result


if __name__ == "__main__":
    try:
        selection = plan(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")
        print(selection.text, file=sys.stderr)
        print(selection.token)
    except ValueError as exc:
        sys.exit(str(exc))
