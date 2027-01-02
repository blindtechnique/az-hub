"""Offline emergency check. Never install a key or run code from the candidate."""
import argparse
import hashlib
import hmac
import importlib.util
from pathlib import Path
import re
import subprocess


def verify(directory: Path, tag: str, pem: Path, expected: str) -> None:
    if (not re.fullmatch(r"[a-fA-F0-9]{64}", expected)
            or pem.is_symlink() or not pem.is_file() or pem.stat().st_size > 8192):
        raise ValueError("Нужны отдельный открытый ключ и его полный отпечаток SHA-256.")
    public = pem.read_bytes()
    if not re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?", public):
        raise ValueError("Нужен один открытый ключ SPKI PEM.")
    # Use the same parsed key for the fingerprint and the isolated verifier.
    der = subprocess.run(["/usr/bin/openssl", "pkey", "-pubin", "-outform", "DER"],
                         input=public, capture_output=True, check=True, timeout=10).stdout
    if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), expected.lower()):
        raise ValueError("Отпечаток ключа выпуска не совпадает. Остановите восстановление.")
    src = Path(__file__).resolve().parents[1] / "overlay/bin/az_release.py"
    spec = importlib.util.spec_from_file_location("az_recovery_verifier", src)
    if not spec or not spec.loader:
        raise ValueError("Нужен проверенный локальный модуль проверки выпуска.")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verifier.PUBLIC_KEY = public
    verifier.verify_directory(directory, tag)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Проверка локального выпуска после независимой сверки нового ключа.")
    cli.add_argument("tag")
    cli.add_argument("directory", type=Path)
    cli.add_argument("--public-key", type=Path, required=True)
    cli.add_argument("--fingerprint", required=True, help="Доверенный SHA-256 SPKI DER из независимого источника")
    args = cli.parse_args()
    try:
        verify(args.directory, args.tag, args.public_key, args.fingerprint)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error)) from None
    print("Подпись, архив и SBOM проверены. Установленный ключ и сервер не изменялись.")
