"""Verify official AZ Hub artifacts with the installed trust anchor only."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAudMWpvgLd4xP7XyGLWPY
ZKA8pkNbv19AmycLctpupg0M3kEMadBtoySsYVVtp9kO6Blkc7I2FsGa2j/6ZcBb
d7Xqsj4gvBd2UGljMJam12xhfIbja5T7uEPfMM7G9vHTZbkQL8tkqc+/NiQhnHcP
37dg70MpipGQSSTvy+xSFgWRkCVHE6UzbWmBweXtklf075ZQojXyNkmZft0qRI72
+GxR5fdPyFkBqt8D9UCvF9rb6sFkVM7X7NLa6gvxongFw6Q9bOkFOT/a8ESokeRc
YC2CfwPhNHj8crSOVzc7tD7vCRBtkrx40e5TZB9egbYdC8BtMx5tYSxfCHv8NgcL
JlWQUbppyH+kBOtcbshwUqAm99bMWTa77KdEXd9msO90tmvs4XvRz+uPiyPklXEw
deuQsxXT7H47ooKWhpTkmlzqwIjYZr23GzuNfipRZDXKaiUBV5BYpS7+RLaOevqe
urnf/mQoPIU7HNB/PoGNX9oWJ4NWIYzr5HebiZi93paVAgMBAAE=
-----END PUBLIC KEY-----
"""
# Already published releases cannot gain a signature retroactively. Never
# infer legacy status from a version range supplied by the release server.
LEGACY = {
    "v1.0.0": "d0180345654f12ab6419e660816d9a6716f62816",
    "v1.0.1": "20b9a8a4e319f80ae53565e9fd8b083b38c4d9ec",
    "v1.1.1": "b3715fde3c4b82bb75b63cfdbdd093ab0b15dbfb",
    "v1.2.0": "f8c5f1933ccec156c855004d854e01a882219689",
    "v1.5.0": "a493b501f5ed9fb7302860455828fb905925bc06",
    "v1.5.1": "e1bc32ec3259afb3737c75f47970da5e2fa5162c",
    "v1.7.0": "5f0e23bb8f3f5e5461b9832c52b7518c826a25ac",
    "v1.7.1": "ce1a78c39a2e58162a6f6408b1c445c181fb79ae",
}
SBOM_LIMIT = 2 * 1024**2
SIGNATURE_SIZE = 384


def verify_signature(sums: bytes, signature: bytes) -> None:
    if not 0 < len(sums) <= 65536 or len(signature) != SIGNATURE_SIZE:
        raise ValueError("Проверьте размер подписи и SHA256SUMS")
    with tempfile.TemporaryDirectory() as work:
        key, sig = (Path(work) / name for name in ("release.pem", "signature"))
        key.write_bytes(PUBLIC_KEY)
        sig.write_bytes(signature)
        try:
            subprocess.run(
                ["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(key),
                 "-signature", str(sig), "-sigopt", "rsa_padding_mode:pss",
                 "-sigopt", "rsa_pss_saltlen:digest"],
                input=sums, capture_output=True, timeout=10, check=True,
                env={"PATH": "/usr/sbin:/usr/bin"})
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Не удалось проверить подпись выпуска AZ Hub") from exc


def file_name(tag: str) -> str:
    if re.fullmatch(r"v[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}", tag):
        return f"az-hub-{tag[1:]}.tar.gz"
    if re.fullmatch(r"calls-[1-9][0-9]{0,8}", tag):
        return f"az-hub-{tag}-linux-amd64.tar.xz"
    raise ValueError("Недопустимый тег выпуска AZ Hub")


def signed_digest(tag: str, asset) -> str:
    """Authenticate exact artifact names and the SBOM before fetching any code."""
    name = file_name(tag)
    sums = asset("SHA256SUMS", 65536)
    verify_signature(sums, asset("SHA256SUMS.sig", SIGNATURE_SIZE))
    sbom = name + ".cdx.json"
    pattern = r"([a-f0-9]{64})  " + re.escape(name) + r"\n([a-f0-9]{64})  " + re.escape(sbom) + r"\n"
    match = re.fullmatch(pattern, sums.decode("ascii"))
    if not match:
        raise ValueError("Состав подписанного выпуска не совпадает с тегом")
    raw = asset(sbom, SBOM_LIMIT)
    if hashlib.sha256(raw).hexdigest() != match[2]:
        raise ValueError("Не совпадает SHA-256 ведомости компонентов")
    try:
        data = json.loads(raw)
        component = data["metadata"]["component"]
        valid = (data["bomFormat"] == "CycloneDX" and data["specVersion"] == "1.6"
                 and component["name"] == name and component["version"] == tag
                 and component["hashes"] == [{"alg": "SHA-256", "content": match[1]}]
                 and isinstance(data["components"], list) and data["components"])
    except (ValueError, KeyError, TypeError, RecursionError):
        valid = False
    if not valid:
        raise ValueError("Ведомость компонентов не соответствует выпуску")
    return match[1]


def verify_directory(folder: Path, tag: str) -> None:
    def asset(name, limit):
        path = folder / name
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit:
            raise ValueError(f"Проверьте файл {name}")
        with path.open("rb") as stream:
            return stream.read(limit + 1)

    digest = signed_digest(tag, asset)
    if hashlib.sha256(asset(file_name(tag), 32 * 1024**2)).hexdigest() != digest:
        raise ValueError("Не совпадает SHA-256 архива выпуска")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Сверить скачанный выпуск с закреплённым ключом AZ Hub.")
    parser.add_argument("tag")
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    try:
        verify_directory(args.folder, args.tag)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print("Подпись, архив и ведомость компонентов проверены.")
