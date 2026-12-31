"""Package a checked tag and inventory. Signing is a separate offline operation."""
import argparse
import gzip
from pathlib import Path
import re
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "overlay/bin"))
import az_release
import release_sbom


def package(repo: Path, tag: str, commit: str, dest: Path):
    if not tag.startswith("v") or tag in az_release.LEGACY or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Нужны новый тег версии и полный SHA проверенного коммита")
    name = az_release.file_name(tag)
    git = ["git", "-C", repo]
    target = subprocess.check_output([*git, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"],
                                     text=True).strip()
    if target != commit:
        raise ValueError("Тег указывает на другой коммит")
    prefix = name.removesuffix(".tar.gz") + "/"
    raw = subprocess.check_output([*git, "archive", "--format=tar", "--prefix=" + prefix, commit])
    if len(raw) > 64 * 1024**2:
        raise ValueError("Архив не помещается в лимит обновлятора")
    dest.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink() or any(dest.iterdir()):
        raise ValueError("Выберите отдельный пустой каталог")
    path = dest / name
    with path.open("xb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out,
                                               compresslevel=9, mtime=0) as archive:
        archive.write(raw)
    if path.stat().st_size > 32 * 1024**2:
        raise ValueError("Сжатый архив не помещается в лимит обновлятора")
    with tarfile.open(path) as archive:
        key = archive.extractfile(prefix + "overlay/bin/az_release.py").read()
        if az_release.PUBLIC_KEY not in key:
            raise ValueError("В теге нет ожидаемого ключа. Проверьте план ротации.")
    release_sbom.write_manifest(path, tag)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("commit")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(package(REPO, args.tag, args.commit, args.destination))
