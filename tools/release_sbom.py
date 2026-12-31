"""Build a deterministic CycloneDX inventory from exactly the published tar."""
import ast
import hashlib
import json
from pathlib import Path
import re
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hashes(sha):
    return [{"alg": "SHA-256", "content": sha}]


def constant(sources, module, key):
    for line in ast.parse(sources[module]).body:
        if isinstance(line, ast.Assign) and len(line.targets) == 1 and getattr(line.targets[0], "id", None) == key:
            return ast.literal_eval(line.value)
    raise ValueError(f"Нет привязки {module} {key}")


def dependencies(sources):
    requirements = sources["bot/requirements.txt"].decode().replace("\\\n", " ")
    seen = set()
    for line in requirements.splitlines():
        line = line.partition("#")[0].strip()
        if line in ("", "--require-hashes", "--only-binary=:all:"):
            continue
        match = re.fullmatch(r"([\w.-]+)==([\w.+-]+)(?:\s+--hash=sha256:[0-9a-f]{64})+", line)
        if not match or match[1] in seen:
            raise ValueError("Неполная или неоднозначная привязка пакета Python")
        name, version = match.groups()
        seen.add(name)
        # Platform wheels are alternatives. They are not one file with multiple hashes.
        yield {"type": "library", "name": name, "version": version,
               "purl": f"pkg:pypi/{name}@{version}",
               "properties": [{"name": "az-hub:wheel:sha256", "value": sha}
                              for sha in sorted(set(re.findall(r"sha256:([a-f0-9]{64})", line)))]}
    if "aiogram" not in seen:
        raise ValueError("Нет зависимостей Telegram-бота")
    setup = "vless/setup_vless.py"
    xray = constant(sources, setup, "URL").split("/download/")[1].split("/")[0]
    for name, version, sha in (
        ("Xray-core", xray, constant(sources, setup, "BINARY")),
        ("Xray-core (disconnect)", constant(sources, "vless/disconnect.py", "REV"),
         constant(sources, "vless/disconnect.py", "BINARY")),
        ("AntiZapret", constant(sources, "overlay/bin/az_base_update.py", "NEW"), None),
        ("AZ Hub calls", constant(sources, "overlay/bin/az_calls_delivery.py", "TAG"),
         constant(sources, "overlay/bin/az_calls_delivery.py", "SHA256")),
    ):
        component = {"type": "application", "name": name, "version": version, "scope": "optional"}
        if sha:
            component["hashes"] = hashes(sha)
        yield component
    defaults = sources["patches/antizapret-awg-integration.sh"].decode()
    for name, variable in (("amneziawg-go", "AWG_GO_REF"), ("amneziawg-linux-kernel", "AWG_KMOD_EXPECT")):
        values = re.findall(r"(?m)^" + variable + r'="\$\{' + variable + r':-([\w.-]+)\}"$', defaults)
        if len(values) != 1:
            raise ValueError(f"Проверьте исходную версию {variable}")
        yield {"type": "application", "name": name, "version": values[0], "scope": "optional"}


def inventory(path: Path, tag: str, sha: str):
    prefix = f"az-hub-{tag[1:]}/" if tag.startswith("v") else ""
    files, sources = {}, {}
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            if member.isdir():
                continue
            name = member.name.removeprefix(prefix)
            if (not member.name.startswith(prefix) or not member.isfile() or name in files
                    or not name or Path(name).is_absolute() or ".." in Path(name).parts):
                raise ValueError("Неожиданный файл в архиве выпуска")
            with archive.extractfile(member) as stream:
                raw = stream.read()
            files[name] = {"type": "file", "name": name, "hashes": hashes(digest(raw))}
            if prefix and name.endswith((".txt", ".py", ".sh")):
                sources[name] = raw
    components = [files[name] for name in sorted(files)]
    if not components:
        raise ValueError("Пустой архив выпуска")
    if prefix:
        components.extend(dependencies(sources))
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": path.name, "version": tag,
                                       "hashes": hashes(sha)}},
            "components": components}


def write_manifest(path: Path, tag: str):
    sha = digest(path.read_bytes())
    sbom = path.with_name(path.name + ".cdx.json")
    data = json.dumps(inventory(path, tag, sha), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    if len(data) > 2 * 1024**2:
        raise ValueError("Ведомость больше допустимого размера")
    with sbom.open("xb") as out:
        out.write(data)
    with path.with_name("SHA256SUMS").open("xb") as out:
        out.write(f"{sha}  {path.name}\n{digest(data)}  {sbom.name}\n".encode("ascii"))
