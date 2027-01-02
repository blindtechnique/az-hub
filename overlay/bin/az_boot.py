"""Read the ordinary Ubuntu GRUB choice. Never evaluate shell commands or change grubenv."""
import os
from pathlib import Path
import re
import subprocess

import az_kmod

ENTRY = re.compile(r"""(menuentry|submenu)\s+(['"])(.*?)\2(.*)\{\s*$""")
IMAGE = re.compile(r"(?:/boot)?/vmlinuz-([0-9][A-Za-z0-9.+_~-]{0,126})")
DEFAULT = re.compile(r"""set default=(?:"([^"]+)"|'([^']+)'|([^\s'"]+))""")
ERRORS = (OSError, ValueError, subprocess.SubprocessError)


def grub_choice(config: str, env: dict[str, str]) -> str:
    """Resolve index, title or ID including an explicit submenu and one-shot selection."""
    if any(env.get(k) for k in ("prev_entry", "prev_saved_entry", "initrdfail", "fallback", "boot_once")):
        return ""
    defaults = []
    entries = []
    stack = []
    counters = [0]
    for raw in config.splitlines():
        line = raw.strip()
        if line.startswith("set default"):
            match = DEFAULT.fullmatch(line)
            if not match:
                return ""
            defaults.append(next(x for x in match.groups() if x))
        if line.startswith(("set fallback=", "configfile ", "set root=loop")):
            return ""
        if line.startswith(("submenu ", "menuentry ")):
            match = ENTRY.fullmatch(line)
            if not match or (stack and stack[-1][0] != "submenu"):
                return ""
            kind, _, title, args = match.groups()
            keys = {str(counters[-1]), title}
            counters[-1] += 1
            ident = re.search(r"""(?:\$menuentry_id_option|--id)\s+['"]([^'"]+)['"]""", args)
            if ident:
                keys.add(ident[1])
            stack.append((kind, keys, []))
            counters.append(0)
        elif stack and line == "}":
            if stack[-1][0] == "menuentry":
                entries.append(([s[1] for s in stack], stack[-1][2]))
            stack.pop()
            counters.pop()
        elif stack and stack[-1][0] == "menuentry":
            stack[-1][2].append(line.split())
    if stack:
        return ""
    if (len(defaults) == 2 and defaults[0] == "${next_entry}" and "load_env" in config
            and re.search(r'(?m)^\s*if \[ "\$\{next_entry\}" \]\s*;\s*then\s*$', config)):
        choice = env.get("next_entry") or defaults[1]
    elif len(defaults) == 1 and not env.get("next_entry"):
        choice = defaults[0]
    else:
        return ""
    if choice == "${saved_entry}" and "load_env" in config:
        choice = env.get("saved_entry", "")
    route = choice.split(">")
    matched = [body for keys, body in entries if len(keys) == len(route)
               and all(key in choices for key, choices in zip(route, keys))]
    if len(matched) != 1:
        return ""
    linux = [r for r in matched[0] if r and r[0] in ("linux", "linuxefi", "linux16")]
    initrd = [r for r in matched[0] if r and r[0] in ("initrd", "initrdefi", "initrd16")]
    if len(linux) != 1 or len(linux[0]) < 2 or len(initrd) != 1 or "recovery" in linux[0]:
        return ""
    image = IMAGE.fullmatch(linux[0][1])
    if not image or linux[0][1].replace("/vmlinuz-", "/initrd.img-") not in initrd[0]:
        return ""
    return image[1]


def text(path: Path, limit: int) -> str:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError
    return path.read_text(encoding="utf-8")


def selected(root: Path) -> str:
    try:
        boot = root / "boot"
        if ((boot / "loader/loader.conf").exists() or (boot / "efi/loader/loader.conf").exists()
                or (root / "sys/kernel/kexec_loaded").read_text().strip() != "0"
                or any((root / "sys/firmware/efi/efivars").glob("BootNext-*"))):
            return ""
        cfg = text(boot / "grub/grub.cfg", 2 << 20)
        block = text(boot / "grub/grubenv", 65536)
        if not block.startswith("# GRUB Environment Block\n"):
            return ""
        env = {}
        for line in block.splitlines():
            if line and not line.startswith("#"):
                key, value = line.split("=", 1)
                if key in env:
                    return ""
                env[key] = value
        return grub_choice(cfg, env)
    except ERRORS:
        return ""


def images_ok(root: Path, kernel: str) -> bool:
    try:
        for stem in ("vmlinuz-", "initrd.img-"):
            path = root / "boot" / (stem + kernel)
            if path.is_symlink() or not path.is_file() or not path.stat().st_size:
                return False
    except OSError:
        return False
    return True


def view():
    return az_kmod.VIEW if os.environ.get("AZ_HUB_RESTRICTED_WORKER") in ("doctor", "admin") else None


def availability(kernel: str, name: str) -> str:
    """A load plan only. No modprobe inserts or install commands are executed."""
    if not kernel or not az_kmod.KERNEL.fullmatch(kernel) or name not in ("amneziawg", "wireguard", "ovpn"):
        return "неизвестно"
    base = view()
    try:
        if base and not (base / "lib/modules" / kernel).is_dir():
            return "индекс недоступен"
        if name == "amneziawg":
            az_kmod.ensure(kernel, repair=False, view=base)
            az_kmod.check_load_plan(kernel, base)
            return "готов"
        options = ["-b", str(base)] if base else []
        deps = ["--dirname", str(base)] if base else []
        version = subprocess.run(["modinfo", *options, "-k", kernel, "-F", "vermagic", name],
                                 capture_output=True, text=True, timeout=4, env=az_kmod.READ_ENV)
        if version.returncode or not version.stdout.startswith(kernel + " "):
            return "модуль не подтверждён"
        cmd = ["modprobe", "--dry-run", "--show-depends", *deps, "--set-version", kernel, name]
        plan = subprocess.run(cmd, capture_output=True, text=True, timeout=4, env=az_kmod.READ_ENV)
        if (plan.returncode or re.search(r"(?m)^install\s", plan.stdout)
                or not re.search(r"(?m)^insmod\s+\S*/" + name + r"\.ko(?:\.\w+)?(?:\s|$)", plan.stdout)):
            return "проверьте зависимости модуля"
        return "готов"
    except ValueError:
        return "не готов"
    except (OSError, subprocess.SubprocessError):
        return "неизвестно"
