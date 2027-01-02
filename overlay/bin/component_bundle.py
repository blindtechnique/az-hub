"""Package the reviewed installers with the bot, including local unpublished edits."""

import io
import os
import re
import runpy
import subprocess
import time
import sys
import tempfile
import zipfile
from pathlib import Path

ENTRY = """import os, sys, tempfile, zipfile, subprocess
from pathlib import Path
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="az-components-") as tmp:
    root = Path(tmp)
    with zipfile.ZipFile(sys.argv[0]) as archive:
        archive.extractall(root)
        for name in archive.namelist():
            if name.endswith((".py", ".sh")):
                (root/name).chmod(0o700)
    if sys.argv[1:2] == ["telegram-role"]:
        sys.path[:0] = [str(root/"overlay/bin"), str(root/"bot")]
        import az_console_telegram
        sys.exit(az_console_telegram.worker())
    if sys.argv[1:2] == ["maintenance"]:
        # Keep the running menu and updater independent of files replaced by the checkout.
        sys.path[:0] = [str(root/"overlay/bin"), str(root/"bot")]
        import az_console_maintenance
        sys.exit(az_console_maintenance.main(sys.argv[2:]))
    if sys.argv[1:2] == ["uninstall"]:
        os.chdir(root)
        sys.exit(subprocess.call(["/usr/bin/python3", "-IB", str(root/"overlay/bin/az_uninstall.py"), *sys.argv[2:]]))
    if sys.argv[1:2] in (["hub-backup"], ["stock-backup"]):
        script = "az_backup.py" if sys.argv[1] == "hub-backup" else "az_stock.py"
        sys.exit(subprocess.call(["/usr/bin/python3", "-B", str(root/"overlay/bin"/script), *sys.argv[2:]]))
    sys.exit(subprocess.call(["/usr/bin/python3", "-B", str(root/"vless/components.py"),
                              str(Path(sys.argv[0]).resolve()), *sys.argv[1:]], cwd=root))
"""


def archive_info(root):
    """git archive expands the placeholder. A plain source copy has no inferred SHA."""
    path = root / "overlay/bin/archive-revision.txt"
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 8192:
        return ""
    return path.read_text(errors="replace").strip()


def archive_channel(root):
    # A Git archive has no trustworthy branch name. New standalone distributions
    # default to stable. Explicit and previously installed channels take precedence.
    if (root / ".git").exists():
        return ""
    if re.fullmatch(r"[a-f0-9]{40}\n[0-9]{1,11}", archive_info(root)):
        return "main"
    # A component bundle or recovery copy can retain an exact release tag.
    return release_channel(root) if (root / "revision.txt").is_file() else ""


def release_channel(root):
    # revision() rejects ambiguous tags and ignores prereleases. Publishing
    # and validating a later main update still goes through hub_update.
    label = revision(root)
    return "main" if label and label.splitlines()[-1] != b"-" else ""


def checkout_channel(root):
    """A named branch wins. A detached release tag only selects the update channel."""
    if not (root / ".git").exists():
        return ""
    try:
        branch = subprocess.run(["git", "branch", "--show-current"], cwd=root,
                                capture_output=True, check=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return branch or release_channel(root)


def revision(root, ref="HEAD"):
    """Keep local version display independent of GitHub. Never copy arbitrary ref names."""
    if ref != "HEAD" and not re.fullmatch("[0-9a-f]{7,40}", ref):
        return None
    try:
        if (root / ".git").exists():
            log = subprocess.run(["git", "log", "-1", "--decorate=short", "--format=%H%n%ct%n%D", ref, "--"],
                                 cwd=root, capture_output=True, check=True, timeout=3, text=True)
            data = log.stdout
        else:
            if ref != "HEAD":
                return None
            saved = root / "revision.txt"
            if saved.is_file() and not saved.is_symlink() and saved.stat().st_size <= 128:
                payload = saved.read_bytes()
                if re.fullmatch(rb"[a-f0-9]{40}\n[0-9]{12}\n(?:-|v[0-9]+\.[0-9]+\.[0-9]+)\n", payload):
                    return payload
                return None
            data = archive_info(root)
        sha, ts, refs = (data.rstrip("\n") + "\n").split("\n", 2)
        if re.fullmatch("[a-f0-9]{40}", sha):
            stamp = time.strftime("%Y%m%d%H%M", time.gmtime(int(ts)))
            tags = re.findall(r"(?:^|, )tag: (v[0-9]+\.[0-9]+\.[0-9]+)(?=,|$)", refs.strip())
            tag = tags[0] if len(tags) == 1 else "-"
            return f"{sha}\n{stamp}\n{tag}\n".encode("ascii")
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        pass
    return None


def build(root, installed=""):
    paths = [
        root / name
        for name in (
            "install.sh",
            "update.sh",
            "patches/antizapret-awg-integration.sh",
            "patches/base-install.patch",
            "patches/kmod-udp-tunnel-sig.py",
            "bot/awg-expire.service",
            "bot/awg-expire.timer",
        )
    ]
    for pattern in (
        "overlay/bin/*.py",
        "overlay/bin/*.sh",
        "overlay/obfuscation/*.py",
        "overlay/systemd/*.service",
        "overlay/systemd/*.socket",
        "overlay/systemd/*.service.d/*.conf",
        "bot/hub_update.py",
        "bot/telegram_store.py",
        "bot/telegram_policy.py",
        "bot/update_install.py",
        "bot/update_recovery.py",
        "bot/awg-*.service",
        "bot/az-hub-telegram.service",
        "bot/awg-*.timer",
        "vless/*.py",
        "vless/*.sh",
        "vless/*.conf",
        "vless/*.in",
        "vless/*.js",
        "vless/*.html",
    ):
        paths.extend(root.glob(pattern))
    files = {}
    for path in paths:
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Неполная копия установщика AZ-Hub — {name}")
        files[name] = path.read_bytes()
    for name in (
        "vless/components.py",
        "vless/upstream.py",
        "vless/profiles.py",
        "vless/https_socket.py",
        "vless/manage.py",
        "vless/management.py",
        "vless/management_confirm.py",
        "vless/profile_delivery.py",
        "vless/speed_routes.py",
        "vless/xray_runtime.py",
        "vless/page_setup.py",
        "vless/home_site.py",
        "vless/home.html",
        "vless/home-stars.html",
        "vless/home-clouds.html",
        "vless/home-coffee.html",
        "overlay/bin/parallel31.py",
        "overlay/bin/az_install_manifest.py",
        "overlay/bin/az_state_readers.py",
        "overlay/bin/az_identity.py",
        "overlay/bin/az_job_limits.py",
        "overlay/bin/az_incy.py",
        "overlay/bin/az_access_units.py", "overlay/bin/az_access_network.py",
        "overlay/bin/az_entrypoints.py", "overlay/bin/az_share_files.py", "overlay/bin/az_share_policy.py",
        "overlay/bin/az_access.py",
        "overlay/bin/az_bot_runtime.py",
        "overlay/bin/bot_upgrade.py",
        "overlay/bin/az_console_protocols.py",
        "overlay/bin/az_approval.py",
        "overlay/bin/az_audit.py",
        "overlay/bin/az_list_guard.py",
        "overlay/bin/az_dns_guard.py",
        "overlay/bin/az_base_update.py",
        "overlay/bin/az_warp.py",
        "overlay/bin/az_mtproxyl.py",
        "overlay/bin/az_mt_telemt.py",
        "overlay/bin/az_mt_store.py",
        "overlay/bin/az_mt_delivery.py",
        "overlay/bin/az_mt_users.py",
        "overlay/bin/az_mt_policy.py",
        "overlay/bin/az_mt_docker.py",
        "overlay/bin/az_mt_selfmask.py",
        "overlay/bin/az_mt_status.py",
        "overlay/bin/az_release.py", "overlay/bin/az_calls_assets.py", "overlay/bin/az_calls_delivery.py",
        "overlay/bin/az_calls_kernels.py", "overlay/bin/az_calls_linux.py", "overlay/bin/az_calls.py",
        "overlay/bin/az_diagnosis_route.py", "overlay/bin/az_diagnosis.py", "overlay/bin/az_diagnosis_ip.py",
        "overlay/bin/az_kmod.py", "overlay/bin/az_boot.py", "overlay/bin/az_diagnosis_reboot.py",
        "overlay/bin/az_move_protocol.py", "overlay/bin/az_move_transport.py", "overlay/bin/az_move_traffic.py",
        "overlay/bin/az_move_native_traffic.py", "overlay/bin/az_move_telegram.py", "overlay/bin/az_move_wg.py",
        "overlay/bin/az_move_ovpn.py", "overlay/bin/az_move_vless.py", "overlay/bin/az_move.py",
        "overlay/bin/az_move_session.py", "overlay/bin/az_move_console.py",
        "overlay/bin/az_nodes.py", "overlay/bin/az_reserve.py",
        "overlay/bin/az_nodes_menu.py", "overlay/bin/az_nodes_console.py",
        "overlay/bin/az_nodes_monitor.py", "overlay/bin/az_nodes_portal.py", "overlay/bin/az_nodes_gateway.py",
        "overlay/bin/az_nodes_join.py", "overlay/bin/az_nodes_admin.py", "overlay/bin/az_nodes_workflow.py",
        "overlay/bin/az_nodes_groups.py", "overlay/bin/az_nodes_group_menu.py",
        "overlay/bin/az_nodes_keys.py", "overlay/bin/az_relay_stream.py",
        "overlay/bin/az_relay.py", "overlay/bin/az_relay_menu.py", "overlay/bin/az_relay_agent.py",
        "overlay/bin/az_ingress.py", "overlay/bin/az_scan_watch.py",
        "overlay/bin/az_recovery.py", "overlay/bin/az_recovery_address.py",
        "overlay/bin/az_recovery_control.py", "overlay/bin/az_recovery_console.py",
        "overlay/bin/az_recovery_network.py", "overlay/bin/az_recovery_doctor.py",
        "overlay/bin/az_bot_reader.py", "overlay/bin/az_bot_presence.py", "overlay/bin/az_bot_clients.py",
        "overlay/bin/az_bot_files.py", "overlay/bin/az_bot_hwid.py", "overlay/bin/az_bot_requests.py",
        "overlay/bin/az_metrics.py", "overlay/bin/az_diagnosis_net.py", "overlay/bin/az_diagnosis_compare.py", "overlay/bin/az_diagnosis_operations.py",
        "overlay/bin/az_diagnosis_repair.py", "overlay/bin/az_console_doctor.py",
        "overlay/bin/az_paths.py",
        "overlay/bin/az_clients.py",
        "overlay/bin/az_registry_store.py",
        "overlay/bin/az_registry_inventory.py",
        "overlay/bin/az_connections.py",
        "overlay/bin/az_guide.py",
        "overlay/bin/az_templates.py",
        "overlay/bin/az_template_issue.py",
        "overlay/bin/az_template_menu.py",
        "overlay/bin/az_console_common.py", "overlay/bin/az_console_connections.py",
        "overlay/bin/az_registry_cards.py",
        "overlay/bin/az_registry_devices.py",
        "overlay/bin/az_registry_delete.py",
        "overlay/bin/az_registry_traffic.py",
        "overlay/bin/az_registry_page.py",
        "overlay/bin/awg_stats.py",
        "overlay/bin/awg_stats_wg.py",
        "overlay/bin/awg_stats_ovpn.py",
        "overlay/bin/az_openvpn_status.py",
        "overlay/bin/awg_stats_vless.py",
        "overlay/bin/awg_stats_views.py",
        "overlay/bin/az_install_base.sh",
        "overlay/bin/az_install_wizard.sh",
        "overlay/bin/az_install_services.sh",
        "overlay/bin/az_install_awg.sh",
        "overlay/bin/az_install_menu.sh",
        "overlay/bin/az_awg_kernel.sh",
        "overlay/bin/az_awg_interfaces.sh",
        "overlay/bin/az_awg_migration.sh",
        "overlay/bin/awg-doctor.sh",
        "overlay/bin/awg-doctor-endpoints.sh",
        "overlay/bin/awg-doctor-profiles.sh",
        "overlay/bin/awg-doctor-kernel.sh",
        "overlay/systemd/awg3@.service",
    ):
        if not files.get(name):
            raise ValueError(f"Неполная копия установщика AZ-Hub — {name}")
    # Compile public-only exports once. The broker never executes a template,
    # copies a live page directory or extracts an archive supplied by a user.
    portable = runpy.run_path(str(root / "vless/home_site.py"))["portable"]
    for theme in ("home", "home-stars", "home-clouds", "home-coffee"):
        for item, data in portable(files[f"vless/{theme}.html"]).items():
            files[f"selfmask/{theme}/{item}"] = data
    files["__main__.py"] = ENTRY.encode()
    label = revision(root)
    if label:
        files["revision.txt"] = label
    # A bot-only update can ship a newer CLI while the installed layer stays put.
    if installed and not (label or b"").startswith(installed.encode()):
        previous = revision(root, installed)
        if previous:
            files["installed-revision.txt"] = previous
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in sorted(files):
            archive.writestr(zipfile.ZipInfo(name), files[name], compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    if sys.argv[1:] == ["--revision"]:
        print((revision(root) or b"")[:12].decode("ascii"))
        sys.exit()
    if sys.argv[1:] == ["--archive-channel"]:
        print(archive_channel(root))
        sys.exit()
    if sys.argv[1:] == ["--checkout-channel"]:
        print(checkout_channel(root))
        sys.exit()
    dest = Path(sys.argv[1])
    payload = build(root)
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
        f.write(payload)
    os.replace(f.name, dest)
