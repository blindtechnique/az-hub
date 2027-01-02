"""Focused type and branch coverage checks for the installed bot services."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from check_suites import checked_run

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"overlay/bin"))
from az_bot_runtime import WORKERS
from az_paths import REGISTRY_MODULES, STATS_MODULES

MODULES = [f"overlay/bin/az_bot_{name}.py" for name in (*WORKERS, "outbound", "presence", "clients", "requests", "support", "decisions", "files", "hwid")]
TEMPLATES = ("overlay/bin/az_templates.py", "overlay/bin/az_template_issue.py",
             "overlay/bin/az_template_menu.py", "bot/client_templates.py")
SUPPORT = ("bot/message_format.py", "overlay/bin/restore_guide.py",
           "overlay/bin/az_mtproxyl.py",
           "overlay/bin/az_mt_telemt.py", "overlay/bin/az_mt_store.py", "overlay/bin/az_mt_delivery.py", "overlay/bin/az_mt_users.py",
           "overlay/bin/az_mt_policy.py",
           "overlay/bin/az_mt_docker.py", "overlay/bin/az_mt_selfmask.py",
           "overlay/bin/az_mt_status.py",
           "overlay/bin/az_audit.py", "bot/registry_reader.py", "overlay/bin/az_approval.py",
           "overlay/bin/az_bot_runtime.py", "overlay/bin/az_bot_envs.py")
# Dispatcher and FSM coverage is collected by runtime122.py with the pinned aiogram.
SUPPORT_CASES = {
    "mtproxyl": (), "whatsapp": ("delivery", "transient_job", "telegram_ipc"),
    "mt_telemt": (), "mt_users": (), "mt_external": (),
    "registry_ipc": (), "message_format": (), "bot_envs": (),
    "bot_installation": ("bot_only", "running_frontend", "dedicated_account", "foreign_units",
                         "gateway_upgrade", "sandbox_and_rollback_inventory"),
    "hub_backup": ("receipt_parts",),
}
CONTRACTS = ("vless/management_cli.py", "vless/management_plan.py", "vless/access_policy.py",
             "vless/restore_policy.py", "vless/service_files.py", "bot/client_routes.py",
             "overlay/bin/az_connections.py", "overlay/bin/az_console_connections.py", "bot/client_connections.py",
             "overlay/bin/az_install_checks.py")
SUITES = ("bot_admin_service", "client_portal", "client_requests", "client_support", "console_requests", "client_hwid", "client_delete",
          "bot_limits_service", "bot_profiles_service",
          "bot_archive_service", "bot_delivery_service", "bot_component_service",
          "bot_settings_service", "bot_geo_service", "bot_maintenance", "doctor_guided", "page_support",
          "registry_reader", "connection_templates")


def run(tool: str, *args: str) -> None:
    command = [sys.executable, "-m", tool, *args]
    if tool == "coverage" and args[0] == "run":
        checked_run(command, cwd=ROOT)
    else:
        subprocess.run(command, cwd=ROOT, check=True)


def check_contracts() -> None:
    run("mypy", "--config-file", "tests/mypy-ipc.ini",
        *(f"overlay/bin/{name}" for name in (*REGISTRY_MODULES, *STATS_MODULES)),
        "vless/management_confirm.py", "vless/profile_delivery.py", "vless/speed_routes.py", "vless/xray_runtime.py")
    run("mypy", "--config-file", "tests/mypy-ipc.ini", *CONTRACTS,
        "bot/client_confirm.py", "bot/client_workflow.py", "bot/bot_workers.py", "overlay/bin/az_console_common.py")
    for suite in ("vless", "bot_paging", "install_components", "hub_update",
                  "connection_policy", "client_connections", "amnezia_export", "console"):
        filters = ["-k", "contract_"]
        if suite == "vless":
            for case in ("staged_manager", "settings_confirmation", "restore_review",
                         "quota_baseline", "card_access_projection", "request_unit", "test_rollback",
                         "disabled_card", "selective_mode", "mode_hwid", "test_vless_pages_and_telegram_limits",
                         "test_per_client_transport", "test_page_policy_keeps_scopes"):
                filters.extend(("-k", case))
        elif suite in ("connection_policy", "client_connections", "amnezia_export"):
            filters = []
        elif suite == "console":
            filters = ["-k", "connection_matrix"]
        elif suite == "hub_update":
            # The updater exercises the 1.5.0 watchdog migration in vless/service_files.py.
            filters = ["Unified.test_legacy_recovery_order_only_for_matching_forward_update"]
        run("coverage", "run", "--branch", "--append", "--include=" + ",".join(CONTRACTS),
            f"tests/test_{suite}.py", *filters)
    for module in CONTRACTS:
        run("coverage", "report", "--precision=1", "--fail-under=75", module)


def main() -> None:
    if sys.argv[1:] not in ([], ["--support"], ["--contracts"]):
        sys.exit("Usage: check_bot_ipc.py [--support | --contracts]")
    support_only = sys.argv[1:] == ["--support"]
    with tempfile.TemporaryDirectory() as work:
        os.environ["COVERAGE_FILE"] = str(Path(work)/".coverage")
        if not support_only:
            check_contracts()
        if sys.argv[1:] == ["--contracts"]:
            return
        # New helpers as well as socket workers need an explicit per-file gate.
        services = {p.relative_to(ROOT).as_posix() for p in (ROOT / "overlay/bin").glob("az_bot_*.py")}
        missing = services.difference(MODULES, SUPPORT)
        if missing:
            sys.exit("Нет проверки типов и покрытия для " + ", ".join(sorted(missing)))
        os.environ["COVERAGE_FILE"] = str(Path(work)/".coverage-workers")
        run("mypy", "--config-file", "tests/mypy-ipc.ini", *MODULES, *SUPPORT,
            "bot/quick_keyboard.py", "bot/dialog_storage.py", "bot/client_support.py", "overlay/bin/az_console_requests.py", *TEMPLATES)
        for suite in (("registry_reader", "bot_admin_service") if support_only else SUITES):
            # Separate processes keep the Telegram and installed-module stubs isolated.
            run("coverage", "run", "--branch", "--append", f"tests/test_{suite}.py")
        for suite, cases in SUPPORT_CASES.items():
            filters = [item for case in cases for item in ("-k", case)]
            targets = (*SUPPORT, "overlay/bin/az_bot_components.py") if suite in ("mtproxyl", "mt_users", "mt_external", "whatsapp") else SUPPORT
            run("coverage", "run", "--branch", "--append", "--include=" + ",".join(targets),
                f"tests/test_{suite}.py", *filters)
        for module in SUPPORT:
            run("coverage", "report", "--precision=1", "--fail-under=75", module)
        if support_only:
            return
        run("coverage", "report", "--fail-under=60",
            "--include=*/az_bot_admin.py,*/az_audit.py,*/bot_admins.py")
        run("coverage", "report", "--precision=1", *MODULES, *TEMPLATES)
        # A newly registered worker also needs its own tests. A high average
        # on other workers must not mask a missing or under-tested module.
        for module in (*MODULES, *TEMPLATES):
            run("coverage", "report", "--precision=1", "--fail-under=75", module)


if __name__ == "__main__":
    main()
