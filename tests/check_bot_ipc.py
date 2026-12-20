"""Focused type and branch coverage checks for the installed bot services."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"overlay/bin"))
from az_bot_runtime import WORKERS

MODULES = [f"overlay/bin/az_bot_{name}.py" for name in (*WORKERS, "presence", "clients", "requests", "decisions", "files", "hwid")]
SUPPORT = ("bot/message_format.py", "overlay/bin/restore_guide.py",
           "bot/dialog_storage.py", "overlay/bin/az_audit.py", "bot/registry_reader.py",
           "overlay/bin/az_approval.py")
CONTRACTS = ("vless/management_cli.py", "vless/management_plan.py", "vless/access_policy.py",
             "vless/restore_policy.py", "vless/service_files.py", "bot/client_routes.py",
             "overlay/bin/az_install_checks.py")
SUITES = ("bot_admin_service", "client_portal", "client_requests", "client_hwid", "bot_limits_service", "bot_profiles_service",
          "bot_archive_service", "bot_delivery_service", "bot_component_service",
          "bot_settings_service", "bot_geo_service", "bot_maintenance", "registry_reader")


def run(tool: str, *args: str) -> None:
    subprocess.run([sys.executable, "-m", tool, *args], cwd=ROOT, check=True)


def check_contracts() -> None:
    run("mypy", "--config-file", "tests/mypy-ipc.ini", *CONTRACTS)
    for suite in ("vless", "bot_paging", "install_components", "hub_update"):
        filters = ["-k", "contract_"]
        if suite == "vless":
            for case in ("staged_manager", "settings_confirmation", "restore_review",
                         "quota_baseline", "card_access_projection", "request_unit", "test_rollback",
                         "disabled_card", "selective_mode", "mode_hwid", "test_vless_pages_and_telegram_limits",
                         "test_per_client_transport", "test_page_policy_keeps_scopes"):
                filters.extend(("-k", case))
        elif suite == "hub_update":
            # The updater exercises the 1.5.0 watchdog migration in vless/service_files.py.
            filters = ["Unified.test_legacy_recovery_order_only_for_matching_forward_update"]
        run("coverage", "run", "--branch", "--append", "--include=" + ",".join(CONTRACTS),
            f"tests/test_{suite}.py", *filters)
    for module in CONTRACTS:
        run("coverage", "report", "--precision=1", "--fail-under=75", module)


def main() -> None:
    with tempfile.TemporaryDirectory() as work:
        os.environ["COVERAGE_FILE"] = str(Path(work)/".coverage")
        check_contracts()
        if sys.argv[1:] == ["--contracts"]:
            return
        os.environ["COVERAGE_FILE"] = str(Path(work)/".coverage-workers")
        run("mypy", "--config-file", "tests/mypy-ipc.ini", *MODULES, *SUPPORT)
        for suite in SUITES:
            # Separate processes keep the Telegram and installed-module stubs isolated.
            run("coverage", "run", "--branch", "--append", f"tests/test_{suite}.py")
        run("coverage", "report", "--fail-under=60",
            "--include=*/az_bot_admin.py,*/az_audit.py,*/bot_admins.py")
        run("coverage", "report", "--precision=1", *MODULES)
        # A newly registered worker also needs its own tests. A high average
        # on other workers must not mask a missing or under-tested module.
        for module in MODULES:
            run("coverage", "report", "--precision=1", "--fail-under=75", module)


if __name__ == "__main__":
    main()
