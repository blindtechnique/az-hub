"""Use the target checkout's deployment lists even inside an older updater."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType


def checkout_paths(repo: Path) -> ModuleType:
    # CLI and Telegram may already have imported the installed az_paths.
    # Keep it intact for the running transaction and its rollback.
    source = repo / "overlay/bin/az_paths.py"
    spec = spec_from_file_location("_az_checkout_paths", source)
    if spec is None or spec.loader is None:
        raise ImportError(str(source))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
