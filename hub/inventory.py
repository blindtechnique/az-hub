"""Read-only preview for migrations."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
from az_clients import compare, inspect, summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Предварительный список подключений без изменения сервера")
    parser.add_argument("--root", type=Path, default=Path("/"), help="корень системы или копии с каталогом etc")
    parser.add_argument("--details", action="store_true", help="показать имена, сроки и локальные идентификаторы")
    parser.add_argument("--before", type=Path, help="сравнить с предыдущей копией системы")
    args = parser.parse_args()
    if not (args.root / "etc").is_dir() or (args.before and not (args.before / "etc").is_dir()):
        parser.error("В каждой указанной копии нужен каталог etc")
    result = inspect(args.root)
    report = result if args.details else summary(result)
    failed = bool(result["issues"])
    if args.before:
        before = inspect(args.before)
        report["before"] = summary(before)
        report["changes"] = compare(before, result)
        failed |= bool(before["issues"]) or any(report["changes"].values())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    raise SystemExit(int(failed))
