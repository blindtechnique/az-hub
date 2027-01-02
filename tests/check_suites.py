"""Follow the CI entry points without importing or executing the actual suites."""
import ast
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Legacy scripts use assertions, not a TestCase runner.
SCRIPTS = {"test_bot_obfuscation.py", "test_bot_v3_note.py", "test_junk_range.py",
           "test_stats_client.py", "test_stats_overview.py", "test_update_branch.py"}


def check_result(name, text):
    if Path(name).name in SCRIPTS:
        if "✔" not in text or "ВСЁ ЗЕЛЁНОЕ" not in text:
            raise ValueError(f"{name} · нет завершённых проверок")
        return
    counts = [int(n) for n in re.findall(r"^Ran (\d+) tests? in ", text, re.M)]
    if not counts or min(counts) == 0:
        raise ValueError(f"{name} · пустой запуск unittest или нет итоговой строки")
    skipped = sum(int(n) for n in re.findall(r"^OK \(skipped=(\d+)\)", text, re.M))
    if skipped >= sum(counts):
        raise ValueError(f"{name} · пропущены все тесты")
    if Path(name).name == "test_awg_only.py" and sum(counts)-skipped < 7:
        raise ValueError("Отдельная установка AWG · нужны все семь сценариев")


def checked_run(command, **kwargs):
    proc = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kwargs)
    print(proc.stdout, end="")
    if proc.returncode in (0, 5):
        check_result(next((arg for arg in command if str(arg).endswith(".py")), command[-1]), proc.stdout)
    proc.check_returncode()


def workflow(text):
    """Match run steps and their indented shell blocks. Ignore step names and comments."""
    indent = None
    for line in text.splitlines():
        depth = len(line) - len(line.lstrip())
        if indent is not None and depth > indent:
            yield line.strip()
            continue
        indent = None
        match = re.match(r"^\s*(?:- )?run:\s*(.+)", line)
        if match:
            if match[1] in ("|", "|-"):
                indent = depth
            else:
                yield match[1].strip()


def launches(text):
    paths = set()
    for line in text.replace("\\\n", " ").splitlines():
        if not line.lstrip().startswith("run "):
            continue
        command = shlex.split(line, comments=True)[2:]
        if len(command) < 2 or command[0] not in ("$PY", "python3", "bash", "node"):
            raise ValueError(f"Неизвестный способ запуска · {line}")
        if len(command) == 8 and command[1:7] == ["-m", "unittest", "discover", "-s", "tests", "-p"]:
            path = "tests/" + command[7]
        else:
            path = command[2] if command[1] == "-u" else command[1]
        if path in paths or not path.startswith("tests/"):
            raise ValueError(f"Повторный или неизвестный набор · {path}")
        paths.add(path)
    return paths


def python_suites(ipc, runtime):
    """Read the coverage suite names and the isolated interpreter's script list."""
    tree = ast.parse(ipc)
    suites = next((ast.literal_eval(node.value) for node in tree.body
                   if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "SUITES"), ())
    loops = [n for n in ast.walk(tree) if isinstance(n, ast.For) and
             any(isinstance(i, ast.Name) and i.id == "SUITES" for i in ast.walk(n.iter))]
    if not suites or not any('tests/test_{suite}.py' in ast.unparse(n) and
                             "run('coverage', 'run'" in ast.unparse(n) for n in loops):
        raise ValueError("Не найден запуск SUITES в check_bot_ipc")
    paths = {"tests/test_" + name + ".py" for name in suites}
    scripts = next((ast.literal_eval(n.iter) for n in ast.walk(ast.parse(runtime))
                    if isinstance(n, ast.For) and ast.unparse(n.target) == "script"
                    and "checked_run([old, '-IB', ROOT / 'tests' / script]" in ast.unparse(n)), ())
    if not scripts:
        raise ValueError("Не найдены сценарии Telegram в runtime122")
    return paths | {"tests/" + name for name in scripts}


def network_lab(text):
    for node in ast.walk(ast.parse(text)):
        if not isinstance(node, ast.If) or ast.unparse(node.test) != "case == 'standard' and (not args.xhttp)":
            continue
        for line in node.body:
            if isinstance(line, ast.Expr) and isinstance(line.value, ast.Call) and ast.unparse(line.value.func) == "run":
                if any(isinstance(a, ast.Constant) and a.value == "tests/vless_calls.py" for a in line.value.args):
                    return
    raise ValueError("Network lab · нет запуска звонков VLESS")


def inventory(root):
    def read(name):
        return (root/name).read_text(encoding="utf-8")

    def require_runs(file, *commands):
        steps = set(workflow(read(".github/workflows/" + file + ".yml")))
        for command in commands:
            if command not in steps:
                raise ValueError(f"{file} · пропущено задание {command}")

    require_runs("ci", "bash tests/run.sh", "/usr/bin/python3 tests/check_bot_ipc.py",
                 "/usr/bin/python3 tests/runtime122.py --coverage",
                 "python3 tests/check_suites.py --run tests/test_main_readme.py")
    require_runs("release-checks", "bash tests/interop/run.sh")
    require_runs("alpha-network", 'python3 tests/netlab/run.py "${{ matrix.case }}"')
    if not re.search(r"^\s*case: \[standard, custom\]\s*$", read(".github/workflows/alpha-network.yml"), re.M):
        raise ValueError("Network lab · проверьте набор вариантов")
    network_lab(read("tests/netlab/run.py"))
    direct = launches(read("tests/run.sh"))
    if "tests/test_awg_only.py" not in direct:
        raise ValueError("Нет отдельной установки AWG в tests/run.sh")
    paths = direct | python_suites(read("tests/check_bot_ipc.py"), read("tests/runtime122.py"))
    paths.update(("tests/test_main_readme.py", "tests/vless_calls.py"))
    if not re.search(r'^/usr/bin/timeout \d+ /usr/bin/python3 "\$repo/tests/interop/test_interop.py"',
                     read("tests/interop/run.sh"), re.M):
        raise ValueError("Нет запуска interop")
    paths.add("tests/interop/test_interop.py")
    # Compatibility alias, allowed only while both commands are covered separately.
    alias = "tests/test_backup_endpoint.sh"
    if (root/alias).exists():
        commands = [s for s in read(alias).splitlines() if s and not s.startswith(("#", "set ", "cd "))]
        if (commands != ["bash tests/test_endpoint.sh", "python3 tests/restore_cases.py"]
                or not {"tests/test_endpoint.sh", "tests/test_restore_integrity.sh"} <= direct
                or not re.search(r"^python3 tests/restore_cases\.py\b", read("tests/test_restore_integrity.sh"), re.M)):
            raise ValueError(f"Не все команды покрыты · {alias}")
        paths.add(alias)
    files = {f.relative_to(root).as_posix() for f in (root/"tests").rglob("test_*")
             if f.is_file() and f.suffix in (".py", ".sh", ".mjs", ".js")}
    missing = (files - paths) | {f for f in paths if not (root/f).is_file()}
    if missing:
        raise ValueError("Без задания CI или отсутствуют · " + ", ".join(sorted(missing)))
    for f in sorted(files):
        if not read(f).strip():
            raise ValueError(f"Пустой набор · {f}")
        if not f.endswith(".py") or Path(f).name in SCRIPTS or f == "tests/interop/test_interop.py":
            continue
        nodes = list(ast.walk(ast.parse(read(f))))
        if not any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_") for n in nodes):
            raise ValueError(f"Нет тестов · {f}")
        if not any(isinstance(n, ast.Call) and ast.unparse(n.func) == "unittest.main" for n in nodes):
            raise ValueError(f"Нет unittest.main · {f}")
    return len(files)


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--run":
            checked_run([sys.executable, sys.argv[2]], cwd=ROOT)
        elif len(sys.argv) == 3 and sys.argv[1] == "--result":
            name = Path(sys.argv[2]).name
            check_result(name, sys.stdin.read())
        elif len(sys.argv) == 1:
            print(f"CI · учтено {inventory(ROOT)} файлов test_*")
        else:
            raise SystemExit("check_suites.py [--run SCRIPT | --result SCRIPT]")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
