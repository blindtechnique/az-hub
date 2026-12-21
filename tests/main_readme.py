"""Render the stable release README from the candidate without changing the checkout."""
from pathlib import Path
import re
import sys

README = Path(__file__).resolve().parents[1] / "README.md"
ALPHA_NOTE = "Команды ниже устанавливают тестовую ветку `alpha`."
MAIN_NOTE = "Команды ниже устанавливают стабильную ветку `main`."


def check_quick_start(source: str, channel: str) -> None:
    quick = source.partition("## Быстрый старт\n")[2].split("\n## ", 1)[0]
    intro, *cases = re.split(r"^### \d+\. ", quick, flags=re.MULTILINE)
    note = {"alpha": ALPHA_NOTE, "main": MAIN_NOTE}[channel]
    if not intro.strip().startswith(note):
        raise ValueError(f"README.md: expected quick start notice for {channel}")
    if len(cases) != 4:
        raise ValueError("README.md: expected four quick start scenarios")
    for number, case in enumerate(cases, 1):
        commands = "\n".join(re.findall(r"^```bash\n(.*?)\n```$", case, re.MULTILINE | re.DOTALL))
        clones = [line for line in commands.splitlines() if "git clone" in line]
        directory = "/root/az-hub-migration" if number == 4 else "/root/az-hub"
        expected = f"git clone --branch {channel} --single-branch https://github.com/blindtechnique/az-hub.git {directory} &&"
        if clones != [expected]:
            raise ValueError(f"README.md: scenario {number} must clone {channel} into {directory}")


def render(source: str) -> str:
    warning = r"(?m)^> \[!IMPORTANT\]\n> Это ветка разработки \*\*(?:alpha|beta)\*\*\..*$"
    result = re.sub(warning, "> Перед обновлением действующего сервера сохраните резервную копию вне VPS.", source)
    result = result.replace(ALPHA_NOTE, MAIN_NOTE)
    result = re.sub(r"(?m)^git clone --branch (?:alpha|beta) --single-branch ",
                    "git clone --branch main --single-branch ", result)
    check_quick_start(result, "main")
    if "Это ветка разработки" in result or re.search(
            r"(?m)^(?:git clone --branch |AWG_REPO_BRANCH=|az-awg2-update )(?:alpha|beta)\b", result):
        raise ValueError("Development channel remains in release commands or warning")
    return result


if __name__ == "__main__":
    try:
        sys.stdout.buffer.write(render(README.read_text(encoding="utf-8")).encode("utf-8"))
    except ValueError as exc:
        sys.exit(str(exc))
