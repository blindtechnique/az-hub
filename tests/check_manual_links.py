"""Check relative links in user manuals and the two legacy entry points offline."""
from functools import lru_cache
from html.parser import HTMLParser
import os
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
GUIDES = ("README.md", "CHANGELOG.md", "RELEASE.md", "hub/README.md", "vless/README.md", "SECURITY.md", "CONTRIBUTING.md")


@lru_cache(maxsize=None)
def anchors(path):
    text = path.read_text(encoding="utf-8")
    found = set(re.findall(r'<a id="([^"]+)"', text))
    for title in re.findall(r"^#+ (.+)$", text, re.MULTILINE):
        label = re.sub(r"\[([^]]*)\]\([^)]+\)", r"\1", title)
        found.add(re.sub(r"[^\w -]", "", label.lower()).replace(" ", "-"))
    return found


class PagesLinks(HTMLParser):
    """Check links in the published site against the local release candidate."""

    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(values["id"])
        if tag in {"img", "script", "a", "link"}:
            link = values.get("src" if tag in {"img", "script"} else "href")
            if link:
                self.links.append(link.removeprefix("https://github.com/blindtechnique/az-hub/blob/main/docs/"))


def check_release_summary():
    """Keep the quick starts in sync with both published histories."""
    stable = (os.environ.get("GITHUB_REF") == "refs/heads/main"
              or os.environ.get("GITHUB_BASE_REF") == "main")
    releases = []
    previews = []
    for guide in ("CHANGELOG.md", "docs/release-notes.md"):
        text = (ROOT / guide).read_text(encoding="utf-8")
        headings = re.findall(r"^## (.+)$", text, re.MULTILINE)
        preview = re.search(r"^## Не выпущено\s+### (\d+\.\d+\.\d+) · этап разработки в alpha$", text, re.MULTILINE)
        previews.append(preview[1] if preview else None)
        if not stable and headings[:1] == ["Не выпущено"]:
            headings.pop(0)
        match = re.fullmatch(r"(\d+\.\d+\.\d+) — (\d{4}-\d{2}-\d{2})", next(iter(headings), ""))
        if not match:
            raise SystemExit(f"{guide}: expected a dated release heading")
        releases.append(match.groups())
    if releases[0] != releases[1]:
        raise SystemExit("CHANGELOG.md and docs/release-notes.md disagree on the latest release")
    if previews[0] != previews[1]:
        raise SystemExit("CHANGELOG.md and docs/release-notes.md disagree on the development milestone")
    version = releases[0][0]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    intro, start, _ = readme.partition("\n## Быстрый старт\n")
    if not start or re.search(r"^#{2,} ", intro, re.MULTILINE):
        raise SystemExit("README.md: quick start must be the first section")
    release = f"https://github.com/blindtechnique/az-hub/releases/tag/v{version}"
    if f"[Стабильная версия {version}]({release})" not in intro or "](CHANGELOG.md)" not in intro:
        raise SystemExit(f"README.md: link to stable release {version} and CHANGELOG.md in the introduction")
    if re.search(r"^#{2,} (?:Что (?:изменилось|меняется) в |.+ · возможности alpha$)", readme, re.MULTILINE):
        raise SystemExit("README.md: keep the release history in CHANGELOG.md")
    home = (ROOT / "docs/index.html").read_text(encoding="utf-8")
    for guide in ("docs/README.md", "docs/quick-start-en.md"):
        intro = (ROOT / guide).read_text(encoding="utf-8")
        if f"**{version}**" not in intro:
            raise SystemExit(f"{guide}: update the stable release to {version}")
        if previews[0] and f"{previews[0]} alpha" not in intro:
            raise SystemExit(f"{guide}: missing {previews[0]} alpha label")
    if previews[0]:
        for name in ("index", "demo", "console", "connect"):
            path = ROOT / "docs" / f"{name}.html"
            if f"{previews[0]} alpha" not in path.read_text(encoding="utf-8"):
                raise SystemExit(f"{path.name}: missing {previews[0]} alpha label")
    for marker in ('<title>AZ Hub ', '<span class="version">AZ Hub ', '<footer><span>AZ Hub · '):
        if not re.search(re.escape(marker + version) + r"(?=[ <])", home):
            raise SystemExit(f"docs/index.html: expected {version} after {marker}")


def check():
    check_release_summary()
    count = 0
    errors = []
    for path in [*(ROOT / name for name in GUIDES), *sorted((ROOT / "docs").glob("*.md"))]:
        for link in re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8")):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            count += 1
            dest = (path.parent / unquote(url.path)).resolve() if url.path else path
            if (not dest.is_relative_to(ROOT) or not dest.exists()
                    or (url.fragment and dest.suffix == ".md" and unquote(url.fragment) not in anchors(dest))):
                errors.append(f"{path.relative_to(ROOT)} -> {link}")
    pages = {}
    for path in (ROOT / "docs").glob("*.html"):
        parser = PagesLinks()
        parser.feed(path.read_text(encoding="utf-8"))
        pages[path] = parser
    for path, parser in pages.items():
        for link in parser.links:
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            count += 1
            dest = (path.parent / unquote(url.path)).resolve() if url.path else path
            fragment = unquote(url.fragment)
            if (not dest.is_relative_to(ROOT) or not dest.is_file()
                    or (fragment and dest.suffix == ".md" and fragment not in anchors(dest))
                    or (fragment and dest in pages and fragment not in pages[dest].ids)):
                errors.append(f"{path.relative_to(ROOT)} -> {link}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Checked {count} manual and Pages links locally")


if __name__ == "__main__":
    check()
