"""Check relative links in user manuals and the two legacy entry points offline."""
from functools import lru_cache
from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
GUIDES = ("README.md", "CHANGELOG.md", "hub/README.md", "vless/README.md", "SECURITY.md", "CONTRIBUTING.md")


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
        if tag in {"img", "a", "link"}:
            link = values.get("src" if tag == "img" else "href")
            if link:
                self.links.append(link.removeprefix("https://github.com/blindtechnique/az-hub/blob/main/docs/"))


def check():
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
