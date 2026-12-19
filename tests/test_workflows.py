"""Offline policy checks for the block-style YAML used in this repository."""
from pathlib import Path
import re
import unittest

GITHUB = Path(__file__).resolve().parents[1] / ".github"
ACTION = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}")


def lines(text):
    """Keep structural lines, excluding comments and multiline shell scripts."""
    script = None
    for raw in text.splitlines():
        line = re.sub(r"(?:^|\s+)#.*$", "", raw).rstrip()
        if not line:
            continue
        indent = len(line) - len(line.lstrip())
        if script is not None and indent > script:
            continue
        script = None
        if re.fullmatch(r"(?:- +)?run: +[|>][-+]?", line.strip()):
            script = indent
        yield line


def block(rows, index):
    """Select only this mapping's children or this sequence item's properties."""
    indent = len(rows[index]) - len(rows[index].lstrip())
    for line in rows[index+1:]:
        if len(line) - len(line.lstrip()) <= indent:
            break
        yield line


class WorkflowPolicy(unittest.TestCase):
    def check_workflow(self, text):
        rows = list(lines(text))
        permissions = [i for i, line in enumerate(rows)
                       if re.search(r"""(?:^|[\s,{])['"]?permissions['"]?\s*:""", line)]
        self.assertEqual(len(permissions), 1, "Require workflow permissions, no job overrides")
        pos = permissions[0]
        self.assertEqual(rows[pos], "permissions:")
        self.assertEqual(list(block(rows, pos)), ["  contents: read"])

        used = 0
        for i, line in enumerate(rows):
            if not re.search(r"""(?:^|[\s,{])['"]?uses['"]?\s*:""", line):
                continue
            match = re.fullmatch(r"( *)(?:- )?uses: +([^ ]+)", line)
            self.assertIsNotNone(match, f"Use a block-style uses field: {line}")
            action = match[2].strip("\"'")
            self.assertIsNotNone(ACTION.fullmatch(action), f"Pin to a full commit SHA: {action}")
            used += 1
            if action.lower().startswith("actions/checkout@"):
                # The input must belong to this checkout, not a later step.
                start = i
                if not line.lstrip().startswith("- "):
                    while start > 0 and not rows[start].startswith(match[1][2:] + "- "):
                        start -= 1
                    self.assertTrue(rows[start].lstrip().startswith("- "), f"Expected a checkout step: {line}")
                step = list(block(rows, start))
                inputs = [j for j, field in enumerate(step) if field.strip() == "with:"]
                self.assertEqual(len(inputs), 1, f"Missing checkout inputs: {line}")
                options = [field.strip() for field in block(step, inputs[0]) if "persist-credentials" in field]
                self.assertEqual(options, ["persist-credentials: false"], line)
        self.assertGreater(used, 0, "No pinned actions found")

    def test_workflows(self):
        paths = sorted(p for p in (GITHUB / "workflows").iterdir() if p.suffix in (".yml", ".yaml"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(workflow=path.name):
                self.check_workflow(path.read_text(encoding="utf-8"))

    def check_dependabot(self, text):
        rows = list(lines(text))
        self.assertIn("version: 2", rows)
        self.assertIn("updates:", rows)
        updates = list(block(rows, rows.index("updates:")))
        matches = [i for i, row in enumerate(updates)
                   if re.fullmatch(r"""  - package-ecosystem: +['"]?github-actions['"]?""", row)]
        self.assertEqual(len(matches), 1, "Require a GitHub Actions update schedule")
        job = list(block(updates, matches[0]))
        self.assertTrue(any(re.fullmatch(r"""    directory: +['"]?/['"]?""", row) for row in job))
        self.assertIn('    target-branch: "alpha"', job)
        self.assertIn("    schedule:", job)
        schedule = list(block(job, job.index("    schedule:")))
        self.assertTrue(any(re.fullmatch(r"""      interval: +['"]?weekly['"]?""", row)
                            for row in schedule))
        self.assertFalse(any(re.fullmatch(r"    open-pull-requests-limit: +0+", row) for row in job))

    def test_dependabot(self):
        self.check_dependabot((GITHUB / "dependabot.yml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
