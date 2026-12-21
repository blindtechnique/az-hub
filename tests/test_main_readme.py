"""Check the source README before rendering, including PRs with a detached HEAD."""
import os
import unittest

from main_readme import ALPHA_NOTE, MAIN_NOTE, README, check_quick_start, render


class ReadmeChannels(unittest.TestCase):
    def setUp(self):
        self.source = README.read_text(encoding="utf-8")

    def test_checkout_channel(self):
        branch = os.environ.get("GITHUB_BASE_REF") or os.environ.get("GITHUB_REF", "").removeprefix("refs/heads/")
        if branch.startswith(("codex/rc-", "refs/tags/v")):
            branch = "main"
        if branch not in ("alpha", "main"):
            # A local tree or topic branch can contain either edition.
            branch = "alpha" if ALPHA_NOTE in self.source else "main"
        check_quick_start(self.source, branch)
        if branch == "main":
            self.assertEqual(self.source, render(self.source))

    def test_release_converts_every_scenario_and_notice(self):
        stable = render(self.source)
        alpha = stable.replace(MAIN_NOTE, ALPHA_NOTE).replace("git clone --branch main ", "git clone --branch alpha ")
        check_quick_start(alpha, "alpha")
        self.assertEqual(render(alpha), stable)
        self.assertEqual(render(stable), stable)
        self.assertNotIn(ALPHA_NOTE, stable)
        with self.assertRaises(ValueError):
            check_quick_start(stable, "alpha")
        with self.assertRaises(ValueError):
            check_quick_start(alpha, "main")

    def test_reject_one_wrong_or_missing_clone(self):
        channel = "alpha" if ALPHA_NOTE in self.source else "main"
        wrong = "main" if channel == "alpha" else "alpha"
        lines = self.source.splitlines()
        indexes = [i for i, line in enumerate(lines) if line.startswith("git clone ")]
        self.assertEqual(len(indexes), 4)
        for number, index in enumerate(indexes, 1):
            line = lines[index]
            for replacement in ("", line.replace(f"--branch {channel}", f"--branch {wrong}")):
                with self.subTest(scenario=number, replacement=replacement):
                    changed = lines.copy()
                    changed[index] = replacement
                    with self.assertRaisesRegex(ValueError, f"scenario {number} "):
                        check_quick_start("\n".join(changed), channel)


if __name__ == "__main__":
    unittest.main()
