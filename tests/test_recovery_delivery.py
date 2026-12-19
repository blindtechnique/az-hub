"""Offline checks for package identity and first-boot list delivery."""
from contextlib import chdir, redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_base_download as lists
import az_recover
import component_bundle as bundle


class Delivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        for name in ("overlay/bin", "bot", "patches", "vless", "hub", "docs"):
            (self.repo / name).mkdir(parents=True)
        for name in ("install.sh", "update.sh", "LICENSE", "README.md"):
            (self.repo / name).touch()
        for name in (".gitattributes", "overlay/bin/archive-revision.txt", "overlay/bin/component_bundle.py"):
            shutil.copyfile(ROOT / name, self.repo / name)
        if bundle.archive_channel(ROOT) and not (ROOT / ".git").exists():
            # Running from a release tarball, Git already expanded the template.
            (self.repo / "overlay/bin/archive-revision.txt").write_text("$Format:%H%n%ct$\n")
        self.name = "remove-hosts.txt"
        self.source = self.repo / lists.LISTS / self.name
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b"complete\n")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "offline fixture")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args])

    def test_detached_release_channel_requires_one_exact_stable_tag(self):
        self.git("tag", "v1.5.0-rc.1")
        self.git("checkout", "-q", "--detach")
        self.assertEqual(bundle.checkout_channel(self.repo), "")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "tag", "-a", "v1.5.0", "-m", "stable")
        self.assertEqual(bundle.checkout_channel(self.repo), "main")
        self.git("tag", "v1.5.1")
        self.assertEqual(bundle.checkout_channel(self.repo), "")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "untagged")
        self.assertEqual(bundle.checkout_channel(self.repo), "")

    def test_project_copy_keeps_revision_after_reboot(self):
        self.git("tag", "v1.5.0")
        label = bundle.revision(self.repo)
        self.assertEqual(label.splitlines()[0], self.git("rev-parse", "HEAD").strip())
        self.assertEqual(label.splitlines()[-1], b"v1.5.0")
        target = self.root / "transfer"
        az_recover.project_copy(self.repo, target)
        self.assertFalse((target / ".git").exists())
        self.assertEqual(bundle.revision(target), label)
        self.assertEqual(bundle.archive_channel(target), "main")
        self.assertIsNone(bundle.revision(target, "a" * 12))
        (target / "revision.txt").write_text("bad label")
        self.assertIsNone(bundle.revision(target))
        self.assertEqual(bundle.archive_channel(target), "")
        (target / "revision.txt").unlink()
        self.assertIsNone(bundle.revision(target))

    def test_archive_survives_tagging_and_detached_checkout(self):
        raw = self.git("archive", "HEAD")
        label = bundle.revision(self.repo)
        self.git("tag", "v1.5.0")
        self.git("checkout", "-q", "--detach")
        self.assertEqual(self.git("archive", "HEAD"), raw)
        name = "overlay/bin/archive-revision.txt"
        with tarfile.open(fileobj=BytesIO(raw)) as archive:
            (self.repo / name).write_bytes(archive.extractfile(name).read())
        target = self.root / "package"
        shutil.copytree(self.repo, target, ignore=shutil.ignore_patterns(".git"))
        self.assertEqual(bundle.archive_channel(target), "main")
        self.assertEqual(bundle.revision(target), label)
        actual = subprocess.check_output([sys.executable, "-IB", target / "overlay/bin/component_bundle.py",
                                          "--revision"])
        self.assertEqual(actual.strip(), label[:12])
        az_recover.project_copy(target, self.root / "resumed")
        self.assertEqual(bundle.revision(self.root / "resumed"), label)
        self.assertEqual(bundle.archive_channel(self.root / "resumed"), "main")

    def transfer(self, code, payload="partial", origin=lists.PREFIX, name="remove-hosts.txt"):
        curl = self.root / "curl"
        curl.write_text('#!/bin/sh\nfor out do :; done\nprintf %s ' + repr(payload) +
                        ' > "$out"\nexit ' + str(code) + '\n')
        curl.chmod(0o700)
        work = self.root / "work"
        (work / "download").mkdir(parents=True, exist_ok=True)
        args = ["-fL", "--connect-timeout", "30", "--max-time", "300", origin + lists.LISTS + name,
                "-o", "download/" + name + ".tmp"]
        with chdir(work), redirect_stderr(StringIO()) as log:
            rc = lists.download(args, self.repo, curl=curl)
        self.assertEqual(bool(log.getvalue()), origin == lists.PREFIX and name.endswith(".txt") and bool(code or not payload))
        target = work / args[-1]
        return rc, target.read_bytes() if target.exists() else None

    def test_timeout_and_empty_download_use_committed_copy(self):
        self.source.write_bytes(b"uncommitted")
        self.assertEqual(self.transfer(28), (0, b"complete\n"))
        self.assertEqual(self.transfer(0, ""), (0, b"complete\n"))
        self.assertEqual(self.transfer(0, "fresh"), (0, b"fresh"))

    def test_missing_blob_and_foreign_origin_never_get_a_substitute(self):
        self.assertEqual(self.transfer(28, name="missing.txt"), (28, None))
        self.assertEqual(self.transfer(28, origin="https://example.invalid/"), (28, b"partial"))
        self.assertEqual(self.transfer(28, name="update.sh"), (28, b"partial"))


if __name__ == "__main__":
    unittest.main()
