"""Offline release workflow, disposable Git repositories and disposable keys only."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / d) for d in ("bot", "overlay/bin", "tools")]
import az_calls_delivery as calls
import az_release as trust
import hub_update
import package_release
import check_recovery_release as recovery
import package_calls_source as source
import release_sbom


OFFICIAL_KEY = trust.PUBLIC_KEY


class SignedRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.key = Path(tmp.name) / "test.key"
        sp.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                "-out", cls.key], check=True, capture_output=True)
        cls.public = sp.check_output(["openssl", "pkey", "-in", cls.key, "-pubout"])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "release"
        self.repo = self.root / "repo"
        self.enterContext(patch.object(trust, "PUBLIC_KEY", self.public))
        self.enterContext(patch.object(hub_update, "release_verifier", return_value=trust))
        self.tag = "v9.8.7"

    def sign(self, name="SHA256SUMS"):
        data = (self.out / name).read_bytes()
        signature = sp.check_output(["openssl", "dgst", "-sha256", "-sign", self.key,
                                     "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"],
                                    input=data)
        (self.out / (name + ".sig")).write_bytes(signature)

    def build(self):
        self.repo.mkdir()
        for name in ("bot/requirements.txt", "vless/setup_vless.py", "vless/disconnect.py",
                     "overlay/bin/az_calls_delivery.py", "overlay/bin/az_base_update.py",
                     "patches/antizapret-awg-integration.sh"):
            path = self.repo / name
            path.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(ROOT / name, path)
        pins = b'PUBLIC_KEY = b"""' + self.public + b'"""\n'
        if hasattr(self, "previous"):
            pins += b'PREVIOUS_KEY = b"""' + self.previous + b'"""\n'
        (self.repo / "overlay/bin/az_release.py").write_bytes(pins)
        def git(*args):
            return sp.check_output(["git", "-C", self.repo, *args])
        git("init", "-b", "main")
        git("add", ".")
        git("-c", "user.email=t@example.org", "-c", "user.name=Test", "commit", "-qm", "test")
        git("tag", self.tag)
        sha = git("rev-parse", "HEAD").decode().strip()
        with self.assertRaises(ValueError):
            package_release.package(self.repo, self.tag, "0" * 40, self.out)
        path = package_release.package(self.repo, self.tag, sha, self.out)
        self.sign()
        return path, sha

    def open(self, url, timeout):
        name = url.rsplit("/", 1)[1]
        data = io.BytesIO((self.out / name).read_bytes())
        data.geturl = lambda: url
        return data

    def test_signed_stable_and_reproducibility(self):
        path, sha = self.build()
        copy = package_release.package(self.repo, self.tag, sha, self.root / "again")
        self.assertEqual((self.out / "SHA256SUMS").read_bytes(), (copy.parent / "SHA256SUMS").read_bytes())
        inventory = json.loads((self.out / (path.name + ".cdx.json")).read_bytes())
        items = {x["name"]: x for x in inventory["components"]}
        self.assertTrue({"aiogram", "aiohttp", "Xray-core", "Xray-core (disconnect)", "AntiZapret",
                         "amneziawg-go", "AZ Hub calls", "vless/setup_vless.py"} <= items.keys())
        self.assertGreater(len(items["aiohttp"]["properties"]), 1)
        trust.verify_directory(self.out, self.tag)
        with patch.object(hub_update.urllib.request, "urlopen", self.open):
            hub_update.verify_release(self.repo, self.tag)
            (self.repo / "untracked").touch()
            with self.assertRaisesRegex(ValueError, "изменились"):
                hub_update.verify_release(self.repo, self.tag)
            with self.assertRaisesRegex(ValueError, "Старый тег"):
                hub_update.verify_release(self.repo, "v1.7.1")

    def test_transition_skipped_version_and_loss_of_signing_profile(self):
        # The old signing workstation is represented only by disposable files.
        old = self.root / "profile-a"
        old.mkdir()
        self.key = old / "signing.key"
        shutil.copyfile(type(self).key, self.key)
        new_key = self.root / "profile-b.key"
        sp.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                "-out", new_key], check=True, capture_output=True)
        new_public = sp.check_output(["openssl", "pkey", "-in", new_key, "-pubout"])
        pem = self.root / "public-b.pem"
        pem.write_bytes(new_public)
        fingerprint = hashlib.sha256(sp.check_output(
            ["openssl", "pkey", "-pubin", "-in", pem, "-outform", "DER"])).hexdigest()
        self.previous = trust.PUBLIC_KEY
        self.public = new_public
        self.build()  # A signs the bridge containing B.
        trust.verify_directory(self.out, self.tag)
        with patch.object(hub_update.urllib.request, "urlopen", self.open):
            hub_update.verify_release(self.repo, self.tag)
        installed = trust.PUBLIC_KEY
        self.assertNotEqual(installed, new_public)
        self.key.unlink()
        old.rmdir()
        with self.assertRaises(sp.CalledProcessError):
            sp.run(["openssl", "pkey", "-in", self.key, "-pubout"], check=True, capture_output=True)
        self.assertFalse(self.key.exists())
        self.repo, self.out, self.key = self.root/"next", self.root/"after", new_key
        self.tag = "v9.8.8"
        del self.previous
        with patch.object(trust, "PUBLIC_KEY", new_public):
            self.build()
        # A host missing the bridge must not accept a replacement supplied by a release.
        with patch.object(hub_update.urllib.request, "urlopen", self.open):
            with self.assertRaisesRegex(ValueError, "подпись"):
                hub_update.verify_release(self.repo, self.tag)
            with patch.object(trust, "PUBLIC_KEY", new_public):
                hub_update.verify_release(self.repo, self.tag)
        with self.assertRaisesRegex(ValueError, "Отпечаток"):
            recovery.verify(self.out, self.tag, pem, "0"*64)
        recovery.verify(self.out, self.tag, pem, fingerprint)
        self.assertEqual(trust.PUBLIC_KEY, installed)
        (self.out / (trust.file_name(self.tag) + ".cdx.json")).write_text("{}")
        with self.assertRaises(ValueError):
            recovery.verify(self.out, self.tag, pem, fingerprint)

    def test_missing_corrupt_wrong_key_and_wrong_tag_never_fall_back(self):
        path, _ = self.build()
        with patch.object(hub_update.urllib.request, "urlopen", self.open):
            for file in list(self.out.iterdir()):
                original = file.read_bytes()
                for bad in (None, b"!" + original[1:], original + b"x"):
                    with self.subTest(name=file.name, missing=bad is None):
                        if bad is None:
                            file.unlink()
                        else:
                            file.write_bytes(bad)
                        with self.assertRaises((ValueError, OSError)):
                            hub_update.verify_release(self.repo, self.tag)
                    file.write_bytes(original)
            with self.assertRaises(ValueError):
                hub_update.verify_release(self.repo, "v9.8.8")
            with patch.object(trust, "PUBLIC_KEY", OFFICIAL_KEY), self.assertRaisesRegex(ValueError, "подпись"):
                hub_update.verify_release(self.repo, self.tag)
            # Reject an ambiguous manifest even when signed.
            sums = self.out / "SHA256SUMS"
            original = sums.read_bytes()
            sums.write_bytes(original * 2)
            self.sign()
            with self.assertRaisesRegex(ValueError, "Состав"):
                hub_update.verify_release(self.repo, self.tag)
            self.assertTrue(path.exists())
            # Valid artifacts cannot authorize a different checkout.
            sums.write_bytes(original)
            self.sign()
            (self.repo / "changed").touch()
            sp.check_call(["git", "-C", self.repo, "add", "changed"])
            sp.check_call(["git", "-C", self.repo, "-c", "user.email=t@example.org",
                           "-c", "user.name=Test", "commit", "-qm", "changed"])
            with self.assertRaisesRegex(ValueError, "не совпадает с выбранной"):
                hub_update.verify_release(self.repo, self.tag)

    def test_calls_source_is_bound_to_its_own_name_and_signature(self):
        self.out.mkdir()
        target = self.out / source.ARCHIVE
        target.write_bytes(b"synthetic source")
        manifest = self.out / source.SUMS
        manifest.write_bytes(source.checksum(target))
        self.sign(source.SUMS)
        source.verify(self.out)
        with self.assertRaises(ValueError):
            trust.signed_digest(calls.TAG, lambda name, _: (self.out / ("SOURCE-" + name)).read_bytes())
        target.write_bytes(b"substitute")
        with self.assertRaises(ValueError):
            source.verify(self.out)
        manifest.write_bytes(source.checksum(target))
        with self.assertRaises(ValueError):
            source.verify(self.out)
        manifest.write_bytes(source.checksum(target).replace(b"-source.", b"-other."))
        self.sign(source.SUMS)
        with self.assertRaises(ValueError):
            source.verify(self.out)

    def test_calls_source_contents_are_exact_and_tools_work_offline(self):
        import inputs

        self.repo.mkdir()
        for subdir in source.kit.CONTENT:
            (self.repo / subdir).mkdir()
        table = self.repo / "modules.txt"
        table.write_bytes(b"module list")
        patchfile = self.repo / "patches/wg.patch"
        patchfile.write_bytes(b"reviewed patch")
        entries = {"modules.txt": table, "patches/wg.patch": patchfile}
        index = source.kit.manifest(entries)
        (self.repo / source.kit.INVENTORY).write_bytes(index)
        with patch.object(source.kit, "CONTENT_DIGEST", hashlib.sha256(index).hexdigest()):
            self.assertEqual(source.kit.verify_tree(self.repo), 2)
            patchfile.write_bytes(b"tampered")
            (self.repo / source.kit.INVENTORY).write_bytes(source.kit.manifest(entries))
            with self.assertRaises(ValueError):
                source.kit.verify_tree(self.repo)
            patchfile.unlink()
            patchfile.symlink_to(table)
            with self.assertRaises(ValueError):
                source.kit.sources(self.repo)
        tool = self.repo / "tool.deb"
        with patch.object(inputs, "locked", return_value=[(hashlib.sha256(b"tool").hexdigest(), tool.name)]), \
                patch.object(inputs.subprocess, "run") as network:
            with self.assertRaises(ValueError):
                list(inputs.verified(self.repo))
            tool.write_bytes(b"tool")
            self.assertEqual(list(inputs.verified(self.repo)), [tool])
            tool.write_bytes(b"other")
            with self.assertRaises(ValueError):
                list(inputs.verified(self.repo))
            network.assert_not_called()

    def test_signed_calls_before_unpack_and_digest_still_pinned(self):
        self.out.mkdir()
        path = self.out / calls.FILENAME
        data = b"demo"
        with tarfile.open(path, "w:xz") as tar:
            info = tarfile.TarInfo("wg")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        release_sbom.write_manifest(path, calls.TAG)
        self.sign()
        requests = []
        def fetch(out, url, limit, seconds):
            name = url.rsplit("/", 1)[1]
            requests.append(name)
            raw = (self.out / name).read_bytes()
            self.assertLessEqual(len(raw), limit)
            out.write(raw)
        with patch.object(calls, "_fetch", fetch):
            with self.assertRaisesRegex(ValueError, "закреплённой"):
                calls.download(io.BytesIO())
            self.assertNotIn(path.name, requests)
            with patch.object(calls, "SIZE", path.stat().st_size), \
                    patch.object(calls, "SHA256", hashlib.sha256(path.read_bytes()).hexdigest()), \
                    patch.object(calls, "manifest", return_value={"wg": hashlib.sha256(data).hexdigest()}):
                with calls.fetched() as folder:
                    self.assertEqual((folder / "wg").read_bytes(), data)
                (self.out / "SHA256SUMS.sig").write_bytes(b"0" * trust.SIGNATURE_SIZE)
                with self.assertRaisesRegex(ValueError, "подпись"), calls.fetched():
                    self.fail("unsigned package accepted")
                self.assertEqual(requests.count(path.name), 1)


if __name__ == "__main__":
    unittest.main()
