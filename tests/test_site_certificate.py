"""Offline nginx wizard rehearsal. Temporary CA, no external trust or listeners."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"vless"), str(ROOT/"overlay/bin")]
import components
import options
import site_certificate as cert


class Certificate(unittest.TestCase):
    host = "panel.example"

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.ca = Path(temp.name)
        now = datetime.now(timezone.utc)

        def issue(name, domain, issuer=None, days=120, ca=False):
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, domain)])
            parent, signing = issuer or (subject, key)
            cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(parent)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(days=2)).not_valid_after(now + timedelta(days=days))
                    .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
            if not ca:
                cert = cert.add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
            path = cls.ca / (name + (".pem" if ca else ".crt"))
            path.write_bytes(cert.sign(signing, hashes.SHA256()).public_bytes(pem.Encoding.PEM))
            if not ca:
                (cls.ca/(name+".key")).write_bytes(key.private_bytes(
                    pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
            return subject, key

        root = issue("ca", "Disposable Lab CA", ca=True)
        signer = issue("inter", "Issuing CA", root, ca=True)
        for name, host, days in (("web", cls.host, 90), ("expired", cls.host, -1),
                                 ("soon", cls.host, 3), ("wrong", "elsewhere.example", 30)):
            issue(name, host, signer, days)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.live = self.root/"etc/letsencrypt/live"
        self.path = self.live/self.host
        self.path.mkdir(parents=True)
        self.trust = self.ca/"ca.pem"
        self.enterContext(patch.multiple(cert, LIVE=self.live, TRUST=self.trust))
        self.chain = self.path/"fullchain.pem"
        self.key = self.path/"privkey.pem"

    def issue(self, name="web", *, chain=True, key=None):
        self.chain.write_bytes((self.ca/(name+".crt")).read_bytes() +
                               ((self.ca/"inter.pem").read_bytes() if chain else b""))
        self.key.write_bytes((self.ca/((key or name)+".key")).read_bytes())
        self.key.chmod(0o600)

    def test_expiry_name_missing_intermediate_and_wrong_key(self):
        self.assertEqual(cert.plan(self.host).token, "issue")
        for kw in (dict(name="expired"), dict(name="wrong"), dict(chain=False), dict(key="wrong")):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.issue(**kw)
                cert.plan(self.host)
        self.issue()
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            cert.plan(self.host)
        self.key.unlink()
        with self.assertRaises(ValueError):
            cert.plan(self.host)

    def test_incomplete_files_keep_read_only_status_but_block_installation(self):
        base = self.root/"base"
        base.write_text("https://panel.example:8443/az")
        self.issue()
        date = cert.plan(self.host).expires
        self.key.unlink()
        notes = []
        with patch.object(options, "MANAGED", base):
            status = options.certificate({"base":base.read_text()}, notes=notes)
        self.assertEqual(status, dict(domain=self.host, managed=True, automatic=False, expires=date))
        self.assertTrue(notes)
        with self.assertRaises(ValueError):
            cert.plan(self.host)

    def test_existing_chain_and_certbot_lineage(self):
        self.issue()
        old = cert.plan(self.host)
        self.assertFalse(old.renew)
        self.assertNotEqual(old.token, "issue")
        archive = self.live.parent/"archive"/self.host
        archive.mkdir(parents=True)
        for path in (self.chain,self.key):
            target = archive/(path.stem + "1.pem")
            path.rename(target)
            path.symlink_to(os.path.relpath(target, self.path))
        self.assertEqual(cert.plan(self.host).token, old.token)
        renewal = self.live.parent/"renewal"/(self.host+".conf")
        renewal.parent.mkdir()
        renewal.write_text(f"privkey = {self.key}\nfullchain = {self.chain}\n[renewalparams]\n")
        self.assertTrue(cert.plan(self.host).renew)
        base = self.root/"base"
        base.write_text("https://panel.example:8443/az")
        def system(cmd, **kwargs):
            if cmd[0] == "systemctl":
                return sp.CompletedProcess(cmd, 0)
            return real(cmd, **kwargs)
        real = sp.run
        with patch.object(options, "MANAGED", base), patch.object(sp, "run", side_effect=system):
            self.assertTrue(options.certificate({"base":base.read_text()})["automatic"])
            renewal.write_text("fullchain = /another/site.pem")
            self.assertFalse(options.certificate({"base":base.read_text()})["automatic"])
        self.key.unlink()
        self.key.symlink_to(self.ca/"web.key")
        with self.assertRaises(ValueError):
            cert.plan(self.host)

    def test_changed_preview_and_component_message(self):
        self.issue()
        lines = []
        args = components.certificate_args(self.host, lines)
        self.assertIn("без перевыпуска", lines[0])
        self.assertNotIn("PRIVATE", lines[0])
        self.issue("soon")
        self.assertIn("Скоро истекает", cert.plan(self.host).text)
        with self.assertRaises(ValueError):
            cert.plan(self.host, args[-1])
        self.issue("wrong")
        with self.assertRaises(components.Refused):
            components.certificate_args(self.host, [])

    def wizard(self, *args):
        # Redirect every production destination. Even a failed test must not touch the host.
        src = self.root/"vless"
        src.mkdir(exist_ok=True)
        for name in ("https.sh","site_certificate.py","subscription-http.conf.in","subscription-tls.conf.in"):
            data = (ROOT/"vless"/name).read_text()
            data = data.replace("/etc/ssl/certs/ca-certificates.crt", str(self.trust))
            data = data.replace("/etc/",str(self.root)+"/etc/").replace("/var/www/",str(self.root)+"/var/www/")
            data = data.replace("((EUID == 0))","true")
            (src/name).write_text(data)
        for name in ("systemctl", "ss", "getent", "certbot", "nginx", "apt-get", "curl"):
            prog = self.root/name
            prog.write_text('#!/bin/sh\necho "' + name + ' $*" >>"$TRACE"\n' +
                            ("echo 404\n" if name == "curl" else "exit 0\n"))
            prog.chmod(0o700)
        return sp.run(["bash",src/"https.sh","--page-site","--host",self.host,*args],
                      env=dict(PATH=str(self.root)+":/usr/bin:/bin",TRACE=str(self.root/"trace")),
                      stdin=sp.DEVNULL, text=True, capture_output=True, timeout=10)

    def test_real_wizard_reuses_files_no_acme_or_timer(self):
        self.issue()
        before = [p.read_bytes() for p in (self.chain,self.key)]
        result = self.wizard("--plan")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse((self.root/"trace").exists())
        result = self.wizard("--expected-cert", cert.plan(self.host).token)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("без перевыпуска", result.stderr)
        self.assertNotIn("certbot", (self.root/"trace").read_text())
        self.assertNotIn("apt-get", (self.root/"trace").read_text())
        self.assertFalse((self.live.parent/"renewal-hooks").exists())
        self.assertEqual(before,[p.read_bytes() for p in (self.chain,self.key)])

    def test_never_take_over_another_site_or_silently_issue(self):
        self.issue()
        tag = cert.plan(self.host).token
        self.key.unlink()
        self.chain.unlink()
        self.assertNotEqual(self.wizard("--expected-cert",tag).returncode,0)
        self.assertFalse((self.root/"trace").exists())
        self.issue()
        other = self.root/"etc/nginx/conf.d/panel.conf"
        other.parent.mkdir(parents=True)
        other.write_bytes(b"fixture")
        self.assertNotEqual(self.wizard().returncode,0)
        self.assertEqual(other.read_bytes(),b"fixture")
        self.assertEqual(list(other.parent.iterdir()),[other])
        self.assertFalse((self.root/"etc/az-subscription").exists())

    def test_first_issue_preserves_ordinary_flow(self):
        result = self.wizard()
        self.assertEqual(result.returncode,0,result.stderr)
        trace = (self.root/"trace").read_text()
        self.assertEqual(trace.count("certbot certonly"),1)
        self.assertIn("enable --now certbot.timer",trace)


if __name__ == "__main__":
    unittest.main()
