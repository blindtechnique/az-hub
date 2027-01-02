#!/usr/bin/env python3
"""Exercise the AWG integration as shipped, without touching host services."""

import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_paths
import component_bundle


class IntegrationSplit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = component_bundle.build(ROOT)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        repo = self.work / "local distribution"
        self.modules = repo / "overlay/bin"
        self.entry = repo / "patches/antizapret-awg-integration.sh"
        self.modules.mkdir(parents=True)
        self.entry.parent.mkdir()
        helpers = [self.modules / f"az_awg_{name}.sh" for name in ("kernel", "interfaces", "migration")]
        self.payload = [self.modules / name for name in (
            *az_paths.REGISTRY_MODULES, *az_paths.STATS_MODULES, *az_paths.DOCTOR_MODULES,
            "az_clients.py", "awg_stats.py", "awg-doctor.sh", *az_paths.MTPROXYL_MODULES,
            *az_paths.CALL_MODULES, *az_paths.MOVE_MODULES, *az_paths.NODE_READERS)]
        with zipfile.ZipFile(io.BytesIO(self.bundle)) as archive:
            for path in [self.entry, *helpers, *self.payload]:
                name = path.relative_to(repo).as_posix()
                data = archive.read(name)
                self.assertEqual(data, (ROOT / name).read_bytes())
                path.write_bytes(data)
        script = self.entry.read_text().replace('$(id -u)', '0')
        script = script.replace('/etc/amnezia/amneziawg', '$PWD/awg')
        script = script.replace('/etc/wireguard', '$PWD/wg')
        script = script.replace('/opt/antizapret-awg', '$PWD/dest')
        self.entry.write_text(script)

    def shell(self, *args, status=0):
        result = subprocess.run(
            ["bash", *args], cwd=self.work, capture_output=True, text=True, timeout=10,
            env={"PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8"},
        )
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_plan_needs_no_overlay_and_missing_module_stops_before_writes(self):
        # The real script stops at the local guard. No package or unit can run.
        guard = self.modules / "host_guard.py"
        guard.write_text("import sys\nprint('guard', *sys.argv[1:])\nsys.exit(1)\n")
        for args in (("--awg", "2"), ("--update",), ("--migrate",)):
            with self.subTest(args=args):
                self.assertIn("guard dropins", self.shell(self.entry, *args, status=1))
        for module, option in (("migration", "--migrate"), ("interfaces", "--update"),
                               ("kernel", "--update")):
            name = f"az_awg_{module}.sh"
            path = self.modules / name
            path.unlink()
            foreign = self.work / name
            foreign.write_text("exit 72\n")
            for state in ("missing", "empty", "link"):
                with self.subTest(module=module, state=state):
                    if state == "empty":
                        path.touch()
                    elif state == "link":
                        path.unlink()
                        path.symlink_to(foreign)
                    result = self.shell(self.entry, option, status=1)
                    self.assertIn(name, result)
                    self.assertNotIn("guard dropins", result)
            path.unlink()
        for path in self.payload:
            path.unlink()
        self.assertIn("ПЕРВАЯ УСТАНОВКА", self.shell(self.entry, "--plan", "--awg", "2"))
        self.shell(self.entry, "--prepare-go31", "--plan")
        self.assertFalse((self.work / "awg").exists())

    def test_partial_overlay_stops_before_upgrade_or_migration(self):
        guard = self.modules / "host_guard.py"
        guard.write_text("import sys\nprint('guard', *sys.argv[1:])\nsys.exit(1)\n")
        for path in self.payload:
            original = path.read_bytes()
            path.unlink()
            for state, option in (("missing", "--update"), ("empty", "--migrate"), ("link", "--update")):
                with self.subTest(module=path.name, state=state):
                    if state == "empty":
                        path.touch()
                    elif state == "link":
                        path.unlink()
                        path.symlink_to(guard)
                    result = self.shell(self.entry, option, status=1)
                    self.assertIn(path.name, result)
                    self.assertNotIn("guard dropins", result)
            path.unlink()
            path.write_bytes(original)

    def test_component_deps_loads_only_kernel_helpers(self):
        # A component install needs neither the interface nor the migration code.
        for path in self.payload:
            path.unlink()
        for module in ("interfaces", "migration"):
            (self.modules / f"az_awg_{module}.sh").unlink()
        self.entry.write_text("""
awg() { :; }
awg-quick() { :; }
modinfo() { return 1; }
modprobe() { echo "load $1"; }
apt-get() { exit 90; }
""" + self.entry.read_text())
        with (self.modules / "az_awg_kernel.sh").open("a") as kernel:
            kernel.write('\ninstall_awg() { kmod_pkg_rev "1.0+63ed35d~ubuntu24.04"; }\n')
        output = self.shell(self.entry, "--component-deps", "2")
        self.assertIn("63ed35d", output)
        self.assertIn("load amneziawg", output)
        self.shell(self.entry, "--component-deps", "31")
        self.shell(self.entry, "--component-deps", "invalid", status=2)

    def test_private_go_build_keeps_an_existing_toolchain_and_checkout(self):
        # Redirect even the system install path to the sandbox on regression.
        script = self.entry.read_text().replace("/usr/local", str(self.work / "local"))
        script = script.replace("/etc/profile.d", str(self.work / "profile.d"))
        script = script.replace("/opt/src", str(self.work / "src"))
        self.entry.write_text(r"""
set -eu
top=$PWD
export AWG_STAGE_ENGINE="$top/staged/engine" AWG_PRIVATE_BUILD=1
mkdir -p local/{go/bin,bin} src/amneziawg-go profile.d staged
echo panel >src/amneziawg-go/keep
echo panel >profile.d/go.sh
printf '#!/bin/sh\necho go version go1.19 linux/amd64\n' >local/go/bin/go
chmod +x local/go/bin/go
ln -s ../go/bin/go local/bin/go
export PATH="$top/local/bin:$PATH"
apt-get(){ :; }
amneziawg-go(){ echo "amneziawg-go old"; }
curl(){
    case "$2" in
      *VERSION*) echo go1.26.0 ;;
      *mode=json*) printf '[{"version":"go1.26.0","files":[{"filename":"%s","sha256":"%s"}]}]' \
        "$tgz" "$(printf fake | sha256sum | cut -d' ' -f1)" ;;
      *tar.gz) printf fake >"$tgz" ;;
      *) exit 92 ;;
    esac
}
tar(){
    [[ $2 == "$top"/staged/build.* ]] || exit 93
    mkdir -p "$2/go/bin"
    printf '#!/bin/sh\necho go version go1.26.0 linux/amd64\n' >"$2/go/bin/go"
    chmod +x "$2/go/bin/go"
}
git(){ if [[ $1 == clone ]];then mkdir -p "$SRC/amneziawg-go/.git"; fi; }
make(){
    [[ $PWD == "$top"/staged/build.*/amneziawg-go && "$(go version)" == *go1.26.0* ]] || exit 94
    printf '#!/bin/sh\necho amneziawg-go %s\n' "$AWG_GO_REF" >amneziawg-go
    chmod +x amneziawg-go
}
""" + script)
        self.shell(self.entry, "--prepare-go31")
        self.assertTrue((self.work / "staged/engine").is_file())
        self.assertEqual((self.work / "profile.d/go.sh").read_text(), "panel\n")
        self.assertEqual((self.work / "src/amneziawg-go/keep").read_text(), "panel\n")
        self.assertIn("go1.19", (self.work / "local/bin/go").read_text())

    def test_existing_profiles_keep_keys_and_peers(self):
        peers = "[Peer]\nPublicKey = prior-peer\nAllowedIPs = 10.1.1.2/32\n"
        for name in ("test2", "test3"):
            (self.work / f"{name}.conf").write_text("[Interface]\nPrivateKey = prior-key\n" + peers)
        script = """
set -euo pipefail
. "$1"
AWG_DIR=$PWD
MTU=1320 MTU3=1380 SERVER_DNS=10.1.1.1
log() { :; }
err() { echo "$*" >&2; }
awg() { [[ $1 == pubkey && $(cat) == prior-key ]]; }
build_iface test2 10.1.1 5555 missing.conf
build_iface3 test3 10.1.1 5556
"""
        for _ in range(2):
            self.shell("-c", script, "--", self.modules / "az_awg_interfaces.sh")
            for name, port in (("test2", 5555), ("test3", 5556)):
                data = (self.work / f"{name}.conf").read_text()
                self.assertIn("PrivateKey = prior-key\n", data)
                self.assertIn(f"ListenPort = {port}\n", data)
                self.assertEqual(data[data.index("[Peer]"):], peers)

    def test_retry_after_first_rename_keeps_old_mapping(self):
        (self.work / "services.env").write_text(
            "MODE=replace\nAZ_IFACE=oldaz\nVPN_IFACE=oldvpn\n"
            "AZ_SUBNET=10.29.8\nVPN_SUBNET=10.28.8\n")
        cases = (("az", "antizapret", 29, 5555), ("vpn", "vpn", 28, 5556))
        for name, service, network, _ in cases:
            (self.work / f"old{name}.conf").write_text(
                f"Address = 10.{network}.8.1/24\nListenPort = 9999\nPrivateKey = server\n"
                f"[Peer]\nPublicKey = peer\nAllowedIPs = 10.{network}.8.2/32\n")
            clients = self.work / "clients" / service
            clients.mkdir(parents=True)
            (clients / f"{service}-test-am.conf").write_text(
                f"Address = 10.{network}.8.2/32\nPrivateKey = client\nEndpoint = host:9999\n")
        script = """
set -euo pipefail
. "$1"
AWG_DIR=$PWD DEST=$PWD DATA_DIR=$PWD SERVICES=$PWD/services.env MIGRATE_MARK=$PWD/marker
log() { :; }
err() { echo "$*" >&2; }
systemctl() { :; }
ip() { :; }
switch_services() { :; }
plan_services() {
    MODE=parallel AZ_IFACE=az VPN_IFACE=vpn
    AZ_SUBNET=10.29.9 VPN_SUBNET=10.28.9 AZ_PORT=5555 VPN_PORT=5556
}
write_services() { declare -p MODE AZ_IFACE VPN_IFACE AZ_SUBNET VPN_SUBNET > "$SERVICES"; }
mv() { command mv "$@"; if [[ $2 == "$PWD/az.conf" ]]; then exit 70; fi; }
do_migrate
"""
        command = ("-c", script, "--", self.modules / "az_awg_migration.sh")
        self.shell(*command, status=70)
        marker = self.work / "marker"
        self.assertIn("MARK_AZ_IFACE=oldaz", marker.read_text())
        self.assertTrue((self.work / "az.conf").exists())
        self.assertTrue((self.work / "oldvpn.conf").exists())
        self.shell(*command)
        self.assertFalse(marker.exists())
        self.shell(*command)
        for name, service, network, port in cases:
            server = (self.work / f"{name}.conf").read_text()
            self.assertIn(f"AllowedIPs = 10.{network}.9.2/32", server)
            self.assertIn("PrivateKey = server", server)
            self.assertIn("PublicKey = peer", server)
            client = self.work / "clients" / service / f"{service}-test-am.conf"
            self.assertEqual(client.read_text(),
                             f"Address = 10.{network}.9.2/32\nPrivateKey = client\nEndpoint = host:{port}\n")


if __name__ == "__main__":
    unittest.main()
