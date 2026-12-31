"""Assemble the optional offline pack from reviewed build outputs, never from a running host."""
import argparse
import ast
import hashlib
import inspect
from pathlib import Path
import sys
import tempfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "overlay/bin"))
import az_calls_assets as assets
from awg_stats_wg import CallCounters

INPUTS = {
    "wg": ".cache/stage25/az/engine", "wg-vpn": ".cache/stage25/vpn/engine",
    "amneziawg-go": ".cache/stage25/stage21/amneziawg-go", "xray": ".cache/stage26/xray",
    "ovpn-14.ko": ".cache/stage24/sdd/ovpn.ko", "ovpn-13.ko": ".cache/stage24/inf/ovpn.ko",
    "LICENSE.awg": ".cache/stage21/LICENSE.awg", "LICENSE.xray": ".cache/stage21/LICENSE.xray",
    "NOTICES.txt": "stage19/NOTICES.txt", "awg2.py": "stage21/awg2.py",
}


def counter_source():
    """Embed the pinned controller without the Hub's typing-only dependencies."""
    code = inspect.getsource(CallCounters)
    lines = code.splitlines(keepends=True)
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.FunctionDef):
            # Keep the original default expressions (including string quoting).
            args = node.args
            names = [arg.arg for arg in args.args]
            for i, value in enumerate(args.defaults, -len(args.defaults)):
                names[i] += "=" + ast.get_source_segment(code, value)
            lines[node.lineno - 1] = f"    def {node.name}({', '.join(names)}):\n"
        elif isinstance(node, ast.AnnAssign):
            lines[node.lineno - 1] = (" " * node.col_offset + ast.get_source_segment(code, node.target)
                                      + " = " + ast.get_source_segment(code, node.value) + "\n")
    return "".join(lines)


def with_counters(code):
    """Keep the isolated systemd controller independent of the installed Hub."""
    def once(old, new):
        nonlocal code
        if code.count(old) != 1:
            raise ValueError("Unexpected counter integration point: " + old)
        code = code.replace(old, new)

    once("from pathlib import Path", "from pathlib import Path\nimport tempfile")
    once("def collect(p,peers):", counter_source() + "\ndef collect(p,peers):")
    once('    data=rpc(p,"get")', '    data=rpc(p,"get")\n    readings={}')
    once('        rows.append(line)\n    need(seen==set(peers),"peer drift")',
         '        if field in ("rx_bytes","tx_bytes","last_handshake_time_sec"):\n'
         '            readings.setdefault(current,{})[field]=line.partition("=")[2]\n'
         '        rows.append(line)\n    need(seen==set(peers),"peer drift")\n'
         '    p.counters.checkpoint(peers,readings)')
    once('        cmd("ip","link","set",D,"name",OLD)',
         '        cmd("ip","link","set",D,"name",OLD)\n'
         '        _,frozen,key_now=snapshot(OLD)\n'
         '        need(key_now==pub and peers.keys()==frozen.keys(),"standby changed")\n'
         '        peers=frozen\n'
         '        counters=CallCounters(D,state["index"])\n'
         '        counters.attach(peers)')
    once('        result=rpc(p,"init",', '        p.counters=counters\n        result=rpc(p,"init",')
    return code


def controller(lab, vpn):
    raw = (lab / "stage20/calls.py").read_bytes()
    if hashlib.sha256(raw).hexdigest() != "3f5393cdf98427e6f476ba816a76de2b50d8d839d641e35eaa2e40d59d7494fc":
        raise ValueError("Изменился исходный обработчик WireGuard")
    code = raw.decode().replace('ROOT=Path("/opt/az-hub-calls")', f'ROOT=Path("/{assets.PACK}")')
    code = code.replace('ROOT/"engine"', 'ROOT/"wg"').replace('ROOT/"calls.py"', 'ROOT/"wg.py"')
    code = code.replace("az-hub-calls", "az-hub-whatsapp-wg")
    # Embed the same systemd probe used by the bot and CLI. The isolated WG
    # services must still work when the management tools are being upgraded.
    probe = 'active("antizapret-update.service")'
    if code.count(probe) != 3:
        raise ValueError("Изменились проверки обновления списков в обработчике WG")
    code = code.replace(probe, "list_update_busy(cmd)")
    helpers = (inspect.getsource(assets.list_update_busy), inspect.getsource(assets.wait_for_lists))
    code = code.replace("def base_check():", "\n".join((*helpers, "def base_check():")))
    old_wait = ("    for i in range(25):\n        if list_update_busy(cmd):\n"
                "            time.sleep(2)\n        else:break")
    if code.count(old_wait) != 1:
        raise ValueError("Изменилось ожидание списков в обработчике WG")
    code = code.replace(old_wait, "    wait_for_lists(cmd,notify,time)")
    # Recheck under the peer locks after reading both ipsets, before touching WG.
    code = code.replace("state,cfg,peers,pub,ranges=precheck()",
                        'state,cfg,peers,pub,ranges=precheck()\n        need(not list_update_busy(cmd),"update pending")')
    code = code.replace('need("dev ens3" in cmd("ip","-4","route","show","default"),"uplink")',
                        'uplinks=re.findall(r"\\bdev (\\S+)",cmd("ip","-4","route","show","default"))\n'
                        '    need(len(uplinks)==1,"uplink")')
    code = code.replace('"-o ens3" in r', '("-o "+uplinks[0]+" ") in r')
    # Stock releases differ in MTU and in how they forward the secondary port.
    # Preserve the live MTU on the temporary TUN, without editing the saved profile.
    code = code.replace('link["mtu"]==1420', '1280<=link["mtu"]<=1420')
    code = code.replace('dict(index=link["ifindex"],conf=', 'dict(index=link["ifindex"],mtu=link["mtu"],conf=')
    code = code.replace('D,"mtu","1420","up"', 'D,"mtu",str(state["mtu"]),"up"')
    code = code.replace('"--dport 52443" in r and "-j REDIRECT" in r and "--to-ports 51443" in r',
                        '"--dport 52443 " in r and ("-j REDIRECT --to-ports 51443" in r or '
                        '("-i "+uplinks[0]+" " in r and r.endswith("-j DNAT --to-destination :51443")))')
    # The manager holds the same shared lock across the systemd start. Writers
    # (upgrades, restore) still require exclusive access. Peer locks stay exclusive.
    code = code.replace("def lock(path,blocking=False):", "def lock(path,blocking=False,shared=False):")
    code = code.replace("fd,fcntl.LOCK_EX|", "fd,(fcntl.LOCK_SH if shared else fcntl.LOCK_EX)|")
    code = code.replace('lock(Path("/run/"+name+".lock"))',
                        'lock(Path("/run/"+name+".lock"),shared=name=="az-hub-components")')
    if vpn:
        for old, new in (('ROOT/"wg"', 'ROOT/"wg-vpn"'), ('ROOT/"wg.py"', 'ROOT/"wg-vpn.py"'),
                         ("az-hub-whatsapp-wg", "az-hub-whatsapp-wg-vpn"),
                         ("wireguard/antizapret.", "wireguard/vpn."), ("wg-quick@antizapret", "wg-quick@vpn"),
                         ('"antizapret","azwa20old"', '"vpn","vpnwa21old"'), ("10.29.8.", "10.28.8."),
                         ("52443", "52080"), ("51443", "51080")):
            if old not in code:
                raise ValueError(old)
            code = code.replace(old, new)
    code = with_counters(code)
    compile(code, "wg.py", "exec")
    return code.encode()


def launcher():
    # Runs as Xray's DynamicUser. A changed upstream always takes precedence.
    return f"""import hashlib
import os
from pathlib import Path
import sys

original = Path("/opt/antizapret-vless/current/xray")
alternate = Path("/{assets.PACK}/xray")
binary = original
try:
    if (hashlib.sha256(original.read_bytes()).hexdigest() == "{assets.XRAY}" and
            hashlib.sha256(alternate.read_bytes()).hexdigest() == "{assets.HASHES["xray"]}"):
        binary = alternate
except OSError:
    pass
os.execv(binary, [str(binary), *sys.argv[1:]])
""".encode()


def prepare(lab, target):
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        stage = Path(tmp) / "pack"
        stage.mkdir()
        for name, origin in INPUTS.items():
            (stage / name).write_bytes((lab / origin).read_bytes())
        for vpn, name in enumerate(("wg.py", "wg-vpn.py")):
            (stage / name).write_bytes(controller(lab, vpn))
        (stage / "xray_start.py").write_bytes(launcher())
        wide = lab / ".cache/udp21"
        if wide.is_dir():
            (stage / "udp21").mkdir()
            for name in assets.UDP21_HASHES:
                (stage / "udp21" / name).write_bytes((wide / name).read_bytes())
        assets.verify(stage, trusted=False, bundle=True)
        if target.exists():
            assets.refresh_pack(target, stage, trusted=False, bundle=True)
            if wide.is_dir() and not (target / "udp21").exists():
                (stage / "udp21").rename(target / "udp21")
        else:
            stage.rename(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    parser.add_argument("--out", type=Path, default=REPO / "calls-linux-amd64")
    args = parser.parse_args()
    prepare(args.build_dir, args.out)
    print("Пакет звонков проверен и готов к установке.")
