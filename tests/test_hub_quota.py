import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_access as access
import az_clients as hub
import az_quota as quota
import awg_stats as stats


class Budget(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/hub.STORE
        self.path.parent.mkdir(parents=True)
        self.pki = self.root/"etc/openvpn/easyrsa3/pki"
        self.pki.mkdir(parents=True)
        (self.pki/"ca.crt").write_text("issuer")
        self.index = self.pki/"index.txt"
        self.index.write_text("V\t350101000000Z\t\t01\tunknown\t/CN=alice\n")
        wg = self.root/"etc/wireguard/vpn.conf"
        wg.parent.mkdir(parents=True)
        wg.write_text("# Client = wire\n[Peer]\nPublicKey = AAA\nAllowedIPs = 10.77.1.5/32\n")
        self.state = self.root/"etc/antizapret-vless/state.json"
        self.state.parent.mkdir()
        self.state.write_text(json.dumps(dict(users=dict(proxy=dict(az="a",vpn="b",expires=0)))))
        for key,value in dict(DB_PATH=str(self.path.parent/"stats.db"),IFACES=[],OVPN_PKI=str(self.pki),
                              OVPN_RUN=str(self.root/"run"),OVPN_STATUS_DIR=str(self.root/"logs")).items():
            cm=patch.object(stats,key,value)
            cm.start()
            self.addCleanup(cm.stop)
        names=patch.object(stats,"load_names",return_value={})
        names.start()
        self.addCleanup(names.stop)
        stats.init_db()
        self.ids = {c["name"]:c["id"] for c in self.call("list")["clients"]}
        self.key = self.ids["alice"]

    def call(self,*args):
        return hub.request(self.root,*args)

    def apply(self,op,arg,key=None):
        args=(op,key or self.key,arg)
        return self.call(*args,self.call(*args)["confirm"])

    def show(self):
        return self.call("show",self.key)

    def poll(self,*entries):
        with patch.object(stats,"parse_openvpn_status",return_value=entries):
            stats.poll(fast=True)

    def session(self,port,rx,tx,start="100",cid="1",tunnel="vpn-udp"):
        return dict(cn="alice",remote="1.2.3.4:"+str(port),ip="1.2.3.4",rx=rx,tx=tx,since=start,cid=cid,tunnel=tunnel)

    def refresh(self):
        self.assertEqual(quota.refresh(self.root,self.path),[])

    def test_formats(self):
        legacy = "OpenVPN CLIENT LIST\nCommon Name,Real Address,Bytes Received,Bytes Sent,Connected Since\nalice,1.2.3.4:53,10,20,2026-01-02 00:00:00\nROUTING TABLE"
        self.assertEqual(next(stats.ovpn_rows("vpn",legacy))["rx"],10)
        text = ("HEADER,CLIENT_LIST,Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Client ID\n"
                "CLIENT_LIST,alice,[2001:db8::1]:54,20,30,time,123,7\nEND")
        for sample in (text,text.replace(",","\t")):
            row,=stats.ovpn_rows("vpn",sample)
            self.assertEqual((row["ip"],row["since"],row["cid"]),("2001:db8::1","123","7"))

    def test_sessions_and_reissue(self):
        one,two=self.session(1,100,200),self.session(2,50,5)
        self.poll(one,two)
        self.poll(two,one)
        self.poll(dict(one,rx=110),dict(two,tx=0))
        self.poll(self.session(1,200,300,cid="2"),self.session(1,3,4,tunnel="antizapret-tcp"))
        old,=self.show()["traffic"].values()
        self.assertEqual((old["up"],old["down"],old["today_up"]),(363,509,363))
        self.index.write_text(self.index.read_text().replace("V\t","R\t")+"V\t350101000000Z\t\t02\tunknown\t/CN=alice\n")
        self.poll(self.session(1,2,4))
        keys=[c["id"] for c in self.call("list")["clients"] if c["name"]=="alice" and c["id"]!=self.key]
        self.assertEqual(next(iter(self.call("show",keys[0])["traffic"].values()))["total"],6)
        self.assertEqual(next(iter(self.show()["traffic"].values()))["total"],872)

    def test_legacy_handover(self):
        self.poll(self.session(1,100,200))
        with stats.db() as db:
            for t in ("ovpn_sessions","ovpn_started","ovpn_owner"):
                db.execute("DELETE FROM "+t)
        self.poll(self.session(1,105,205))
        self.assertEqual(next(iter(self.show()["traffic"].values()))["total"],310)

    def test_all_protocols(self):
        self.apply("merge",self.ids["wire"])
        self.apply("merge",self.ids["proxy"])
        identity=next(r["traffic_id"] for r in self.show()["profiles"] if r["source"]=="vless")
        self.poll(self.session(1,100,100))
        with stats.db() as db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',100,200)")
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",(identity,"az","2026-01-02",100,200,0))
        self.assertNotIn("budget",self.show())
        self.apply("budget","0,000001")
        self.assertEqual(self.show()["budget"]["used"],0)
        self.poll(self.session(1,400,200))
        with stats.db() as db:
            db.execute("UPDATE totals SET rx_life=300,tx_life=400 WHERE pubkey='AAA'")
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",(identity,"vpn","2026-01-03",150,150,0))
        self.refresh()
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],1100)
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","+7")
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","pause")
        self.apply("budget","+1.5")
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","resume")
        self.assertFalse(hub.closed(self.show()))
        self.apply("budget","0")
        self.poll(self.session(1,700,400))
        self.apply("budget","2")
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],1100)
        self.apply("budget","reset")
        self.assertEqual(self.show()["budget"]["used"],0)
        self.assertEqual(sum(r["total"] for r in self.show()["traffic"].values()),2400)

    def test_merge_and_split(self):
        self.apply("budget","1")
        self.poll(self.session(1,30,40))
        self.apply("budget","2",self.ids["wire"])
        with stats.db() as db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',4,5)")
        self.apply("merge",self.ids["wire"])
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],79)
        wire=next(r["ref"] for r in self.show()["profiles"] if r["source"]=="wg/vpn")
        self.apply("detach",wire)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],79)
        self.assertTrue(hub.closed(next(c for c in self.call("list")["clients"] if c["name"]=="wire")))

    def test_firewall_and_release(self):
        self.key=self.ids["wire"]
        self.apply("budget","0.000001")
        with stats.db() as db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',1000,100)")
        calls=[]
        def nft(*args,**kw):
            calls.append(kw.get("data",""))
            return ""
        self.assertFalse(access.sync(self.root,nft)["errors"])
        self.assertTrue(hub.closed(self.show()))
        self.assertIn("10.77.1.5 drop","".join(calls))
        self.apply("budget","+1")
        self.assertFalse(hub.closed(self.show()))

    def test_invalid(self):
        for value in ("-1","1e9","nan","2,3.4","++1","0.0000000001",""):
            with self.assertRaises(ValueError):
                self.call("budget",self.key,value)


if __name__=="__main__":
    unittest.main()
