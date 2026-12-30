"""MTProxyL manager compatibility, including a simulated read-only bind mount."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sys
import tomllib
import unittest
from unittest.mock import patch
import zipfile

import test_mtproxyl as fx
import az_approval
import az_bot_components as worker
import az_mt_docker as docker
import az_mt_selfmask as site
import az_mt_store as store
import az_mt_users as users
import az_mtproxyl as proxy
import component_bundle

ROOT = Path(__file__).resolve().parents[1]
CID = "d" * 64
GROUP = f"/system.slice/docker-{CID}.scope"
NOTIFY = docker.reload_config
INVOKE = site._invoke


class Manager(unittest.TestCase):
    def setUp(self):
        self.fx = fx.Adoption()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.root = self.fx.root


class Docker(Manager):
    def setUp(self):
        super().setUp()
        self.fx.settings.write_text(fx.SETTINGS.replace("binary", "docker"))
        self.config = self.root / proxy.DOCKER_CONFIG
        self.fx.put(self.config, fx.CONFIG.replace("[server]", '[general.links]\nshow=["private_client"]\n[server]')
                    + '\n[censorship]\ntls_domain = "mask.test"\n')
        self.original = self.config.read_bytes()
        self.original_inode = self.config.stat().st_ino
        self.db = self.root/store.DB
        self.fx.put(self.db, f"private_client|{fx.SECRET}|123|true|0|0|0|0|||\n", 0o600)
        self.fx.put(self.root / proxy.DOCKER_VERSION, "3.5.17\n")
        self.fx.put(self.root / "proc/321/cgroup", "0::" + GROUP + "\n")
        self.fx.put(self.root / "proc/321/cmdline", "/usr/local/bin/telemt\0/etc/telemt.toml\0")
        self.wg = self.root/"etc/wireguard/antizapret.conf"
        self.fx.put(self.wg,"# Client = alice\n[Peer]\nPublicKey = fixture1\n")
        self.key, = users.cards.cards(users.inventory.inspect(self.root), {})
        self.inspect = [CID, "/mtproxyl", True, False, False, 321, "start", "sha256:" + "1"*64,
                        "mtproxyl-telemt:3.5.17", "host",
                        [dict(Source="/opt/mtproxyl/mtproxy/config.toml", Type="bind", RW=False,
                              Destination="/etc/telemt.toml")], ["/etc/telemt.toml"]]
        self.group = GROUP
        self.notify = self.enterContext(patch.object(docker, "reload_config"))
        self.enterContext(patch.object(proxy,"_query",side_effect=self.probe))
        self.connections = 0
        self.manifest = b"/etc/telemt.toml"
        self.enterContext(patch.object(users.engine,"_request",side_effect=self.response))

    def probe(self, root, *args):
        if args == docker.INSPECT:
            return json.dumps(self.inspect)
        if args[0] == "/usr/bin/systemctl":
            return self.fx.probe(root, *args)
        self.assertEqual(args[:3], ("/usr/bin/ss","-Hltn","--cgroup"))
        return f"LISTEN 0 128 *:4443 *:* cgroup:{self.group}\n"

    def revision(self):
        digest = hashlib.sha256(b"telemt-config-manifest-v1\0")
        for part in (self.manifest, self.config.read_bytes()):
            digest.update(len(part).to_bytes(8,"little"))
            digest.update(part)
        return digest.hexdigest()

    def response(self, root, info, doc, path):
        if path.startswith("/v1/config/"):
            return dict(revision=self.revision(),data=dict(sections=["access"],desired_status="valid",
                        runtime_sample_current=True,comparison=dict(status="published_match"),
                        desired_revision=self.revision()))
        self.assertEqual(path,"/v1/users")
        active=tomllib.loads(self.config.read_text())["access"]["users"]
        return dict(revision=self.revision(),data=[dict(username=name, enabled=True, in_runtime=True, current_connections=self.connections,
                    total_octets=getattr(self, "octets", {}).get(name),
                    links={"tls":["tg://proxy?server=192.0.2.1&port=4443&secret=ee"+value+b"mask.test".hex()]})
                        for name,value in active.items()])

    def stock_image(self):
        (self.root / proxy.DOCKER_VERSION).unlink()
        self.inspect[8] = "mtproxyl-telemt:3.5.13-d3de986"
        def api(root, info, doc, path):
            revision = self.revision()
            if path == "/v1/config/state?sections=access":
                raise users.engine._NoState("404")
            if path == "/v1/system/info":
                return dict(revision=revision, data=dict(version="3.5.13",config_path="/etc/telemt.toml",
                                                        config_hash=revision))
            if path == "/v1/stats/summary":
                return dict(revision=revision, data=dict(configured_users=len(doc["access"]["users"])))
            self.assertEqual(path, "/v1/users")
            return self.response(root, info, doc, path)
        self.enterContext(patch.object(users.engine, "_request", side_effect=api))
        return api

    def adopt(self):
        view, ticket = proxy.plan(self.root)
        self.assertIn("Docker", view["text"])
        self.assertNotIn(fx.SECRET, str(view))
        self.assertEqual(proxy.adopt(self.root, ticket)["state"],"managed")

    def cli(self, op="view", user="", ticket=""):
        return users.console(self.root, self.key, op, user, ticket)

    def apply(self, op, user=""):
        return self.cli(op, user, self.cli(op, user)["confirm"])

    def test_stock_preloaded_image_without_version_file(self):
        self.stock_image()
        self.assertIn("Telemt 3.5.13-d3de986", proxy.status(self.root)["text"])
        self.adopt()
        created = self.apply("create")["binding"]
        link = self.cli("link", created)["link"]
        self.apply("disable", created)
        self.apply("enable", created)
        self.assertEqual(link, self.cli("link", created)["link"])
        self.apply("delete", created)
        self.assertEqual(self.config.stat().st_ino, self.original_inode)
        self.assertFalse((self.root / proxy.DOCKER_VERSION).exists())
        self.fx.put(self.root / proxy.DOCKER_VERSION, "3.5.13-d3de986\n")
        self.assertEqual(proxy.status(self.root)["state"], "changed")
        self.adopt()
        for version in ("3.5.13-aaaaaaa", "", "3.5.17"):
            (self.root / proxy.DOCKER_VERSION).write_text(version)
            self.assertEqual(proxy.status(self.root)["state"], "blocked")

    def test_stock_image_requires_matching_live_users_and_revisions(self):
        api = self.stock_image()
        for route, key, value in (("system/info", "config_path", "/tmp/file"),
                                  ("system/info", "config_hash", "old"),
                                  ("stats/summary", "configured_users", 2),
                                  ("stats/summary", "configured_users", True),
                                  ("users", "in_runtime", False),
                                  ("users", "username", "other"),
                                  *((endpoint, "revision", "old") for endpoint in
                                    ("system/info", "stats/summary", "users"))):
            def stale(root, info, doc, path, route=route, key=key, value=value):
                result = api(root, info, doc, path)
                if path == "/v1/" + route:
                    if key == "revision":
                        result[key] = value
                    elif route == "users":
                        result["data"][0][key] = value
                    else:
                        result["data"][key] = value
                return result
            with self.subTest(route=route, key=key, value=value), patch.object(users.engine, "_request", side_effect=stale):
                self.assertEqual(proxy.status(self.root)["state"], "blocked")
        self.assertFalse(self.fx.marker.exists())

    def test_capabilities_instead_of_version_numbers(self):
        self.stock_image()
        for tag in ("2.9.4", "v4.10.0-rc.2", "latest", "2027.1-custom"):
            self.inspect[8] = "mtproxyl-telemt:" + tag
            self.assertEqual(proxy.status(self.root)["state"], "external")
        self.inspect[8] = "ghcr.io/liafanx/mtproxyl-telemt:3.5.13-d3de986"
        self.adopt()

    def test_no_downgrade_on_api_failure_or_malformed_image(self):
        (self.root / proxy.DOCKER_VERSION).unlink()
        for tag in ("", "3.5.13/other", "3.5.13-d3de986:extra", "3.5.13-d3de986\n"):
            self.inspect[8] = "mtproxyl-telemt:" + tag
            self.assertEqual(proxy.status(self.root)["state"], "blocked")
        for tag in ("3.5.17", "3.5.13-d3de986"):
            self.inspect[8] = "mtproxyl-telemt:" + tag
            with patch.object(users.engine, "_request", side_effect=proxy.Refused("invalid")) as request:
                status = proxy.status(self.root)
                self.assertEqual(status["state"], "blocked")
                self.assertIn("MTProxyL обнаружен", status["text"])
                self.assertFalse(status["can_adopt"])
                self.assertEqual([x.args[-1] for x in request.call_args_list], ["/v1/config/state?sections=access"])

    def test_proxy_octets_are_optional_display_only_and_scoped_to_the_verified_binding(self):
        self.adopt()
        opt, = users.console(self.root, self.key, "view")["choices"]
        binding = self.apply("bind", opt["id"])["binding"]
        original = self.fx.snapshot()
        before = users.console(self.root, self.key, "view")
        name, = tomllib.loads(self.config.read_text())["access"]["users"]
        for value in (None, -1, 2**64, "1024", True, {}, []):
            self.octets = {name: value}
            self.assertEqual(users.console(self.root, self.key, "view"), before)
        self.octets = {name: 1024**2}
        self.assertIn("Счётчик прокси · 1 МБ · отдельно от квоты VPN",
                      users.console(self.root, self.key, "view")["text"])
        self.octets[name] = 0
        self.assertIn("Счётчик прокси · 0 Б", users.console(self.root, self.key, "view")["text"])
        self.assertEqual(original, self.fx.snapshot())
        self.apply("unbind", binding)
        self.assertNotIn("Счётчик прокси", users.console(self.root, self.key, "view")["text"])

    def test_existing_link_roles_and_mounted_file_lifecycle(self):
        before=self.fx.snapshot()
        self.adopt()
        self.assertEqual(self.fx.snapshot(),before)
        with self.config.open("rb") as mounted:
            opt,=users.console(self.root,self.key,"view")["choices"]
            old=self.apply("bind",opt["id"])["binding"]
            self.assertIn(fx.SECRET,users.console(self.root,self.key,"link",old)["link"])
            self.apply("unbind",old)
            created=self.apply("create")["binding"]
            self.assertEqual(mounted.read(),self.config.read_bytes())
            self.assertEqual(self.config.stat().st_mode & 0o777, 0o644)
            old_link=users.console(self.root,self.key,"link",created)["link"]
            self.connections=1
            with self.assertRaises(proxy.Refused):
                self.apply("disable",created)
            self.connections=0
            self.apply("disable",created)
            self.apply("enable",created)
            self.assertEqual(old_link,users.console(self.root,self.key,"link",created)["link"])
            self.apply("delete",created)
            self.assertEqual(self.original_inode,self.config.stat().st_ino)
            self.assertEqual(tomllib.loads(self.config.read_text()), tomllib.loads(self.original.decode()))
            self.assertEqual(self.fx.config.read_text(),fx.CONFIG)
            self.assertEqual(self.db.read_text(),f"private_client|{fx.SECRET}|123|true|0|0|0|0|||\n")
            self.assertEqual(self.notify.call_count, 4)

    def test_only_hup_current_process_and_close_the_pidfd(self):
        argv = self.root, 4443, docker.runtime(self.root, 4443)
        with patch.object(os, "pidfd_open", return_value=3210) as opened, \
             patch.object(signal, "pidfd_send_signal") as send, patch.object(os, "close") as closed:
            with self.assertRaises(proxy.Refused):
                NOTIFY(*argv)
            opened.assert_not_called()
            with patch.object(docker, "runtime", return_value=argv[2]):
                NOTIFY(Path("/"), *argv[1:])
            opened.assert_called_once_with(321)
            send.assert_called_once_with(3210, signal.SIGHUP)
            closed.assert_called_once_with(3210)
            with patch.object(docker, "runtime", return_value="another"), self.assertRaises(proxy.Refused):
                NOTIFY(Path("/"), *argv[1:])
            self.assertEqual(send.call_count, 1)
            self.assertEqual(closed.call_count, 2)

    def test_untrusted_or_changed_container_and_mount_are_blocked(self):
        raw=deepcopy(self.inspect)
        for pos,value in ((0,"Z"*64),(1,"/another"),(2,False),(3,True),(4,True),(5,1),(8,"unknown:3.5.17"),
                          (9,"bridge"),(10,[]),(11,["/tmp/file"])):
            with self.subTest(field=pos):
                self.inspect=deepcopy(raw)
                self.inspect[pos]=value
                self.assertFalse(proxy.status(self.root)["can_adopt"])
        for attr,value in (("Source","/tmp/other"),("RW",True),("Type","volume")):
            self.inspect=deepcopy(raw)
            self.inspect[10][0][attr]=value
            self.assertEqual(proxy.status(self.root)["state"],"blocked")
        self.inspect=raw
        self.group="/user.slice/wrong"
        self.assertEqual(proxy.status(self.root)["state"],"blocked")
        self.group=GROUP
        ticket=proxy.plan(self.root)[1]
        self.inspect[6]="started again"
        with self.assertRaises(proxy.Refused):
            proxy.adopt(self.root,ticket)
        self.manifest=b"/opt/mtproxyl/mtproxy/config.toml"
        self.assertEqual(proxy.status(self.root)["state"],"blocked")
        self.assertFalse(self.fx.marker.exists())

    def test_failed_publication_rolls_back_without_detaching_file(self):
        self.adopt()
        before=self.fx.snapshot()
        original_wait=store.wait
        def fail(root,info,raw):
            if raw.encode()!=self.original:
                raise proxy.Refused("no publication")
            return original_wait(root,info,raw)
        with patch.object(store,"wait",side_effect=fail),self.assertRaisesRegex(proxy.Refused,"восстановлены"):
            self.apply("create")
        self.assertEqual(self.config.stat().st_ino,self.original_inode)
        self.assertEqual({n:v[:2] for n,v in before.items()},{n:v[:2] for n,v in self.fx.snapshot().items()})
        self.assertFalse((self.root/store.PENDING).exists())

    def test_interrupted_shrink_recover_and_foreign_change(self):
        self.adopt()
        uid=self.apply("create")["binding"]
        saved=self.config.read_bytes()
        with patch.object(os,"ftruncate",side_effect=KeyboardInterrupt),self.assertRaises(KeyboardInterrupt):
            self.apply("disable",uid)
        interrupted=self.config.read_bytes()
        self.assertNotEqual(saved,interrupted)
        self.assertEqual(len(saved),len(interrupted))
        self.config.write_bytes(interrupted+b"# external\n")
        with self.assertRaises(proxy.Refused):
            store.rollback(self.root)
        self.assertEqual(self.config.read_bytes(),interrupted+b"# external\n")
        self.config.write_bytes(interrupted)
        store.rollback(self.root)
        self.assertEqual(self.config.read_bytes(),saved)
        self.assertEqual(self.config.stat().st_ino,self.original_inode)
        self.assertFalse((self.root/store.PENDING).exists())

    def test_short_write_before_and_beyond_original_end(self):
        self.adopt()
        write = os.pwrite
        for count in (len(self.original) // 2, len(self.original) + 1):
            def short(fd, data, offset, limit=count):
                return write(fd, data[:limit] if data != self.original else data, offset)
            with self.subTest(count=count), patch.object(os, "pwrite", side_effect=short), \
                    self.assertRaisesRegex(proxy.Refused, "восстановлены"):
                self.apply("create")
            self.assertEqual(self.config.read_bytes(), self.original)
            self.assertEqual(self.config.stat().st_ino, self.original_inode)
            self.assertFalse((self.root/store.PENDING).exists())

    def test_changed_existing_link_and_interrupted_rollback_before_reload(self):
        self.adopt()
        wait = store.wait
        def unexpected(*args):
            rows = wait(*args)
            rows["private_client"]["link"] = "changed"
            return rows
        self.notify.side_effect = [None, KeyboardInterrupt]
        with patch.object(store, "wait", side_effect=unexpected), self.assertRaises(KeyboardInterrupt):
            self.apply("create")
        self.assertEqual(self.config.read_bytes(), self.original)
        self.assertTrue((self.root/store.PENDING).exists())
        self.notify.side_effect = None
        with patch.object(users.engine, "applied", side_effect=[False, True]):
            store.rollback(self.root)
        self.assertEqual(self.notify.call_count, 3)
        self.assertFalse((self.root/store.PENDING).exists())

    def test_no_follow_replaced_file_or_hardlink(self):
        pin=docker.identity(self.config)
        other=self.config.with_suffix(".old")
        self.config.rename(other)
        self.config.write_bytes(self.original)
        with self.assertRaises(proxy.Refused):
            docker.publish(self.config,self.original.decode(),"changed",pin)
        os.link(self.config,self.config.with_suffix(".copy"))
        with self.assertRaises(proxy.Refused):
            docker.identity(self.config)
        self.assertEqual(self.config.read_bytes(),self.original)


class Themes(Manager):
    @classmethod
    def setUpClass(cls):
        cls.bundle=component_bundle.build(ROOT)

    def setUp(self):
        super().setUp()
        bundle=self.root/site.BUNDLE
        bundle.write_bytes(self.bundle)
        bundle.chmod(0o600)
        home=self.root/site.HOME
        home.parent.mkdir(parents=True)
        home.write_bytes((ROOT/"vless/home-coffee.html").read_bytes())
        self.fx.put(home.with_name("private"),fx.SECRET,0o600)
        self.fx.put(self.root / "etc/az-hub/page.json", '{"base":"https://demo.example:443/connect"}')
        for path in (site.SCRIPT, proxy.BASE/"lib/selfmask.sh", site.PQ/"bin/openssl", site.PQ/"sbin/nginx"):
            self.fx.put(self.root/path,"dummy",0o755)
        (self.root/"var/www").mkdir(parents=True,exist_ok=True)
        self.fx.put(self.fx.config,fx.CONFIG+'\n[censorship]\ntls_domain = "private.test"\n')
        self.fx.put(self.root/store.DB,f"private_client|{fx.SECRET}|123|true|0|0|0|0|||\n",0o600)
        self.mask=self.root/site.CONF
        self.fx.put(self.mask,"SELFMASK_CERT_MODE='selfsigned'\nSELFMASK_ENABLED='false'\n")
        self.users=self.enterContext(patch.object(site.engine,"users",return_value={"a":{"connections":0}}))
        self.invoke=self.enterContext(patch.object(site,"_invoke",side_effect=self.command))
        self.adopt()
        self.owner="nginx.service"
        self.busy=False
        self.online=False
        def probe(root,cmd,*args):
            if cmd=="/usr/bin/ss" and "established" in args:
                return "ESTAB" if self.online else ""
            if cmd=="/usr/bin/ss" and args[-1] != "sport = :4443":
                if args[-1] in ("sport = :8444","sport = :9444") and not self.busy:
                    return ""
                owner = self.owner if args[-1] == "sport = :443" else "private-host-name.service"
                return f"LISTEN cgroup:/system.slice/{owner}\n"
            return self.fx.probe(root,cmd,*args)
        self.enterContext(patch.object(proxy,"_query",side_effect=probe))

    def adopt(self):
        proxy.adopt(self.root,proxy.plan(self.root)[1])

    def command(self,root,op,*args):
        conf=site._settings(root)
        vals={k:v for k,v in conf.items() if k.startswith("SELFMASK_")}
        if op=="set":
            vals[args[0]]=args[1]
        else:
            self.assertIn(op,("apply","disable"))
            enable=op=="apply"
            vals.update(SELFMASK_ENABLED=str(enable).lower(),SELFMASK_PREV_SAVED=str(enable).lower(),
                        SELFMASK_PREV_DOMAIN=conf["PROXY_DOMAIN"] if enable else "")
            name=conf["SELFMASK_DOMAIN" if enable else "SELFMASK_PREV_DOMAIN"]
            self.fx.settings.write_text(self.fx.settings.read_text().replace(conf["PROXY_DOMAIN"],name))
            self.fx.config.write_text(fx.CONFIG+f'\n[censorship]\ntls_domain = "{name}"\n'+
                                      ('mask = true\nmask_host = "127.0.0.1"\nmask_port = 8444\n' if enable else ""))
        self.mask.write_text("".join(f"{key}='{value}'\n" for key,value in vals.items()))

    def call(self,mode="",ticket="",uid=42):
        return worker.respond(self.root,json.dumps(dict(actor=uid,op="mt_selfmask",mode=mode,confirm=ticket)).encode())

    def switch(self,mode):
        return self.call(mode,self.call(mode)["confirm"])

    def test_only_active_home_and_exact_previous_domain(self):
        original=self.fx.snapshot()
        data=self.call()
        self.assertEqual(data["mode"],"on")
        self.assertNotIn("choices",data)
        self.assertIn("Первая чашка",data["text"])
        self.assertIn("TCP 80 · есть слушатель",data["text"])
        self.assertIn("TCP 443 · есть слушатель · nginx",data["text"])
        self.assertNotIn("private-host-name",data["text"])
        self.assertIn("TCP 8444 · слушателей не найдено",data["text"])
        plan=self.call("on")
        self.assertIn("Сменится домен",plan["text"])
        self.assertNotIn(fx.SECRET,str(plan))
        self.assertEqual(original,self.fx.snapshot())
        self.assertFalse((self.root/site.EXPORT).exists())
        self.assertIn("demo.example",self.call("on",plan["confirm"])["text"])
        self.assertEqual(self.call()["mode"],"off")
        self.assertIn("private.test",self.call()["text"])
        (self.root/site.HOME).unlink()
        with self.assertRaises((ValueError,FileNotFoundError)):
            self.call("on",plan["confirm"])
        with self.assertRaises(proxy.Refused):
            self.call("on")
        self.assertIn("private.test",self.switch("off")["text"])
        self.assertEqual(proxy.status(self.root)["state"],"managed")
        self.assertEqual(site._settings(self.root)["PROXY_DOMAIN"],"private.test")
        self.assertEqual([c.args[1] for c in self.invoke.call_args_list],["set","set","apply","disable"])

    def test_public_only_all_themes_and_idempotence(self):
        for name in site.THEMES:
            (self.root/site.HOME).write_bytes((ROOT/f"vless/{name}.html").read_bytes())
            self.switch("on")
            target=self.root/site._settings(self.root)["SELFMASK_SITE_SOURCE"].lstrip("/")
            pages={f.relative_to(target).as_posix():f.read_bytes() for f in target.rglob("*") if f.is_file()}
            self.assertEqual(len(pages),6)
            self.assertTrue({"index.html","404.html","favicon.svg"}<=pages.keys())
            for content in pages.values():
                self.assertNotIn(fx.SECRET.encode(),content)
                for link in re.findall(rb'href="([^"]+)"',content):
                    self.assertTrue(link==b"/" or link.startswith(b"#") or link.decode()[1:] in pages)
            stat=(target/"index.html").stat()
            self.switch("off")
            self.switch("on")
            again=(target/"index.html").stat()
            self.assertEqual((stat.st_ino, stat.st_mtime_ns), (again.st_ino, again.st_mtime_ns))
            self.switch("off")

    def test_ports_activity_drift_and_missing_previous(self):
        ticket=self.call("on")["confirm"]
        self.owner="az-vless.service"
        with self.assertRaises(proxy.Refused):
            self.call("on",ticket)
        self.busy=True
        with self.assertRaisesRegex(proxy.Refused,"порты"):
            self.call("on")
        self.busy=False
        self.online=True
        with self.assertRaisesRegex(proxy.Refused,"подключения"):
            self.call("on")
        self.online=False
        self.users.return_value["a"]["connections"]=1
        with self.assertRaisesRegex(proxy.Refused,"подключения"):
            self.call("on")
        self.users.return_value["a"]["connections"]=0
        self.invoke.assert_not_called()
        self.switch("on")
        self.mask.write_text(self.mask.read_text().replace("private.test",""))
        self.adopt()
        with self.assertRaisesRegex(proxy.Refused,"прежний домен"):
            self.call("off")

    def test_read_only_preview_preserves_domains_and_ticket_when_not_ready(self):
        import az_console as ui
        ticket = self.call("on")["confirm"]
        pending = self.root / "run/az-hub/components/42"
        original = pending.read_bytes()
        self.online = True
        self.mask.write_text("SELFMASK_CERT_MODE='letsencrypt'\n")
        self.adopt()
        (self.root/site.PQ/"sbin/nginx").unlink()
        before = self.fx.snapshot()
        data = self.call()
        self.assertEqual((data["button"],data["mode"]),("Обновить статус",""))
        for label in ("private.test","demo.example","Сменится домен","TCP 80","external","PQ nginx","подключения"):
            self.assertIn(label,data["text"])
        self.assertNotIn("confirm",data)
        self.assertNotIn(ticket,str(data))
        with patch.object(ui,"choose",side_effect=[1,0]),patch.object(ui,"approve") as approve:
            site.console(self.root)
            approve.assert_not_called()
        self.assertEqual(before,self.fx.snapshot())
        self.assertEqual(original,pending.read_bytes())
        self.assertFalse((self.root/site.EXPORT).exists())
        self.invoke.assert_not_called()

    def test_selfmask_warns_before_secure_links_are_lost(self):
        self.fx.config.write_text(self.fx.config.read_text().replace("tls = true","tls = true\nsecure = true"))
        self.adopt()
        plan=self.call("on")
        self.assertIn("Secure (dd)",plan["text"])
        self.assertIn("FakeTLS (ee)",plan["text"])
        self.assertNotIn(fx.SECRET,plan["text"])

    def test_permissions_confirmation_drift_and_conflicts(self):
        for mode in ("../../root","home","toggle",True):
            with self.assertRaises(ValueError):
                self.call(mode)
        with self.assertRaises(PermissionError):
            self.call("on",uid=43)
        ticket=self.call("on",uid=44)["confirm"]
        self.fx.roles.write_text('{"owner":42,"ids":[]}')
        with self.assertRaises(PermissionError):
            self.call("on",ticket,44)
        ticket=self.call("on")["confirm"]
        self.fx.show["InvocationID"]="b"*32
        with self.assertRaises(proxy.Refused):
            self.call("on",ticket)
        self.assertFalse((self.root/site.EXPORT).exists())
        az_approval.configure(self.root,"components:on")
        plan=self.call("on")
        with self.assertRaises(PermissionError):
            self.call("on",plan["confirm"])
        with patch("builtins.input",return_value=plan["approval"]),patch("builtins.print") as output:
            az_approval.cli(self.root,plan["approval"])
        self.assertIn("Selfmask",str(output.call_args_list))
        self.call("on",plan["confirm"])
        self.assertEqual(self.call()["mode"],"off")

    def test_conflicts_no_automatic_port_takeover(self):
        target=self.root/site.SITE[1:]
        target.mkdir()
        foreign=target/"private.txt"
        foreign.write_text("owner")
        with self.assertRaisesRegex(proxy.Refused,"сторонние"):
            self.call("on")
        self.assertEqual(foreign.read_text(),"owner")
        self.mask.write_text("SELFMASK_CERT_MODE='letsencrypt'\n")
        self.adopt()
        with self.assertRaisesRegex(proxy.Refused,"TCP 80"):
            self.call("on")
        self.invoke.assert_not_called()

    def test_domain_and_home_pinned_no_panel_or_foreign_executable(self):
        page=self.root/"etc/az-hub/page.json"
        ticket=self.call("on")["confirm"]
        page.write_text('{"base":"https://other.example/connect"}')
        with self.assertRaisesRegex(proxy.Refused,"изменилось"):
            self.call("on",ticket)
        page.write_text('{"base":"https://user@other.example/connect"}')
        with self.assertRaisesRegex(proxy.Refused,"HTTPS"):
            self.call("on")
        page.write_text('{"base":"https://private.test/connect"}')
        self.assertNotIn("Сменится домен",self.call("on")["text"])
        self.fx.put(self.root/site.PANEL,"PANEL_SELFMASK_ENABLED='true'\n")
        with self.assertRaises(proxy.Refused):
            self.call("on")
        (self.root/site.PANEL).unlink()
        binary=self.root/site.PQ/"sbin/nginx"
        binary.chmod(0o777)
        with self.assertRaises(proxy.Refused):
            self.call("on")
        binary.chmod(0o755)
        os.link(binary,binary.parent/"alias")
        with self.assertRaises(proxy.Refused):
            self.call("on")
        self.invoke.assert_not_called()

    def test_manager_only_receives_confirmation_for_disable(self):
        with patch.object(site.subprocess,"run") as run:
            for args in (("set","SELFMASK_DOMAIN","demo.example"),("apply",),("disable",)):
                INVOKE(Path("/"),*args)
                argv=run.call_args.args[0]
                self.assertEqual(argv[argv.index("--")+1:],["/opt/mtproxyl/mtproxyl.sh","selfmask",*args])
                self.assertEqual(run.call_args.kwargs["input"],b"y\n" if args==("disable",) else b"")
                self.assertIn("--property=ProtectSystem=strict",argv)
                self.assertNotIn("shell",run.call_args.kwargs)
            run.side_effect=OSError("private")
            with self.assertRaisesRegex(proxy.Refused,"статус"):
                INVOKE(Path("/"),"apply")

    def test_manager_must_restore_correct_domain_and_not_change_secrets(self):
        self.switch("on")
        stamp=self.fx.marker.read_bytes()
        self.invoke.side_effect=None
        with self.assertRaisesRegex(proxy.Refused,"статус"):
            self.switch("off")
        self.assertEqual(self.fx.marker.read_bytes(),stamp)
        def unexpected(*args):
            self.command(*args)
            self.fx.config.write_text(self.fx.config.read_text().replace(fx.SECRET,"e"*32))
        self.invoke.side_effect=unexpected
        with self.assertRaisesRegex(proxy.Refused,"статус"):
            self.switch("off")
        self.assertEqual(self.fx.marker.read_bytes(),stamp)

    def test_console_navigation_and_no_current_site(self):
        import az_console as ui
        import az_console_components as cm
        with patch.object(ui,"choose",side_effect=[1,1,1,1,0,0]),patch.object(ui,"approve",side_effect=[False,True]):
            cm.mtproxyl(self.root)
        self.assertEqual(self.call()["mode"],"off")
        self.switch("off")
        (self.root/site.HOME).unlink()
        with self.assertRaisesRegex(proxy.Refused,"Заглушка"):
            site.menu(self.root)
        with patch.object(sys.stdin,"isatty",return_value=False),self.assertRaises(proxy.Refused):
            proxy.cli(self.root,"selfmask")

    def test_no_source_paths_or_zip_traversal(self):
        bundle=self.root/site.BUNDLE
        with zipfile.ZipFile(bundle,"a") as z:
            z.writestr("selfmask/home-coffee/../outside.html","no")
        with self.assertRaises(proxy.Refused):
            site.preview(self.root,"on")
        bundle.write_bytes(b"not a zip")
        with self.assertRaises(proxy.Refused):
            site.preview(self.root,"on")
        self.assertFalse((self.root/site.EXPORT).exists())


if __name__=="__main__":
    unittest.main()
