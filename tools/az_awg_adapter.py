"""Reference for a local panel agent. No server, plugins, shell or AZ Hub imports."""
from dataclasses import dataclass, field
import json
import re
import subprocess

COMMAND = "/usr/local/bin/az-awg"
SERVICES = {"antizapret": ("2", "antizapret"), "vpn": ("2", "vpn"),
            "antizapret3": ("3.1", "antizapret"), "vpn3": ("3.1", "vpn")}
FORMATS = ("conf", "vpn", "conf-qr", "vpn-qr")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")
REF = re.compile(r"[a-f0-9]{64}")


class Unavailable(RuntimeError):
    """Keep the previous inventory. Do not retry writes or clean up by name."""


def require(ok):
    if not ok:
        raise Unavailable("Не удалось подтвердить состояние отдельного AWG. Нужна сверка.")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


@dataclass(frozen=True)
class Service:
    service: str
    version: str
    mode: str
    iface: str
    port: int
    clients: tuple[str, ...]


def parse_status(raw, service=None):
    """Only unfiltered status is allowed as a complete node inventory."""
    try:
        require(0 < len(raw) <= 1024 * 1024)
        obj = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))
        require(isinstance(obj, dict) and type(obj["schema"]) is int and obj["schema"] == 1)
        rows = obj["profiles"]
        require(type(rows) is list and 1 <= len(rows) <= 4)
        result = {}
        for row in rows:
            name, clients = row["service"], row["clients"]
            require(name not in result and SERVICES[name] == (row["version"], row["mode"]))
            require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", row["iface"]))
            require(type(row["port"]) is int and 0 < row["port"] < 65536)
            require(type(clients) is list and all(NAME.fullmatch(c) for c in clients)
                    and len(set(clients)) == len(clients))
            result[name] = Service(name, row["version"], row["mode"], row["iface"], row["port"], tuple(clients))
        require(len({r.port for r in result.values()}) == len({r.iface for r in result.values()}) == len(rows))
        if service is None:
            require(set(result) in ({"antizapret", "vpn"}, {"antizapret3", "vpn3"}, set(SERVICES)))
        else:
            require(set(result) == {service})
        return result
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Unavailable("Не удалось прочитать статус AWG. Сохраните прежний список.") from None


@dataclass(frozen=True)
class Binding:
    node: str
    service: str
    name: str
    device_key: str = field(repr=False)


class Agent:
    """One local node. Supply the panel's live ACL and durable binding store.

    allow(node, action, service, name, device_key) must explicitly return True.
    inventory is node-wide and belongs to the management role. Store the returned
    binding per node + service + name. UI and human logs never need the key.
    """
    def __init__(self, node, allow, remember):
        require(isinstance(node, str) and node and callable(allow) and callable(remember))
        self.node, self.allow, self.remember = node, allow, remember

    def _authorize(self, action, service="", name="", key=""):
        if self.allow(self.node, action, service, name, key) is not True:
            raise PermissionError("Действие не разрешено")

    def _run(self, *args):
        try:
            proc = subprocess.run([COMMAND, *args], stdin=subprocess.DEVNULL, capture_output=True,
                                  env={"LANG": "C.UTF-8", "PATH": "/usr/local/bin:/usr/bin:/bin"}, timeout=125)
        except (OSError, subprocess.SubprocessError):
            raise Unavailable("Команда не завершена. Проверьте состояние профиля.") from None
        require(proc.returncode == 0)
        return proc.stdout

    def _status(self):
        return parse_status(self._run("status", "--json"))

    def inventory(self):
        self._authorize("inventory")
        rows = self._status()
        self._authorize("inventory")
        return rows

    def _service(self, service, name):
        require(service in SERVICES and NAME.fullmatch(name))
        rows = self._status()
        require(service in rows)
        return rows[service]

    def create(self, service, name):
        self._authorize("add", service, name)
        row = self._service(service, name)
        require(not any(c.lower() == name.lower() for c in row.clients))
        self._authorize("add", service, name)
        output = self._run("add", name, service)
        refs = [line for line in output.splitlines() if line.startswith(b"AZ_DEVICE_REF=")]
        require(len(refs) == 1 and re.fullmatch(rb"AZ_DEVICE_REF=[a-f0-9]{64}", refs[0]))
        ref = Binding(self.node, service, name, refs[0].split(b"=")[1].decode("ascii"))
        # Preserve evidence even when the subsequent read or authorization fails.
        self.remember(ref)
        require(name in self._service(service, name).clients)
        self._authorize("add", service, name)
        return ref

    def _bound(self, ref, action):
        require(isinstance(ref, Binding) and ref.node == self.node and REF.fullmatch(ref.device_key))
        fields = (ref.service, ref.name, ref.device_key)
        self._authorize(action, *fields)
        require(ref.name in self._service(ref.service, ref.name).clients)
        self._authorize(action, *fields)
        return ref.name, ref.service, "--device-key", ref.device_key

    def export(self, ref, fmt):
        require(fmt in FORMATS)
        action = "export:" + fmt
        data = self._run("export", *self._bound(ref, action), "--format", fmt)
        require(0 < len(data) <= 4 * 1024 * 1024)
        self._authorize(action, ref.service, ref.name, ref.device_key)
        return data

    def activate(self, ref):
        self._run("activate", *self._bound(ref, "activate"))

    def revoke(self, ref):
        self._run("del", *self._bound(ref, "del"))
        require(ref.name not in self._service(ref.service, ref.name).clients)
