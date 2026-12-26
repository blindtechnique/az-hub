import entry
from profiles import addr, entry_ports, backends, INBOUND, XHTTP

XSOCKET = "az-vless-xhttp.socket"
XPROXY = "az-vless-xhttp.service"
DNS = "az-vless-dns.service"
DNS_OWNER = "# Managed by az-vless (DNS)\n"
DNS_ARGS = ("--keep-in-foreground", "--conf-file=/dev/null", "--pid-file=",
            "--log-facility=-", "--no-hosts", "--no-resolv", "--bind-interfaces",
            "--listen-address=127.0.0.1", "--filter-AAAA", "--cache-size=0", "--local=/invalid/",
            "--server=1.1.1.1", "--server=9.9.9.9")
OWNED = "# Managed by az-vless (XHTTP)\n"

ROOT = "/opt/antizapret-vless/current"
CTL = "/usr/local/bin/az-vless"
ETC = "/etc/antizapret-vless"
NETWORK_POLICY = "ReadOnlyPaths=-/opt/antizapret-awg\nEnvironment=AZ_HUB_HOST_NETNS=1\n"


def proxy_service(c, tag):
    target = "--https-only" if tag == INBOUND and not c["port"] else f"{addr(c, 'transit')}:{backends(c)[tag]}"
    web = f"BindReadOnlyPaths={entry.SOCKET_DIR}:{entry.MOUNT}\n" if tag == INBOUND else ""
    return f"""[Unit]
Requires=az-vless.service
After=az-vless.service
[Service]
DynamicUser=yes
ProtectSystem=strict
LimitNOFILE=65536
{web}ExecStart=/usr/bin/python3 -I {ROOT}/entry.py {target}
NoNewPrivileges=yes
CapabilityBoundingSet=
"""


def units(c):
    sockets = "\n".join(f"ListenStream=0.0.0.0:{port}" for port in entry_ports(c))
    result = {
        "az-vless-net.service": f"""[Unit]
Description=AntiZapret VLESS private network
After=network-online.target antizapret.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
{NETWORK_POLICY}ExecStart={CTL} net-up
ExecStop={CTL} net-down
""",
        DNS: DNS_OWNER + f"""[Unit]
Description=IPv4 resolver for Xray in the VLESS namespace
Requires=az-vless-net.service
After=az-vless-net.service
PartOf=az-vless.service
[Service]
Type=exec
DynamicUser=yes
NetworkNamespacePath=/run/netns/az-vless
ExecStart=/usr/sbin/dnsmasq {' '.join(DNS_ARGS)}
ExecStartPost=/usr/bin/python3 -I {ROOT}/probe.py --local-dns
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
""",
        "az-vless.service": f"""[Unit]
Description=Isolated AntiZapret Xray
Requires=az-vless-net.service {DNS}
After=az-vless-net.service {DNS}
[Service]
DynamicUser=yes
NetworkNamespacePath=/run/netns/az-vless
LoadCredential=config.json:{ETC}/server.json
BindReadOnlyPaths={ETC}/resolv.conf:/etc/resolv.conf
Environment=GODEBUG=netdns=go
ExecStart={ROOT}/xray run -c %d/config.json
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
CapabilityBoundingSet=
[Install]
WantedBy=multi-user.target
""",
        "az-vless-feed.socket": """[Socket]
ListenStream=127.0.0.1:18089
Accept=yes
MaxConnections=16
[Install]
WantedBy=sockets.target
""",
        "az-vless-feed@.service": f"""[Unit]
PartOf=az-vless-feed.socket
[Service]
ExecStart=/usr/bin/python3 -I {ROOT}/feed.py --wait-ready
StandardInput=socket
StandardOutput=socket
StateDirectory=az-hub-hwid
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=tmpfs
BindReadOnlyPaths=-/root/antizapret/client/wireguard -/root/antizapret/client/amneziawg -/root/antizapret/client/openvpn
BindReadOnlyPaths=-/root/antizapret/setup -/root/antizapret/result/mikrotik-wireguard-routes.txt -/root/antizapret/result/tp-link-openvpn-routes.txt
PrivateTmp=yes
RuntimeMaxSec=10
""",
        "az-vless-sync.timer": """[Timer]
OnBootSec=2s
OnUnitActiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
""",
        "az-vless-sync.service": f"""[Unit]
Wants=network-online.target
After=network-online.target antizapret.service
[Service]
Type=oneshot
ReadOnlyPaths=-/opt/antizapret-awg
ExecStart={CTL} sync
""",
    }
    if entry_ports(c):
        label = "Public Reality TCP listener" if c["port"] else "AZ Hub HTTPS listener"
        result["az-vless-entry.socket"] = f"""[Unit]
Description={label}
[Socket]
{sockets}
[Install]
WantedBy=sockets.target
"""
        result["az-vless-entry.service"] = proxy_service(c, INBOUND)
    if c.get("xhttp_port"):
        result[XSOCKET] = OWNED + f"""[Unit]
Description=Public XHTTP Reality listener
[Socket]
ListenStream=0.0.0.0:{c['xhttp_port']}
"""
        result[XPROXY] = OWNED + proxy_service(c, XHTTP)
    return result
