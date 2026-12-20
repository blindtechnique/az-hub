"""Wrap one generated Happ profile as an AmneziaVPN third-party Xray key."""
import base64
import copy
import ipaddress
import json
import struct
import zlib

import profiles as p


def export_uri(profile: dict, description: str) -> str:
    config = copy.deepcopy(profile)
    proxy, = (out for out in config["outbounds"] if out["tag"] == "proxy")
    endpoint, = proxy["settings"]["vnext"]
    # AmneziaVPN's plain JSON importer can mistake the first DNS address
    # for the server. XHTTP TLS also has its own hostname.
    host = p.hostname(endpoint["address"])
    tls = proxy.get("streamSettings", {}).get("tlsSettings", {})
    if tls.get("serverName") == host:
        # AmneziaVPN Android 5.1.1.10 (Xray.kt) substitutes hostName with
        # its resolved IP throughout the JSON, including the TLS serverName.
        # DNS is case insensitive, the Kotlin substitution is case sensitive.
        # Keep SNI/HTTP authority intact and let the app resolve the endpoint
        # on each connection, including after DNS or CDN address changes.
        host = endpoint["address"] = host.swapcase()
    server = dict(hostName=host, description=description,
                  defaultContainer="amnezia-xray")
    if "dns" in config or "fakedns" in config or len(config["outbounds"]) != 1:
        direct, = (out for out in config["outbounds"] if out["tag"] == "direct")
        resolver, = (s["address"] for s in config["dns"]["servers"] if isinstance(s, dict))
        server["dns1"] = server["dns2"] = str(ipaddress.IPv4Address(resolver))
        # With finalRules the Amnezia core can otherwise resolve a direct
        # destination again through the system resolver before socket setup.
        direct["settings"]["domainStrategy"] = "ForceIPv4"
    # Full VPN has no separate DNS or direct outbound in the source profile.
    server["containers"] = [dict(container="amnezia-xray", xray=dict(
        last_config=json.dumps(config, ensure_ascii=False, separators=(",", ":")),
        isThirdPartyConfig=True))]
    raw = json.dumps(server, ensure_ascii=False, separators=(",", ":")).encode()
    # Qt qCompress prefixes the uncompressed byte count in network order.
    packed = struct.pack(">I", len(raw)) + zlib.compress(raw)
    return "vpn://" + base64.urlsafe_b64encode(packed).decode("ascii").rstrip("=")
