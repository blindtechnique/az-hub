#!/bin/bash
set -euo pipefail
[[ $(hostname) == paired-source || $(hostname) == paired-destination ]]
umask 077
cd /root/ext
ns=xt-phone
ip netns add "$ns"
xp=''
ap=''
tmp=$(mktemp -d)
clean(){
 for p in "$xp" "$ap"; do if [[ -n $p ]]; then kill "$p" 2>/dev/null || true; wait "$p" || true; fi; done
 ip netns del "$ns"
 rm -f "$tmp"/{three.conf,uapi,base.conf,data,body,client.log}
 rmdir "$tmp"
}
trap clean EXIT
n=(ip netns exec "$ns")
ip link add xt-pub type veth peer name phone netns "$ns"
ip addr add 192.0.2.1/30 dev xt-pub
ip link set xt-pub up
ip -n "$ns" addr add 192.0.2.2/30 dev phone
ip -n "$ns" link set lo up
ip -n "$ns" link set phone up
ip -n "$ns" route add default via 192.0.2.1
python3 - "$tmp" <<'PY'
import sys, base64
from pathlib import Path
sys.path.insert(0,'/root/project/overlay/obfuscation')
import awg3_obfuscate as mod
tmp=Path(sys.argv[1])
extra={}
lines=[]
for line in Path('three.conf').read_text().splitlines():
    k,sep,v=line.partition('=')
    if sep and k.strip() in mod.IFACE_KEYS_30 + mod.IFACE_KEYS_31:
        extra[k.strip()]=v.strip()
    else:
        lines.append(line)
extra['_HeaderProtectionKeyHex']=base64.b64decode(extra['HeaderProtectionKey'],validate=True).hex()
assert {'DisableCookies','RandomTrailers'} <= extra.keys()
(tmp/'three.conf').write_text('\n'.join(lines)+'\n')
(tmp/'uapi').write_text(mod.to_uapi(extra)+'\n')
PY
"${n[@]}" amneziawg-go -f xtthree > "$tmp/client.log" 2>&1 &
ap=$!
uapi=/opt/antizapret-awg/awg3-uapi.py
"${n[@]}" python3 "$uapi" wait xtthree 12
awg-quick strip "$tmp/three.conf" > "$tmp/base.conf"
"${n[@]}" awg setconf xtthree "$tmp/base.conf"
"${n[@]}" python3 "$uapi" set xtthree --from-file "$tmp/uapi"
"${n[@]}" python3 "$uapi" verify xtthree "$tmp/uapi"
addr=$(awk -F' *= *' '/^Address/{print $2;exit}' three.conf | cut -d, -f1 | cut -d/ -f1)
gw=${addr%.*}.1
ip -n "$ns" addr add "$addr/32" dev xtthree
ip -n "$ns" link set xtthree up
ip -n "$ns" route add "$gw/32" dev xtthree
ready=0
for _ in {1..5}; do
 if "${n[@]}" ping -c 3 -W 2 "$gw" >/dev/null; then ready=1; break; fi
done
if [[ $ready != 1 ]]; then
 "${n[@]}" awg show xtthree latest-handshakes | awk '{print "no tunnel response; client handshake timestamp", $2}'
 exit 1
fi
"${n[@]}" awg show xtthree latest-handshakes | awk '$2>0{ok=1} END{exit !ok}'
echo 'AWG 3.1 original keys and settings: handshake and data OK'
for t in xhttp xhttp-tls; do
 url=$(jq -er .happ "$t.links")
 "${n[@]}" curl -fsS --noproxy '*' --max-time 10 "$url" -o "$tmp/body"
 python3 - "$t" "$tmp/body" <<'PY'
import json,sys
t,path=sys.argv[1:]
expected=json.load(open(t+'.json'))
group=json.load(open(path))
assert len(group)==2
assert group==json.load(open(t+'.feed')), 'saved AntiZapret/full configs differ from restored subscription'
def proxy(c):
    s=next(o for o in c['outbounds'] if o['protocol']=='vless')
    return s['settings'],s['streamSettings']
assert proxy(expected)==proxy(group[1])
stream=proxy(expected)[1]
assert stream['network']=='xhttp' and stream['security']==('tls' if t.endswith('-tls') else 'reality')
PY
 profile=$t.json
 if [[ $t == xhttp-tls ]]; then
    jq '(.outbounds[]|select(.protocol=="vless").streamSettings.tlsSettings.useSystemCA)=true' "$profile" > /run/lab-xt-trust.json
    profile=/run/lab-xt-trust.json
 fi
 "${n[@]}" /opt/antizapret-vless/current/xray run -c "$profile" > "$tmp/client.log" 2>&1 &
 xp=$!
 port=$(jq -er '[.inbounds[]|select(.protocol=="socks")][0].port' "$t.json")
 sleep 1
 if ! "${n[@]}" curl -fsS --noproxy '' --proxy "socks5h://127.0.0.1:$port" --max-time 15 http://93.184.216.34:18081/sample.bin -o "$tmp/data"; then
    install -m 600 "$tmp/client.log" /root/lab-profile-error.log
    exit 1
 fi
 cmp "$tmp/data" /var/local/lab-object/sample.bin
 kill "$xp"; wait "$xp" || true; xp=
 echo "$t saved full-VPN profile: 8192 bytes and original subscription OK"
done
for what in group page; do
 field=happ
 if [[ $what == page ]]; then field=page; fi
 url=$(jq -er --arg field "$field" '.[$field]' "$what.links")
 "${n[@]}" curl -fsS --noproxy '*' --max-time 10 "$url" -o "$tmp/body"
 if [[ $what == group ]]; then jq -e 'length==6' "$tmp/body" >/dev/null; else grep -Eiq '<!doctype|<html' "$tmp/body"; fi
 echo "$what link OK"
done
