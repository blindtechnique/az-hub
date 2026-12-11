#!/bin/bash
set -euo pipefail
test "$(hostname)" = paired-destination
umask 077
cd /root/ext
ns=xt-split
tmp=$(mktemp -d)
pid=
clean(){
 if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
 ip netns del "$ns"
 rm -f "$tmp"/{client.json,log,file}
 rmdir "$tmp"
}
ip netns add "$ns"; trap clean EXIT
ip link add xt-splitgw type veth peer name phone netns "$ns"
ip addr add 192.0.2.1/30 dev xt-splitgw
ip link set xt-splitgw up
ip -n "$ns" addr add 192.0.2.2/30 dev phone
ip -n "$ns" link set lo up
ip -n "$ns" link set phone up
ip -n "$ns" route add default via 192.0.2.1
measure(){ python3 -c 'import sys; sys.path.insert(0,"/opt/antizapret-vless/current"); import manage; d=manage.counters(); print(*[d.get("user>>>labxt@az>>>traffic>>>"+k,0) for k in ("uplink","downlink")])'; }
for t in xhttp xhttp-tls; do
 if [[ $t == xhttp ]]; then jq '.[0]' "$t.feed" > "$tmp/client.json"; else
    jq '.[0]|(.outbounds[]|select(.protocol=="vless").streamSettings.tlsSettings.useSystemCA)=true' "$t.feed" > "$tmp/client.json"
 fi
 ip netns exec "$ns" /opt/antizapret-vless/current/xray run -c "$tmp/client.json" > "$tmp/log" 2>&1 &
 pid=$!
 sleep 1
 port=$(jq -er '[.inbounds[]|select(.protocol=="socks")][0].port' "$tmp/client.json")
 get(){ ip netns exec "$ns" curl --noproxy '' --proxy "socks5h://127.0.0.1:$port" --max-time 10 -fsS "$1" -o "$tmp/file"; }
 # Literal non-filtered address is sent directly, verified against the local origin.
 read -r up down < <(measure)
 get 'http://93.184.216.34:18081/sample.bin'
 cmp "$tmp/file" /var/local/lab-object/sample.bin
 read -r direct_up direct_down < <(measure)
 [[ "$up:$down" == "$direct_up:$direct_down" ]]
 # Traverse the active AZ resolver without contacting a public destination.
 # RFC 2606 .invalid must fail. Both authenticated DNS counters must increase.
 if get "http://check-$(date +%s%N).invalid:18081/"; then exit 1; fi
 read -r queried_up queried_down < <(measure)
 (( queried_up > direct_up && queried_down > direct_down ))
 kill "$pid"; wait "$pid" || true; pid=
 echo "$t AntiZapret: direct file OK; authenticated resolver exchanged data in both directions"
done
