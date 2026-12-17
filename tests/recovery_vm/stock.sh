#!/bin/bash
set -euo pipefail
[[ $(hostname) == paired-source || $(hostname) == paired-destination ]]
umask 077
cd /root/old
lab='lab-phone'
[[ ! -e /run/netns/$lab ]]
ip netns add "$lab"
ovpn_pid=''
xray_pid=''
cleanup(){
  if [[ -n $ovpn_pid ]]; then kill "$ovpn_pid" 2>/dev/null || true; wait "$ovpn_pid" || true; fi
  if [[ -n $xray_pid ]]; then kill "$xray_pid" 2>/dev/null || true; wait "$xray_pid" || true; fi
  ip netns del "$lab"
}
trap cleanup EXIT
ip link add lab-network type veth peer name lab-phone0
ip link set lab-phone0 netns "$lab"
ip addr add 192.0.2.1/30 dev lab-network
ip link set lab-network up
ns=(ip netns exec "$lab")
"${ns[@]}" ip link set lo up
"${ns[@]}" ip link set lab-phone0 up
"${ns[@]}" ip addr add 192.0.2.2/30 dev lab-phone0
"${ns[@]}" ip route add default via 192.0.2.1
for profile in wg aw; do
  tool=wg
  type=wireguard
  if [[ $profile == aw ]]; then tool=awg; type=amneziawg; fi
  "${ns[@]}" ip link add dev "$profile" type "$type"
  "$tool-quick" strip "./$profile.conf" > /run/lab-client.strip
  "${ns[@]}" "$tool" setconf "$profile" /run/lab-client.strip
  addr=$(awk -F' *= *' '/^Address/{print $2;exit}' "$profile.conf" | cut -d, -f1 | cut -d/ -f1)
  gw=${addr%.*}.1
  "${ns[@]}" ip address add "$addr/32" dev "$profile"
  "${ns[@]}" ip link set "$profile" up
  "${ns[@]}" ip route add "$gw/32" dev "$profile"
  "${ns[@]}" ping -c 3 -W 2 "$gw" >/dev/null
  "${ns[@]}" "$tool" show "$profile" latest-handshakes | awk '$2>0{ok=1} END{exit !ok}'
  "${ns[@]}" ip link del "$profile"
  echo "$profile handshake and tunnel ping OK"
done
# A periodic sync could repair a dropped VLESS filter before the rate test.
# Require the same four redirects across both OpenVPN lease events.
vless_filters() {
  jq -ce '[.rules[] | select(.dev == "azvl-host") | .cookie] | sort | select(length == 4)' \
    "/run/az-hub/speed/owned/$(cat /root/ext/id).json"
}
original_filters=$(vless_filters)
: > /run/lab-openvpn.log
"${ns[@]}" openvpn --config openvpn.ovpn --log /run/lab-openvpn.log --route-nopull --dev labtun --dev-type tun &
ovpn_pid=$!
for _ in {1..35}; do grep -q 'Initialization Sequence Completed' /run/lab-openvpn.log && break; sleep 1; done
grep -q 'Initialization Sequence Completed' /run/lab-openvpn.log
gw=$("${ns[@]}" ip -4 -o addr show dev labtun | awk '{print $4}' | cut -d/ -f1)
"${ns[@]}" ping -I labtun -c 3 -W 2 "${gw%.*}.1" >/dev/null
echo 'OpenVPN TLS and tunnel ping OK'
[[ $(vless_filters) == "$original_filters" ]]
# Sample while the management status still contains the active session.
sleep 3
python3 /opt/antizapret-awg/awg_stats.py quota-poll >/dev/null
kill "$ovpn_pid"; wait "$ovpn_pid" || true; ovpn_pid=
[[ $(vless_filters) == "$original_filters" ]]
echo 'VLESS redirects unchanged across OpenVPN connect and disconnect'
for name in link page; do
  field=happ
  if [[ $name == page ]]; then field=page; fi
  url=$(jq -er --arg field "$field" '.[$field]' "$name.json")
  "${ns[@]}" curl -fsS --noproxy '*' --max-time 10 "$url" -o "/run/lab-$name.body"
done
grep -Eiq '<!doctype|<html' /run/lab-page.body
jq -e 'length>=2' /run/lab-link.body >/dev/null

"/opt/antizapret-vless/current/xray" run -test -config client.json >/dev/null
"${ns[@]}" /opt/antizapret-vless/current/xray run -config client.json >/run/lab-xray.log 2>&1 &
xray_pid=$!
sleep 2
port=$(jq -er '[.inbounds[] | select(.protocol=="socks")][0].port' client.json)
"${ns[@]}" curl -fsS --noproxy '' --proxy "socks5h://127.0.0.1:$port" --max-time 15 http://93.184.216.34:18081/sample.bin -o /run/lab-sample.bin
cmp /run/lab-sample.bin /var/local/lab-object/sample.bin
echo 'VLESS old client data path, HTTPS subscription and page OK'

# Use the original subscription's full tunnel on both VMs, including after reboot.
rate=$("${ns[@]}" curl -fsS --noproxy '' --proxy "socks5h://127.0.0.1:$port" --max-time 25 \
    -w '%{speed_download}' http://93.184.216.34:18081/rate.bin -o /run/lab-rate.bin)
cmp /run/lab-rate.bin /var/local/lab-object/rate.bin
LC_ALL=C awk -v bytes="$rate" 'BEGIN {
    mbps = bytes * 8 / 1000000
    printf "VLESS download %.2f Mbps (limit 8)\n", mbps
    exit !(mbps >= 3 && mbps <= 9.6)
}'
