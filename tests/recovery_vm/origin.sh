#!/bin/bash
set -euo pipefail
[[ $(hostname) == paired-source || $(hostname) == paired-destination ]]
cat > /root/outside-nginx.conf <<'NGINX'
pid /run/lab-outside-nginx.pid;
error_log /dev/null;
events {}
http {
 access_log off;
 server { listen 443 ssl http2; ssl_certificate /root/lab.pem; ssl_certificate_key /root/lab.key; return 200 ok; }
 server { listen 18081; root /var/local/lab-object; }
}
NGINX
cat >/root/outside-net.sh <<'SETUP'
#!/bin/bash
set -eu
ip netns add lab-internet
ip link add lab-uplink type veth peer name eth-lab netns lab-internet
ip addr add 192.0.2.5/30 dev lab-uplink
ip link set lab-uplink up
ip -n lab-internet link set lo up
ip -n lab-internet link set eth-lab up
ip -n lab-internet addr add 192.0.2.6/30 dev eth-lab
ip -n lab-internet addr add 93.184.216.34/32 dev lo
ip -n lab-internet route add default via 192.0.2.5
ip route replace 93.184.216.34/32 via 192.0.2.6
SETUP
cat >/etc/systemd/system/lab-outside.service <<'UNIT'
[Unit]
After=network.target
[Service]
ExecStartPre=/bin/bash /root/outside-net.sh
ExecStart=/usr/sbin/ip netns exec lab-internet /root/origin-bin -c /root/outside-nginx.conf -g "daemon off;"
ExecStopPost=/usr/sbin/ip netns del lab-internet
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now lab-outside
curl --retry 4 --retry-connrefused -fs --noproxy '*' --max-time 5 -o /dev/null https://web.lab.test/ || {
    rc=$?; echo "Lab HTTPS origin unavailable (curl $rc)" >&2; exit "$rc"
}
echo "Lab HTTPS origin ready"
