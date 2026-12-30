#!/usr/bin/env bash
set -euo pipefail
# Package repositories install public signing keys that must be readable by _apt.
umask 022
node=$(hostname)
[[ $node == paired-source || $node == paired-destination ]]
cd /root/project
lab=$PWD/tests/recovery_vm
state=/var/lib/az-hub/state
export DEBIAN_FRONTEND=noninteractive
report_failure() {
    echo "Guest step $1 failed at guest.sh:$2 (exit $3)" >&2
    python3 "$lab/diagnose.py"
    exit "$3"
}
trap 'report_failure "$1" "$LINENO" "$?"' ERR
case "$1" in
prepare)
    # A new CI host key and cloud-init identity are generated for each VM.
    for path in /root/antizapret /opt/antizapret-awg /etc/antizapret-vless "$state"; do test ! -e "$path"; done
    systemctl disable --now apt-daily.timer apt-daily-upgrade.timer
    printf 'Acquire::Retries "3";\nDPkg::Lock::Timeout "180";\n' >/etc/apt/apt.conf.d/80-ci-retry
    printf '%s\n' '10.0.2.15 feed.lab.test' '93.184.216.34 web.lab.test' '127.0.0.1 engage.cloudflareclient.com' >> /etc/hosts
    apt-get -o Acquire::Retries=3 update >/root/apt.log 2>&1
    apt-get -o Acquire::Retries=3 -y dist-upgrade >>/root/apt.log 2>&1
    apt-get -y install python3-pexpect >>/root/apt.log 2>&1
    cut -d= -f2- "$lab/base-answers" >/root/base-answers
    ;;
base)
    if [[ $node == paired-source ]]; then
        bash install.sh --install-base </root/base-answers >/root/base.log 2>&1
    else
        python3 "$lab/wizard.py" base >/root/wizard-driver.log 2>&1
    fi
    test -s /etc/wireguard/key && test -s /etc/openvpn/easyrsa3/pki/ca.crt
    ;;
services)
    bash "$lab/fixtures.sh"
    ;;
issue)
    test "$node" = paired-source
    bash install.sh --awg both --awg31 --no-bot --preset medium --awg-ports 41951,41952 --awg3-ports 42131,42132 >/root/awg.log 2>&1
    bash install.sh --vless-https --prepare-site --host feed.lab.test --port 8443 >/root/https.log 2>&1
    bash install.sh --vless --host feed.lab.test --sni web.lab.test --port 24551 --base https://feed.lab.test:8443/az --download >/root/vless.log 2>&1
    az-vless settings --xhttp-port 24552 --xhttp-tls-port 8443 --yes >>/root/vless.log 2>&1
    bash install.sh --vless-tools --yes >/root/tools.log 2>&1
    bash /root/antizapret/client.sh 1 labovpn 365 >/root/ovpn.log 2>&1
    bash /root/antizapret/client.sh 4 labwg >/root/wg.log 2>&1
    awg-client add labawg vpn --ttl 7d >>/root/awg.log 2>&1
    awg-client add labthree vpn3 --ttl 7d >>/root/awg.log 2>&1
    az-vless add labxt --initial-mode both --days 10 --quota 2 >/dev/null
    umask 077
    mkdir /root/{ext,old}
    cp /root/antizapret/client/openvpn/vpn-udp/*labovpn* /root/old/openvpn.ovpn
    cp /root/antizapret/client/wireguard/vpn/*labwg* /root/old/wg.conf
    cp "$state"/clients/vpn/*labawg*-am.conf /root/old/aw.conf
    cp "$state"/clients/vpn3/*labthree*-am.conf /root/ext/three.conf
    cp "$state"/clients/vpn3/*labthree.vpn /root/ext/three.vpn
    cd /root/ext
    for transport in tcp xhttp xhttp-tls; do
        az-vless subscriptions labxt "--$transport" --happ both > "$transport.links"
        link=$(jq -er .happ "$transport.links")
        curl -fsS "$link" -o "$transport.feed"
        jq -e 'length == 2' "$transport.feed" >/dev/null
        jq '.[1]' "$transport.feed" > "$transport.json"
    done
    cp tcp.links /root/old/link.json
    cp tcp.json /root/old/client.json
    az-vless subscriptions labxt --app happ --access both > group.links
    az-vless subscriptions labxt --page both > page.links
    cp page.links /root/old/page.json
    python3 /opt/antizapret-awg/az_geo.py auto-off >/dev/null
    python3 "$lab/policy.py" setup
    ;;
exercise)
    timeout 90 bash "$lab/stock.sh"
    timeout 120 bash "$lab/xhttp-awg31.sh"
    if [[ $node == paired-destination ]]; then timeout 90 bash "$lab/split.sh"; fi
    ;;
backup|growth)
    systemctl stop awg-stats.timer az-hub-access.timer
    python3 /opt/antizapret-awg/awg_stats.py quota-poll >/dev/null
    python3 /opt/antizapret-awg/az_clients.py access-sync >/dev/null
    az-vless sync >/dev/null
    if [[ $1 == growth ]]; then python3 "$lab/policy.py" growth; exit; fi
    python3 "$lab/policy.py" record
    # The VLESS sync timer must stay active while enforcing access. A periodic
    # writer can briefly hold the shared lock between the sample and backup.
    for attempt in {1..5}; do
        if BACKUP_PASS=local-fixture-150 bash install.sh --backup >/root/bundle.log 2>/root/bundle.err; then break; else rc=$?; fi
        if ((attempt == 5)) || ! grep -Fxq 'Идёт другая операция. Повторите позже.' /root/bundle.err; then
            cat /root/bundle.err >&2
            exit "$rc"
        fi
        sleep "$attempt"
    done
    folder=$(tail -1 /root/bundle.log)
    [[ $folder == /var/backups/az-hub/* ]]
    (cd "$folder"; tar cf /root/bundle.tar backup-*.tar.gz.enc hub-*.tar.gz.enc restore.txt)
    tar cf /root/phone.tar -C /root old ext
    ;;
recover)
    test "$node" = paired-destination
    python3 "$lab/wizard.py" resume >/root/wizard-driver.log 2>&1
    test -s /var/lib/az-hub/recovery/completed.json
    ;;
compare)
    systemctl is-active --quiet nginx && systemctl is-active --quiet az-vless
    systemctl is-enabled --quiet az-vless-feed.socket
    systemctl is-active --quiet az-vless-feed.socket
    python3 - <<'PY'
from pathlib import Path
import json
state = Path("/etc/antizapret-vless")
assert json.loads((state / "active.json").read_bytes())["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
PY
    tar xf /root/phone.tar -C /root
    cmp /root/ext/three.conf "$state/clients/vpn3/vpn3-labthree-am.conf"
    cmp /root/ext/three.vpn "$state/clients/vpn3/vpn3-labthree.vpn"
    grep -Fxq off /etc/az-hub/geo-period
    python3 "$lab/policy.py" compare
    ;;
*) exit 2 ;;
esac
