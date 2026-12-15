#!/usr/bin/env bash
# Two sequential disposable guests. Only the backup bundle crosses the restore boundary.
set -euo pipefail
umask 077
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
test -r /dev/kvm && test -w /dev/kvm
fetch() { curl --fail --location --silent --show-error --retry 3 "$1" -o "$2"; }
image=noble-server-cloudimg-amd64.img
base=https://cloud-images.ubuntu.com/noble/current
for f in SHA256SUMS SHA256SUMS.gpg "$image"; do fetch "$base/$f" "$f"; done
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
awk -v img="*$image" '$2 == img {print; found=1} END {exit !found}' SHA256SUMS | sha256sum --check
fetch https://github.com/letsencrypt/pebble/releases/download/v2.8.0/pebble-linux-amd64.tar.gz pebble.tar.gz
echo '34595d915bbc2fc827affb3f58593034824df57e95353b031c8d5185724485ce  pebble.tar.gz' | sha256sum -c -
tar -xOzf pebble.tar.gz --wildcards '*/pebble' > pebble
git -C "$root" archive --format=tar.gz HEAD > project.tgz
ssh-keygen -q -t ed25519 -N '' -f identity
ssh_opts=(-i "$work/identity" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=4
          -o ServerAliveInterval=20 -o ServerAliveCountMax=5 -o StrictHostKeyChecking=accept-new)
remote() { ssh "${ssh_opts[@]}" -o "UserKnownHostsFile=$work/$node.known" -p "$port" root@127.0.0.1 "$@"; }
upload() { scp -q "${ssh_opts[@]}" -o "UserKnownHostsFile=$work/$node.known" -P "$port" "$1" "root@127.0.0.1:$2"; }
download() { scp -q "${ssh_opts[@]}" -o "UserKnownHostsFile=$work/$node.known" -P "$port" "root@127.0.0.1:$1" "$2"; }
ready() {
    for _ in {1..100}; do
        if remote "test \"\$(hostname)\" = paired-$node && test -e /var/lib/cloud/instance/boot-finished" 2>/dev/null; then return; fi
        kill -0 "$pid"
        sleep 2
    done
    return 1
}
reboot_vm() {
    local old
    old=$(remote 'cat /proc/sys/kernel/random/boot_id')
    remote 'systemctl reboot' || true
    for _ in {1..120}; do
        if remote "test \"\$(cat /proc/sys/kernel/random/boot_id)\" != '$old' && timeout 120 systemctl is-system-running --wait" 2>/dev/null; then return; fi
        sleep 2
    done
    return 1
}
guest() { echo "$node: $1"; remote "bash /root/project/tests/recovery_vm/guest.sh $1"; }
for node in source destination; do
    if [[ $node == source ]]; then port=22651; else port=22652; fi
    printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nusers:\n  - name: root\n    ssh_authorized_keys:\n      - %s\n' "$(cat identity.pub)" > user-data
    printf 'instance-id: paired-%s\nlocal-hostname: paired-%s\n' "$node" "$node" > meta-data
    cloud-localds "$node.seed" user-data meta-data
    qemu-img create -q -f qcow2 -F qcow2 -b "$work/$image" "$node.qcow2" 18G
    qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 2800 -display none -monitor none \
      -serial "file:$work/$node.console" -drive "file=$node.qcow2,if=virtio" \
      -drive "file=$node.seed,format=raw,if=virtio,readonly=on" \
      -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" &
    pid=$!
    ready
    upload project.tgz /root/project.tgz
    upload pebble /root/pebble
    remote 'mkdir /root/project && tar xf /root/project.tgz -C /root/project'
    guest prepare
    reboot_vm
    if [[ $node == destination ]]; then
        upload bundle.tar /root/bundle.tar
        remote 'tar xf /root/bundle.tar -C /root && BACKUP_PASS=local-fixture-150 bash /root/project/install.sh --recover --plan >/root/plan.log'
    fi
    guest base
    reboot_vm
    guest services
    if [[ $node == source ]]; then
        guest issue
        guest exercise
        guest backup
        download /root/bundle.tar bundle.tar
        download /root/phone.tar phone.tar
    else
        guest recover
        reboot_vm
        upload phone.tar /root/phone.tar
        guest compare
        guest exercise
        guest growth
    fi
    remote 'systemctl poweroff' || true
    wait "$pid"
    pid=
    rm -- "$node.qcow2"
done
