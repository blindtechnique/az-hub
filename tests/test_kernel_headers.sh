#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Exercise actual selection and error paths without using apt or the host kernel.
set -euo pipefail
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/boot"
sed -n '/^kernel_flavour()/,/^kernel_warning=0$/p' overlay/bin/az_awg_kernel.sh |
    sed "s|/lib/modules/|$work/lib/modules/|g;s|/boot/|$work/boot/|g" >"$work/functions"
# shellcheck disable=SC1090
source "$work/functions"
err() { echo "$*" >>"$work/warnings"; }
uname() { echo 6.8.0-90-generic; }
dpkg() { echo amd64; }
dpkg-query() { [[ $* == *linux-image-* ]] && echo "${images:-}"; }
apt-get() { echo "$*" >>"$work/packages"; [[ $* != *"${fail:-NO_MATCH}"* ]]; }
OVERLAY="$PWD/overlay"
python3() {
    if [[ "$2" == "$OVERLAY/bin/az_install_checks.py" ]]; then
        command python3 "$@"
        return
    fi
    [[ "$1" == -IB && "$2" == "$OVERLAY/bin/az_kmod.py" && "$3" == --prepare && "$4" == "$next" ]] || exit 1
    [[ -f "$work/built" ]]
}

[[ $(header_packages ubuntu 6.8.0-1010-aws) == linux-headers-aws ]]
[[ $(header_packages debian 6.12.57+deb13-cloud-amd64) == linux-headers-cloud-amd64 ]]
images="ii linux-image-generic-hwe-24.04 linux-image-7.0.0-38-generic, linux-modules-extra"
ensure_headers ubuntu
grep -q linux-headers-6.8.0-90-generic "$work/packages"
grep -q linux-headers-generic-hwe-24.04 "$work/packages"
[[ $kernel_warning == 0 ]]
fail=linux-headers-generic-hwe-24.04
ensure_headers ubuntu
[[ $kernel_warning == 1 ]]
grep -q "$fail" "$work/warnings"
next=6.8.0-91-generic
touch "$work/boot/vmlinuz-$next"
mkdir -p "$work/lib/modules/$next/build"
touch "$work/lib/modules/$next/build/Makefile"
kernel_warning=0
check_next_kernel
[[ $kernel_warning == 1 ]]
touch "$work/built"
kernel_warning=0
check_next_kernel
[[ $kernel_warning == 0 ]]
echo "Заголовки и проверка следующего ядра · OK"
