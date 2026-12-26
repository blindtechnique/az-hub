#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
src=patches/antizapret-awg-integration.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
log() { :; }
err() { :; }
eval "$(sed -n '/^check_base_script()/,/^}$/p; /^verify_base_checkout()/,/^}$/p' overlay/bin/az_install_base.sh)"
(
    set -eu
    cd "$tmp"
    git init --quiet
    printf 'exit 1\n' >setup.sh
    git add setup.sh
    git -c user.name=Lab -c user.email=lab@example.org -c commit.gpgsign=false commit --quiet -m initial
    commit=$(git rev-parse HEAD)
    tree=$(git rev-parse 'HEAD^{tree}')
    printf '%s\n' "$commit" > .git/FETCH_HEAD
    verify_base_checkout "$tmp" "$commit" "$tree"
    if verify_base_checkout "$tmp" "$tree" "$tree"; then exit 1; fi
    if verify_base_checkout "$tmp" "$commit" "$commit"; then exit 1; fi
)
printf 'echo "Please reboot manually"\n' >"$tmp/setup.sh"
check_base_script "$tmp/setup.sh"
grep -Fq '+apt-get -o Acquire::Retries=3 install -y $INSTALL git openvpn ' patches/base-install.patch
grep -Fq 'deb [signed-by=/etc/apt/keyrings/openvpn-repo-public.gpg]' patches/base-install.patch
if grep -E '^\+.*trusted=yes' patches/base-install.patch; then exit 1; fi
for cmd in reboot '  /sbin/reboot' 'systemctl reboot' 'shutdown -r now'; do
    printf '%s' "$cmd" >"$tmp/setup.sh"
    if check_base_script "$tmp/setup.sh"; then exit 1; fi
done
# Exercise real installer helpers with mock package metadata, without root.
eval "$(sed -n '/^record_kmod_version()/,/^}$/p; /^kmod_pkg_rev()/,/^}$/p; /^resolve_host()/,/^}$/p' "$src" overlay/bin/az_awg_kernel.sh)"
AWG_KMOD_STAMP=$tmp/stamp
dpkg-query() {
    case "${!#}" in
        amneziawg-dkms) echo 'installed 1.0.0-0~202611131433+63ed35d~ubuntu24.04.1' ;;
        amneziawg) echo 'installed 1.0.20210914-0~202608130144+ee0f0a9~ubuntu24.04.1' ;;
        *) return 1 ;;
    esac
}
# Validate both the normal package and the warning for a different revision.
err() { echo "$*" >>"$tmp/warning"; }
unset AWG_KMOD_EXPECT
eval "$(grep '^AWG_KMOD_EXPECT=' "$src")"
SRC="$tmp" record_kmod_version
[[ ! -e "$tmp/warning" ]]
SRC="$tmp" AWG_KMOD_EXPECT=4569c4c record_kmod_version
grep -q '63ed35d.*4569c4c' "$tmp/warning"
[[ $(cut -f2 "$AWG_KMOD_STAMP") == 63ed35d ]]
DEST=$tmp AWG_DIR=$tmp
printf '#!/bin/sh\ntest "$1" = endpoint-default && echo new.example.org\n' >"$DEST/client-awg.sh"
chmod +x "$DEST/client-awg.sh"
echo '${SERVER_HOST}' >"$AWG_DIR/server_host"
resolve_host
[[ $(cat "$AWG_DIR/server_host") == new.example.org ]]
# Verify the environment used by the Go build under systemd.
unset HOME GOPATH GOCACHE GOMODCACHE
eval "$(sed -n '/^    export HOME=/,/^    export GOMODCACHE=/p' "$src")"
[[ $HOME == /root && $GOCACHE == /root/.cache/go-build && $GOMODCACHE == /root/go/pkg/mod ]]
! grep -q 'trusted=yes' install.sh overlay/bin/az_install_*.sh
grep -q 'ExecStart=openvpn ' patches/base-install.patch
# Exercise the actual Knot edits in the pinned upstream patch, in a private tree.
sed -n '/^+policy_file=/,/^+sed -i -z /{s/^+//;s|/usr/lib/|usr/lib/|g;p;}' \
    patches/base-install.patch >"$tmp/policy.sh"
(
    cd "$tmp"
    standard=usr/lib/knot-resolver/kres_modules/policy.lua
    multi=usr/lib/aarch64-linux-gnu/knot-resolver/kres_modules/policy.lua
    fallback=$(dirname "$standard")/fallback.lua
    module=$(dirname "$multi")/fallback.lua
    mkdir -p "$(dirname "$standard")" "$(dirname "$multi")"
    printf 'return {}\n' >"$fallback"
    printf 'function policy.PASS(state, _)\nreturn state\nend\n' >"$multi"
    cp "$multi" "$standard"
    dpkg-query() { printf '%s\n' "$multi"; }
    . ./policy.sh
    grep -q 'return nil' "$standard"
    grep -q 'return state' "$multi"
    [[ ! -e "$module" && ! -L "$module" ]]
    mv "$standard" old.lua
    . ./policy.sh
    grep -q 'return nil' "$multi"
    [[ -L "$module" && "$module" -ef "$fallback" ]]
    . ./policy.sh
    mv "$module" saved-link
    cp "$fallback" "$module"
    . ./policy.sh
    [[ -f "$module" && ! -L "$module" ]]
    printf 'custom\n' >"$module"
    if ( . ./policy.sh ) 2>/dev/null; then exit 1; fi
    grep -qx custom "$module"
    mv "$module" saved-custom
    ln -s missing "$module"
    if ( . ./policy.sh ) 2>/dev/null; then exit 1; fi
    [[ $(readlink "$module") == missing && ! -e missing ]]
    mv "$module" broken-link
    mv "$fallback" saved-fallback
    if ( . ./policy.sh ) 2>/dev/null; then exit 1; fi
    [[ ! -L "$module" ]]
    mv saved-fallback "$fallback"
    dpkg-query() { printf '%s\n' "$multi" "$multi"; }
    if ( . ./policy.sh ) 2>/dev/null; then exit 1; fi
    dpkg-query() { return 1; }
    if ( . ./policy.sh ) 2>/dev/null; then exit 1; fi
)
grep -q '^LimitNOFILE=65536' vless/units.py
bash install.sh --vless-https --host new.example.org --port 9443 --plan >"$tmp/plan"
grep -q 'listen 9443 ssl' "$tmp/plan"
grep -q 'live/new.example.org/fullchain.pem' "$tmp/plan"
grep -q 'access_log off' "$tmp/plan"
grep -q '127.0.0.1:18089/' "$tmp/plan"
for bad in '127.0.0.1' 'bad/example.org' 'bad..example.org' '-bad.example.org'; do
    if bash install.sh --vless-https --host "$bad" --plan 2>/dev/null; then exit 1; fi
done
if bash install.sh --vless-https --host new.example.org --port 80 --plan 2>/dev/null; then exit 1; fi
echo 'alpha installer checks passed'
