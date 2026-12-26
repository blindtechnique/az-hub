#!/bin/bash
# Disposable offline Docker fixture only. No host mounts, ports or production credentials.
set -euo pipefail
[[ -f /.dockerenv && ${AZ_PANEL_LAB:-} == 1 ]] || exit 90
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PIP_NO_INDEX=1 PIP_FIND_LINKS=/wheels PIP_DISABLE_PIP_VERSION_CHECK=1
export ADMINPANELAZ_STATE_DIR=/var/lib/adminpanelaz BACKEND_HOST=127.0.0.1
cd /opt/AdminPanelAZ
if [[ $1 == inspect || $1 == roundtrip ]]; then
    # Only the disposable adapter subprocess gets overrides. No changes to
    # the installed panel's .env, source, service or directory permissions.
    AZ_CODE=/opt/antizapret-awg
    export AWG2_OVERLAY_DIR="$AZ_CODE"
    if [[ -f $AZ_CODE/.state-v1 ]]; then
        export AWG2_OVERLAY_DIR=/var/lib/az-hub/state
    fi
    export AWG2_STATS_SCRIPT="$AZ_CODE/awg_stats.py"
    export AWG2_STATS_DB="$AWG2_OVERLAY_DIR/stats.db"
    export AWG2_EXPIRY_TSV="$AWG2_OVERLAY_DIR/expiry.tsv"
fi
health() {
    curl -qfsS --max-time 4 http://127.0.0.1:8000/api/health >/dev/null &&
    curl -qfsS --max-time 4 http://127.0.0.1:8000/ | grep -qi '<!doctype html'
}
case "$1" in
install)
    test ! -e backend/.env
    # The image supplies system packages, wheels and both compiled frontends.
    sed '/^main "\$@"/i install_system_deps(){ :; }\nsetup_frontend(){ test -f frontend/dist/index.html; }' install.sh > lab-install.sh
    python3 -m venv --without-pip backend/.venv
    python3 -m pip --python backend/.venv install -q pip
    bash lab-install.sh --non-interactive -y >/tmp/panel-install.log 2>&1
    cd backend
    export LOCAL_ANTIZAPRET_ENABLED=true
    bash ../scripts/systemd-exec-panel.sh </dev/null >/tmp/panel-server.log 2>&1 &
    echo $! >/tmp/panel.pid
    for _ in {1..60}; do
        if health 2>/dev/null; then echo "AdminPanelAZ API and UI ready"; exit 0; fi
        kill -0 "$(cat /tmp/panel.pid)" || exit 1
        sleep 1
    done
    exit 1 ;;
site)
    ROOT_DIR=$PWD
    ENV_FILE=$PWD/backend/.env
    test -f "$ENV_FILE"
    source "$ROOT_DIR/scripts/nginx-common.sh"
    nginx_common_init
    dir=/etc/nginx-page-lab/conf.d
    mkdir -p "$dir"
    cp deploy/nginx/adminpanelaz-privacy-log.conf "$dir/00-privacy.conf"
    openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=panel.test -addext subjectAltName=DNS:panel.test -keyout /tmp/panel.key -out /tmp/panel.crt 2>/dev/null
    nginx_render_template deploy/nginx/adminpanelaz.conf.template panel.test 8000 /tmp/panel.crt /tmp/panel.key >"$dir/panel.conf"
    ;;
roundtrip)
    cd backend
    .venv/bin/python - <<'PY'
from app.services.awg2 import Awg2Service
a=Awg2Service()
assert "existing" in a.list_clients(), a.list_clients()
a.add_client("panelprobe")
assert "panelprobe" in a.list_clients() and "panelprobe" in a.list_clients("vpn")
print("Panel exported",len(a.get_profile_files("panelprobe")),"files")
a.delete_client("panelprobe")
assert "existing" in a.list_clients() and "panelprobe" not in a.list_clients()
print("AWG 2.0 panel add/list/delete OK")
# Restore only into a scratch copy. A file created after backup represents a newer peer.
import tempfile, shutil, pathlib
from app.services import awg2 as mod
with tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp)
    for key in ("AWG2_AMNEZIA_DIR","AWG2_CLIENT_DIR"):
        src=getattr(mod,key)
        dest=root/src.name
        shutil.copytree(src,dest)
        setattr(mod,key,dest)
    mod.AWG2_EXPIRY_TSV=root/"expiry.tsv"
    snapshot=a.export_narrow_backup()
    later=mod.AWG2_CLIENT_DIR/"antizapret3"/"newer.conf"
    later.parent.mkdir(exist_ok=True)
    later.write_text("fixture")
    original=mod.AWG2_AMNEZIA_DIR/"antizapret-awg3.conf"
    old=original.read_bytes()
    original.write_bytes(b"changed")
    a.import_narrow_backup(snapshot)
    print("Panel restore reverted AWG 3.1 config:",original.read_bytes()==old,
          "removed newer AWG 3.1 file:",not later.exists())
PY
    ;;
inspect)
    cd backend
    .venv/bin/python - <<'PY'
from pathlib import Path
from app.services.awg2 import (is_awg2_installed, Awg2Service, AWG2_CLIENT_DIR, AWG2_EXPIRY_TSV,
                               AWG2_STATS_SCRIPT, AWG2_STATS_DB)
state = Path("/var/lib/az-hub/state") if Path("/opt/antizapret-awg/.state-v1").is_file() else Path("/opt/antizapret-awg")
assert AWG2_CLIENT_DIR == state / "clients"
assert AWG2_STATS_DB == state / "stats.db" and AWG2_EXPIRY_TSV == state / "expiry.tsv"
assert AWG2_STATS_SCRIPT == Path("/opt/antizapret-awg/awg_stats.py")
for service in ("antizapret3", "vpn3"):
    assert (AWG2_CLIENT_DIR / service / f"{service}-sample-am.conf").is_file()
print("Panel adapter with explicit data directory can locate existing 3.1 files")
print("Panel detects AWG 2.0 on 3.1-only host:", is_awg2_installed())
try:
    print("Panel list:", Awg2Service().list_clients())
except Exception as exc:
    print("Panel list unavailable:",type(exc).__name__)
PY
    ;;
check)
    health
    kill -0 "$(cat /tmp/panel.pid)"
    sha256sum -c /tmp/stock.sha
    echo "AdminPanelAZ still serving" ;;
*) exit 2 ;;
esac
