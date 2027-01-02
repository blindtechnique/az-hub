#!/usr/bin/env bash
# Optional HTTPS endpoint for a fresh server. Existing web servers stay manual.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
domain='' port=8443 plan=0 prepare=0 page=0 expected=''
while (($#)); do
    case "$1" in
        --host) domain=${2:?}; shift 2 ;;
        --port) port=${2:?}; shift 2 ;;
        --expected-cert) expected=${2:?}; shift 2 ;;
        --plan) plan=1; shift ;;
        --page-site) prepare=1; page=1; shift ;;
        --prepare-site) prepare=1; shift ;;
        *) echo 'Usage: --vless-https --host sub.example [--port 8443] [--plan]' >&2; exit 2 ;;
    esac
done
die() { echo "$*" >&2; exit 1; }
[[ $domain =~ ^[a-z0-9.-]+$ && $domain == *.* && ${#domain} -le 253 ]] || die 'Укажите домен HTTPS'
IFS=. read -ra labels <<<"$domain"
[[ $domain != *. && ! $domain =~ ^[0-9.]+$ ]] || die 'Нужен домен без завершающей точки'
for label in "${labels[@]}"; do
    [[ $label =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die 'Некорректный домен'
done
[[ $port =~ ^[1-9][0-9]{0,4}$ ]] && ((port <= 65535 && port != 80 && port != 18089)) || die 'Некорректный TCP-порт'
base="https://$domain:$port/az"
# Decide before installing packages or touching nginx. Never fall back to ACME
# if a certificate shown in the preview has disappeared.
selection=$(python3 -IB "$src/site_certificate.py" "$domain" "$expected")
[[ $selection == issue || $selection =~ ^[0-9a-f]{64}$ ]] || die 'Проверьте сертификат HTTPS'
render() { sed -e "s/HOST_NAME/$domain/g" -e "s/HTTPS_PORT/$port/g" "$src/subscription-$1.conf.in"; }
if ((plan)); then
    echo "# $base — шаблоны для проверки, без установки и сетевых запросов"
    render http
    render tls
    exit
fi
((EUID == 0)) || die 'Нужен root'
if ((prepare)); then
    ((page)) || ! command -v az-vless >/dev/null || die 'VLESS уже установлен. Настройте HTTPS без --prepare-site'
else
    command -v az-vless >/dev/null || die 'Сначала установите VLESS'
    old=$(az-vless settings | python3 -c 'import json,sys; print(json.load(sys.stdin)["base"])')
    [[ -z $old || $old == "$base" ]] || die 'Уже задан другой адрес подписки'
    az-vless doctor >/dev/null
fi
getent ahostsv4 "$domain" >/dev/null || die 'Нет A-записи'
state=/etc/az-subscription
http=/etc/nginx/conf.d/az-http.conf
tls=/etc/nginx/conf.d/az-tls.conf
hook=/etc/letsencrypt/renewal-hooks/deploy/az-nginx
default=/etc/nginx/sites-enabled/default
web=/var/www/az-acme
[[ ! -L $state && ! -L $state/base ]] || die 'Проверьте путь к настройкам HTTPS'
if [[ ! -f $state/base ]]; then
    if [[ -e /etc/nginx || -e $state || -e $hook || -L $state || -L $hook ]]; then
        [[ -d $state && ! -e $hook && ! -L $hook &&
           ! -e $http && ! -L $http && ! -e $tls && ! -L $tls && ! -e $default && ! -L $default ]] ||
            die 'Обнаружена существующая конфигурация. Используйте --plan для ручной интеграции.'
        python3 -IB "$src/https_reinstall.py" "$base" ||
            die 'Обнаружена существующая конфигурация. Используйте --plan для ручной интеграции.'
        echo 'Подтверждена прежняя установка HTTPS AZ Hub с тем же адресом.'
    fi
    for p in 80 "$port"; do
        listeners=$(ss -Hlnt "sport = :$p")
        [[ -z $listeners ]] || die "TCP $p уже занят"
    done
    [[ $(systemctl is-enabled nginx.service 2>/dev/null || :) != masked* ]] || die 'nginx уже замаскирован'
    install -d -m 700 "$state"
    printf '%s\n' "$base" >"$state/base"
fi
[[ $(cat "$state/base") == "$base" ]] || die 'Проверьте ранее выбранный адрес'
packages=()
if ! command -v nginx >/dev/null; then packages+=(nginx); fi
if [[ $selection == issue ]] && ! command -v certbot >/dev/null; then packages+=(certbot); fi
if ((${#packages[@]})); then
    # Do not expose the package welcome site during installation.
    systemctl mask --runtime nginx.service
    trap 'systemctl unmask --runtime nginx.service' EXIT
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
    systemctl unmask --runtime nginx.service
    trap - EXIT
fi
if [[ -v AZ_HUB_JOB_ROLE ]]; then
    python3 -IB "$(dirname "$0")/../overlay/bin/az_job_limits.py"
fi
if [[ -L $default && $(readlink "$default") == /etc/nginx/sites-available/default ]]; then
    mv "$default" "$state/default.original"
fi
put() {
    local path=$1 mode=$2 tmp
    tmp=$(mktemp "$state/render.XXXXXXXX")
    cat >"$tmp"
    if [[ -e $path || -L $path ]]; then
        cmp -s "$tmp" "$path" || die "Существующий файл отличается: $path"
    else
        install -m "$mode" "$tmp" "$path"
    fi
    rm -f "$tmp"
}
install -d -m 755 "$(dirname "$http")" "$web/.well-known/acme-challenge"
if ((page)); then
    install -d -m 700 "$state/guard"
    echo 'if (!-f /etc/systemd/system/az-vless-feed.socket) { return 404; }' | put "$state/guard/standalone.conf" 644
fi
# Leave the exact pre-guide site for page_setup's transactional migration.
if [[ ! -f $http || -L $http ]] || ! render http | grep -vF '    include /opt/az-hub-page/[r]eading.conf;' | cmp -s - "$http"; then
    render http | put "$http" 644
fi
nginx -t
systemctl enable --now nginx
systemctl reload nginx
if [[ $selection == issue ]]; then
    python3 -IB "$src/site_certificate.py" "$domain" issue >/dev/null 2>&1 || die 'Состояние HTTPS изменилось'
    certbot certonly --non-interactive --agree-tos --register-unsafely-without-email --keep-until-expiring \
        --webroot -w "$web" --cert-name "$domain" -d "$domain"
    install -d -m 755 "$(dirname "$hook")"
    printf '%s\n' '#!/bin/sh' 'set -eu' '/usr/sbin/nginx -t' '/usr/bin/systemctl reload nginx' | put "$hook" 755
else
    python3 -IB "$src/site_certificate.py" "$domain" "$selection" >/dev/null 2>&1 || die 'Сертификат HTTPS изменился'
fi
if [[ -f $tls && $prepare == 0 ]]; then
    # A managed site may already serve retained ports and XHTTP TLS.
    mode=$(az-vless settings | python3 -IB -c '
import json,sys
sys.path.insert(0,sys.argv[1])
import subscription_port
c=json.load(sys.stdin)
c["base"]=sys.argv[2]
before,expected=subscription_port.transport(c)
if before not in (expected, subscription_port.without_page_includes(expected)): sys.exit("Проверьте конфигурацию nginx")
print(c.get("shared_443", "off"))
' "$src" "$base")
    if [[ $mode == on || $mode == only ]]; then
        port=443
        base="https://$domain/az"
    fi
else
    render tls | put "$tls" 644
fi
nginx -t
systemctl reload nginx
if [[ $selection == issue ]]; then systemctl enable --now certbot.timer; fi
# Check the certificate and local listener before advertising the subscription.
check() { curl -q -sS --noproxy '*' --resolve "$domain:$port:127.0.0.1" --max-time 8 -o /dev/null -w '%{http_code}' "$1"; }
[[ $(check "$base/") == 404 ]] || die 'Ошибка проверки HTTPS'
if ((prepare)); then echo "HTTPS готов для установки VLESS на $base"; exit 0; fi
if [[ -z $old ]]; then az-vless settings --base "$base" --yes; fi
systemctl is-active --quiet az-vless-feed.socket
[[ $(check "$base/happ-$(printf '%064d' 0)") == 404 ]] || die 'Проверьте обработчик подписки'
echo "HTTPS настроен. Проверьте доступ к $base/ с телефона (ожидается HTTP 404)."
