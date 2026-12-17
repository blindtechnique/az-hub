#!/usr/bin/env bash
# A private ACME service and a reference web origin. Each VM gets its own CA.
set -euo pipefail
umask 077
lab=$(cd "$(dirname "$0")" && pwd)
cd /root
openssl req -new -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=feed.lab.test \
    -addext subjectAltName=DNS:feed.lab.test,DNS:web.lab.test -keyout lab.key -out lab.pem >/dev/null 2>&1
install -m 644 lab.pem /usr/local/share/ca-certificates/recovery-lab.crt
chmod 700 pebble
cat > pebble.json <<'JSON'
{"pebble":{"listenAddress":"10.0.2.15:14000","managementListenAddress":"127.0.0.1:15000","certificate":"/root/lab.pem","privateKey":"/root/lab.key","httpPort":80,"tlsPort":443}}
JSON
# feed.lab.test resolves to the guest NIC for client probes and HTTP-01.
systemd-run --unit=lab-acme -p Environment=PEBBLE_VA_NOSLEEP=1 /root/pebble -config /root/pebble.json
curl -fs --noproxy '*' --cacert lab.pem --retry 8 --retry-connrefused --retry-delay 1 \
    --resolve feed.lab.test:15000:127.0.0.1 https://feed.lab.test:15000/roots/0 \
    -o /usr/local/share/ca-certificates/recovery-issuer.crt || {
    rc=$?; echo "Lab ACME root unavailable (curl $rc)" >&2; exit "$rc"
}
echo "Lab ACME ready"
update-ca-certificates >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends certbot >/root/lab-certbot.log 2>&1
echo 'server = https://feed.lab.test:14000/dir' >> /etc/letsencrypt/cli.ini
# Extract only the reference origin's binary. AZ Hub must install its own nginx on a clean host.
apt-get download nginx >/root/lab-nginx.log 2>&1
dpkg-deb -x nginx_*.deb /root/nginx-package
install -m 755 /root/nginx-package/usr/sbin/nginx /root/origin-bin
install -d -m 755 /var/local/lab-object /var/log/nginx /var/lib/nginx/{body,proxy,fastcgi,uwsgi,scgi}
head -c 8192 /dev/zero > /var/local/lab-object/sample.bin
head -c 3145728 /dev/zero > /var/local/lab-object/rate.bin
chmod 644 /var/local/lab-object/{sample,rate}.bin
bash "$lab/origin.sh"
