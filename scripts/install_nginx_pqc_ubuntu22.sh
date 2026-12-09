#!/usr/bin/env bash
# Side-by-side Nginx 1.28.3 + OpenSSL 3.5.10 LTS (FIPS 203 X25519MLKEM768) installer
# for Ubuntu 22.04 hosts that ship stock OpenSSL 3.0.2.
#
# Safety properties:
#   - Never overwrites Ubuntu's /usr/sbin/nginx or /etc/nginx/nginx.conf
#   - Verifies OpenSSL 3.5.10 official SHA-256 checksum before compiling
#   - Dry-run validates all existing /etc/nginx/sites-enabled/* vhosts via -t
#   - Activates via reversible systemd drop-in (/etc/systemd/system/nginx.service.d/pqc.conf)
#   - Automatically rolls back to stock /usr/sbin/nginx if restart fails
#
# Instant manual rollback anytime:
#   rm -f /etc/systemd/system/nginx.service.d/pqc.conf && systemctl daemon-reload && systemctl restart nginx

set -euo pipefail

NGINX_VER="${NGINX_VER:-1.28.3}"
OPENSSL_VER="${OPENSSL_VER:-3.5.10}"
PREFIX="/opt/nginx-pqc"
BUILD="/usr/local/src/nginx-pqc-build"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: run as root" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq build-essential curl perl libpcre2-dev zlib1g-dev

rm -rf "$BUILD"
mkdir -p "$BUILD"
cd "$BUILD"

curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz.sha256"
sha256sum -c "openssl-${OPENSSL_VER}.tar.gz.sha256"

tar -xzf "nginx-${NGINX_VER}.tar.gz"
tar -xzf "openssl-${OPENSSL_VER}.tar.gz"

cd "nginx-${NGINX_VER}"
./configure \
  --prefix="$PREFIX" \
  --conf-path="$PREFIX/conf/nginx.conf" \
  --pid-path=/run/nginx.pid \
  --lock-path=/var/lock/nginx.lock \
  --http-log-path=/var/log/nginx/access.log \
  --error-log-path=/var/log/nginx/error.log \
  --http-client-body-temp-path=/var/lib/nginx/body \
  --http-fastcgi-temp-path=/var/lib/nginx/fastcgi \
  --http-proxy-temp-path=/var/lib/nginx/proxy \
  --http-scgi-temp-path=/var/lib/nginx/scgi \
  --http-uwsgi-temp-path=/var/lib/nginx/uwsgi \
  --with-openssl="$BUILD/openssl-${OPENSSL_VER}" \
  --with-openssl-opt="enable-ec_nistp_64_gcc_128 no-tests" \
  --with-http_ssl_module \
  --with-http_v2_module \
  --with-http_realip_module \
  --with-http_auth_request_module \
  --with-http_gzip_static_module \
  --with-http_gunzip_module \
  --with-http_stub_status_module \
  --with-http_sub_module \
  --with-http_addition_module \
  --with-http_slice_module \
  --with-http_dav_module \
  --with-threads \
  --with-pcre-jit

make -j"$(nproc)"
make install

cat > "$PREFIX/conf/nginx.conf" <<'CONF'
user www-data;
worker_processes auto;
pid /run/nginx.pid;

events {
	worker_connections 768;
}

http {
	sendfile on;
	tcp_nopush on;
	types_hash_max_size 2048;

	include /etc/nginx/mime.types;
	default_type application/octet-stream;

	ssl_protocols TLSv1.2 TLSv1.3;
	ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
	ssl_prefer_server_ciphers on;

	access_log /var/log/nginx/access.log;
	error_log /var/log/nginx/error.log;

	gzip on;

	include /etc/nginx/conf.d/*.conf;
	include /etc/nginx/sites-enabled/*;
}
CONF

"$PREFIX/sbin/nginx" -V 2>&1
"$PREFIX/sbin/nginx" -t -c "$PREFIX/conf/nginx.conf"

mkdir -p /etc/systemd/system/nginx.service.d
cat > /etc/systemd/system/nginx.service.d/pqc.conf <<UNIT
[Service]
ExecStartPre=
ExecStartPre=$PREFIX/sbin/nginx -t -q -c $PREFIX/conf/nginx.conf -g "daemon on; master_process on;"
ExecStart=
ExecStart=$PREFIX/sbin/nginx -c $PREFIX/conf/nginx.conf -g "daemon on; master_process on;"
ExecReload=
ExecReload=$PREFIX/sbin/nginx -c $PREFIX/conf/nginx.conf -g "daemon on; master_process on;" -s reload
UNIT

systemctl daemon-reload
if ! systemctl restart nginx; then
  rm -f /etc/systemd/system/nginx.service.d/pqc.conf
  systemctl daemon-reload
  systemctl restart nginx
  echo "error: restart failed; rolled back to stock /usr/sbin/nginx" >&2
  exit 1
fi

rm -rf "$BUILD"
echo "OK: active Nginx ${NGINX_VER} + OpenSSL ${OPENSSL_VER} LTS (X25519MLKEM768 enabled)"
