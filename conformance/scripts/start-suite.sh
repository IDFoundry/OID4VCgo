#!/usr/bin/env bash
# Start the pinned suite with a certificate for its Docker network alias.
set -euo pipefail
override="$(cd "$(dirname "$0")" && pwd)/suite-pinned.override.yml"
cd "${1:?usage: start-suite.sh SUITE_CHECKOUT}"
compose=(docker compose -f docker-compose-prebuilt.yml -f "$override")
tls=.oid4vcgo-tls
umask 077
mkdir -p "$tls"
printf '*\n' > "$tls/.gitignore"
if [[ ! -s "$tls/key.pem" || ! -s "$tls/cert.pem" ]] || ! openssl x509 -in "$tls/cert.pem" -checkend 86400 -noout >/dev/null; then
  openssl req -x509 -nodes -newkey rsa:2048 -days 14 -subj '/CN=localhost.emobix.co.uk' \
    -addext 'subjectAltName=DNS:localhost.emobix.co.uk,DNS:localhost,IP:127.0.0.1' \
    -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$tls/key.new" -out "$tls/cert.new"
  mv "$tls/key.new" "$tls/key.pem"
  mv "$tls/cert.new" "$tls/cert.pem"
  # Renewing a bind-mounted file needs a new nginx container.
  "${compose[@]}" up -d server
  "${compose[@]}" up -d --no-deps --force-recreate nginx
  exit 0
fi
"${compose[@]}" up -d
