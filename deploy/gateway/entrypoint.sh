#!/bin/sh
# Renders the baked Envoy config and execs Envoy. Certs stay on volumes.
# GATEWAY_PUBLIC_ORIGIN is required, e.g. https://scan.example.com
set -eu

if [ "$(id -u)" -eq 0 ]; then
  echo "shapoclyack-gateway: refusing to run as root (NFR-2). Image user is envoy, uid 101." >&2
  exit 1
fi

origin="${GATEWAY_PUBLIC_ORIGIN:-}"
if [ -z "$origin" ]; then
  echo "shapoclyack-gateway: GATEWAY_PUBLIC_ORIGIN is required, e.g. https://scan.example.com" >&2
  exit 1
fi

case "$origin" in
  */) origin="${origin%/}" ;;
esac

case "$origin" in
  https://*) ;;
  *)
    echo "shapoclyack-gateway: GATEWAY_PUBLIC_ORIGIN must be https://host[:port] with no path" >&2
    exit 1
    ;;
esac

rest="${origin#https://}"
case "$rest" in
  *@*|*/*|*\?*|*\#*)
    echo "shapoclyack-gateway: GATEWAY_PUBLIC_ORIGIN must not contain userinfo, a path, or a query" >&2
    exit 1
    ;;
esac

host="$rest"
port=443
case "$rest" in
  *:*)
    host="${rest%%:*}"
    port="${rest#*:}"
    ;;
esac

case "$host" in
  ""|.*|*.|*.)
    echo "shapoclyack-gateway: invalid host in GATEWAY_PUBLIC_ORIGIN" >&2
    exit 1
    ;;
esac
case "$host" in
  *[!A-Za-z0-9.-]*|*..*)
    echo "shapoclyack-gateway: invalid host in GATEWAY_PUBLIC_ORIGIN" >&2
    exit 1
    ;;
esac
case "$port" in
  ""|0*|*[!0-9]*)
    echo "shapoclyack-gateway: invalid port in GATEWAY_PUBLIC_ORIGIN" >&2
    exit 1
    ;;
esac
if [ "$port" -gt 65535 ]; then
  echo "shapoclyack-gateway: invalid port in GATEWAY_PUBLIC_ORIGIN" >&2
  exit 1
fi

if [ ! -f /etc/shapoclyack/tls/tls.crt ] || [ ! -f /etc/shapoclyack/tls/tls.key ]; then
  echo "shapoclyack-gateway: mount the server cert at /etc/shapoclyack/tls/tls.crt and tls.key" >&2
  exit 1
fi

src="/etc/shapoclyack/gateway/envoy-http.yaml"
if [ -f /etc/shapoclyack/client-ca/ca.crt ]; then
  src="/etc/shapoclyack/gateway/envoy-mtls.yaml"
fi

rendered="/tmp/envoy.yaml"
# Host and port are constrained above, so the replacement cannot inject YAML.
sed \
  -e "s|__GATEWAY_PUBLIC_HOST__|${host}|g" \
  -e "s|__GATEWAY_PUBLIC_PORT__|${port}|g" \
  "$src" > "$rendered"

if [ -f /etc/shapoclyack/client-ca/ca.crt ] && [ ! -f /etc/shapoclyack/client-ca/ca.crl ]; then
  # Keep trusted_ca. Do not point Envoy at a missing CRL file.
  sed -i '/# BEGIN CRL/,/# END CRL/d' "$rendered"
fi

if grep -q '__GATEWAY_PUBLIC_' "$rendered"; then
  echo "shapoclyack-gateway: origin substitution failed" >&2
  exit 1
fi

# https://host and https://host:443 are the same origin. Leaving port_redirect
# makes Location carry :443, which is not the origin the installer was given.
if [ "$port" = "443" ]; then
  sed -i '/^[[:space:]]*port_redirect:/d' "$rendered"
fi

exec envoy -c "$rendered" --log-level "${GATEWAY_LOG_LEVEL:-info}"
