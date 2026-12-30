#!/bin/bash
# Server and clients on this machine, with TLS: how many devices, how fast, how much memory
set -euo pipefail
n=${1:-10000} bin=${2:-target/release}
ulimit -n "$(ulimit -Hn)"
dir=$(mktemp -d); server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null || true; rm -rf "$dir"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -addext basicConstraints=critical,CA:FALSE -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
mkdir "$dir/data"
echo '{"max_connections_ip":1000000,"rate_ip":100000000,"rate_ip_polls":100000000,"new_users_ip_day":1000000,"max_connections":200000,"max_users":200000}' > "$dir/data/settings.json"
"$bin/scpt-link-relay" --data "$dir/data" --listen 127.0.0.1:18443 --dash 127.0.0.1:18787 --cert "$dir/cert.pem" --key "$dir/key.pem" & server=$!
sleep 1
status() { awk '/VmRSS|VmHWM/{printf "%s %d MB  ", $1, $2/1024} END{print ""}' "/proc/$server/status"; }
echo "server, empty: $(status)"
"$bin/loadtest" --to 127.0.0.1:18443 --clients "$n" --ca "$dir/cert.pem" --name localhost --seconds 40 & load=$!
sleep 30; echo "server, after 30 s: $(status)"
code=0; wait $load || code=$?
echo "server, at the end: $(status)"
exit $code
