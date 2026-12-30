#!/bin/bash
# For a machine that is thrown away (GitHub): the real service file, a certificate of its own, a few devices and letters
set -euo pipefail
dir=$1 to=/etc/scpt-link-relay
sudo useradd --system --no-create-home --shell /usr/sbin/nologin scpt-relay
sudo install -d -m 0750 -g scpt-relay $to
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -addext basicConstraints=critical,CA:FALSE -keyout key.tmp -out cert.tmp 2>/dev/null
sudo install -m 0640 -g scpt-relay key.tmp $to/privkey.pem
sudo install -m 0640 -g scpt-relay cert.tmp $to/fullchain.pem
sudo install -m 0755 "$dir/scpt-link-relay" /usr/local/bin/
sudo install -m 0644 "$dir/scpt-link-relay.service" /etc/systemd/system/
sudo install -m 0644 "$dir/99-scpt-link-relay.conf" /etc/sysctl.d/
sudo modprobe nf_conntrack && sudo sysctl -q -p /etc/sysctl.d/99-scpt-link-relay.conf
sudo systemctl daemon-reload
sudo systemctl start scpt-link-relay || { sudo journalctl -u scpt-link-relay --no-pager; exit 1; }
for i in $(seq 40); do curl -fsS --cacert cert.tmp https://localhost/v1/info 2>/dev/null && break; sleep 0.5; done; echo
falls=$(systemctl show -p NRestarts --value scpt-link-relay); echo "very first start: falls $falls"
[ "$i" -lt 40 ] && [ "$falls" = 0 ] || { sudo journalctl -u scpt-link-relay --no-pager; exit 1; }
"$dir/loadtest" --to 127.0.0.1:443 --ca cert.tmp --name localhost --clients 10 --chats 2 --letters 50 --seconds 5
token=$(sudo cat /var/lib/scpt-link-relay/dashboard.token)
curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:8787/api/stats; echo
sudo systemctl restart scpt-link-relay; sleep 1
curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:8787/api/stats | grep -q '"users":[1-9]' && echo "people are still there after a restart"
sudo systemctl stop scpt-link-relay
sudo journalctl -u scpt-link-relay --no-pager | tail -8
# the first start of a new server, many times: it answers soon and never falls
for n in $(seq 15); do
  sudo rm -rf /var/lib/scpt-link-relay/*; sudo systemctl reset-failed scpt-link-relay 2>/dev/null || true; began=$(date +%s%N)
  sudo systemctl start scpt-link-relay
  for i in $(seq 100); do curl -fsS --cacert cert.tmp https://localhost/v1/info >/dev/null 2>&1 && break; sleep 0.1; done
  falls=$(systemctl show -p NRestarts --value scpt-link-relay)
  echo "start $n: $(( ($(date +%s%N) - began) / 1000000 )) ms, falls $falls"
  [ "$i" -lt 100 ] && [ "$falls" = 0 ] || { sudo journalctl -u scpt-link-relay --no-pager | tail -30; exit 1; }
  sudo systemctl stop scpt-link-relay
done
systemd-analyze security --no-pager scpt-link-relay 2>/dev/null | tail -1
rm -f key.tmp cert.tmp
