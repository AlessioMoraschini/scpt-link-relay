#!/bin/bash
# Installs or updates the relay. Run it again with a newer binary to update: data and settings stay.
#   sudo ./install.sh chat.example.com ./scpt-link-relay
# Needs: the name already points to this machine, ports 80 and 443 open in the network of the provider.
set -euo pipefail
domain=${1:?the name of the server} binary=${2:?the binary}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run it with sudo"; exit 1; }
[ -f "$binary" ] || { echo "$binary is not there"; exit 1; }
chmod +x "$binary"
set +e; "$binary" --help >/dev/null 2>&1; code=$?; set -e
[ "$code" -lt 126 ] || { echo "this binary is not for this machine ($(uname -m))"; exit 1; }

if ! command -v certbot >/dev/null; then
  if command -v apt-get >/dev/null; then
    apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq certbot
  else
    . /etc/os-release
    dnf install -y "oracle-epel-release-el${VERSION_ID%%.*}" || dnf install -y epel-release
    dnf install -y certbot
  fi
fi

id scpt-relay >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin scpt-relay

# the firewall inside the machine (the images of Oracle close everything but SSH)
if systemctl is-active -q firewalld; then
  firewall-cmd -q --permanent --add-service=http --add-service=https && firewall-cmd -q --reload
elif command -v iptables >/dev/null && iptables -S INPUT | grep -qE -- '-j (REJECT|DROP)|-P INPUT DROP'; then
  for t in iptables ip6tables; do for p in 80 443; do
    $t -C INPUT -p tcp --dport $p -j ACCEPT 2>/dev/null || $t -I INPUT 1 -p tcp --dport $p -j ACCEPT
  done; done
  if command -v netfilter-persistent >/dev/null; then netfilter-persistent save; else echo "NOTE: save the firewall rules, or a restart of the machine loses them"; fi
fi

install -d /etc/modules-load.d /etc/sysctl.d
echo nf_conntrack > /etc/modules-load.d/scpt-link-relay.conf
modprobe nf_conntrack || true
install -m 0644 "$here/99-scpt-link-relay.conf" /etc/sysctl.d/
sysctl -q -p /etc/sysctl.d/99-scpt-link-relay.conf || echo "NOTE: some kernel settings were refused"

install -d /etc/letsencrypt/renewal-hooks/deploy
install -m 0755 "$here/certificate-hook.sh" /etc/letsencrypt/renewal-hooks/deploy/scpt-link-relay
if [ ! -d "/etc/letsencrypt/live/$domain" ]; then
  certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email -d "$domain"
fi
RENEWED_LINEAGE="/etc/letsencrypt/live/$domain" /etc/letsencrypt/renewal-hooks/deploy/scpt-link-relay
systemctl enable -q --now certbot.timer 2>/dev/null || systemctl enable -q --now certbot-renew.timer

[ ! -f /usr/local/bin/scpt-link-relay ] || cp -p /usr/local/bin/scpt-link-relay /usr/local/bin/scpt-link-relay.old
install -m 0755 "$binary" /usr/local/bin/scpt-link-relay.new
mv /usr/local/bin/scpt-link-relay.new /usr/local/bin/scpt-link-relay
command -v restorecon >/dev/null && restorecon /usr/local/bin/scpt-link-relay || true
install -m 0644 "$here/scpt-link-relay.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable -q scpt-link-relay
systemctl restart scpt-link-relay
sleep 2
systemctl --no-pager --lines=5 status scpt-link-relay
curl -fsS --max-time 10 --resolve "$domain:443:127.0.0.1" "https://$domain/v1/info"
echo; echo "It works on this machine. Now open https://$domain/v1/info from another one."
