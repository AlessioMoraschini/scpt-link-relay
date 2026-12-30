#!/bin/sh
# certbot runs this after each renewal: the relay sees the new files by itself, without a restart
set -eu
to=/etc/scpt-link-relay
install -d -m 0750 -o root -g scpt-relay "$to"
for f in privkey.pem fullchain.pem; do
  install -m 0640 -o root -g scpt-relay "$RENEWED_LINEAGE/$f" "$to/$f.new"
  mv "$to/$f.new" "$to/$f"
done
