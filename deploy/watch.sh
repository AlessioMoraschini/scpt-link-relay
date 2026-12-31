#!/usr/bin/env bash
# Does the relay answer to somebody outside? Three attempts, then it fails: who runs it (.github/workflows/watch.yml) tells the owner.
# Usage: watch.sh https://chat.example.com [days the certificate must still last]
set -u
url=${1:?address of the relay}; days=${2:-14}
tries=${TRIES:-3}; pause=${PAUSE:-20}; why=

answers() {
  local body
  body=$(curl -sS --fail --max-time 15 ${CURL_OPTIONS:-} "$url/v1/info" 2>&1) || { why="no answer: $(tail -n 1 <<<"$body")"; return 1; }
  [[ $body == *'"name":"SCPT Link relay"'* ]] || { why="something else answers at this address"; return 1; }
  # a clock that is wrong makes the relay refuse everybody
  local there; there=$(sed -n 's/.*"time":\([0-9]*\).*/\1/p' <<<"$body")
  local off=$(( ${there:-0} - $(date +%s) ))
  (( ${off#-} < 240 )) || { why="its clock is wrong by $off seconds"; return 1; }
  sed -n 's/.*"version":"\([^"]*\)".*/relay \1 answers/p' <<<"$body"
}

ok=
for ((i = 1; i <= tries; i++)); do
  if answers; then ok=1; break; fi
  echo "attempt $i: $why"
  (( i < tries )) && sleep "$pause"
done
[[ $ok ]] || { echo "::error::The relay does not work: $why"; exit 1; }

[[ $url == https://* ]] || exit 0
host=${url#https://}; host=${host%%/*}; at=$host; [[ $at == *:* ]] || at=$at:443
if ! timeout 20 openssl s_client -connect "$at" -servername "${host%%:*}" </dev/null 2>/dev/null | openssl x509 -noout -checkend $((days * 86400)) >/dev/null; then
  echo "::error::The certificate of the relay ends in less than $days days: it did not renew itself"
  exit 1
fi
echo "the certificate lasts more than $days days"
