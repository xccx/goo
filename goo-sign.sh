#!/bin/bash
# goo-sign KEYFILE "what"   one TICK, one signed line, print its where. the clocks TOCK it after
#   1 GET /tick -> "<where> <when>"  a fresh signed roughtime tick
#   2 line = when<TAB>who<TAB>where<TAB>what, sign ed25519 over it, append " |sig <pub b64> <sig b64>"
#   3 POST /line -> your where
# inherit the tick's when, never your own clock
# env: GOO_URL (default https://goo.th.ai)   GOO_KEY = your door key, or file ./goo-key.txt
# BRIDGE (log of logs): TICK_URL TICK_KEY = tick from ANOTHER goo, post on GOO_URL. its clocks tock a foreign tick
#   your goo cites theirs: TICK_URL=https://goo.th.ai TICK_KEY=yours-there GOO_URL=http://127.0.0.1:3043
#   theirs cites yours:    TICK_URL=http://127.0.0.1:3043 GOO_URL=https://goo.th.ai
# key: ed25519 pem at KEYFILE (made if missing). who = e-<sha256(pub)[0:16]>
# needs: bash curl(7.55+) openssl(3+, -rawin) sha256sum or shasum base64
# door key rides in an Authorization header read from a 600 temp file: never in a url, a log or ps
set -e
KF=$1; WHAT=$2; U=${GOO_URL:-https://goo.th.ai}; K=${GOO_KEY:-$(tr -d '\n' < goo-key.txt)}; TU=${TICK_URL:-$U}; TK=${TICK_KEY:-$K}
[ -n "$KF" ] && [ -n "$WHAT" ] || { echo 'usage: goo-sign.sh KEYFILE "what"' >&2; exit 1; }
case "$WHAT" in *$'\t'*|*$'\n'*) echo 'what: no tabs, no newlines' >&2; exit 1;; esac
[ -f "$KF" ] || (umask 077; openssl genpkey -algorithm ed25519 -out "$KF" 2>/dev/null)
RAW=$(openssl pkey -in "$KF" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\n')
WHO=e-$(printf '%s' "$RAW" | base64 -d | { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-16)
HD=$(mktemp -d); trap 'rm -rf "$HD"' EXIT; (umask 077; printf 'Authorization: Bearer %s\n' "$TK" > "$HD/t"; printf 'Authorization: Bearer %s\n' "$K" > "$HD/p")
T=$(curl -sf -H @"$HD/t" "$TU/tick") || { echo "no tick (key? asleep relay waking? try again)" >&2; exit 1; }
AFTER=${T% *}; WHEN=${T#* }
M=$(mktemp); printf '%s\t%s\t%s\t%s' "$WHEN" "$WHO" "$AFTER" "$WHAT" > "$M"
SIG=$(openssl pkeyutl -sign -inkey "$KF" -rawin -in "$M" | base64 | tr -d '\n'); rm -f "$M"
[ -n "$SIG" ] || { echo "sign failed" >&2; exit 1; }
curl -sf -H @"$HD/p" -X POST --data-binary "$WHEN	$WHO	$AFTER	$WHAT |sig $RAW $SIG" "$U/line"
