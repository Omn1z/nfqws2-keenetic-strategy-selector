#!/bin/sh
# Smoke test for the deployed nfqws2-strategy panel. Run it on the router after
# every build/update: it presses the same buttons the UI does and fails loudly
# on the regressions we have already hit (stale bypass lock, missing nfqws
# chains, dead DNS resolver, tgws not listening).
#
#   N2S_PASSWORD='!secret' sh panel-smoke.sh [LAN_IP]
#
# Exit code 0 only when every check passes.
set -u

BASE=${N2S_BASE:-http://127.0.0.1:8090}
LAN_IP=${1:-$(ip -4 addr show br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | head -1)}
[ -n "$LAN_IP" ] || LAN_IP=127.0.0.1
BODY=/tmp/.n2s-smoke.body
CODE_FILE=/tmp/.n2s-smoke.code
JAR=$(mktemp) || exit 1
trap 'rm -f "$JAR" "$BODY" "$CODE_FILE"' EXIT
FAIL=0

say() { printf '%s\n' "$*"; }
ok() { say "ok   $*"; }
bad() { say "FAIL $*"; FAIL=1; }
code() { cat "$CODE_FILE" 2>/dev/null; }

# Run a request, print the body. The HTTP code lands in $CODE_FILE because a
# command substitution would run this function in a subshell.
api() {
  method=$1
  path=$2
  body=${3-}
  if [ -n "$body" ]; then
    curl -sS -m 120 -b "$JAR" -c "$JAR" -o "$BODY" -w '%{http_code}' \
      -X "$method" -H 'Content-Type: application/json' --data-binary "$body" \
      "$BASE$path" >"$CODE_FILE" 2>/dev/null
  else
    curl -sS -m 120 -b "$JAR" -c "$JAR" -o "$BODY" -w '%{http_code}' \
      -X "$method" "$BASE$path" >"$CODE_FILE" 2>/dev/null
  fi
  cat "$BODY" 2>/dev/null
}

expect() { # expect <name> <needle> [body]
  if printf '%s' "${3-}" | grep -q -- "$2"; then ok "$1"; else bad "$1 (нет «$2» в ответе)"; fi
}

if [ -n "${N2S_PASSWORD:-}" ]; then
  body=$(printf '{"user":"%s","password":"%s"}' "${N2S_USER:-root}" "$N2S_PASSWORD")
  api POST /api/auth/login "$body" >/dev/null
  [ "$(code)" = 200 ] && ok "вход в панель" || bad "вход в панель (HTTP $(code))"
else
  say "warn: N2S_PASSWORD не задан — почти все проверки упадут на 401"
fi

r=$(api GET /api/nfqws2/status)
expect "nfqws2 запущен" '"running":true' "$r"
expect "nfqws2 не выключен вручную" '"manual_off":false' "$r"

r=$(api POST /api/nfqws2/reload '{}')
expect "nfqws2 reload" '"status":"reloaded"' "$r"

# A client start depends on this refresh: a stale /tmp/nfqws-bypass-*.lock
# makes it fail with "update is busy" and every tunnel stays down.
r=$(api POST /api/nfqws2/bypass/apply '{}')
expect "nfqws2 bypass apply" '"status":"applied"' "$r"
[ "$(code)" = 200 ] || bad "nfqws2 bypass apply (HTTP $(code))"

if command -v iptables >/dev/null 2>&1; then
  n=$(iptables -w -t mangle -S 2>/dev/null | grep -c 'nfqws')
  [ "$n" -gt 0 ] && ok "цепочки nfqws в mangle ($n)" || bad "цепочки nfqws в mangle отсутствуют"
fi

r=$(api GET /api/dnsserver)
expect "DNS-сервер включён" '"enabled":true' "$r"
port=$(printf '%s' "$r" | sed -n 's/.*"dns_port":\([0-9]*\).*/\1/p')
[ -n "$port" ] || port=5356

r=$(api POST /api/dnsserver/test '{"domain":"example.com"}')
expect "DNS отвечает через панель" '"ok":true' "$r"

if command -v dig >/dev/null 2>&1; then
  dig +time=6 +tries=1 @"$LAN_IP" -p "$port" example.com A 2>/dev/null | grep -q 'status: NOERROR' \
    && ok "DNS по UDP ($LAN_IP:$port)" || bad "DNS по UDP ($LAN_IP:$port)"
  dig +tcp +time=6 +tries=1 @"$LAN_IP" -p "$port" example.com A 2>/dev/null | grep -q 'status: NOERROR' \
    && ok "DNS по TCP ($LAN_IP:$port)" || bad "DNS по TCP ($LAN_IP:$port)"
fi

r=$(api GET /api/tgws)
expect "tgws запущен" '"running":true' "$r"
expect "tgws нативный пакет установлен" '"installed":true' "$r"
expect "tgws без ошибки" '"last_error":""' "$r"
tgport=$(printf '%s' "$r" | sed -n 's/.*"port":\([0-9]*\).*/\1/p')
[ -n "$tgport" ] || tgport=1433
# A TCP session to a proxy stays open and silent until the client speaks
# MTProto, so the reliable local check is the listening socket itself.
if command -v netstat >/dev/null 2>&1; then
  netstat -ltn 2>/dev/null | grep -qE "[:.]$tgport[[:space:]]" \
    && ok "tgws слушает :$tgport" || bad "tgws не слушает :$tgport"
fi

r=$(api GET /api/awg2)
state=$(printf '%s' "$r" | sed -n 's/.*"routing_state":\({[^}]*}\).*/\1/p')
mode=$(printf '%s' "$r" | sed -n 's/.*"routing_config":{[^}]*"mode":"\([a-z]*\)".*/\1/p')
if [ -n "$state" ] && [ "$mode" != off ]; then
  if printf '%s' "$state" | grep -q '"ready":true'; then
    ok "маршруты применены"
    printf '%s' "$state" | grep -q '"error":"' && bad "в routing_state осталась ошибка" || ok "нет ошибки в routing_state"
  else
    bad "маршруты не применены: $state"
  fi
else
  say "skip: маршрутизация выключена (mode=${mode:-?}) или недоступна"
fi

if [ "$FAIL" -eq 0 ]; then
  say "PASS: все проверки прошли"
else
  say "FAIL: есть ошибки"
fi
exit "$FAIL"
