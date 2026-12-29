#!/bin/sh
# Builds the binary, starts it with demo data and probes it. No internet needed.
set -eu
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$dir"' EXIT
port=${PORT:-18080}
go build -o "$dir/webwatch" ./cmd/webwatch
"$dir/webwatch" -demo -addr "127.0.0.1:$port" -db "$dir/smoke.db" &
pid=$!
base="http://127.0.0.1:$port"
curl -fsS --noproxy '*' --retry 20 --retry-delay 1 --retry-connrefused "$base/healthz"
curl -fsS --noproxy '*' "$base/api/monitors" | grep -q 'Demo: Flaky API'
curl -fsS --noproxy '*' "$base/how.html" | grep -q 'How it works'
code=$(curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"url":"http://127.0.0.1/"}' "$base/api/monitors")
[ "$code" = 400 ]
echo "smoke OK"
