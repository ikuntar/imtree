#!/usr/bin/env bash
# 真连冒烟:控制面路由接线 + CORS 预检 + WS Origin 白名单(不需登录态)。
set -u
cd "$(dirname "$0")/../.." || exit 1
ROOT="$(pwd)"
SM="${SMOKE_DIR:-$ROOT/workspace/smoke}"
rm -rf "$SM"; mkdir -p "$SM"
cat > "$SM/config.json" <<'JSON'
{
  "listen_addr": "127.0.0.1:18443",
  "data_dir": "SMOKE_DATA_DIR",
  "allowed_origins": ["http://app.example", "https://app.example"]
}
JSON
sed -i "s#SMOKE_DATA_DIR#$SM/data#" "$SM/config.json"
mkdir -p "$SM/data"

go build -tags sqlite_fts5 -o "$SM/imtreed" ./cmd/imtreed || { echo "BUILD FAIL"; exit 1; }
"$SM/imtreed" -config "$SM/config.json" > "$SM/server.log" 2>&1 &
PID=$!
trap 'kill -TERM $PID 2>/dev/null; wait $PID 2>/dev/null' EXIT

for i in $(seq 1 50); do
  if curl -sk --max-time 1 https://127.0.0.1:18443/healthz | grep -q ok; then break; fi
  sleep 0.2
done
echo "== healthz =="; curl -sk https://127.0.0.1:18443/healthz; echo

echo "== 1. 预检命中白名单(应 204 + Allow-Origin 回显 + Allow-Methods) =="
curl -sk -o /dev/null -D - -X OPTIONS https://127.0.0.1:18443/v1/convs \
  -H 'Origin: http://app.example' -H 'Access-Control-Request-Method: GET' \
  -H 'Access-Control-Request-Headers: authorization' | tr -d '\r' | grep -Ei '^(HTTP/|access-control|vary)'

echo "== 2. 预检未命中白名单(应 204,无 Allow-Origin) =="
curl -sk -o /dev/null -D - -X OPTIONS https://127.0.0.1:18443/v1/convs \
  -H 'Origin: http://evil.example' -H 'Access-Control-Request-Method: GET' \
  | tr -d '\r' | grep -Ei '^(HTTP/|access-control|vary)'

echo "== 3. 实际请求命中(应 401 + Allow-Origin + Expose-Headers) =="
curl -sk -o /dev/null -D - -X GET https://127.0.0.1:18443/v1/convs \
  -H 'Origin: https://app.example' | tr -d '\r' | grep -Ei '^(HTTP/|access-control|vary)'

echo "== 4. 未登录访问新端点(应 401 ERR_NOT_AUTHENTICATED) =="
for p in convs me "users?q=a" logout; do
  printf '  /v1/%-12s -> ' "$p"
  if [ "$p" = "logout" ]; then
    curl -sk -X POST "https://127.0.0.1:18443/v1/$p"
  else
    curl -sk "https://127.0.0.1:18443/v1/$p"
  fi; echo
done

echo "== 5. 方法闸(POST /v1/me 应 405) =="
curl -sk -o /dev/null -w '%{http_code}\n' -X POST https://127.0.0.1:18443/v1/me

echo "== 6. WS 升级 Origin 判定(白名单外应 403,空 Origin 应 101) =="
echo -n "  Origin=evil      -> "
curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' --max-time 3 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: http://evil.example' \
  https://127.0.0.1:18443/ws
echo -n "  Origin=allowed   -> "
curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' --max-time 3 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: https://app.example' \
  https://127.0.0.1:18443/ws
echo -n "  Origin 缺失      -> "
curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' --max-time 3 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  https://127.0.0.1:18443/ws

echo "== server.log 尾部 =="
tail -5 "$SM/server.log"
