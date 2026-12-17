#!/usr/bin/env bash
# 监控闭环演练（本地模拟）：
#   imtreed --ops-listen 127.0.0.1:6060 → Prometheus(9090) → Alertmanager(9093) → webhook(19093)
# 用 deploy/monitoring 的真实配置/告警规则；杀掉 imtreed 触发 ImtreeDown firing，重启验证 resolved。
# 依赖：go(或 IMTREED_BIN)、prometheus/alertmanager 二进制路径通过环境变量传入。
# 端口 6060/9090/9093/19093/19094 需空闲。日志与 webhook.jsonl 留在 DRILL_DIR（默认 /var/tmp）。
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
PROMETHEUS_BIN="${PROMETHEUS_BIN:-prometheus}"
ALERTMANAGER_BIN="${ALERTMANAGER_BIN:-alertmanager}"
DRILL_DIR="${DRILL_DIR:-$(mktemp -d "${TMPDIR:-/var/tmp}/imtree-monitoring-drill.XXXXXX")}"
mkdir -p "$DRILL_DIR/data" "$DRILL_DIR/prom-data" "$DRILL_DIR/am-data"
cp "$ROOT/deploy/monitoring/alerts.yml" "$ROOT/deploy/monitoring/prometheus.yml" "$DRILL_DIR/"
cp "$ROOT/deploy/monitoring/alertmanager.yml.example" "$DRILL_DIR/alertmanager.yml"
: > "$DRILL_DIR/webhook.jsonl"
: > "$DRILL_DIR/imtreed.log"
: > "$DRILL_DIR/imtreed2.log"
: > "$DRILL_DIR/prometheus.log"
: > "$DRILL_DIR/alertmanager.log"

if [ -z "${IMTREED_BIN:-}" ]; then
  IMTREED_BIN="$DRILL_DIR/imtreed"
  (cd "$ROOT" && go build -tags sqlite_fts5 -o "$IMTREED_BIN" ./cmd/imtreed)
fi

python3 - "$DRILL_DIR/data/config.json" "$ROOT/db" <<'PY'
import json, sys
cfg = {
  "data_dir": sys.argv[1].rsplit("/", 1)[0],
  "schema_dir": sys.argv[2],
  "listen_addr": "127.0.0.1:18443",
  "frame_addr": "127.0.0.1:18444",
  "node_addr": "127.0.0.1:18445",
}
open(sys.argv[1], "w").write(json.dumps(cfg))
PY

cleanup() {
  for p in "${IMTREED_PID:-}" "${PROM_PID:-}" "${AM_PID:-}" "${SINK_PID:-}"; do
    [ -n "$p" ] && kill -TERM "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT

python3 "$ROOT/scripts/ops/webhook_sink.py" "$DRILL_DIR/webhook.jsonl" 19093 &
SINK_PID=$!
"$IMTREED_BIN" --config "$DRILL_DIR/data/config.json" --ops-listen 127.0.0.1:6060 >"$DRILL_DIR/imtreed.log" 2>&1 &
IMTREED_PID=$!
"$PROMETHEUS_BIN" --config.file="$DRILL_DIR/prometheus.yml" --storage.tsdb.path="$DRILL_DIR/prom-data" --web.listen-address=127.0.0.1:9090 >"$DRILL_DIR/prometheus.log" 2>&1 &
PROM_PID=$!
"$ALERTMANAGER_BIN" --config.file="$DRILL_DIR/alertmanager.yml" --storage.path="$DRILL_DIR/am-data" --web.listen-address=127.0.0.1:9093 --cluster.listen-address=127.0.0.1:19094 >"$DRILL_DIR/alertmanager.log" 2>&1 &
AM_PID=$!

for i in $(seq 1 60); do
  if curl -sf http://127.0.0.1:6060/healthz >/dev/null && \
     curl -sf http://127.0.0.1:9090/-/ready >/dev/null && \
     curl -sf http://127.0.0.1:9093/-/ready >/dev/null; then break; fi
  sleep 0.5
done
val=""
for i in $(seq 1 40); do
  val=$(curl -sf 'http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22imtreed%22%7D' | python3 -c 'import json,sys; d=json.load(sys.stdin); r=d["data"]["result"]; print(r[0]["value"][1] if r else "")' 2>/dev/null || true)
  [ "$val" = "1" ] && break
  sleep 0.5
done
echo "drill_dir=$DRILL_DIR initial_target_up=${val:-missing}"
[ "$val" = "1" ] || { echo "target 未 UP，见 $DRILL_DIR/prometheus.log"; exit 1; }

kill -TERM "$IMTREED_PID"; wait "$IMTREED_PID" || true; IMTREED_PID=""
echo "killed imtreed at $(date +%T); 等待 ImtreeDown firing（for: 1m）..."
fired=0
for i in $(seq 1 140); do
  if grep -q '"status": "firing"' "$DRILL_DIR/webhook.jsonl" 2>/dev/null && grep -q 'ImtreeDown' "$DRILL_DIR/webhook.jsonl"; then fired=1; break; fi
  sleep 1
done
echo "firing_received=$fired after ${i}s"
[ "$fired" = "1" ] || { echo "未收到 firing webhook，见 $DRILL_DIR/*.log"; exit 1; }

"$IMTREED_BIN" --config "$DRILL_DIR/data/config.json" --ops-listen 127.0.0.1:6060 >"$DRILL_DIR/imtreed2.log" 2>&1 &
IMTREED_PID=$!
for i in $(seq 1 60); do curl -sf http://127.0.0.1:6060/healthz >/dev/null && break; sleep 0.5; done
echo "restarted imtreed at $(date +%T); 等待 resolved..."
resolved=0
for i in $(seq 1 120); do
  if grep -q '"status": "resolved"' "$DRILL_DIR/webhook.jsonl" 2>/dev/null && grep -q 'ImtreeDown' "$DRILL_DIR/webhook.jsonl"; then resolved=1; break; fi
  sleep 1
done
echo "resolved_received=$resolved after ${i}s"
[ "$resolved" = "1" ] || { echo "未收到 resolved webhook，见 $DRILL_DIR/*.log"; exit 1; }

echo "--- alertmanager active alerts ---"
curl -sf http://127.0.0.1:9093/api/v2/alerts | python3 -c 'import json,sys; a=json.load(sys.stdin); print("active_alerts",len(a))' || true
echo "--- webhook payload summary ---"
python3 - "$DRILL_DIR/webhook.jsonl" <<'PY'
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    d = json.loads(line)
    print(d.get("status"), [a.get("labels", {}).get("alertname") for a in d.get("alerts", [])])
PY
echo "MONITORING_DRILL_OK (logs: $DRILL_DIR)"
