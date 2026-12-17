# imtreed 监控模板

- `prometheus.yml`：抓取本机 `imtreed` 运维面 `127.0.0.1:6060/metrics`，并加载 `alerts.yml`。
- `alerts.yml`：8 条告警规则（`ImtreeDown` 用 `up{job="imtreed"}==0 or imtree_up==0`——进程/端口不可达时 `imtree_up` 指标会消失，单用它不会触发；另有 ready/磁盘/冷备/manifest）；用 `promtool check rules alerts.yml` 校验。
- `alertmanager.yml.example`：Alertmanager 路由模板（默认 webhook；复制为 `alertmanager.yml` 后按实际通知渠道修改）。

上线步骤：
1. `imtreed` 用 `--ops-listen 127.0.0.1:6060`（`deploy/imtreed.service` 已配置），确认 `curl -s http://127.0.0.1:6060/metrics` 有 `imtree_up 1`。
2. 部署 Prometheus，把本目录 `prometheus.yml`/`alerts.yml` 放到配置目录（默认抓本机 9090、Alertmanager 127.0.0.1:9093）。
3. 复制 `alertmanager.yml.example` 为 `alertmanager.yml`，把 webhook/邮箱/IM 地址换成真实渠道后启动 Alertmanager。
4. 用 `promtool check config prometheus.yml`、`promtool check rules alerts.yml`、`amtool check-config alertmanager.yml` 校验；在 Prometheus UI 看 `imtreed` target UP，在 Alertmanager 看告警静默/分组。
5. 本地/演练可用 `scripts/ops/monitoring-drill.sh`（见 docs/OPS-DATA-LOOP-2026-12-17.md）验证 Prometheus→Alertmanager→webhook 的 firing/resolved 全链路。

注意：`imtree_backup_*` 指标来自冷备目录扫描；如果备份目录不可读/为空，`ImtreeBackupStale`/`ImtreeBackupManifestMissing` 会触发，请先看 `imtree_backup_snapshots` 与 `imtree_up`。
