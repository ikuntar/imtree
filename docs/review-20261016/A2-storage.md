# A2 存储审计 — 云盘 / 共享目录(WebDAV)/ 备份 / 审计日志

需求基准:DESIGN.md §4-§5、PARAMS.md Q4/Q9/Q13/Q14。代码:`/opt/imtree/internal/`。

| 需求条目 | 实现位置(文件:行) | 测试位置(测试函数名) | 状态 | 差距说明 |
|---|---|---|---|---|
| 云盘 initiate/分片 PUT(8MiB)/complete+sha256 | internal/files/handlers.go:235-395(chunkSize 校验、putChunk 硬边界);complete 见 handlers.go sha256 校验 | files_test.go(分片覆盖/hash 校验) | ✅ | — |
| 单文件默认 100MB / 硬顶 4GB | config/load.go:36-37(MaxFileSizeBytes=100MiB, HardCapBytes=4GiB);handlers.go:197-226 超限 413 | config_test.go;files_test.go:161 TestInitiateRejects 413 | ✅ | 超单文件上限与超硬顶都回 413(§7 无单文件超限码,errors.go 有注) |
| 用户配额默认 2G | config/load.go:38(UserQuotaBytes=2GiB);initiate 配额求和预检→507 ERR_QUOTA_EXCEEDED | files_test.go:172 TestInitiateRejects | ✅ | — |
| GC 判据 ready 48h / uploading 24h | internal/files/gc.go:14-17(readyGraceS=48*3600, uploadGraceS=24*3600);store/files.go:76 ListGCCandidates | files_test.go(TV-09 GC) | 🟠 | config.GCReadyGrace=48h 存在但 GCer 不读,用自带常量 gc.go:15;uploadGraceS「config 暂无此参」;改 config 值对 GC 无效(常量重复) |
| hold 30 天(到期自动回 ready/release) | config/load.go:41 GCHoldDuration=30d;handlers.go:547-572 hold/release;store/files.go:54 | files_test.go:244 TestTV09HoldGCImmune | ✅ | hold 免疫 GC,到期由 GC 扫描置回 ready |
| 文件状态机 uploading\|ready\|linked\|deleted | internal/store/files.go:13,37;ready→linked 同事务 messages.go:109,158 | files_test.go:281 TestDownloadStateGuards | ✅ | — |
| 磁盘水位四档 75/85/90/96 | config/load.go:23-32;仅 handlers.go:290-305 storageCheck 用 WriteProtectPct(90)+FreeProtectBytes(2G) | config_test.go:48 | 🟠 | 90% 写满保护仅 initiate 预检(putChunk/WebDAV PUT 无复查);75 提示/85 预测告警/96 紧急回收**无运行时执行器**——main.go 未见水位监控 goroutine |
| 下载 Range | handlers.go:607 http.ServeContent(原生 Range/If-Range);ETag=sha256(:606) | files_test.go:281(状态护栏) | ✅ | Range 由 ServeContent 提供 |
| 下载鉴权「会话成员资格」 | handlers.go:575-591 仅 identify(loadOwnFile 按 uid) | — | ❌ | 代码自注「鉴权占位;TODO(§5.4)接入 grants 验签+会话成员判定」——会话成员资格未实现 |
| WebDAV Class 1 + Range GET + If-Match/ETag | internal/sharewebdav/server.go:76-95(x/net/webdav Handler) | sharewebdav/server_test.go:59 用例一 | 🟡 | GET/Range/ETag 由库提供;If-Match 行为未单独测试 |
| WebDAV 不宣告 Class 2(现用 NewMemLS) | server.go:79 LockSystem=webdav.NewMemLS() | — | ❌ | 实测矛盾:x/net@v0.61.0/webdav.go:208 恒回 `DAV: 1, 2`——NewMemLS 非 nil 使 OPTIONS 宣告 Class 2,与设计「只宣告 Class 1、不宣告锁」不符 |
| WebDAV 写=临时文件+原子替换 | server.go:78 FileSystem=webdav.Dir(root) | — | ❌ | 库层 Dir.OpenFile(file.go:95-99)直接 os.OpenFile 覆盖目标,**无 tmp+rename**;C3-07 同证 |
| WebDAV ACL=会话/群组 | server.go 无鉴权/ACL(注:ACL 推给云端流平面) | — | ❌ | sharewebdav 无任何 ACL 中间件;注释把 ACL 推给「云端流平面」而该链路不含它(C3-08) |
| 大文件分流 50MB~4GB 走云盘 | 仅文档规则(DESIGN:33/PROTOCOL:221) | — | ❌ | 搜 `50MB`/`SplitThreshold`/`RouteToCloud`/`分流` 无实现;仅有文字规则 |
| 节点挂载后自动出现(WebDAV) | cmd/imtree-node/main.go:46-92(sharewebdav.New,经 IMTREE_SVC_MAP 显式配);clid Mappings 显式配 | clid_test.go:153 | 🟠 | 需手工 `--svc`/环境变量配映射,非「节点挂载后自动出现」 |
| 审计哈希链 tamper-evident | internal/audit/audit.go:50-51,125,169;verify.go:31-57 | audit_test.go:128 TestTamperDetection | ✅ | 不宣称 tamper-proof(链头签名属二期,rotate.go:11) |
| 审计安全事件覆盖面(登录失败/grant/邀请/管理员/节点注册) | 常量 audit.go:25-31;实写入:api/server.go:217(login_fail)、adminapi/endpoints.go:141(l1 发码 security=true) | — | 🟠 | grant_issue/grant_revoke/invite_redeem/node_register/node_remove **常量已定义但除 audit_test 外无调用方写入**;覆盖面缺 grant/邀请/节点事件 |
| 审计热 180 天→归档 1 年轮转 | audit/rotate.go:37 Rotate()(软删非安全事件,180d);归档 gzip JSONL 为占位(rotate.go:35-36) | audit_test.go:219 | ❌ | 归档 1 年未实现(占位 ArchiveDir);main.go **无轮转定时任务**(Rotate 仅测试调用) |
| 备份 VACUUM INTO 滚动 7 份 | backup/backup.go:26 Do;Prune(dest,7);main.go:191-224 24h ticker 已接线 | backup/backup_test.go | ✅ | 启动即首备+24h 滚动,真 main 接线 |
| 备份 manifest 对账 | backup/manifest.go;main.go:205-209 随备产出 | backup/manifest_test.go | ✅ | — |
| 离场 restic 脚本 | scripts/backup/offsite.sh(restic backup+forget --prune);restore-drill.sh;docs/BACKUP.md:94 crontab | — | 🟡 | 脚本存在;调度靠手工 crontab(BACKUP.md),不在 systemd 单元/代码接线;TASKS.md:13 自述「restic 脚本未真仓库验证」 |
| 磁盘预算水位监控实际运行 | config/load.go:23-32(仅配置结构) | config_test.go:48 | ❌ | main.go 无水位监控 goroutine,75/85/96 档无运行时执行;仅 initiate 侧 storageCheck(90%) |
<!--END-->
