// endpoint_audit_test.go:「限速 / 封禁 / 审计贯穿每个对外端点」的盘点对照表 +
// 补线回归用例(横切要求,产品要点见 TASKS)。
//
// 盘点口径:限速=ratelimit.Limiter 令牌桶(按档位/操作者计);审计=audit.Logger
// (Q9:security=true 必录)。「— / 不要求」表示按语义明确不记(高频数据面、
// 心跳、纯只读且无权限语义的端点),不是遗漏。补线前的缺口用「缺→已补」标注。
//
// ── adminapi(/v1/,internal/adminapi)────────────────────────────────────────
//
//	POST   /v1/invites/redeem     限速✓ 固定键 invite:redeem(无操作者)   审计✓ invite_redeem(sec)
//	GET    /v1/devices            限速✓ allowIn(uid)                    审计— 只读,无状态变更
//	DELETE /v1/devices/{id}       限速✓ allowIn(uid)                    审计✓ admin_op device…:revoke(sec)
//	POST   /v1/password           限速✓ allowIn(uid)                    审计✓ admin_op password-change(sec)
//	GET    /v1/grants             限速✓ allowIn(uid)                    审计— 只读
//	POST   /v1/grants             限速✓ allowIn(uid)                    审计✓ admin_op grant:…(sec)
//	DELETE /v1/grants/{id}        限速✓ allowIn(uid)                    审计 缺→已补 grant_revoke(sec)
//	GET    /v1/shares             限速✓ allowIn(uid)                    审计— 只读
//	POST   /v1/auth/l1            限速✓ allowIn(uid)                    审计✓ admin_op l1:…(sec)
//	GET    /v1/nodes              限速✓ allowIn(uid)                    审计— 只读
//	POST   /v1/nodes/enroll       限速✓ allowIn+KindLogin(uid/IP)       审计✓ node_enroll(sec)
//	POST   /v1/nodes/{id}/renew   限速✓ allowIn+KindLogin(uid/IP)       审计✓ node_renew(sec)
//	DELETE /v1/nodes/{id}         限速✓ allowIn(uid)                    审计✓ node_revoke(sec)
//	POST   /v1/admin/users        限速✓ allowIn(uid)                    审计✓ admin_op user:…(sec)
//	POST   /v1/admin/convs        限速✓ allowIn(uid)                    审计✓ admin_op conv:…
//	POST   /v1/admin/invites      限速✓ allowIn(uid)                    审计✓ admin_op invite:…
//	DELETE /v1/admin/invites/{id} 限速✓ allowIn(uid)                    审计✓ admin_op invite:…:revoke
//	GET    /v1/admin/audit        限速✓ allowIn(uid)                    审计— 审计自身的查询面(自记会自增噪)
//
// ── files(/files,internal/files)────────────────────────────────────────────
//
//	POST /files                   限速✓ KindUpload(10/min)              审计 缺→已补 file_upload(sec,一次会话一行)
//	PUT  /files/{id}/chunks/{idx} 限速✓ KindHTTP(240/min,M-7 改档)       审计— 高频数据面(由 initiate 一行覆盖)
//	POST /files/{id}/complete     限速 缺→已补 KindHTTP(240/min)         审计— 同一上传会话不重复记
//	POST /files/{id}/hold         限速 缺→已补 KindHTTP                  审计✓ admin_op(非 sec)
//	POST /files/{id}/release      限速 缺→已补 KindHTTP                  审计✓ admin_op(非 sec)
//	GET  /files/{id}(下载)        限速 缺→已补 KindHTTP                  审计 缺→已补 file_download(sec)
//	GET  /files/{id}/thumb        限速 缺→已补 KindHTTP                  审计— 派生读(权限同下载,由下载事件覆盖)
//	(无对外删除端点:删除只走 GC 内部路径,不构成外部入口)
//
// ── api HTTP 面(internal/api)──────────────────────────────────────────────
//
//	GET  /ws(升级)               限速✓ transport KindConn(远端 IP)+ 并发上限  审计✓ AUTH 帧 login_ok/fail(sec)
//	ANY  /proxy/{svc}/{path}      限速 缺→已补 KindHTTP(按 principal)        审计 缺→已补 stream_open(via=http_proxy,sec)
//	GET  /healthz                 限速— 只读探针(部署层承担)                审计— 无权限语义
//	GET  /v1/shares               = adminapi 条目(共用 requireUser + allowIn)  —
//
// ── 帧面(api.dispatch)─────────────────────────────────────────────────────
//
//	AUTH        限速✓ KindLogin(失败 5 次冷却 15min) 审计✓ login_ok/login_fail(sec)
//	MSG         限速✓ KindMsg(30/min)               审计— 高频消息数据面
//	PULL        限速— 读路径,limit 夹取 + 成员校验   审计— 只读
//	NOTE        限速— 高频已读回执                    审计— 只读/转发
//	PING/PONG   限速— 心跳                             审计— 心跳
//	STREAM_OPEN 限速✓ 每用户 in-flight≤3 / 队列≤20    审计✓ stream_open(sec)
//	CLOSE       限速— 幂等 ACK                         审计— 与 stream_open 配对
//	SVC_REG     限速— 需已认证节点会话(面窄)          审计✓ node_register(sec)
//	SVC_LIST    限速— 读路径                           审计— 只读
//	DATA        限速✓ bwlimit 三层字节限速(Q15)       审计— 哑管道(禁解析/禁记录载荷)
//
// 封禁(任务③):服务端**不新造 IP 级封禁机制**。理由:限速器已按 key 提供
// 退避+冷却(AUTH 失败 5 次 → 15min 冷却,即「临时封禁该凭证」),连接层另有
// MaxConns/PerIPConns 与 KindConn 建连限速;真正的 IP 封禁(跨进程、跨重启、
// 内核级丢包)由部署层 fail2ban/nftables 兜底,二者边界不重叠。若在应用层再造
// 一套 IP 黑名单,会与部署层规则打架且失去可观测性(日志解析在 fail2ban 侧)。
package files

import (
	"bytes"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/audit"
	"imtree/internal/ratelimit"
)

// filesAuditDDL 逐字对齐 db/schema.sql 的 audit_log(真表结构,含 UNIQUE(seq)
// 与「deleted=0 OR is_security_event=0」硬 CHECK)。
const filesAuditDDL = `CREATE TABLE audit_log (
  id              TEXT PRIMARY KEY,
  seq             INTEGER NOT NULL UNIQUE CHECK (seq >= 1),
  ts              INTEGER NOT NULL,
  actor           TEXT NOT NULL,
  action          TEXT NOT NULL,
  target          TEXT,
  detail          TEXT,
  is_security_event INTEGER NOT NULL DEFAULT 0 CHECK (is_security_event IN (0,1)),
  prev_hash       TEXT,
  entry_hash      TEXT NOT NULL,
  deleted         INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0,1)),
  CHECK (deleted = 0 OR is_security_event = 0)
)`

// newFilesAuditor 建独立内存审计库(单连接:sqlite :memory: 每连接一库)。
func newFilesAuditor(t *testing.T) (*audit.Logger, *sql.DB) {
	t.Helper()
	adb, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	adb.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = adb.Close() })
	if _, err := adb.Exec(filesAuditDDL); err != nil {
		t.Fatalf("建 audit_log: %v", err)
	}
	lg, err := audit.New(audit.NewSQLStore(adb))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	return lg, adb
}

// TestFilesEndpointRateLimit 补线端点抽查:每个逐请求端点第 2 次命中令牌桶时
// 必须回 429 + ERR_RATE_LIMITED(而非继续走业务逻辑/404)。每端点独立 handler
// (配额 Cap=1,避免端点间共享桶互相干扰)。
func TestFilesEndpointRateLimit(t *testing.T) {
	fid := "abcdef0123456789abcdef0123456789" // 合法 hex file_id(不存在的行)
	cases := []struct {
		name, method, path, kind string
	}{
		{"complete", http.MethodPost, "/files/" + fid + "/complete", ratelimit.KindHTTP},
		{"hold", http.MethodPost, "/files/" + fid + "/hold", ratelimit.KindHTTP},
		{"release", http.MethodPost, "/files/" + fid + "/release", ratelimit.KindHTTP},
		{"download", http.MethodGet, "/files/" + fid, ratelimit.KindHTTP},
		{"thumb", http.MethodGet, "/files/" + fid + "/thumb?size=256", ratelimit.KindHTTP},
		// 上传写路径沿用 KindUpload(既有档位,补线只是收敛到统一 helper)
		{"initiate", http.MethodPost, "/files", ratelimit.KindUpload},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newHandler(t, nil)
			h.SetLimiter(ratelimit.New(map[string]ratelimit.Rule{
				tc.kind: {Cap: 1, Per: 1, Period: time.Minute},
			}))
			if code, _ := do(t, h, tc.method, tc.path, "u1", nil); code == http.StatusTooManyRequests {
				t.Fatalf("首次请求不应被限速(桶满=1)")
			}
			code, body := do(t, h, tc.method, tc.path, "u1", nil)
			if code != http.StatusTooManyRequests {
				t.Fatalf("第 2 次应 429,实际 %d: %s", code, body)
			}
			if got := errCode(t, body); got != ErrRateLimited {
				t.Fatalf("错误码应 %s,得到 %s: %s", ErrRateLimited, got, body)
			}
			// after_ms 必须随错误下发(§7 retryable 语义),否则客户端无法退避。
			if e, ok := decodeJSON(t, body)["error"].(map[string]any); !ok || e["after_ms"] == nil {
				t.Fatalf("响应应含 error.after_ms: %s", body)
			}
		})
	}
}

// TestUploadChunkBurstNotThrottled M-7:一次 20 片的上传不得中途 429。
// 分片 PUT 走 KindHTTP(240/min 高频档);initiate 仍走 KindUpload(低频档,
// 这里压到 Cap=1 断言第二次 initiate 必 429,证明两档位没有一起被放宽)。
func TestUploadChunkBurstNotThrottled(t *testing.T) {
	h, _ := newHandler(t, nil)
	h.SetLimiter(ratelimit.New(map[string]ratelimit.Rule{
		ratelimit.KindUpload: {Cap: 1, Per: 1, Period: time.Hour},
		ratelimit.KindHTTP:   {Cap: 240, Per: 240, Period: time.Minute},
	}))

	const (
		chunkSize  = 1 << 20 // 1MiB(≤ 协议 8MiB 上限)
		chunkCount = 20      // 模拟 20 片(100MB 级文件 13 片以上的场景)
	)
	size := int64(chunkSize * chunkCount)
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "burst.bin", "size": size, "sha256": strings.Repeat("e", 64),
		"chunk_size": chunkSize,
	})
	for i := 0; i < chunkCount; i++ {
		code, body := do(t, h, http.MethodPut,
			fmt.Sprintf("/files/%s/chunks/%d", id, i), "u1",
			bytes.NewReader(make([]byte, chunkSize)))
		if code != http.StatusOK {
			t.Fatalf("第 %d/%d 片不应被限速(KindHTTP 240/min),实际 %d: %s",
				i+1, chunkCount, code, body)
		}
	}

	// initiate 仍受 KindUpload 约束(Cap=1 已耗尽):再开新上传会话 → 429。
	code, body := doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
		"name": "next.bin", "size": 1, "sha256": strings.Repeat("f", 64),
	})
	if code != http.StatusTooManyRequests || errCode(t, body) != ErrRateLimited {
		t.Fatalf("initiate 应仍走 KindUpload 低频档并 429,实际 %d: %s", code, body)
	}
}

// TestFilesAuditUploadAndDownload initiate→(分片)→complete→下载 全链路只落
// 两条安全审计:file_upload(资源进入)+ file_download(资源离开);分片/complete
// 不重复落行(防数据面噪声淹没审计链)。
func TestFilesAuditUploadAndDownload(t *testing.T) {
	h, _ := newHandler(t, nil)
	lg, adb := newFilesAuditor(t)
	h.SetAudit(lg)

	data := []byte("audit-me-payload")
	id := uploadReadyInit(t, h, "u1", "application/octet-stream", data)

	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u1", nil); code != http.StatusOK {
		t.Fatalf("下载应 200,实际 %d: %s", code, body)
	}

	rows, err := adb.Query(`SELECT actor, action, target, is_security_event
		FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type rec struct {
		actor, action, target string
		sec                   int
	}
	var got []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.actor, &r.action, &r.target, &r.sec); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	want := []rec{
		{"user:u1", ActionFileUpload, "file:" + id, 1},
		{"user:u1", ActionFileDownload, "file:" + id, 1},
	}
	if len(got) != len(want) {
		t.Fatalf("应恰有 %d 条审计(上传一行+下载一行,分片/complete 不记),实际 %d: %+v",
			len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 条审计不符:want %+v got %+v", i+1, want[i], got[i])
		}
	}
}
