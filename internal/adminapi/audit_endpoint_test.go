// audit_endpoint_test.go:GET /v1/admin/audit 端到端(真 SQLite 内存库 + 真审计链)。
// 覆盖:requireAdmin(401/403)、默认窗口与 limit 缺省、action/since_ts 过滤、
// limit 上限夹取与非法参数 400、方法闸 405、chain_ok=true / 篡改后 false。
package adminapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/audit"
)

// auditLogDDL 逐字对齐 db/schema.sql 的 audit_log(含 UNIQUE(seq) 与
// 「deleted=0 OR is_security_event=0」硬 CHECK)。
const auditLogDDL = `CREATE TABLE audit_log (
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

// newAuditTestHandler 建「users + audit_log」内存库并注入真审计器(Q9 查询面)。
// 单连接:sqlite :memory: 每连接一个库,必须钉死 MaxOpenConns=1。
func newAuditTestHandler(t *testing.T) (*Handler, *sql.DB, *audit.Logger) {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	for _, ddl := range []string{
		`CREATE TABLE users (
			id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT, pass_hash TEXT NOT NULL,
			role TEXT NOT NULL CHECK (role IN ('admin','member')),
			quota_bytes INTEGER, created_at INTEGER NOT NULL)`,
		auditLogDDL,
		`INSERT INTO users (id,name,pass_hash,role,quota_bytes,created_at)
		 VALUES ('u-admin','a','x','admin',NULL,1),('u-member','m','x','member',NULL,1)`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatalf("建表/种子: %v", err)
		}
	}
	lg, err := audit.New(audit.NewSQLStore(db))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	h := NewHandler(&stubCred{}, sqlStore{db}, WithAudit(lg))
	return h, db, lg
}

// auditOut 端点响应形态(字段对齐 audit.go 的 writeJSON)。
type auditOut struct {
	Entries       []audit.Entry `json:"entries"`
	ChainOK       bool          `json:"chain_ok"`
	ChainBrokenAt int64         `json:"chain_broken_at"`
	ChainReason   string        `json:"chain_reason"`
	SinceTs       int64         `json:"since_ts"`
	Limit         int           `json:"limit"`
}

func getAudit(t *testing.T, h *Handler, query, user string) (*auditOut, int) {
	t.Helper()
	rec := doReq(h, http.MethodGet, "/v1/admin/audit"+query, "", user)
	if rec.Code != http.StatusOK {
		return nil, rec.Code
	}
	var out auditOut
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析响应 %s: %v", rec.Body.String(), err)
	}
	return &out, rec.Code
}

func TestListAudit(t *testing.T) {
	h, db, lg := newAuditTestHandler(t)
	// 两条审计:非安全 admin_op + 安全 login_fail(链由真 Logger 生成)。
	if err := lg.Log("user:u-admin", audit.ActionAdminOp, "user:x", false); err != nil {
		t.Fatal(err)
	}
	if err := lg.Log("system", audit.ActionLoginFail, "ip:203.0.113.9", true); err != nil {
		t.Fatal(err)
	}

	// ① 缺省:since_ts=now-7d、limit=100,新→旧,chain_ok。
	out, code := getAudit(t, h, "", "u-admin")
	if code != http.StatusOK || out == nil {
		t.Fatalf("查询应 200,得到 %d", code)
	}
	if len(out.Entries) != 2 {
		t.Fatalf("应返回 2 行: %+v", out.Entries)
	}
	if out.Entries[0].Action != audit.ActionLoginFail || out.Entries[1].Action != audit.ActionAdminOp {
		t.Fatalf("应新→旧排序: %+v", out.Entries)
	}
	if !out.Entries[0].IsSecurity || out.Entries[1].IsSecurity {
		t.Fatalf("is_security_event 投影不符: %+v", out.Entries)
	}
	if !out.ChainOK || out.ChainBrokenAt != 0 {
		t.Fatalf("链应自洽: %+v", out)
	}
	if out.Limit != audit.DefaultQueryLimit {
		t.Fatalf("limit 缺省应 %d,得到 %d", audit.DefaultQueryLimit, out.Limit)
	}
	if want := time.Now().Unix() - 7*24*3600; out.SinceTs < want-5 || out.SinceTs > want+5 {
		t.Fatalf("since_ts 缺省应≈now-7d,得到 %d(期望≈%d)", out.SinceTs, want)
	}

	// ② action 过滤:只剩安全事件。
	out, _ = getAudit(t, h, "?action="+audit.ActionLoginFail, "u-admin")
	if len(out.Entries) != 1 || out.Entries[0].Target != "ip:203.0.113.9" {
		t.Fatalf("action 过滤不符: %+v", out.Entries)
	}

	// ③ since_ts 后置窗口:取未来 → 0 行(链校验不受查询窗口影响)。
	out, _ = getAudit(t, h, "?since_ts="+strconv.FormatInt(time.Now().Unix()+60, 10), "u-admin")
	if len(out.Entries) != 0 {
		t.Fatalf("future since_ts 应 0 行: %+v", out.Entries)
	}
	if !out.ChainOK {
		t.Fatal("链校验不应受 since_ts 影响(否则可掩盖断链)")
	}

	// ④ limit:上限 500 夹取;非法值 400。
	if out, _ = getAudit(t, h, "?limit=9999", "u-admin"); out.Limit != audit.MaxQueryLimit {
		t.Fatalf("limit 超上限应夹到 %d,得到 %d", audit.MaxQueryLimit, out.Limit)
	}
	for _, bad := range []string{"?limit=0", "?limit=-3", "?limit=x", "?since_ts=-1", "?since_ts=abc"} {
		if rec := doReq(h, http.MethodGet, "/v1/admin/audit"+bad, "", "u-admin"); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 应 400,得到 %d", bad, rec.Code)
		}
	}

	// ⑤ 篡改链 → chain_ok=false + 断点(查询面数据仍返回)。
	if _, err := db.Exec(`UPDATE audit_log SET actor='user:evil' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if out, _ = getAudit(t, h, "", "u-admin"); out.ChainOK || out.ChainBrokenAt != 1 || out.ChainReason != "hash_mismatch" {
		t.Fatalf("篡改应被检出: %+v", out)
	}
}

func TestListAuditAuthAndMethod(t *testing.T) {
	h, _, _ := newAuditTestHandler(t)

	// 无 token → 401;非 admin → 403(requireAdmin 前置,不泄露差异)。
	if rec := doReq(h, http.MethodGet, "/v1/admin/audit", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 token 应 401,得到 %d", rec.Code)
	}
	if rec := doReq(h, http.MethodGet, "/v1/admin/audit", "", "u-member"); rec.Code != http.StatusForbidden {
		t.Fatalf("非 admin 应 403,得到 %d", rec.Code)
	}
	// 非 GET → 405(admin token 通过鉴权后由方法闸拒绝)。
	if rec := doReq(h, http.MethodPost, "/v1/admin/audit", "{}", "u-admin"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 应 405,得到 %d", rec.Code)
	}
}
