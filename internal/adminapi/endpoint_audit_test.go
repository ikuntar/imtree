// endpoint_audit_test.go:adminapi 侧「限速/审计贯穿每个对外端点」回归。
// 完整端点盘点对照表见 internal/files/endpoint_audit_test.go 头注释(全仓唯一
// 事实源,避免两处表格漂移);本文件只锁 adminapi 的两条补线:
//
//	DELETE /v1/grants/{id}  → 补 audit(grant_revoke,security=true;原缺)
//	全部 /v1/* 逐请求端点     → 限速 KindHTTP(操作者维度);WithLimiter 此前
//	                          未在 cmd 层装配,本次一并接上(见 cmd/imtreed/main.go)
package adminapi

import (
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/audit"
	"imtree/internal/ratelimit"
)

// newCrosscutHandler 建「users + audit_log」内存库,注入真审计器 + 真限速器。
// 单连接:sqlite :memory: 每连接一个库,必须钉死 MaxOpenConns=1。
func newCrosscutHandler(t *testing.T, quota int) (*Handler, *sql.DB, *stubGrants) {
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
		auditLogDDL, // 复用 audit_endpoint_test.go(逐字对齐 db/schema.sql)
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
	gs := newStubGrants()
	h := NewHandler(&stubCred{}, sqlStore{db},
		WithAudit(lg),
		WithGrants(gs),
		WithLimiter(ratelimit.New(map[string]ratelimit.Rule{
			ratelimit.KindHTTP: {Cap: float64(quota), Per: float64(quota), Period: time.Minute},
		})),
	)
	return h, db, gs
}

// TestAdminEndpointRateLimit /v1/* 逐请求端点第 2 次命中令牌桶 → 429 +
// ERR_RATE_LIMITED(此前 adminapi 未装配限速器,端点无任何防刷)。
func TestAdminEndpointRateLimit(t *testing.T) {
	h, _, _ := newCrosscutHandler(t, 1)

	if rec := doReq(h, http.MethodGet, "/v1/devices", "", "u-member"); rec.Code != http.StatusOK {
		t.Fatalf("首次 GET /v1/devices 应 200,实际 %d: %s", rec.Code, rec.Body.String())
	}
	rec := doReq(h, http.MethodGet, "/v1/devices", "", "u-member")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("第 2 次应 429,实际 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), ErrRateLimited) {
		t.Fatalf("响应应含 %s: %s", ErrRateLimited, rec.Body.String())
	}
	// 另一个操作者有自己的桶(限速按操作者计,不因他人被限而连坐)。
	if rec := doReq(h, http.MethodGet, "/v1/devices", "", "u-admin"); rec.Code != http.StatusOK {
		t.Fatalf("不同操作者不应共享桶,实际 %d: %s", rec.Code, rec.Body.String())
	}
}

// TestRevokeGrantAudited DELETE /v1/grants/{id} 撤销授权必须落安全审计
// (grant_revoke,security=true):权限回收是 Q9 必录事件。
func TestRevokeGrantAudited(t *testing.T) {
	h, db, gs := newCrosscutHandler(t, 100)
	// 预置一条由 u-member 签发的授权(撤销面只认签发者)。
	if err := gs.InsertGrantBound(t.Context(), "g1", "user:u-admin", "svc:n1",
		"svc:connect", "", "u-member", "", time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}

	rec := doReq(h, http.MethodDelete, "/v1/grants/g1", "", "u-member")
	if rec.Code != http.StatusOK {
		t.Fatalf("撤销应 200,实际 %d: %s", rec.Code, rec.Body.String())
	}

	var actor, action, target string
	var sec int
	if err := db.QueryRow(`SELECT actor, action, target, is_security_event
		FROM audit_log WHERE action=? ORDER BY seq DESC LIMIT 1`,
		audit.ActionGrantRevoke).Scan(&actor, &action, &target, &sec); err != nil {
		t.Fatalf("应落 %s 审计行: %v", audit.ActionGrantRevoke, err)
	}
	if actor != "user:u-member" || target != "grant:g1" || sec != 1 {
		t.Fatalf("审计行不符: actor=%q action=%q target=%q sec=%d(期望 user:u-member/grant:g1/1)",
			actor, action, target, sec)
	}
}
