// adminapi_test.go:四端点 httptest(真内存库+stub 凭证面)。
// 覆盖:无鉴权头 401 / 非 admin 403 / 建号落库 / L1 签发形态 / 邀请签发与吊销。
package adminapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/auth"
)

// stubCred 记录调用并返回可断言产物。
type stubCred struct {
	l1Calls    []string // userID
	invCalls   []string // issuer
	revokeIDs  []string
	failCreate bool
}

func (s *stubCred) CreateL1Code(_ context.Context, userID string, ttl time.Duration) (string, string, error) {
	s.l1Calls = append(s.l1Calls, userID)
	return "L1-CODE-TEST", "l1id", nil
}
func (s *stubCred) CreateInvite(_ context.Context, issuer, note string) (string, string, error) {
	s.invCalls = append(s.invCalls, issuer)
	return "INV-CODE-TEST", "invid", nil
}
func (s *stubCred) RevokeInvite(_ context.Context, id string) error {
	s.revokeIDs = append(s.revokeIDs, id)
	return nil
}

// VerifyAccess stub:token 形如 tok-<uid> → Claims{Sub:user:<uid>}(红线①)。
func (s *stubCred) VerifyAccess(_ context.Context, token string) (*auth.Claims, error) {
	if strings.HasPrefix(token, "tok-") {
		return &auth.Claims{Sub: "user:" + strings.TrimPrefix(token, "tok-")}, nil
	}
	return nil, errors.New("无效 token")
}

// sqlStore 给 *sql.DB 补 InTx(测试专用最小事务包装,同 store.DB 语义)。
type sqlStore struct{ *sql.DB }

func (s sqlStore) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s sqlStore) QueryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.DB.QueryRowContext(ctx, query, args...)
}

// newTestHandler:内存库(users 表按 schema.sql 最小列)+stub 凭证面。
func newTestHandler(t *testing.T) (*Handler, *stubCred, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = db.Exec(`CREATE TABLE users (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, pass_hash TEXT NOT NULL,
		role TEXT NOT NULL CHECK (role IN ('admin','member')),
		quota_bytes INTEGER, created_at INTEGER NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE conversations (
		id TEXT PRIMARY KEY, type TEXT NOT NULL CHECK (type IN ('p2p','grp')),
		seq INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at INTEGER NOT NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE conversation_members (
		conv_id TEXT NOT NULL, user_id TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'member', last_read_seq INTEGER NOT NULL DEFAULT 0,
		joined_at INTEGER NOT NULL, PRIMARY KEY (conv_id, user_id))`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO users (id,name,pass_hash,role,quota_bytes,created_at)
		VALUES ('u-admin','a','x','admin',NULL,1),('u-member','m','x','member',NULL,1)`)
	if err != nil {
		t.Fatal(err)
	}
	cred := &stubCred{}
	return NewHandler(cred, sqlStore{db}), cred, db
}

// doReq 构造带鉴权头的请求并执行。
func doReq(h *Handler, method, path, body, user string) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if body == "" {
		rdr = strings.NewReader("")
	} else {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if user != "" {
		req.Header.Set("Authorization", "Bearer tok-"+user)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestUnauthenticated(t *testing.T) {
	h, _, _ := newTestHandler(t)
	rec := doReq(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-member"}`, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("无鉴权头应 401,得到 %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "ERR_NOT_AUTHENTICATED") {
		t.Fatalf("错误码应 ERR_NOT_AUTHENTICATED: %s", rec.Body.String())
	}
}

func TestNonAdminRejected(t *testing.T) {
	h, cred, _ := newTestHandler(t)
	rec := doReq(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-member"}`, "u-member")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非 admin 应 403,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ERR_SCOPE_DENIED") {
		t.Fatalf("错误码应 ERR_SCOPE_DENIED: %s", rec.Body.String())
	}
	if len(cred.l1Calls) != 0 {
		t.Fatal("拒签后不应触达凭证面")
	}
}

func TestCreateL1(t *testing.T) {
	h, cred, _ := newTestHandler(t)
	rec := doReq(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-member","ttl_secs":900}`, "u-admin")
	if rec.Code != http.StatusOK {
		t.Fatalf("签发应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Code == "" || out.ExpiresAt == "" {
		t.Fatalf("响应形态缺字段: %s", rec.Body.String())
	}
	if len(cred.l1Calls) != 1 || cred.l1Calls[0] != "u-member" {
		t.Fatalf("应以 user_id 签发,得到 %v", cred.l1Calls)
	}
}

func TestCreateConv(t *testing.T) {
	h, _, db := newTestHandler(t)
	// 成员须先存在(FK):复用种子 u-admin/u-member
	rec := doReq(h, http.MethodPost, "/v1/admin/convs",
		`{"conv_id":"c-e2e","type":"grp","members":["u-admin","u-member"]}`, "u-admin")
	if rec.Code != http.StatusOK {
		t.Fatalf("建会话应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "c-e2e") {
		t.Fatalf("应返回 conv_id: %s", rec.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM conversation_members WHERE conv_id='c-e2e'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("成员应 2 条(err=%v n=%d)", err, n)
	}
	// 缺成员拒
	rec = doReq(h, http.MethodPost, "/v1/admin/convs", `{"members":[]}`, "u-admin")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺成员应 400,得到 %d", rec.Code)
	}
}

func TestCreateL1_UnknownUserRejected(t *testing.T) {
	h, cred, _ := newTestHandler(t)
	// C3-10:为不存在的用户签码必须 400 且不触达凭证面(防孤码)。
	rec := doReq(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-ghost"}`, "u-admin")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("不存在用户应 400,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if len(cred.l1Calls) != 0 {
		t.Fatalf("拒绝后不应触达凭证面,得到 %v", cred.l1Calls)
	}
}

func TestCreateConv_UnknownMemberRejected(t *testing.T) {
	h, _, db := newTestHandler(t)
	// C3-10:members 含不存在的 uid 必须 400,且不落任何会话行。
	rec := doReq(h, http.MethodPost, "/v1/admin/convs",
		`{"conv_id":"c-ghost","type":"grp","members":["u-admin","u-ghost"]}`, "u-admin")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("含不存在成员应 400,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM conversations WHERE id='c-ghost'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("拒绝后不应落会话(err=%v n=%d)", err, n)
	}
}

func TestCreateUserAndInvite(t *testing.T) {
	h, cred, db := newTestHandler(t)
	// 建号
	rec := doReq(h, http.MethodPost, "/v1/admin/users",
		`{"name":"bob","password":"pw","role":"member"}`, "u-admin")
	if rec.Code != http.StatusOK {
		t.Fatalf("建号应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		UserID string `json:"user_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.UserID == "" {
		t.Fatalf("建号缺 user_id: %s", rec.Body.String())
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id=?`, out.UserID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("新用户应落库(Err=%v n=%d)", err, n)
	}
	// 邀请签发
	rec = doReq(h, http.MethodPost, "/v1/admin/invites", `{"note":"朋友"}`, "u-admin")
	if rec.Code != http.StatusOK {
		t.Fatalf("邀请应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if len(cred.invCalls) != 1 || cred.invCalls[0] != "u-admin" {
		t.Fatalf("issuer 应为操作管理员,得到 %v", cred.invCalls)
	}
	// 吊销
	rec = doReq(h, http.MethodDelete, "/v1/admin/invites/invid", "", "u-admin")
	if rec.Code != http.StatusOK {
		t.Fatalf("吊销应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if len(cred.revokeIDs) != 1 || cred.revokeIDs[0] != "invid" {
		t.Fatalf("应吊销 invid,得到 %v", cred.revokeIDs)
	}
}
