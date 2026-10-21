// controlplane_test.go:控制面端点集成测试(真 *store.DB 内存库 + 真 *auth.Service,
// 端到端走 Bearer token 鉴权与真落库)。覆盖 p2p 幂等、群上限、会话列举、
// /v1/me、/v1/users、登出后 refresh 失效、L1 自助签发权限。
package adminapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/pki"
	"imtree/internal/store"
)

// cpNewHandler 建真库(仓库 db/schema.sql)+ 真凭证服务(临时 Ed25519 密钥环)。
func cpNewHandler(t *testing.T) (*Handler, *store.DB, *auth.Service) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	ring := pki.NewKeyRing(24 * time.Hour)
	if err := ring.Rotate("k-test"); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	svc := auth.NewService(db, cfg, ring.Sign, ring.Verify)
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("auth.Init: %v", err)
	}
	// 种子用户:两个普通成员 + 一个 admin。
	err = db.InTx(context.Background(), func(tx *sql.Tx) error {
		for _, u := range []struct{ id, name, role string }{
			{"u-alice", "Alice", "member"},
			{"u-bob", "Bob", "member"},
			{"u-admin", "Admin", "admin"},
		} {
			if _, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,role,created_at)
				VALUES(?,?,'x',?,1)`, u.id, u.name, u.role); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed users: %v", err)
	}
	return NewHandler(svc, db), db, svc
}

// cpToken 为某用户/设备签一对真 L2(access 供请求头用)。
func cpToken(t *testing.T, svc *auth.Service, uid, deviceID string) *auth.TokenPair {
	t.Helper()
	pair, err := svc.IssuePair(context.Background(), uid, deviceID)
	if err != nil {
		t.Fatalf("IssuePair(%s): %v", uid, err)
	}
	return pair
}

// cpDo 发一次带真 Bearer token 的请求。
func cpDo(h *Handler, method, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func cpJSON(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("响应非 JSON(%d): %s", rec.Code, rec.Body.String())
	}
}

// TestControlPlaneP2PIdempotent:两条普通用户建 p2p,第二次复用同一会话。
func TestControlPlaneP2PIdempotent(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-alice", "dev-a").AccessToken

	rec := cpDo(h, http.MethodPost, "/v1/convs", `{"type":"p2p","members":["u-bob"]}`, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("建 p2p 应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var first struct {
		ConvID  string `json:"conv_id"`
		Type    string `json:"type"`
		Created bool   `json:"created"`
	}
	cpJSON(t, rec, &first)
	if !first.Created || !strings.HasPrefix(first.ConvID, "c-") || first.Type != "p2p" {
		t.Fatalf("首建应 created=true 且 c- 前缀: %+v", first)
	}
	rec = cpDo(h, http.MethodPost, "/v1/convs", `{"type":"p2p","members":["u-bob"]}`, tok)
	var second struct {
		ConvID  string `json:"conv_id"`
		Created bool   `json:"created"`
	}
	cpJSON(t, rec, &second)
	if rec.Code != http.StatusOK || second.ConvID != first.ConvID || second.Created {
		t.Fatalf("二次应复用同一会话且 created=false: %+v (code=%d)", second, rec.Code)
	}
	// 成员含自己 / 人数不符 / 不存在用户 → 400。
	for _, body := range []string{
		`{"type":"p2p","members":["u-alice"]}`,
		`{"type":"p2p","members":["u-bob","u-admin"]}`,
		`{"type":"p2p","members":["u-ghost"]}`,
		`{"type":"bogus","members":["u-bob"]}`,
		`{"type":"p2p","members":[]}`,
	} {
		if rec := cpDo(h, http.MethodPost, "/v1/convs", body, tok); rec.Code != http.StatusBadRequest {
			t.Fatalf("非法请求 %s 应 400,得到 %d", body, rec.Code)
		}
	}
	// 方法闸:PUT → 405。
	if rec := cpDo(h, http.MethodPut, "/v1/convs", "", tok); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /v1/convs 应 405,得到 %d", rec.Code)
	}
}

// TestControlPlaneGroupLimit:群成员上限 50(含自己)。
func TestControlPlaneGroupLimit(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	var all []string
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		for i := 1; i <= 50; i++ {
			id := fmt.Sprintf("u-g%02d", i)
			all = append(all, id)
			if _, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,role,created_at)
				VALUES(?,?,'x','member',1)`, id, id); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed 50 用户: %v", err)
	}
	tok := cpToken(t, svc, "u-alice", "dev-a").AccessToken

	body, _ := json.Marshal(map[string]any{"type": "grp", "members": all})
	rec := cpDo(h, http.MethodPost, "/v1/convs", string(body), tok)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "50") {
		t.Fatalf("51 人(含自己)应 400 且文案含 50,得到 %d: %s", rec.Code, rec.Body.String())
	}
	body, _ = json.Marshal(map[string]any{"type": "grp", "members": all[:49]})
	rec = cpDo(h, http.MethodPost, "/v1/convs", string(body), tok)
	var out struct {
		ConvID  string `json:"conv_id"`
		Created bool   `json:"created"`
	}
	cpJSON(t, rec, &out)
	if rec.Code != http.StatusOK || !out.Created || out.ConvID == "" {
		t.Fatalf("50 人应 200 created=true,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if n, _ := db.MemberCount(ctx, out.ConvID); n != 50 {
		t.Fatalf("落库成员应 50,得到 %d", n)
	}
}

// TestControlPlaneListConvs:字段形态、成员序(owner 在前)、我不在的会话不出现。
func TestControlPlaneListConvs(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-alice", "dev-a").AccessToken
	other := cpToken(t, svc, "u-bob", "dev-b").AccessToken

	if rec := cpDo(h, http.MethodPost, "/v1/convs", `{"type":"grp","members":["u-bob","u-admin"]}`, tok); rec.Code != http.StatusOK {
		t.Fatalf("建群失败 %d: %s", rec.Code, rec.Body.String())
	}
	// bob 与 admin 的会话:alice 不是成员,不得出现在 alice 的列表里。
	if rec := cpDo(h, http.MethodPost, "/v1/convs", `{"type":"p2p","members":["u-admin"]}`, other); rec.Code != http.StatusOK {
		t.Fatalf("bob 建 p2p 失败 %d: %s", rec.Code, rec.Body.String())
	}
	rec := cpDo(h, http.MethodGet, "/v1/convs", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("列会话应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Convs []struct {
			ConvID      string   `json:"conv_id"`
			Type        string   `json:"type"`
			Members     []string `json:"members"`
			MaxSeq      int64    `json:"max_seq"`
			LastReadSeq int64    `json:"last_read_seq"`
			UpdatedTs   int64    `json:"updated_ts"`
		} `json:"convs"`
		HasMore bool `json:"has_more"`
	}
	cpJSON(t, rec, &out)
	if len(out.Convs) != 1 {
		t.Fatalf("alice 应只见 1 个会话,得到 %d: %s", len(out.Convs), rec.Body.String())
	}
	c := out.Convs[0]
	if c.Type != "grp" || c.MaxSeq != 0 || c.LastReadSeq != 0 || c.UpdatedTs <= 0 {
		t.Fatalf("会话摘要字段不符: %+v", c)
	}
	if len(c.Members) != 3 || c.Members[0] != "u-alice" || c.Members[1] != "u-admin" || c.Members[2] != "u-bob" {
		t.Fatalf("成员序应 [u-alice u-admin u-bob](owner 在前,同级升序),得到 %v", c.Members)
	}
	// 参数非法 → 400。
	for _, q := range []string{"?limit=0", "?limit=abc", "?offset=-1"} {
		if rec := cpDo(h, http.MethodGet, "/v1/convs"+q, "", tok); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 应 400,得到 %d", q, rec.Code)
		}
	}
}

// TestControlPlaneMeAndUsers:/v1/me 字段 + /v1/users 的 q/ids 互斥与形态。
func TestControlPlaneMeAndUsers(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-alice", "dev-a").AccessToken

	rec := cpDo(h, http.MethodGet, "/v1/me", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("/v1/me 应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var me struct {
		UserID   string `json:"user_id"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		DeviceID string `json:"device_id"`
	}
	cpJSON(t, rec, &me)
	if me.UserID != "u-alice" || me.Name != "Alice" || me.Role != "member" || me.DeviceID != "dev-a" {
		t.Fatalf("/v1/me 字段不符: %+v", me)
	}
	if rec := cpDo(h, http.MethodPost, "/v1/me", "", tok); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/me 应 405,得到 %d", rec.Code)
	}

	rec = cpDo(h, http.MethodGet, "/v1/users?q=bo", "", tok)
	var us struct {
		Users []struct {
			UserID string `json:"user_id"`
			Name   string `json:"name"`
		} `json:"users"`
	}
	cpJSON(t, rec, &us)
	if rec.Code != http.StatusOK || len(us.Users) != 1 || us.Users[0].UserID != "u-bob" {
		t.Fatalf("q=bo 应命中 u-bob,得到 %d: %s", rec.Code, rec.Body.String())
	}
	rec = cpDo(h, http.MethodGet, "/v1/users?ids=u-bob,u-alice", "", tok)
	us.Users = nil
	cpJSON(t, rec, &us)
	if len(us.Users) != 2 || us.Users[0].UserID != "u-bob" || us.Users[1].UserID != "u-alice" {
		t.Fatalf("ids 应按入参序返回两人,得到 %s", rec.Body.String())
	}
	for _, q := range []string{"?q=bo&ids=u-bob", "?ids=", ""} {
		if rec := cpDo(h, http.MethodGet, "/v1/users"+q, "", tok); rec.Code != http.StatusBadRequest {
			t.Fatalf("users%s 应 400,得到 %d", q, rec.Code)
		}
	}
}

// TestControlPlaneLogout:登出后该设备 refresh 立即失效(真 auth 侧断言),重复登出仍 200。
func TestControlPlaneLogout(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	pair := cpToken(t, svc, "u-alice", "dev-a")
	ctx := context.Background()

	rec := cpDo(h, http.MethodPost, "/v1/logout", "", pair.AccessToken)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "logged_out") {
		t.Fatalf("登出应 200 logged_out,得到 %d: %s", rec.Code, rec.Body.String())
	}
	// access 已吊销。
	if _, err := svc.VerifyAccess(ctx, pair.AccessToken); err == nil {
		t.Fatal("登出后 access 应失效")
	}
	// refresh 已吊销 → 轮换必然失败(§3.1)。
	if _, err := svc.Rotate(ctx, pair.RefreshToken); err == nil {
		t.Fatal("登出后 refresh 应失效")
	}
	// 幂等:同一设备重新登录后再登出(该设备已无活跃凭证)仍 200。
	pair2 := cpToken(t, svc, "u-alice", "dev-a")
	if rec := cpDo(h, http.MethodGet, "/v1/logout", "", pair2.AccessToken); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/logout 应 405,得到 %d", rec.Code)
	}
	rec = cpDo(h, http.MethodPost, "/v1/logout", "", pair2.AccessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("重复登出应 200(已作废也返回成功),得到 %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := svc.Rotate(ctx, pair2.RefreshToken); err == nil {
		t.Fatal("二次登出后 refresh 也应失效")
	}
}

// TestControlPlaneL1Self:非 admin 只能给自己签;admin 可指定他人。
func TestControlPlaneL1Self(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	memberTok := cpToken(t, svc, "u-alice", "dev-a").AccessToken
	adminTok := cpToken(t, svc, "u-admin", "dev-c").AccessToken

	// ① 普通用户不指定 user_id → 200,code 非空。
	rec := cpDo(h, http.MethodPost, "/v1/auth/l1", `{}`, memberTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("普通用户自助签发应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	cpJSON(t, rec, &out)
	if out.Code == "" || out.ExpiresAt == "" {
		t.Fatalf("响应缺 code/expires_at: %s", rec.Body.String())
	}
	// 显式指定自己 → 200。
	if rec := cpDo(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-alice","ttl_secs":60}`, memberTok); rec.Code != http.StatusOK {
		t.Fatalf("指定自己应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	// ② 普通用户指定他人 → 403 ERR_SCOPE_DENIED。
	rec = cpDo(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-bob"}`, memberTok)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_SCOPE_DENIED") {
		t.Fatalf("指定他人应 403 ERR_SCOPE_DENIED,得到 %d: %s", rec.Code, rec.Body.String())
	}
	// ③ admin 指定他人 → 200。
	rec = cpDo(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-bob"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin 指定他人应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	cpJSON(t, rec, &out)
	if out.Code == "" {
		t.Fatalf("admin 签发响应缺 code: %s", rec.Body.String())
	}
	// ④ 指定不存在的用户 → 400。
	if rec := cpDo(h, http.MethodPost, "/v1/auth/l1", `{"user_id":"u-ghost"}`, adminTok); rec.Code != http.StatusBadRequest {
		t.Fatalf("不存在用户应 400,得到 %d: %s", rec.Code, rec.Body.String())
	}
}
