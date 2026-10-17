// shares_test.go:GET /v1/shares 挂载发现端点(L2 Bearer,requireUser)。
// 过滤语义(bind_conv 为空或成员)在 SQL 层,由 store.ListSharesForUser
// 的回归覆盖(internal/store/shares_test.go);本文件钉端点契约:
// 鉴权 401 / 方法 405 / uid 透传 / JSON 形态(空集合为 [])。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"imtree/internal/store"
)

// stubShares 记录查询者并回预置行。
type stubShares struct {
	rows   []store.ShareRow
	gotUID string
	err    error
}

func (s *stubShares) ListSharesForUser(_ context.Context, userID string) ([]store.ShareRow, error) {
	s.gotUID = userID
	return s.rows, s.err
}

func TestListSharesEndpoint(t *testing.T) {
	sh := &stubShares{rows: []store.ShareRow{{
		ID: "share:n1:webdav", NodeID: "n1", NodeName: "资源节点",
		Name: "webdav", Path: "/srv/dav", Mode: "dir", BindConv: "c1", Online: true,
	}}}
	h := NewHandler(&stubCred{}, nil, WithShares(sh))

	do := func(method, token string, h http.Handler) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/v1/shares", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// ① 无 token:401(requireUser 前置,不触达数据面)。
	if rec := do(http.MethodGet, "", h); rec.Code != http.StatusUnauthorized {
		t.Fatalf("无 token 应 401,实际 %d body=%s", rec.Code, rec.Body.String())
	}
	// ② 有 L2 token:200 + uid 透传(剥 user: 前缀)。
	rec := do(http.MethodGet, "tok-u-member", h)
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200,实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if sh.gotUID != "u-member" {
		t.Fatalf("查询者应为裸 uid(u-member),实际 %q", sh.gotUID)
	}
	var resp sharesResp
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Shares) != 1 || resp.Shares[0].Name != "webdav" ||
		resp.Shares[0].BindConv != "c1" || !resp.Shares[0].Online {
		t.Fatalf("响应行不符:%+v", resp.Shares)
	}
	// ③ 方法闸:POST → 405。
	if rec = do(http.MethodPost, "tok-u-member", h); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 应 405,实际 %d", rec.Code)
	}
	// ④ 空集合:输出 [] 而非 null。
	sh.rows = nil
	rec = do(http.MethodGet, "tok-u-member", h)
	if body := rec.Body.String(); body != "{\"shares\":[]}\n" {
		t.Fatalf("空集合应输出 shares:[],实际 %q", body)
	}
}
