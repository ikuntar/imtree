// token_refresh_test.go:HTTP 续期端点(第三批 #11)的行为契约。
//
// 用真库 + 真凭证服务(cpNewHandler),因为这一条的关键恰恰是「轮换不得顶号」:
// 只有真 issued_tokens 表才能验证旧 refresh 转 rotated、且同设备其他凭证不受影响。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"imtree/internal/auth"
)

// stubRefresher 仅用于错误透传/未装配两类边界(不碰库)。
type stubRefresher struct {
	err error
}

func (s *stubRefresher) Rotate(context.Context, string) (*auth.TokenPair, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &auth.TokenPair{AccessToken: "a", RefreshToken: "r", ExpiresAt: time.Now().Unix()}, nil
}

func postRefresh(h *Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/token/refresh", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTokenRefreshOKDoesNotSupersede(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()

	pair, err := svc.IssuePair(ctx, "u-alice", "dev-1")
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	rec := postRefresh(h, `{"refresh_token":"`+pair.RefreshToken+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200,实际 %d:%s", rec.Code, rec.Body.String())
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresAt    string `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应非法 JSON: %v", err)
	}
	if out.AccessToken == "" || out.RefreshToken == "" || out.AccessToken == pair.AccessToken {
		t.Fatalf("应返回全新一对,实际 %+v", out)
	}
	if _, err := time.Parse(time.RFC3339, out.ExpiresAt); err != nil {
		t.Fatalf("expires_at 应为 RFC3339: %q", out.ExpiresAt)
	}

	// 新 access 可用、旧 refresh 已 rotated(一次性)。
	if _, err := svc.VerifyAccess(ctx, out.AccessToken); err != nil {
		t.Fatalf("新 access 应有效: %v", err)
	}
	var status string
	if err := db.RawDB().QueryRow(
		`SELECT status FROM issued_tokens WHERE device_id='dev-1' AND aud='refresh' ORDER BY issued_at ASC LIMIT 1`).
		Scan(&status); err != nil {
		t.Fatalf("查旧 refresh 状态: %v", err)
	}
	if status != "rotated" {
		t.Fatalf("旧 refresh 应 rotated,实际 %q", status)
	}

	// 关键断言:续期**不得**把该设备其他活凭证置 superseded(否则在线 WS 会被踢)。
	var superseded int
	if err := db.RawDB().QueryRow(
		`SELECT COUNT(*) FROM issued_tokens WHERE device_id='dev-1' AND status='superseded'`).
		Scan(&superseded); err != nil {
		t.Fatalf("统计 superseded: %v", err)
	}
	if superseded != 0 {
		t.Fatalf("续期不应顶号(superseded=%d)", superseded)
	}
}

func TestTokenRefreshReuseRevokesAll(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	ctx := context.Background()
	pair, err := svc.IssuePair(ctx, "u-alice", "dev-2")
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	if rec := postRefresh(h, `{"refresh_token":"`+pair.RefreshToken+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("首次续期应 200,实际 %d", rec.Code)
	}
	// 旧值重放:TV-07 泄露信号 → 401,且该用户全部会话被吊销。
	rec := postRefresh(h, `{"refresh_token":"`+pair.RefreshToken+`"}`)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "ERR_TOKEN_REVOKED") {
		t.Fatalf("重放应 401 ERR_TOKEN_REVOKED,实际 %d:%s", rec.Code, rec.Body.String())
	}
}

func TestTokenRefreshValidation(t *testing.T) {
	h, _, _ := cpNewHandler(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/token/refresh", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET 应 405,实际 %d", rec.Code)
	}
	for _, body := range []string{`{}`, `{"refresh_token":"  "}`, `not-json`} {
		if r := postRefresh(h, body); r.Code != http.StatusBadRequest {
			t.Fatalf("%s 应 400,实际 %d:%s", body, r.Code, r.Body.String())
		}
	}
}

func TestTokenRefreshAuthErrorPropagated(t *testing.T) {
	h, _, _ := cpNewHandler(t)
	h.refresh = &stubRefresher{err: auth.ErrTokenRevoked}
	rec := postRefresh(h, `{"refresh_token":"old"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("吊销的 refresh 应 401,实际 %d:%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "ERR_TOKEN_REVOKED") {
		t.Fatalf("应透传 §7 错误码,实际 %s", rec.Body.String())
	}
}

func TestTokenRefreshNotWired(t *testing.T) {
	h, _, _ := cpNewHandler(t)
	h.refresh = nil // 未装配:显式 500,不静默放行
	if rec := postRefresh(h, `{"refresh_token":"x"}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("未装配应 500,实际 %d:%s", rec.Code, rec.Body.String())
	}
}
