package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestQRLoginAndGroupRolesFlow(t *testing.T) {
	env := newEmailTestEnv(t, false)
	tokOwner := env.seedUserAndToken(t, "u-owner", "owner", "", "pass-owner-1", "member", "dev-owner")
	env.seedUserAndToken(t, "u-bob", "bob", "", "pass-bob-1", "member", "dev-bob")

	// ---- 1. 群角色 & 转让 ----
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := env.db.ExecRaw(context.Background(), q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	exec(`INSERT INTO conversations(id,type,seq,created_by,created_at) VALUES('c-grp','grp',0,'u-owner',1)`)
	exec(`INSERT INTO conversation_members(conv_id,user_id,role,last_read_seq,joined_at) VALUES('c-grp','u-owner','owner',0,1)`)
	exec(`INSERT INTO conversation_members(conv_id,user_id,role,last_read_seq,joined_at) VALUES('c-grp','u-bob','member',0,1)`)

	// GET /v1/convs 含 members_roles
	rec := env.do(http.MethodGet, "/v1/convs", nil, tokOwner)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"u-owner":"owner"`) {
		t.Fatalf("convs missing members_roles: %d %s", rec.Code, rec.Body.String())
	}

	// 设 bob 为 admin
	rec = env.do(http.MethodPost, "/v1/convs/c-grp/members/u-bob/role", map[string]any{"role": "admin"}, tokOwner)
	if rec.Code != http.StatusOK {
		t.Fatalf("set role admin failed: %d %s", rec.Code, rec.Body.String())
	}
	role, _ := env.db.MemberRole(context.Background(), "c-grp", "u-bob")
	if role != "admin" {
		t.Fatalf("expected bob role=admin, got %q", role)
	}

	// 转让群主给 bob
	rec = env.do(http.MethodPost, "/v1/convs/c-grp/transfer", map[string]any{"to_user_id": "u-bob"}, tokOwner)
	if rec.Code != http.StatusOK {
		t.Fatalf("transfer failed: %d %s", rec.Code, rec.Body.String())
	}
	rOwner, _ := env.db.MemberRole(context.Background(), "c-grp", "u-owner")
	rBob, _ := env.db.MemberRole(context.Background(), "c-grp", "u-bob")
	if rOwner != "member" || rBob != "owner" {
		t.Fatalf("after transfer expected owner=member/bob=owner, got %s/%s", rOwner, rBob)
	}

	// ---- 2. 扫码临时登录 ----
	rec = env.do(http.MethodPost, "/v1/qr/login/start", map[string]any{
		"device_name": "Test Browser", "ua": "Chrome",
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("qr start failed: %d %s", rec.Code, rec.Body.String())
	}
	var started struct {
		RequestID  string `json:"request_id"`
		PollSecret string `json:"poll_secret"`
		DeviceID   string `json:"device_id"`
		QRURL      string `json:"qr_url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &started)
	if started.RequestID == "" || started.PollSecret == "" || !strings.Contains(started.QRURL, "/qr#"+started.RequestID) {
		t.Fatalf("unexpected start response: %+v", started)
	}
	if strings.Contains(started.QRURL, started.PollSecret) {
		t.Fatal("poll_secret must never appear in qr_url")
	}

	// 手机端查看详情
	rec = env.do(http.MethodGet, "/v1/qr/login/"+started.RequestID, nil, tokOwner)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Test Browser") {
		t.Fatalf("qr inspect failed: %d %s", rec.Code, rec.Body.String())
	}

	// 错 poll_secret 不能读 status 或 redeem
	reqStatus := env.do(http.MethodGet, "/v1/qr/login/"+started.RequestID+"/status", nil, "")
	if reqStatus.Code != http.StatusBadRequest && reqStatus.Code != http.StatusUnauthorized {
		// ERR_QR_INVALID maps to 400
		if !strings.Contains(reqStatus.Body.String(), ErrQRInvalid) {
			t.Fatalf("status without poll_secret should fail ERR_QR_INVALID, got %d %s", reqStatus.Code, reqStatus.Body.String())
		}
	}

	// 手机端批准 300s 临时会话
	rec = env.do(http.MethodPost, "/v1/qr/login/"+started.RequestID+"/approve", map[string]any{"session_ttl_secs": 300}, tokOwner)
	if rec.Code != http.StatusOK {
		t.Fatalf("qr approve failed: %d %s", rec.Code, rec.Body.String())
	}

	// 桌面端错误 poll_secret redeem 拒绝
	rec = env.do(http.MethodPost, "/v1/qr/login/"+started.RequestID+"/redeem", map[string]any{"poll_secret": "wrong"}, "")
	if !strings.Contains(rec.Body.String(), ErrQRInvalid) {
		t.Fatalf("wrong poll_secret should return ERR_QR_INVALID, got %d %s", rec.Code, rec.Body.String())
	}

	// 桌面端正确 redeem 成功
	rec = env.do(http.MethodPost, "/v1/qr/login/"+started.RequestID+"/redeem", map[string]any{"poll_secret": started.PollSecret}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("qr redeem failed: %d %s", rec.Code, rec.Body.String())
	}
	var redeemed struct {
		UserID       string `json:"user_id"`
		DeviceID     string `json:"device_id"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &redeemed)
	if redeemed.UserID != "u-owner" || redeemed.DeviceID != started.DeviceID || redeemed.RefreshToken == "" {
		t.Fatalf("unexpected redeem payload: %+v", redeemed)
	}
	// H-1:受限临时会话不得自助签发 L1 码(否则可换无上限会话)
	rec = env.do(http.MethodPost, "/v1/auth/l1", map[string]any{}, redeemed.AccessToken)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_SCOPE_DENIED") {
		t.Fatalf("capped QR session must not issue L1: %d %s", rec.Code, rec.Body.String())
	}
	// H-1:受限临时会话也不得批准新的扫码登录(否则可续出 24h 受限会话)
	rec2 := env.do(http.MethodPost, "/v1/qr/login/start", map[string]any{"device_name": "Second"}, "")
	var started2 struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &started2)
	rec = env.do(http.MethodPost, "/v1/qr/login/"+started2.RequestID+"/approve", map[string]any{}, redeemed.AccessToken)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "ERR_SCOPE_DENIED") {
		t.Fatalf("capped QR session must not approve new QR login: %d %s", rec.Code, rec.Body.String())
	}

	// 二次 redeem 必须失败 (一次性)
	rec = env.do(http.MethodPost, "/v1/qr/login/"+started.RequestID+"/redeem", map[string]any{"poll_secret": started.PollSecret}, "")
	if !strings.Contains(rec.Body.String(), ErrQRInvalid) {
		t.Fatalf("second redeem should fail ERR_QR_INVALID, got %d %s", rec.Code, rec.Body.String())
	}

	// 推进超过 300s 后,临时会话不可再 refresh,但手机端原会话仍有效!
	env.now = env.now.Add(301 * time.Second)
	env.svc.Now = func() time.Time { return env.now }
	env.h.Now = func() time.Time { return env.now }
	if _, err := env.svc.RotateForDevice(context.Background(), redeemed.RefreshToken, redeemed.DeviceID); err == nil {
		t.Fatal("expired temp QR session must not rotate past session_max_exp")
	}
	if _, err := env.svc.VerifyAccess(context.Background(), tokOwner); err != nil {
		t.Fatalf("phone session must remain valid after temp QR session expires: %v", err)
	}
}
