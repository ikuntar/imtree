// account_test.go:账号/设备自助面 + agent 凭证(Q11)真库用例。
// 复用 auth_test.go 的 newService(真 SQLite + 自签 Ed25519 + 可拨时钟)。
// 运行:go test -tags sqlite_fts5 ./internal/auth/
package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestDeviceListAndRevoke —— 设备列举(§3.4)+ 吊销(§3.1:jti 黑名单 + 清 token_hash
// + 归属校验防越权)。
func TestDeviceListAndRevoke(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()

	for _, d := range []string{"dev-A", "dev-B"} {
		if _, err := s.UpsertDevice(ctx, "u1", d, "hash-"+d, "ua-"+d); err != nil {
			t.Fatalf("登记设备 %s: %v", d, err)
		}
	}
	devs, err := s.ListDevices(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 {
		t.Fatalf("应列 2 台设备,得到 %d", len(devs))
	}

	// dev-A 有活凭证;吊销后该设备 jti 全部 revoked 且 token_hash 清空。
	if _, err := s.IssuePair(ctx, "u1", "dev-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertDevice(ctx, "u1", "dev-A", "hash-A2", ""); err != nil {
		t.Fatal(err)
	}
	// 负例:越权吊销他人设备(dev-A 属 u1,u2 不得删)。
	if err := s.RevokeDevice(ctx, "u2", "dev-A"); errCode(err) != ErrCodeNotAuthenticated {
		t.Fatalf("越权吊销应 ERR_NOT_AUTHENTICATED,实际 %v", err)
	}
	// 正例:归属正确方可吊销。
	if err := s.RevokeDevice(ctx, "u1", "dev-A"); err != nil {
		t.Fatalf("吊销自有设备应成功: %v", err)
	}
	var active int
	if err := db.QueryRow(`SELECT COUNT(*) FROM issued_tokens
		WHERE user_id='u1' AND device_id='dev-A' AND status='active'`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("吊销后 dev-A 不应有 active 凭证,得到 %d", active)
	}
	var tokHash string
	var revoked int
	if err := db.QueryRow(`SELECT COALESCE(token_hash,''), revoked FROM devices WHERE id='dev-A'`).Scan(&tokHash, &revoked); err != nil {
		t.Fatal(err)
	}
	if tokHash != "" {
		t.Fatalf("吊销后 token_hash 应清空,得到 %q", tokHash)
	}
	if revoked != 1 {
		t.Fatalf("吊销后 devices.revoked 应为 1(L-8④ 写路径),得到 %d", revoked)
	}
	// 负例:吊销不存在的设备 → 同口径错误。
	if err := s.RevokeDevice(ctx, "u1", "dev-ghost"); errCode(err) != ErrCodeNotAuthenticated {
		t.Fatalf("吊销不存在设备应 ERR_NOT_AUTHENTICATED,实际 %v", err)
	}
}

// TestChangePassword —— 改密(§3.1):旧密错拒;正确则写新哈希且仅保留当前设备。
func TestChangePassword(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	oldHash, err := HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET pass_hash=? WHERE id='u1'`, oldHash); err != nil {
		t.Fatal(err)
	}
	// 两台设备各有活凭证 + 已登记 token_hash。顺序=先登记设备再签发凭证
	//(真实登录序;UpsertDevice 是顶号语义,会把同设备旧活凭证置 superseded,
	// 若反序会把刚签发的凭证顶掉)。
	for _, d := range []string{"dev-cur", "dev-other"} {
		if _, err := s.UpsertDevice(ctx, "u1", d, "h-"+d, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.IssuePair(ctx, "u1", d); err != nil {
			t.Fatal(err)
		}
	}
	// 负例:旧密错 → ErrUserNotFound(与登录同口径)。
	if err := s.ChangePassword(ctx, "u1", "dev-cur", "wrong", "new-secret"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("旧密错应 ErrUserNotFound,实际 %v", err)
	}
	// 正例:旧密对 → 成功。
	if err := s.ChangePassword(ctx, "u1", "dev-cur", "old-secret", "new-secret"); err != nil {
		t.Fatalf("改密应成功: %v", err)
	}
	var updated string
	if err := db.QueryRow(`SELECT pass_hash FROM users WHERE id='u1'`).Scan(&updated); err != nil {
		t.Fatal(err)
	}
	if !VerifyPasswordHash(updated, "new-secret") || VerifyPasswordHash(updated, "old-secret") {
		t.Fatal("pass_hash 未按新口令更新")
	}
	// 除当前设备外全部吊销。
	var curActive, otherActive int
	_ = db.QueryRow(`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u1' AND device_id='dev-cur' AND status='active'`).Scan(&curActive)
	_ = db.QueryRow(`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u1' AND device_id='dev-other' AND status='active'`).Scan(&otherActive)
	if curActive == 0 {
		t.Fatal("当前设备凭证应保留(改密不全端下线)")
	}
	if otherActive != 0 {
		t.Fatalf("其他设备凭证应被吊销,得到 %d 条 active", otherActive)
	}
	var otherHash string
	_ = db.QueryRow(`SELECT COALESCE(token_hash,'') FROM devices WHERE id='dev-other'`).Scan(&otherHash)
	if otherHash != "" {
		t.Fatalf("其他设备 token_hash 应清空,得到 %q", otherHash)
	}
}

// TestAgentTokenIssueVerify —— agent 凭证(Q11):签发/校验正负用例。
func TestAgentTokenIssueVerify(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()

	// 正例:白名单 scope 内签发 → 校验成功,claims 带 kind=agent/agent_id/scope。
	tok, err := s.IssueAgentToken(ctx, "agent-1", []string{"svc:connect", "file:read"}, time.Minute)
	if err != nil {
		t.Fatalf("签发 agent 凭证应成功: %v", err)
	}
	claims, err := s.VerifyAgentToken(ctx, tok)
	if err != nil {
		t.Fatalf("校验 agent 凭证应成功: %v", err)
	}
	if claims.Kind != KindAgent || claims.AgentID != "agent-1" || claims.Sub != "agent:agent-1" {
		t.Fatalf("agent claims 形态不符: kind=%q agent=%q sub=%q", claims.Kind, claims.AgentID, claims.Sub)
	}
	if len(claims.Scope) != 2 {
		t.Fatalf("scope 应保留 2 项,得到 %v", claims.Scope)
	}
	// 负例:坏 token → 拒。
	if _, err := s.VerifyAgentToken(ctx, "not-a-jws"); err == nil {
		t.Fatal("坏 token 应拒")
	}
	// 负例:白名单外 scope → ERR_SCOPE_DENIED。
	if _, err := s.IssueAgentToken(ctx, "agent-2", []string{"admin:all"}, time.Minute); errCode(err) != ErrCodeScopeDenied {
		t.Fatalf("非法 scope 应 ERR_SCOPE_DENIED,实际 %v", err)
	}
	// 负例:用户 access token 不得当 agent 凭证通过(主体非 agent:<id>)。
	pair, err := s.IssuePair(ctx, "u1", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAgentToken(ctx, pair.AccessToken); err == nil {
		t.Fatal("用户 access token 不应通过 agent 校验")
	}
}
