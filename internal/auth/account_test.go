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

// TestValidatePassword —— 统一口令下限:按字符(runes)计,短于 MinPasswordLen
// 一律 ERR_BAD_REQUEST;SetPassword/ChangePassword 两条入口同口径。
func TestValidatePassword(t *testing.T) {
	if MinPasswordLen != 8 {
		t.Fatalf("MinPasswordLen=%d,契约值应为 8", MinPasswordLen)
	}
	if err := ValidatePassword("1234567"); errCode(err) != ErrCodeBadRequest {
		t.Fatalf("7 字符应 ERR_BAD_REQUEST,实际 %v", err)
	}
	// 7 个汉字=21 字节:按字节计数会误放行,必须按字符拒。
	if err := ValidatePassword("一二三四五六七"); errCode(err) != ErrCodeBadRequest {
		t.Fatalf("7 个多字节字符应拒,实际 %v", err)
	}
	if err := ValidatePassword("12345678"); err != nil {
		t.Fatalf("8 字符应通过,实际 %v", err)
	}
	if err := ValidatePassword("一二三四五六七八"); err != nil {
		t.Fatalf("8 个多字节字符应通过,实际 %v", err)
	}

	s, db, _ := newService(t)
	ctx := context.Background()

	// ---- SetPassword:短口令拒且不改写原哈希 ----
	if err := s.SetPassword(ctx, "u1", "1234567"); errCode(err) != ErrCodeBadRequest {
		t.Fatalf("SetPassword 短口令应 ERR_BAD_REQUEST,实际 %v", err)
	}
	var hash string
	if err := db.QueryRow(`SELECT pass_hash FROM users WHERE id='u1'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash != "x" {
		t.Fatalf("短口令不得改写 pass_hash,得到 %q", hash)
	}
	if err := s.SetPassword(ctx, "u1", "12345678"); err != nil {
		t.Fatalf("SetPassword 8 字符应成功: %v", err)
	}
	if err := db.QueryRow(`SELECT pass_hash FROM users WHERE id='u1'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !VerifyPasswordHash(hash, "12345678") {
		t.Fatal("SetPassword 未写入新哈希")
	}

	// ---- ChangePassword:新口令短同样拒,且旧哈希保持不变 ----
	oldHash, err := HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET pass_hash=? WHERE id='u1'`, oldHash); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "u1", "dev-cur", "old-secret", "1234567"); errCode(err) != ErrCodeBadRequest {
		t.Fatalf("ChangePassword 短新口令应 ERR_BAD_REQUEST,实际 %v", err)
	}
	if err := db.QueryRow(`SELECT pass_hash FROM users WHERE id='u1'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !VerifyPasswordHash(hash, "old-secret") {
		t.Fatal("短新口令不得改写 pass_hash")
	}
	if err := s.ChangePassword(ctx, "u1", "dev-cur", "old-secret", "12345678"); err != nil {
		t.Fatalf("ChangePassword 8 字符应成功: %v", err)
	}
}

// TestGeneratePasswordFormat —— 临时口令 16 位、字符全落在去混淆字母表内;
// 多次生成覆盖全表,证明不是固定串或截断子集。
func TestGeneratePasswordFormat(t *testing.T) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	var allowed [256]bool
	for i := range alphabet {
		allowed[alphabet[i]] = true
	}
	seen := make(map[byte]bool, len(alphabet))
	for range 200 {
		pwd, err := GeneratePassword()
		if err != nil {
			t.Fatalf("GeneratePassword: %v", err)
		}
		if len(pwd) != 16 {
			t.Fatalf("临时口令长度=%d,期望 16(%q)", len(pwd), pwd)
		}
		for j := range pwd {
			if !allowed[pwd[j]] {
				t.Fatalf("临时口令含字母表外字符 %q(%q)", pwd[j], pwd)
			}
			seen[pwd[j]] = true
		}
	}
	if len(seen) != len(alphabet) {
		t.Fatalf("200 次生成只覆盖 %d/%d 个字符,疑似生成器退化", len(seen), len(alphabet))
	}
}
