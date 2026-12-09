package auth

import (
	"context"
	"errors"
	"testing"
)

type stubUserKicker struct {
	calls []struct {
		uid  string
		code string
		msg  string
	}
}

func (k *stubUserKicker) KickUser(userID, code, message string) int {
	k.calls = append(k.calls, struct {
		uid  string
		code string
		msg  string
	}{uid: userID, code: code, msg: message})
	return 1
}

// TestVerifyAccess_DisabledUserRejected 校验 VerifyAccess 在 users.disabled=1 时拒绝并返回 ErrAccountDisabled。
func TestVerifyAccess_DisabledUserRejected(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()

	pair, err := s.IssuePair(ctx, "u1", "dev-1")
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	if _, err := s.VerifyAccess(ctx, pair.AccessToken); err != nil {
		t.Fatalf("正常活跃 token 应通过 VerifyAccess,实际 %v", err)
	}

	if _, err := db.Exec(`UPDATE users SET disabled=1 WHERE id='u1'`); err != nil {
		t.Fatalf("置 disabled=1: %v", err)
	}
	if _, err := s.VerifyAccess(ctx, pair.AccessToken); !errors.Is(err, ErrAccountDisabled) {
		t.Fatalf("停用账号应返回 ErrAccountDisabled,实际 %v", err)
	}
}

// TestRotate_ReusedTokenTriggersUserKicker 校验 refresh 重用(TV-07)时触发 SetUserKicker 回调。
func TestRotate_ReusedTokenTriggersUserKicker(t *testing.T) {
	s, _, clock := newService(t)
	ctx := context.Background()
	kicker := &stubUserKicker{}
	s.SetUserKicker(kicker)

	pair, err := s.IssuePair(ctx, "u1", "dev-1")
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	clock.Advance(1)
	if _, err := s.Rotate(ctx, pair.RefreshToken); err != nil {
		t.Fatalf("首次 Rotate 应成功: %v", err)
	}
	if len(kicker.calls) != 0 {
		t.Fatalf("正常轮换不应触发踢线,实际 %+v", kicker.calls)
	}

	// 重用已轮换的旧 refresh → 触发吊销与踢线
	_, err = s.Rotate(ctx, pair.RefreshToken)
	if !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("重用旧 refresh 应返回 ErrTokenRevoked,实际 %v", err)
	}
	if len(kicker.calls) != 1 {
		t.Fatalf("重用旧 refresh 应触发 1 次踢线,实际 %d", len(kicker.calls))
	}
	c := kicker.calls[0]
	if c.uid != "u1" || c.code != string(ErrCodeTokenRevoked) || c.msg == "" {
		t.Fatalf("踢线参数不符: %+v", c)
	}
}

// TestSetPassword_RevokesActiveRotatedAndDevices 校验 SetPassword 同时吊销 active/rotated 凭证并撤销全部设备。
func TestSetPassword_RevokesActiveRotatedAndDevices(t *testing.T) {
	s, db, clock := newService(t)
	ctx := context.Background()

	if _, err := s.UpsertDevice(ctx, "u1", "dev-1", "tokhash-1", "ua/1"); err != nil {
		t.Fatalf("UpsertDevice: %v", err)
	}
	p1, err := s.IssuePair(ctx, "u1", "dev-1")
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	clock.Advance(1)
	if _, err := s.Rotate(ctx, p1.RefreshToken); err != nil {
		t.Fatalf("Rotate: %v", err)
	}

	if err := s.SetPassword(ctx, "u1", "new-password-123"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}

	var nonRevoked int
	if err := db.QueryRow(`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u1' AND status IN ('active','rotated')`).
		Scan(&nonRevoked); err != nil {
		t.Fatalf("查 issued_tokens: %v", err)
	}
	if nonRevoked != 0 {
		t.Fatalf("SetPassword 后不应保留 active/rotated 凭证,实际 %d", nonRevoked)
	}

	var revoked int
	var tokHash string
	if err := db.QueryRow(`SELECT revoked, token_hash FROM devices WHERE user_id='u1' AND id='dev-1'`).
		Scan(&revoked, &tokHash); err != nil {
		t.Fatalf("查 devices: %v", err)
	}
	if revoked != 1 || tokHash != "" {
		t.Fatalf("SetPassword 应置设备 revoked=1 且 token_hash='',实际 revoked=%d token_hash=%q", revoked, tokHash)
	}
}
