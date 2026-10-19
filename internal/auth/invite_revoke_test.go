// invite_revoke_test.go:RevokeInvite 幂等/错误语义回归(M-3⑥)。
//   - pending → 吊销成功;再撤 → nil(幂等,不再 401);
//   - 不存在 → ErrInviteNotFound(管理面 404);
//   - 已核销 → ErrCodeBadRequest(400)。
package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRevokeInviteIdempotent(t *testing.T) {
	svc, _, clock := newService(t)
	ctx := context.Background()
	clock.Advance(48 * time.Hour) // 仍在 7 天 TTL 内

	_, id, err := svc.CreateInvite(ctx, "u1", "test")
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if err := svc.RevokeInvite(ctx, id); err != nil {
		t.Fatalf("首次撤销应成功: %v", err)
	}
	if err := svc.RevokeInvite(ctx, id); err != nil {
		t.Fatalf("重复撤销应幂等成功,实际 %v", err)
	}
}

func TestRevokeInviteNotFound(t *testing.T) {
	svc, _, _ := newService(t)
	err := svc.RevokeInvite(context.Background(), "no-such-id")
	if !errors.Is(err, ErrInviteNotFound) {
		t.Fatalf("不存在邀请应 ErrInviteNotFound,实际 %v", err)
	}
}

func TestRevokeInviteRedeemedIsBadRequest(t *testing.T) {
	svc, _, _ := newService(t)
	ctx := context.Background()
	code, id, err := svc.CreateInvite(ctx, "u1", "test")
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if _, err := svc.RedeemInvite(ctx, code, "u1"); err != nil {
		t.Fatalf("RedeemInvite: %v", err)
	}
	err = svc.RevokeInvite(ctx, id)
	if CodeOf(err) != ErrCodeBadRequest {
		t.Fatalf("撤销已核销邀请应 ERR_BAD_REQUEST,实际 %v", err)
	}
}
