package store

import (
	"context"
	"testing"
	"time"
)

func TestTempShareRedeemRevoke(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Now().Unix()
	share := TempShareRow{
		ID: "ts1", IssuerUserID: "u1", ServiceOwnerUserID: "u1", ServiceID: "node:web",
		Mode: "both", ExpiresAt: now + 600, MaxUses: 1, CreatedAt: now,
	}
	if err := db.CreateTempShare(ctx, share, "ticket-hash-1"); err != nil {
		t.Fatalf("CreateTempShare: %v", err)
	}
	// 首次核销成功，创建浏览器会话。
	got, sess, ok, err := db.RedeemTempShare(ctx, "ticket-hash-1", "browser", "s1", "token-hash-1", "", now+600, now)
	if err != nil || !ok || got.ID != "ts1" || sess.ID != "s1" || got.UsedCount != 1 {
		t.Fatalf("首次 redeem 应成功: ok=%v got=%+v sess=%+v err=%v", ok, got, sess, err)
	}
	// 第二次核销失败（一次性）。
	if _, _, ok2, err := db.RedeemTempShare(ctx, "ticket-hash-1", "browser", "s2", "token-hash-2", "", now+600, now); err != nil || ok2 {
		t.Fatalf("第二次 redeem 应失败: ok=%v err=%v", ok2, err)
	}
	// 缓存查询按 token hash 命中；按 agent 不命中。
	entry, found, err := db.TempSessionByTokenHash(ctx, "token-hash-1", now)
	if err != nil || !found || entry.ShareID != "ts1" || entry.ServiceID != "node:web" {
		t.Fatalf("TempSessionByTokenHash: found=%v entry=%+v err=%v", found, entry, err)
	}
	if _, found, _ := db.TempSessionByAgentID(ctx, "no-agent", now); found {
		t.Fatal("不存在的 agent 不应命中")
	}
	if _, _, err := db.RevokeTempShare(ctx, "ts1", "owner", "owner_revoke", now+1); err != nil {
		t.Fatalf("RevokeTempShare: %v", err)
	}
	if _, found, _ := db.TempSessionByTokenHash(ctx, "token-hash-1", now+2); found {
		t.Fatal("撤销后会话应失效")
	}
}

func TestTempShareGrantCascade(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := time.Now().Unix()
	if err := db.InsertGrantKind(ctx, "g-fwd", "user:u1", "svc:node:web", "svc:forward",
		"jti-fwd", "u1", "", "token", now+3600); err != nil {
		t.Fatalf("InsertGrantKind: %v", err)
	}
	share := TempShareRow{
		ID: "ts2", IssuerUserID: "u1", ServiceOwnerUserID: "u9", ServiceID: "node:web",
		Mode: "app", ForwardGrantID: "g-fwd", ExpiresAt: now + 600, MaxUses: 1, CreatedAt: now,
	}
	if err := db.CreateTempShare(ctx, share, "ticket-hash-2"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := db.RedeemTempShare(ctx, "ticket-hash-2", "app", "s2", "", "tmp-agent-1", now+60, now); err != nil || !ok {
		t.Fatalf("redeem app: ok=%v err=%v", ok, err)
	}
	if ok, err := db.TempForwardGrantStillValid(ctx, "g-fwd", "u1", "node:web", now); err != nil || !ok {
		t.Fatalf("grant 应有效: ok=%v err=%v", ok, err)
	}
	revoked, found, ids, err := db.RevokeGrantCascade(ctx, "g-fwd", "u1", now+1)
	if err != nil || !revoked || !found || len(ids) != 1 || ids[0] != "ts2" {
		t.Fatalf("RevokeGrantCascade: revoked=%v found=%v ids=%v err=%v", revoked, found, ids, err)
	}
	if _, found, _ := db.TempSessionByAgentID(ctx, "tmp-agent-1", now+2); found {
		t.Fatal("撤销 grant 后 App 会话应失效")
	}
	if ok, _ := db.TempForwardGrantStillValid(ctx, "g-fwd", "u1", "node:web", now+2); ok {
		t.Fatal("撤销后 grant 校验应为 false")
	}
}
