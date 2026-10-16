// session_test.go:L2 refresh 轮换重用 + 并发吊销回归(审计 D2 #11)。
// 现有 TestRefreshReuseRevokesAll 覆盖串行重用;本文件补并发轴:
//
//	① N=8 并发用同一旧 refresh 调 Rotate → 恰 1 成功,其余(含后续重放)返回吊销错误;
//	② 直查 SQL 断言 devices.token_hash 被清 + 旧 refresh jti 进黑名单(status=revoked);
//	③ 吊销后由旧值派生的 access/refresh 均拒(全会话吊销而非仅单链)。
package auth

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRefreshReuseConcurrentRevocation(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const dev = "dev-1"

	// 预置带非空 token_hash 的设备行,供吊销路径「清 token_hash」断言。
	if _, err := s.UpsertDevice(ctx, "u1", dev, "initial-token-hash", "test-ua"); err != nil {
		t.Fatalf("注册设备: %v", err)
	}
	pair, err := s.IssuePair(ctx, "u1", dev)
	if err != nil {
		t.Fatal(err)
	}
	oldRefresh := pair.RefreshToken

	// ① N=8 并发用同一旧 refresh 轮换:恰 1 成功,其余吊销。
	var ok, revoked, other int64
	var mu sync.Mutex
	var rotated *TokenPair // 捕获唯一成功者的派生对(供 ③)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := s.Rotate(ctx, oldRefresh)
			switch {
			case err == nil:
				mu.Lock()
				if rotated == nil {
					rotated = p
				}
				mu.Unlock()
				atomic.AddInt64(&ok, 1)
			case errCode(err) == ErrCodeTokenRevoked:
				atomic.AddInt64(&revoked, 1)
			default:
				atomic.AddInt64(&other, 1)
			}
		}()
	}
	wg.Wait()

	if other != 0 {
		t.Fatalf("并发轮换出现非吊销类失败:%d 例", other)
	}
	if ok != 1 {
		t.Fatalf("同一旧 refresh 并发轮换应恰 1 成功(至多 1 防重用),实际 %d", ok)
	}
	if revoked != 7 {
		t.Fatalf("其余 7 例应归 ErrTokenRevoked(重用检测),实际 %d", revoked)
	}
	// 后续串行重放旧 refresh 仍须吊销(黑名单语义)。
	if _, err := s.Rotate(ctx, oldRefresh); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("重放旧 refresh 应 ErrTokenRevoked,实际 %v [%s]", err, errCode(err))
	}

	// ② 直查 SQL:devices.token_hash 清零 + 旧 refresh jti 进黑名单。
	var th string
	if err := db.QueryRow(`SELECT token_hash FROM devices WHERE id=?`, dev).Scan(&th); err != nil {
		t.Fatalf("查 devices.token_hash: %v", err)
	}
	if th != "" {
		t.Fatalf("吊销后 devices.token_hash 应清空,实际 %q", th)
	}
	var jti, status string
	if err := db.QueryRow(`SELECT jti,status FROM issued_tokens WHERE token_hash=?`,
		hashToken(oldRefresh)).Scan(&jti, &status); err != nil {
		t.Fatalf("查旧 refresh 簿记: %v", err)
	}
	if status != "revoked" {
		t.Fatalf("旧 refresh jti=%s 应进黑名单(revoked),实际 %q", jti, status)
	}

	// ③ 吊销后旧值派生的 access/refresh 均拒。
	if rotated == nil {
		t.Fatal("未捕获成功轮换的派生对")
	}
	if _, err := s.VerifyAccess(ctx, rotated.AccessToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("吊销后派生 access 应 ErrTokenRevoked,实际 %v [%s]", err, errCode(err))
	}
	if _, err := s.Rotate(ctx, rotated.RefreshToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("吊销后派生 refresh 应 ErrTokenRevoked,实际 %v [%s]", err, errCode(err))
	}
	// 原始 access 同属该用户会话,亦被全会话吊销。
	if _, err := s.VerifyAccess(ctx, pair.AccessToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("吊销后原 access 应 ErrTokenRevoked,实际 %v [%s]", err, errCode(err))
	}
}
