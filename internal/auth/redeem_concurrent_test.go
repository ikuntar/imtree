// redeem_concurrent_test.go:L1 核销码并发不变量(审计 D2 #10)。
// 现有 TestL1RedeemConcurrent 覆盖基础双花,本文件补三条分支轴:
//
//	② 先 BindL1 到 kid 再并发 RedeemL1(pending→bound→consumed 链);
//	③ RedeemL1 与 RevokeL1 并发互斥(consumed XOR revoked);
//	④ 过期码并发不得被消耗(全 ERR_TOKEN_EXPIRED,status 仍 pending)。
package auth

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRedeemL1ConcurrentNoDoubleSpend(t *testing.T) {
	// ② 先绑定到 kid,再并发核销:恰 1 成功,其余 ErrL1Invalid,终态 consumed。
	t.Run("bound_then_concurrent_redeem", func(t *testing.T) {
		s, db, _ := newService(t)
		ctx := context.Background()
		kid, _ := selfKid(t)
		code, _, err := s.CreateL1Code(ctx, "u1", 30*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.BindL1(ctx, code, kid); err != nil {
			t.Fatalf("首绑应成功: %v", err)
		}

		var ok, other int64
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.RedeemL1(ctx, code); err == nil {
					atomic.AddInt64(&ok, 1)
				} else if !errors.Is(err, ErrL1Invalid) {
					atomic.AddInt64(&other, 1)
				}
			}()
		}
		wg.Wait()
		if other != 0 {
			t.Fatalf("出现非 ErrL1Invalid 的失败(库层竞态?):%d 例", other)
		}
		if ok != 1 {
			t.Fatalf("已绑定码双花!成功核销 %d 次,期望恰 1", ok)
		}
		if st := l1Status(t, db, code); st != "consumed" {
			t.Fatalf("终态 status=%q,期望 consumed", st)
		}
	})

	// ③ RedeemL1 与 RevokeL1 并发:两写互斥,恰 1 胜出,终态 consumed XOR revoked。
	t.Run("redeem_vs_revoke_exclusive", func(t *testing.T) {
		s, db, _ := newService(t)
		ctx := context.Background()
		code, id, err := s.CreateL1Code(ctx, "u1", 30*time.Minute)
		if err != nil {
			t.Fatal(err)
		}

		var redeemOK, revokeOK, other int64
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.RedeemL1(ctx, code); err == nil {
					atomic.AddInt64(&redeemOK, 1)
				} else if !errors.Is(err, ErrL1Invalid) {
					atomic.AddInt64(&other, 1)
				}
			}()
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := s.RevokeL1(ctx, id); err == nil {
					atomic.AddInt64(&revokeOK, 1)
				} else if !errors.Is(err, ErrL1Invalid) {
					atomic.AddInt64(&other, 1)
				}
			}()
		}
		wg.Wait()
		if other != 0 {
			t.Fatalf("并发 redeem/revoke 出现非 ErrL1Invalid 失败:%d 例", other)
		}
		if redeemOK+revokeOK != 1 {
			t.Fatalf("核销/作废并发应恰 1 胜出,实际 redeem=%d revoke=%d", redeemOK, revokeOK)
		}
		st := l1Status(t, db, code)
		switch {
		case st == "consumed" && redeemOK == 1 && revokeOK == 0:
		case st == "revoked" && revokeOK == 1 && redeemOK == 0:
		default:
			t.Fatalf("终态与胜出者不一致:status=%q redeem=%d revoke=%d", st, redeemOK, revokeOK)
		}
	})

	// ④ 过期码并发:全 ERR_TOKEN_EXPIRED,且状态不被消耗(仍 pending)。
	t.Run("expired_concurrent_no_consume", func(t *testing.T) {
		s, db, clock := newService(t)
		ctx := context.Background()
		code, _, err := s.CreateL1Code(ctx, "u1", 15*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(2 * time.Hour) // 越过 L1MaxTTL(2h)+窗口

		var expired, other int64
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.RedeemL1(ctx, code); IsExpired(err) {
					atomic.AddInt64(&expired, 1)
				} else {
					atomic.AddInt64(&other, 1)
				}
			}()
		}
		wg.Wait()
		if other != 0 {
			t.Fatalf("过期码并发出现非过期错误:%d 例", other)
		}
		if expired != 8 {
			t.Fatalf("过期码应 8 例全 ERR_TOKEN_EXPIRED,实际 %d", expired)
		}
		if st := l1Status(t, db, code); st != "pending" {
			t.Fatalf("过期不得消耗状态(仍应 pending),实际 %q", st)
		}
	})
}

// l1Status 直查 l1_codes 当前 status(核对并发终态)。
func l1Status(t *testing.T, db *sql.DB, code string) string {
	t.Helper()
	var st string
	if err := db.QueryRow(`SELECT status FROM l1_codes WHERE code_hash=?`, HashCode(code)).Scan(&st); err != nil {
		t.Fatalf("查 l1_codes status: %v", err)
	}
	return st
}
