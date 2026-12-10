// tokenkeys_test.go:双密钥重叠轮换环 KeyRing 的签/验/退役/并发回归。
// KeyRing.nowFn 是包内可注入字段,测试用假时钟断言「重叠期新旧皆可验、越过
// overlap 后过期钥清扫」的右边界语义(审计 D2 清单 #8)。配合 -race。
package pki

import (
	"sync"
	"testing"
	"time"
)

// fakeTokenClock 可变假时钟;advance 推进时间以越过多密钥重叠窗。
type fakeTokenClock struct{ t time.Time }

func (c *fakeTokenClock) now() time.Time          { return c.t }
func (c *fakeTokenClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestKeyRingRotationAndSignVerify(t *testing.T) {
	const overlap = time.Hour
	start := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	clk := &fakeTokenClock{t: start}
	kr := NewKeyRing(overlap)
	kr.nowFn = clk.now // 注入假时钟(包内字段)

	msg := []byte("imtree-token-payload")

	// ① 空环 Sign:报错且不 panic。
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("空环 Sign panic(应返回错误): %v", r)
			}
		}()
		if _, _, err := kr.Sign(msg); err == nil {
			t.Fatal("空环 Sign 应返回错误")
		}
	}()

	// ② Rotate(k1) → 1 把活跃钥,Sign 用 k1。
	if err := kr.Rotate("k1"); err != nil {
		t.Fatalf("Rotate(k1): %v", err)
	}
	if got := kr.ActiveKeyCount(); got != 1 {
		t.Fatalf("单钥 count=%d,期望 1", got)
	}
	kid1, sig1, err := kr.Sign(msg)
	if err != nil {
		t.Fatalf("Sign(k1): %v", err)
	}
	if kid1 != "k1" {
		t.Fatalf("Sign kid=%s,期望 k1", kid1)
	}
	if err := kr.Verify(kid1, msg, sig1); err != nil {
		t.Fatalf("k1 自签自验应通过: %v", err)
	}

	// ③ Rotate(k2) → 重叠期 2 把,Sign 用 k2。
	if err := kr.Rotate("k2"); err != nil {
		t.Fatalf("Rotate(k2): %v", err)
	}
	if got := kr.ActiveKeyCount(); got != 2 {
		t.Fatalf("重叠期 count=%d,期望 2", got)
	}
	kid2, sig2, err := kr.Sign(msg)
	if err != nil {
		t.Fatalf("Sign(k2): %v", err)
	}
	if kid2 != "k2" {
		t.Fatalf("Sign kid=%s,期望 k2(恒用最新)", kid2)
	}

	// ④ 重叠期旧 k1 仍可验(客户端手里旧 token 未过期仍放行)。
	if err := kr.Verify(kid1, msg, sig1); err != nil {
		t.Fatalf("重叠期 k1 应仍可验: %v", err)
	}
	if err := kr.Verify(kid2, msg, sig2); err != nil {
		t.Fatalf("k2 验签应通过: %v", err)
	}

	// ⑤ 未知 kid 拒。
	if err := kr.Verify("ghost", msg, sig2); err == nil {
		t.Fatal("未知 kid 应被拒")
	}

	// ⑥ 篡改 msg / sig 拒。
	if err := kr.Verify(kid2, []byte("tampered"), sig2); err == nil {
		t.Fatal("篡改 msg 应验签失败")
	}
	badSig := append([]byte(nil), sig2...)
	badSig[0] ^= 0xFF
	if err := kr.Verify(kid2, msg, badSig); err == nil {
		t.Fatal("篡改 sig 应验签失败")
	}

	// ⑦ 空闲超过 overlap:k1(已进入退役计时)被拒,k2(零期限签发钥)不因
	// 空闲失效;Rotate(k3) 令 k2 从**本次轮换时刻**起算 overlap。
	clk.advance(2 * overlap)
	if err := kr.Verify(kid1, msg, sig1); err == nil {
		t.Fatal("过期 k1 应被拒(已退役)")
	}
	if got := kr.ActiveKeyCount(); got != 1 {
		t.Fatalf("k1 过期后 count=%d,期望 1(仅 k2)", got)
	}
	if err := kr.Verify(kid2, msg, sig2); err != nil {
		t.Fatalf("空闲超 overlap 不应使当前签发钥失效: %v", err)
	}
	if err := kr.Rotate("k3"); err != nil {
		t.Fatalf("Rotate(k3): %v", err)
	}
	if got := kr.ActiveKeyCount(); got != 2 {
		t.Fatalf("轮换后重叠期 count=%d,期望 2(k2/k3)", got)
	}
	if err := kr.Verify(kid2, msg, sig2); err != nil {
		t.Fatalf("轮换后 overlap 内 k2 应仍可验: %v", err)
	}
	kid3, sig3, err := kr.Sign(msg)
	if err != nil {
		t.Fatalf("Sign(k3): %v", err)
	}
	if kid3 != "k3" {
		t.Fatalf("Sign kid=%s,期望 k3", kid3)
	}
	if err := kr.Verify(kid3, msg, sig3); err != nil {
		t.Fatalf("k3 验签应通过: %v", err)
	}

	// ⑦b 越过轮换后 overlap:k2 立即拒(无需等下一次 Rotate 清扫)。
	clk.advance(overlap + time.Nanosecond)
	if err := kr.Verify(kid2, msg, sig2); err == nil {
		t.Fatal("越过轮换后 overlap 的 k2 应被拒")
	}
	if got := kr.ActiveKeyCount(); got != 1 {
		t.Fatalf("k2 过期后 count=%d,期望 1(仅 k3)", got)
	}
	if err := kr.Rotate("k4"); err != nil {
		t.Fatalf("Rotate(k4): %v", err)
	}
	if err := kr.Verify(kid3, msg, sig3); err != nil {
		t.Fatalf("轮换后 overlap 内 k3 应仍可验: %v", err)
	}

	// ⑧ 并发 Sign/Rotate/Verify(配合 -race 验证 RWMutex 无数据竞争)。
	// 独立实钟环:overlap=1h,测试内不会被清扫,故捕获的 seed 签名始终可验。
	cr := NewKeyRing(overlap)
	if err := cr.Rotate("seed"); err != nil {
		t.Fatalf("并发环 Rotate(seed): %v", err)
	}
	ckid, csig, err := cr.Sign(msg)
	if err != nil {
		t.Fatalf("并发环 Sign(seed): %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(3)
		go func() { // 读者:签名
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _, _ = cr.Sign(msg)
			}
		}()
		go func() { // 读者:验签(seed 钥仍在窗内,应恒成功)
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_ = cr.Verify(ckid, msg, csig)
			}
		}()
		go func() { // 写者:轮换(取代 RWMutex 写锁路径)
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_ = cr.Rotate("r")
			}
		}()
	}
	wg.Wait()
	if err := cr.Verify(ckid, msg, csig); err != nil {
		t.Fatalf("并发后 seed 钥验签失败: %v", err)
	}
	if _, _, err := cr.Sign(msg); err != nil {
		t.Fatalf("并发后 Sign 应仍可用: %v", err)
	}
}
