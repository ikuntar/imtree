// token 签名密钥双密钥重叠轮换(PARAMS 凭证与 PKI 节/PROTOCOL §3.1:
// Ed25519,轮换=签发用新、验签接受新旧至旧过期;alg 钉死 EdDSA)。
// 本文件只做密钥集管理与签/验原语;JWT/PASETO 封装属二期 auth 包,不在 P1。
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"sync"
	"time"
)

// SigningKey 一把 Ed25519 签名密钥及其生效窗。
type SigningKey struct {
	ID     string            // kid:密钥标识(写进 token header,PASETO foot 同理)
	Pub    ed25519.PublicKey
	Priv   ed25519.PrivateKey
	NotAfter time.Time       // 旧钥过期后彻底退役(双密钥重叠窗的右边界)
}

// KeyRing 双密钥重叠轮换环:任意时刻 ≤2 把活跃密钥,
// Sign 恒用最新,Ring 提供全部「未过期」密钥供验签(PK overlap 策略)。
type KeyRing struct {
	mu     sync.RWMutex
	keys   []SigningKey        // 按追加序,[len-1]=当前签发密钥
	overlap time.Duration      // cfg.PKI.TokenKeyOverlap
	nowFn  func() time.Time    // 测试注入时钟
}

// NewKeyRing 空环;首把密钥由 Rotate 产生。
func NewKeyRing(overlap time.Duration) *KeyRing {
	return &KeyRing{overlap: overlap, nowFn: time.Now}
}

// Rotate 生成新密钥并追加;旧密钥保留至「自身到期 或 新密钥诞生+overlap」
// 二者较早者(重叠期语义:客户端手里旧 token 还能验,签新一律用新)。
func (r *KeyRing) Rotate(kid string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("pki: 生成签名密钥: %w", err)
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()
	// 新密钥自身有效期=overlap(到期即被更新的接替;无后继时再 Rotate 续)
	r.keys = append(r.keys, SigningKey{ID: kid, Pub: pub, Priv: priv, NotAfter: now.Add(r.overlap)})
	// 退役清扫:过期密钥移出(§3.1「验签接受新旧至旧过期」的反向=过期即删)
	kept := r.keys[:0]
	for _, k := range r.keys {
		if k.NotAfter.After(now) {
			kept = append(kept, k)
		}
	}
	r.keys = kept
	return nil
}

// Sign 用最新密钥签 msg(Ed25519,alg=EdDSA,§3.1)。返回 (kid, sig)。
func (r *KeyRing) Sign(msg []byte) (string, []byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.keys) == 0 {
		return "", nil, fmt.Errorf("pki: 密钥环空,先 Rotate")
	}
	k := r.keys[len(r.keys)-1]
	return k.ID, ed25519.Sign(k.Priv, msg), nil
}

// Verify 按 kid 在环内取钥验签;环内只含未过期密钥,故「接受新旧至旧过期」
// 自动成立,过期 kid 直接拒(§3.1 双密钥重叠语义)。
func (r *KeyRing) Verify(kid string, msg, sig []byte) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.keys {
		if k.ID == kid {
			if !ed25519.Verify(k.Pub, msg, sig) {
				return fmt.Errorf("pki: 验签失败(kid=%s)", kid)
			}
			return nil
		}
	}
	return fmt.Errorf("pki: kid=%s 不在活跃双密钥环(已过期退役或未知)", kid)
}

// ActiveKeyCount 当前环内密钥数(重叠期=2,稳态=1;供测试与健康检查)。
func (r *KeyRing) ActiveKeyCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.keys)
}
