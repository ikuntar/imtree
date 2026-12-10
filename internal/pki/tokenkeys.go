// token 签名密钥双密钥重叠轮换(PARAMS 凭证与 PKI 节/PROTOCOL §3.1:
// Ed25519,轮换=签发用新、验签接受新旧至旧过期;alg 钉死 EdDSA)。
// 本文件只做密钥集管理与签/验原语;JWT/PASETO 封装属二期 auth 包,不在 P1。
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// SigningKey 一把 Ed25519 签名密钥及其生效窗。
type SigningKey struct {
	ID       string             `json:"kid"`       // kid:密钥标识(写进 token header,PASETO foot 同理)
	Pub      ed25519.PublicKey  `json:"pub"`       // 公钥(JSON base64)
	Priv     ed25519.PrivateKey `json:"priv"`      // 私钥(JSON base64,文件权限 0600)
	NotAfter time.Time          `json:"not_after"` // 退役时刻(零值=当前签发钥,尚未开始计时)
}

// KeyRing 双密钥重叠轮换环:任意时刻 ≤2 把活跃密钥,
// Sign 恒用最新,Ring 提供全部「未过期」密钥供验签(PK overlap 策略)。
// 最新(当前签发)密钥的 NotAfter 为零值;轮换时才从轮换时刻起算 overlap,
// 空闲不退役——否则长期不轮换会让唯一签发钥自行过期。
type KeyRing struct {
	mu      sync.RWMutex
	keys    []SigningKey     // 按追加序,[len-1]=当前签发密钥
	overlap time.Duration    // cfg.PKI.TokenKeyOverlap
	path    string           // 非空=每次 Rotate 后原子持久化到该路径
	nowFn   func() time.Time // 测试注入时钟
}

// NewKeyRing 空环;首把密钥由 Rotate 产生。
func NewKeyRing(overlap time.Duration) *KeyRing {
	return &KeyRing{overlap: overlap, nowFn: time.Now}
}

// keyRingFile 密钥环的落盘形态(整体读写,不做增量追加)。
type keyRingFile struct {
	Keys []SigningKey `json:"keys"`
}

// Rotate 生成新密钥并追加;此前零期限的当前签发钥从**本次轮换时刻**起算
// NotAfter=now+overlap(重叠期语义:客户端手里旧 token 还能验,签新一律用新)。
// 已在更早轮换中到期的密钥在此清扫;path 非空时持久化后才提交内存状态。
func (r *KeyRing) Rotate(kid string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("pki: 生成签名密钥: %w", err)
	}
	now := r.nowFn()
	r.mu.Lock()
	defer r.mu.Unlock()

	next := make([]SigningKey, 0, len(r.keys)+1)
	for _, k := range r.keys {
		if k.NotAfter.IsZero() { // 现役签发钥正式进入退役计时
			k.NotAfter = now.Add(r.overlap)
		}
		if k.NotAfter.After(now) {
			next = append(next, k)
		}
	}
	next = append(next, SigningKey{ID: kid, Pub: pub, Priv: priv})
	// 先落盘再提交:持久化失败时内存环保持旧状态,避免重启丢钥/同 kid 换钥。
	if err := r.persist(next); err != nil {
		return err
	}
	r.keys = next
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

// Verify 按 kid 在环内取钥验签;已过 NotAfter 的钥即使尚未被 Rotate 清扫
// 也直接拒(§3.1 双密钥重叠语义,过期判定不依赖下一次轮换)。
func (r *KeyRing) Verify(kid string, msg, sig []byte) error {
	now := r.nowFn()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.keys {
		if k.ID != kid {
			continue
		}
		if !k.NotAfter.IsZero() && !k.NotAfter.After(now) {
			return fmt.Errorf("pki: kid=%s 已过重叠期退役", kid)
		}
		if !ed25519.Verify(k.Pub, msg, sig) {
			return fmt.Errorf("pki: 验签失败(kid=%s)", kid)
		}
		return nil
	}
	return fmt.Errorf("pki: kid=%s 不在活跃双密钥环(已过期退役或未知)", kid)
}

// ActiveKeyCount 当前环内仍有效的密钥数(重叠期=2,稳态=1;供测试与健康检查)。
func (r *KeyRing) ActiveKeyCount() int {
	now := r.nowFn()
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, k := range r.keys {
		if k.NotAfter.IsZero() || k.NotAfter.After(now) {
			n++
		}
	}
	return n
}

// LoadOrInitKeyRing 从 path 加载持久化密钥环(不存在则初始化),overlap 同
// cfg.PKI.TokenKeyOverlap。加载时丢弃已过期密钥;若文件缺失或没有零期限的
// 当前签发钥,则 Rotate("k1") 生成一把并落盘。此后每次 Rotate 自动持久化。
func LoadOrInitKeyRing(path string, overlap time.Duration) (*KeyRing, error) {
	r := &KeyRing{overlap: overlap, path: path, nowFn: time.Now}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := r.Rotate("k1"); err != nil {
			return nil, err
		}
		return r, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pki: 读密钥环文件 %s: %w", path, err)
	}
	var f keyRingFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("pki: 解析密钥环文件 %s: %w", path, err)
	}

	now := r.nowFn()
	keys := make([]SigningKey, 0, len(f.Keys))
	hasCurrent := false
	for _, k := range f.Keys {
		if len(k.Pub) != ed25519.PublicKeySize || len(k.Priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("pki: 密钥环文件 %s 中 kid=%q 的密钥长度非法", path, k.ID)
		}
		if !k.NotAfter.IsZero() && !k.NotAfter.After(now) {
			continue // 已过期,不再进入活跃环
		}
		keys = append(keys, k)
		if k.NotAfter.IsZero() {
			hasCurrent = true
		}
	}
	r.keys = keys
	if !hasCurrent {
		if err := r.Rotate("k1"); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// persist 将 keys 原子写入 r.path(path 为空=纯内存环);调用方须持有写锁。
func (r *KeyRing) persist(keys []SigningKey) error {
	if r.path == "" {
		return nil
	}
	data, err := json.Marshal(keyRingFile{Keys: keys})
	if err != nil {
		return fmt.Errorf("pki: 编码密钥环: %w", err)
	}
	if err := writeFileAtomic(r.path, data); err != nil {
		return err
	}
	return nil
}

// writeFileAtomic 同目录临时文件(0600)→ Write → Sync → Rename,
// 保证读者要么看到旧文件、要么看到完整新文件,不会读到半份 JSON。
func writeFileAtomic(path string, data []byte) error {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("pki: 创建密钥环临时文件(%s): %w", dir, err)
	}
	tmp := f.Name()
	defer os.Remove(tmp) // rename 成功后已是 no-op;失败时清理残留
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("pki: 设置密钥环临时文件权限 %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("pki: 写密钥环临时文件 %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("pki: 同步密钥环临时文件 %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("pki: 关闭密钥环临时文件 %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("pki: 原子替换密钥环文件 %s: %w", path, err)
	}
	return nil
}
