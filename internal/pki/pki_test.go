// pki 测试:根 CA 加载(临时目录首签)→ 签叶(含 IP SAN)→ pin 验链 →
// SPKI SHA-256 指纹两次调用稳定一致(PROTOCOL §3.3 全链路冒烟)。
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"testing"
	"time"

	"imtree/internal/config"
)

// newTestCA 在 t.TempDir() 下走 LoadOrInit 首次自签路径,返回 CA 与 cfg(供重载复用)。
func newTestCA(t *testing.T) (*CA, *config.Config) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir() // 临时目录,测试互不污染
	ca, err := LoadOrInit(cfg)
	if err != nil {
		t.Fatalf("LoadOrInit 首签: %v", err)
	}
	return ca, cfg
}

func TestLoadOrInit_RootChainAndFingerprint(t *testing.T) {
	ca, cfg := newTestCA(t)

	// ---- ① 根属性抽查:自签根必须 CA=true、Ed25519(§3.3 钉死) ----
	if !ca.root.IsCA {
		t.Fatalf("生成的根不是 CA")
	}
	if ca.root.SignatureAlgorithm.String() != "Ed25519" {
		t.Fatalf("根签名算法 %v,期望 Ed25519", ca.root.SignatureAlgorithm)
	}

	// ---- ② SPKI SHA-256 指纹:两次调用稳定一致(§3.3 pin 值可缓存) ----
	fp1 := ca.RootFingerprint()
	fp2 := ca.RootFingerprint() // 第二次独立计算
	if fp1 != fp2 {
		t.Fatalf("根指纹不稳定: %s != %s", fp1, fp2)
	}
	if raw, err := hex.DecodeString(fp1); err != nil || len(raw) != sha256.Size {
		t.Fatalf("指纹不是合法 SHA-256 hex: %q err=%v", fp1, err)
	}
	// 直接调导出函数再对一次(同一证书重复计算)
	if SpkiFingerprint(ca.root) != fp1 {
		t.Fatalf("SpkiFingerprint 与 RootFingerprint 不一致")
	}

	// ---- ③ 重载稳定:同目录再 LoadOrInit 走加载路径,指纹不变 ----
	ca2, err := LoadOrInit(cfg)
	if err != nil {
		t.Fatalf("LoadOrInit 重载既有根: %v", err)
	}
	if ca2.RootFingerprint() != fp1 {
		t.Fatalf("重载后根指纹变了: %s != %s", ca2.RootFingerprint(), fp1)
	}

	// ---- ④ 签叶:含 IP SAN(§3.3 假节点攻击面:证书必绑标识) ----
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成叶密钥: %v", err)
	}
	ip := net.ParseIP("203.0.113.7") // TEST-NET-3,仅测试用
	leafPEM, serial, err := ca.IssueLeaf(LeafRequest{
		CommonName: "imtree-node-1",
		DNSNames:   []string{"node1.imtree.local"},
		IPs:        []net.IP{ip},
		PublicKey:  pub,
	})
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	if serial == nil || serial.Sign() <= 0 {
		t.Fatalf("序列号非法: %v", serial)
	}

	leaf, err := ParseLeafPEM(leafPEM)
	if err != nil {
		t.Fatalf("ParseLeafPEM: %v", err)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(ip) {
		t.Fatalf("叶证书 IP SAN 缺失/不符: %v", leaf.IPAddresses)
	}
	// 叶的 SPKI 指纹同样要求两次调用稳定(轮换检测依赖此性质)
	if lf1, lf2 := SpkiFingerprint(leaf), SpkiFingerprint(leaf); lf1 != lf2 {
		t.Fatalf("叶指纹不稳定")
	}

	// ---- ⑤ 验链:pin 根 SPKI → 正/反两面 ----
	roots := []*x509.Certificate{ca.root}
	if err := VerifyChainAgainstPin(leaf, roots, fp1, time.Now()); err != nil {
		t.Fatalf("正路验链应通过: %v", err)
	}
	wrongPin := hex.EncodeToString(sha256Sum([]byte("not-the-imtree-root")))
	if err := VerifyChainAgainstPin(leaf, roots, wrongPin, time.Now()); err == nil {
		t.Fatalf("假 pin 竟验链通过(§3.3 pinning 失效)")
	}

	// ---- ⑥ 换发判据顺手验一刀:叶 NotAfter-29d 应判「该续」(§3.3 30 天窗) ----
	if !ShouldRenew(leaf, 30*24*time.Hour, leaf.NotAfter.Add(-29*24*time.Hour)) {
		t.Fatalf("ShouldRenew 到期前 29 天应判续发")
	}
	if ShouldRenew(leaf, 30*24*time.Hour, leaf.NotAfter.Add(-31*24*time.Hour)) {
		t.Fatalf("ShouldRenew 到期前 31 天不应判续发")
	}
}

// sha256Sum 小辅助:构造「错误 pin」用,与包内算法同构(SHA-256 hex)。
func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// TestIssueLeafRandomSerials —— 序列号必须为正 128 位随机值:多次签发不重号、
// 相邻不连续;CA 重载(等价进程重启)后不依赖内存计数,续签依旧随机且不重。
func TestIssueLeafRandomSerials(t *testing.T) {
	ca, cfg := newTestCA(t)
	if ca.root.SerialNumber.Sign() <= 0 {
		t.Fatalf("根序列号非正: %v", ca.root.SerialNumber)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成叶密钥: %v", err)
	}
	seen := map[string]bool{ca.root.SerialNumber.String(): true} // 与根重号同样不可接受
	issue := func(c *CA, n int) []*big.Int {
		serials := make([]*big.Int, 0, n)
		for range n {
			_, serial, err := c.IssueLeaf(LeafRequest{CommonName: "imtree-random-serial", PublicKey: pub})
			if err != nil {
				t.Fatalf("IssueLeaf: %v", err)
			}
			if serial == nil || serial.Sign() <= 0 {
				t.Fatalf("序列号非正: %v", serial)
			}
			if serial.BitLen() > 128 {
				t.Fatalf("序列号超过 128 位: %v", serial)
			}
			if seen[serial.String()] {
				t.Fatalf("序列号重复: %v", serial)
			}
			seen[serial.String()] = true
			serials = append(serials, serial)
		}
		return serials
	}

	serials := issue(ca, 8)
	one := big.NewInt(1)
	for i := 1; i < len(serials); i++ {
		delta := new(big.Int).Sub(serials[i], serials[i-1])
		if delta.Cmp(one) == 0 || delta.Cmp(new(big.Int).Neg(one)) == 0 {
			t.Fatalf("出现连续序列号(单调计数残留): %v → %v", serials[i-1], serials[i])
		}
	}

	ca2, err := LoadOrInit(cfg)
	if err != nil {
		t.Fatalf("LoadOrInit 重载: %v", err)
	}
	issue(ca2, 4)
}
