// Package pki:imtree 自产证书体系(PROTOCOL §3.3 / PARAMS「凭证与 PKI 参数」)。
// 根 CA=Ed25519、10 年、离线保存;pki.LoadOrInit 从 DataDir/pki 加载既有根,
// 不存在则自签生成(一期开发态,生产「离线保存」由部署流程把根挪出线上)。
// 客户端 pin 根 CA 的 SPKI SHA-256(非叶证书)→ 叶证书才能自由轮换(§3.3)。
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"imtree/internal/config"
)

// CA 持根证书+根私钥,专职签发叶证书(服务器/节点,Ed25519/397 天)。
type CA struct {
	root    *x509.Certificate
	rootKey ed25519.PrivateKey
	cfg     *config.Config
}

// randomSerial 生成 [1, 2^128-1] 的正随机序列号。x509 只要求正整数;
// 随机而不是单调计数:跨进程重启/同进程重签都不会重号,也不泄露签发顺序
// (RFC 5280 §4.1.2.2 SHOULD non-sequential)。
func randomSerial() (*big.Int, error) {
	max := new(big.Int).Lsh(big.NewInt(1), 128)
	max.Sub(max, big.NewInt(1)) // rand.Int 上界开区间 → [0, 2^128-2]
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return nil, fmt.Errorf("pki: 生成序列号: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil // [1, 2^128-1]
}

// 根证书文件名(DataDir/pki 下)。
const (
	rootCertFile = "root_ca.crt"
	rootKeyFile  = "root_ca.key"
)

// LoadOrInit 加载 DataDir/pki 的根 CA;缺失时生成并落盘(0600 私钥)。
// 锚 PROTOCOL §3.3「根 CA:Ed25519、10 年」——有效期取 cfg.PKI.RootValidity(默认 10 年)。
func LoadOrInit(cfg *config.Config) (*CA, error) {
	dir := filepath.Join(cfg.DataDir, "pki")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("pki: 创建目录: %w", err)
	}

	certPath, keyPath := filepath.Join(dir, rootCertFile), filepath.Join(dir, rootKeyFile)
	certPEM, err := os.ReadFile(certPath)
	if err == nil {
		keyPEM, kerr := os.ReadFile(keyPath)
		if kerr != nil {
			return nil, fmt.Errorf("pki: 根证书在但私钥缺失: %w", kerr)
		}
		return loadRoot(certPEM, keyPEM, cfg)
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("pki: 读根证书: %w", err)
	}

	// ---- 首次启动:自签生成根(CN=imtree Root CA;BasicConstraints CA=true) ----
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: 生成根密钥: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "imtree Root CA", Organization: []string{"imtree"}},
		NotBefore:             now.Add(-time.Hour),                    // 容忍时钟偏差
		NotAfter:              now.Add(cfg.PKI.RootValidity.Duration), // 10 年(§3.3)
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // 根只签叶,不再嵌套 CA
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("pki: 自签根: %w", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	return loadRoot(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), cfg)
}

// loadRoot 解析 PEM 对,校验根属性(CA 位/算法)。
func loadRoot(certPEM, keyPEM []byte, cfg *config.Config) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, fmt.Errorf("pki: 根证书 PEM 解析失败")
	}
	root, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: 根证书 DER: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, fmt.Errorf("pki: 根私钥 PEM 解析失败")
	}
	keyAny, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: 根私钥: %w", err)
	}
	priv, ok := keyAny.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("pki: 根密钥不是 Ed25519(§3.3 钉死)")
	}
	if !root.IsCA {
		return nil, fmt.Errorf("pki: 证书 CA 位缺失")
	}
	return &CA{root: root, rootKey: priv, cfg: cfg}, nil
}

// RootFingerprint 根 CA 的 SPKI SHA-256 十六进制(§3.3:客户端 pin 的是根 SPKI,
// 不是叶证书——叶 397 天一换,pin 叶会锁死轮换)。
func (c *CA) RootFingerprint() string {
	return SpkiFingerprint(c.root)
}

// RootPEM 根证书 PEM(分发给客户端/节点做 pin 校验)。
func (c *CA) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.root.Raw})
}

// RootCertPool 仅含自家根的 x509 池(红线三:网关节点口 mTLS 的 ClientCAs
// 由此构建——只信本 CA 签出的客户端叶;测试与生产同用此构造,不留手拼缝隙)。
func (c *CA) RootCertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(c.root)
	return pool
}

// LeafRequest 叶证书签发请求(CN=服务器或节点名;DNS/IP SAN 按接入形态)。
type LeafRequest struct {
	CommonName string
	DNSNames   []string
	IPs        []net.IP // 节点可直连 IP(§3.3 假节点攻击面:证书必绑标识)
	PublicKey  ed25519.PublicKey
	NotAfter   time.Time // 零值=now+397d(cfg.PKI.LeafValidityDays,§3.3 行业上限惯例)
	// ClientOnly=true 时 EKU 只含 ClientAuth(节点隧道 mTLS 客户端叶,
	// 安全红线三);ServerOnly=true 时 EKU 只含 ServerAuth(消息面服务端叶,
	// 审计 C2-F8:服务端叶不得再具 ClientAuth,消除「任一叶可冒充对端」)。
	// 二者互斥,ServerOnly 优先;均 false = ServerAuth+ClientAuth 双用
	// (历史默认,兼容既有无点明的调用方——双用仅限确需处)。
	ClientOnly bool
	ServerOnly bool
}

// IssueLeaf 签发叶证书:Ed25519、397 天。EKU 按用途分离(审计 C2-F8 纵深):
// 服务端叶=ServerAuth-only(ServerOnly)、节点客户端叶=ClientAuth-only(ClientOnly);
// 二者均未点明时退为 ServerAuth+ClientAuth 双用(历史默认,兼容既有调用方,
// 双用仅限确需处——新接线一律显式点明用途)。
// 序列号取 128 位正随机数(非单调,避免重号/泄露签发顺序);到期前 30 天由
// 调用方重签(§3.3「自动换发」,不做 CRL,节点吊销=主动不续签)。
func (c *CA) IssueLeaf(req LeafRequest) ([]byte, *big.Int, error) {
	if len(req.PublicKey) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("pki: 叶公钥长度非法(期望 Ed25519)")
	}
	notBefore := time.Now().Add(-time.Hour)
	notAfter := req.NotAfter
	if notAfter.IsZero() {
		notAfter = notBefore.Add(time.Duration(c.cfg.PKI.LeafValidityDays) * 24 * time.Hour) // 397 天
	}
	if notAfter.Sub(notBefore) > 398*24*time.Hour {
		return nil, nil, fmt.Errorf("pki: 叶有效期超 397 天上限惯例(§3.3)")
	}
	// 叶证书有效期不得超过根证书有效期(超出则截断到根的 NotAfter)。
	if c.root != nil && !c.root.NotAfter.IsZero() && notAfter.After(c.root.NotAfter) {
		notAfter = c.root.NotAfter
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	// EKU(审计 C2-F8 纵深分离):服务端叶=ServerAuth-only;节点客户端叶=
	// ClientAuth-only;未点明用途时退为双用(历史默认)。客户端专用证书拿去当
	// 服务端证书会被链校验拒,服务端专用证书亦不能反向冒充客户端。
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	switch {
	case req.ServerOnly:
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case req.ClientOnly:
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: req.CommonName, Organization: []string{"imtree"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
		DNSNames:     req.DNSNames,
		IPAddresses:  req.IPs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.root, req.PublicKey, c.rootKey)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: 签叶证书: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), tmpl.SerialNumber, nil
}

// SpkiFingerprint 证书 SPKI 的 SHA-256 十六进制(§3.3 pin 算法;导出供
// token 签名密钥指纹、客户端 pin 校验复用)。
func SpkiFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
