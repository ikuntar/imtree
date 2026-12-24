// csr.go:节点自助注册 CSR 签发(PROTOCOL §3.3,2026-12-24)。
//
// 安全边界(只信 CSR 公钥与签名,不信 CSR 内任何身份字段):
//   - 只接受单个 "CERTIFICATE REQUEST" PEM 块;
//   - 拒绝 SHA1WithRSA / ECDSAWithSHA1;
//   - 公钥必须是 32 字节 Ed25519;
//   - Subject(CN)/SAN/EKU/Extensions 全部丢弃,CN/DNS/EKU 强制由调用方请求与
//     服务端策略决定,防止客户端用 CSR 自带字段冒充其他节点。
package pki

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"imtree/internal/nodeid"
)

// CSRSignRequest CSR 签发请求(CN/DNS/EKU/NotAfter 均由服务端指定)。
type CSRSignRequest struct {
	CSR        []byte
	CommonName string
	DNSNames   []string
	ClientOnly bool
	ServerOnly bool
	NotAfter   time.Time
}

// SignCSR 校验并签发 CSR 对应的叶证书。
// 返回 certPEM、证书序列号小写 hex、实际 NotAfter。
func (c *CA) SignCSR(req CSRSignRequest) (certPEM []byte, serialHex string, notAfter time.Time, err error) {
	if req.CommonName == "" || !nodeid.Valid(req.CommonName) {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 签发 CN 非法(%q)", req.CommonName)
	}
	if req.ClientOnly == req.ServerOnly {
		return nil, "", time.Time{}, fmt.Errorf("pki: SignCSR 必须恰选 ClientOnly 或 ServerOnly 之一")
	}

	raw := bytes.TrimSpace(req.CSR)
	const begin = "-----BEGIN CERTIFICATE REQUEST-----"
	if !bytes.HasPrefix(raw, []byte(begin)) {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 必须为单个 CERTIFICATE REQUEST PEM 块")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR PEM 解析失败")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 只允许单个 CERTIFICATE REQUEST PEM 块")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 解析: %w", err)
	}
	// 明确拒绝弱签名算法(即使 Go 版本策略变化也不放行)。
	switch csr.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 拒绝 SHA1 签名算法(%v)", csr.SignatureAlgorithm)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 签名校验失败: %w", err)
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, "", time.Time{}, fmt.Errorf("pki: CSR 公钥必须为 Ed25519")
	}

	// 丢弃 CSR 自带的 Subject/SAN/EKU/Extensions:只采用请求方显式指定的字段。
	leaf, _, err := c.IssueLeaf(LeafRequest{
		CommonName: req.CommonName,
		DNSNames:   append([]string(nil), req.DNSNames...),
		PublicKey:  pub,
		NotAfter:   req.NotAfter,
		ClientOnly: req.ClientOnly,
		ServerOnly: req.ServerOnly,
	})
	if err != nil {
		return nil, "", time.Time{}, err
	}
	parsed, err := ParseLeafPEM(leaf)
	if err != nil {
		return nil, "", time.Time{}, fmt.Errorf("pki: 解析新签叶证书: %w", err)
	}
	serialHex = strings.ToLower(parsed.SerialNumber.Text(16))
	return leaf, serialHex, parsed.NotAfter, nil
}
