// 链验证辅助:叶证书 → 根 SPKI pin(PROTOCOL §3.3:客户端 pin 根 SPKI SHA-256,
// 非叶证书;节点接入握手「校验证书链+pinning」§3.3/§3.1 node_cert 路径)。
package pki

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"
)

// ParseLeafPEM 解出叶证书(签发方回传/节点上报的 PEM)。
func ParseLeafPEM(pemBytes []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(pemBytes)
	if b == nil {
		return nil, fmt.Errorf("pki: 叶证书 PEM 解析失败")
	}
	return x509.ParseCertificate(b.Bytes)
}

// VerifyChainAgainstPin 用「pin 住的根 SPKI 指纹」验证叶证书链:
// ①构造仅含候选根的池;②x509.Verify 走标准链+时效校验;③逐一比对根 SPKI
// 指纹==pin 值(§3.3 pin 算法)。防「同名 CN 假根」与假节点注册(§3.3 明示攻击面)。
// now 传 time.Now(),测试可注入。
func VerifyChainAgainstPin(leaf *x509.Certificate, candidateRoots []*x509.Certificate,
	pinHex string, now time.Time) error {

	pool := x509.NewCertPool()
	for _, r := range candidateRoots {
		pool.AddCert(r)
	}
	opts := x509.VerifyOptions{
		Roots:         pool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		Intermediates: x509.NewCertPool(), // 单层结构:根→叶(§3.3 MaxPathLenZero)
	}
	chains, err := leaf.Verify(opts)
	if err != nil {
		return fmt.Errorf("pki: 链验证失败: %w", err)
	}
	// 每条链的根(链尾元素=Roots 层)都必须命中 pin(多链=多候选根时逐条全查)
	for _, ch := range chains {
		root := ch[len(ch)-1]
		if SpkiFingerprint(root) != pinHex {
			return fmt.Errorf("pki: 根 SPKI 指纹不匹配 pin(§3.3 pinning 违规)")
		}
	}
	return nil
}

// ShouldRenew 到期前 30 天自动换发判据(§3.3;RenewBefore=cfg.PKI.RenewBefore)。
// 节点侧/服务端定时任务共用;P2 接入调度时由叶证书 NotAfter 驱动。
func ShouldRenew(cert *x509.Certificate, renewBefore time.Duration, now time.Time) bool {
	return now.Add(renewBefore).After(cert.NotAfter)
}
