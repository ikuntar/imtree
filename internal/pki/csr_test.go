package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// makeCSRDER 生成 Ed25519 CSR DER(CSR 内自带 Subject CN/SAN 用于验证被丢弃)。
func makeCSRDER(t *testing.T, priv ed25519.PrivateKey, cn string, dns []string) []byte {
	t.Helper()
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn, Organization: []string{"attacker"}},
		DNSNames: dns,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return der
}

func csrPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestSignCSR_ClientOnlyOverridesIdentity(t *testing.T) {
	ca, _ := newTestCA(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr := makeCSRDER(t, priv, "attacker-cn", []string{"evil.example"})
	const cn = "app-0123456789abcdef"

	certPEM, serialHex, notAfter, err := ca.SignCSR(CSRSignRequest{
		CSR:        csrPEM(csr),
		CommonName: cn,
		ClientOnly: true,
	})
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}
	leaf, err := ParseLeafPEM(certPEM)
	if err != nil {
		t.Fatalf("ParseLeafPEM: %v", err)
	}
	if leaf.Subject.CommonName != cn {
		t.Fatalf("CN 应被服务端覆盖为 %q,实际 %q", cn, leaf.Subject.CommonName)
	}
	if len(leaf.DNSNames) != 0 {
		t.Fatalf("CSR 的 SAN 应被丢弃,实际 DNSNames=%v", leaf.DNSNames)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("客户端叶 EKU 应为 ClientAuth-only,实际 %v", leaf.ExtKeyUsage)
	}
	gotPub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(gotPub, pub) {
		t.Fatal("证书公钥应来自 CSR 的 Ed25519 公钥")
	}
	if serialHex != strings.ToLower(leaf.SerialNumber.Text(16)) {
		t.Fatalf("serial=%q 与证书不符(%q)", serialHex, leaf.SerialNumber.Text(16))
	}
	if len(serialHex) == 0 || serialHex != strings.ToLower(serialHex) {
		t.Fatalf("serial 应为非空小写 hex,实际 %q", serialHex)
	}
	if !notAfter.Equal(leaf.NotAfter) {
		t.Fatalf("notAfter=%v 与证书 NotAfter=%v 不一致", notAfter, leaf.NotAfter)
	}
}

func TestSignCSR_ServerOnlyWithDNS(t *testing.T) {
	ca, _ := newTestCA(t)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const cn = "app-fedcba9876543210"
	certPEM, _, _, err := ca.SignCSR(CSRSignRequest{
		CSR:        csrPEM(makeCSRDER(t, priv, "other", []string{"evil.example"})),
		CommonName: cn,
		DNSNames:   []string{cn},
		ServerOnly: true,
	})
	if err != nil {
		t.Fatalf("SignCSR server: %v", err)
	}
	leaf, err := ParseLeafPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != cn {
		t.Fatalf("CN=%q,期望 %q", leaf.Subject.CommonName, cn)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != cn {
		t.Fatalf("DNSNames=%v,期望 [%s]", leaf.DNSNames, cn)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("服务端叶 EKU 应为 ServerAuth-only,实际 %v", leaf.ExtKeyUsage)
	}
}

func TestSignCSR_RejectsTamperedSignature(t *testing.T) {
	ca, _ := newTestCA(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der := makeCSRDER(t, priv, "x", nil)
	der[len(der)-1] ^= 0xff // 破坏签名位
	_, _, _, err := ca.SignCSR(CSRSignRequest{
		CSR:        csrPEM(der),
		CommonName: "app-0000000000000000",
		ClientOnly: true,
	})
	if err == nil {
		t.Fatal("被篡改签名的 CSR 应被拒绝")
	}
}

func TestSignCSR_RejectsECDSAKey(t *testing.T) {
	ca, _ := newTestCA(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "app-0000000000000000"}}, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = ca.SignCSR(CSRSignRequest{
		CSR:        csrPEM(der),
		CommonName: "app-0000000000000000",
		ClientOnly: true,
	})
	if err == nil {
		t.Fatal("ECDSA 公钥 CSR 应被拒绝")
	}
}

func TestSignCSR_Validation(t *testing.T) {
	ca, _ := newTestCA(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	good := csrPEM(makeCSRDER(t, priv, "x", nil))
	// 同时为 true / 同时为 false → 拒绝。
	if _, _, _, err := ca.SignCSR(CSRSignRequest{CSR: good, CommonName: "app-1111111111111111",
		ClientOnly: true, ServerOnly: true}); err == nil {
		t.Fatal("ClientOnly+ServerOnly 应被拒绝")
	}
	if _, _, _, err := ca.SignCSR(CSRSignRequest{CSR: good, CommonName: "app-1111111111111111"}); err == nil {
		t.Fatal("未选 EKU 应被拒绝")
	}
	// 非法 CN → 拒绝。
	if _, _, _, err := ca.SignCSR(CSRSignRequest{CSR: good, CommonName: "Bad_CN",
		ClientOnly: true}); err == nil {
		t.Fatal("非法 CN 应被拒绝")
	}
	// 多个 PEM 块 → 拒绝。
	two := append(append([]byte{}, good...), good...)
	if _, _, _, err := ca.SignCSR(CSRSignRequest{CSR: two, CommonName: "app-1111111111111111",
		ClientOnly: true}); err == nil {
		t.Fatal("多 PEM 块应被拒绝")
	}
}

func TestIssueLeaf_CapsAtRoot(t *testing.T) {
	ca, _ := newTestCA(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	// 兼容历史:ServerOnly 优先于 ClientOnly(旧测试固定此语义)。
	pemBoth, _, err := ca.IssueLeaf(LeafRequest{CommonName: "x", PublicKey: pub,
		ClientOnly: true, ServerOnly: true})
	if err != nil {
		t.Fatalf("双标志历史兼容应成功(ServerOnly 优先): %v", err)
	}
	both, err := ParseLeafPEM(pemBoth)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range both.ExtKeyUsage {
		if e == x509.ExtKeyUsageClientAuth {
			t.Fatalf("双标志时 ServerOnly 优先,不应含 ClientAuth: %v", both.ExtKeyUsage)
		}
	}
	// 根证书有效期短于叶默认 397 天时,叶 NotAfter 应截断到根 NotAfter。
	rootCopy := *ca.root
	rootCopy.NotAfter = time.Now().Add(30 * 24 * time.Hour)
	shortCA := &CA{root: &rootCopy, rootKey: ca.rootKey, cfg: ca.cfg}
	pemBytes, _, err := shortCA.IssueLeaf(LeafRequest{CommonName: "x", PublicKey: pub,
		ServerOnly: true})
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	leaf, err := ParseLeafPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.NotAfter.After(rootCopy.NotAfter) {
		t.Fatalf("叶 NotAfter=%v 超过根 NotAfter=%v", leaf.NotAfter, rootCopy.NotAfter)
	}
}
