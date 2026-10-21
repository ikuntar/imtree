// trust_test.go:trust-ca 指纹与指引(不留系统状态:一律走 --print 路径)。
package imtreeclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// writeTestCA 生成一张自签根 PEM 落临时文件,返回路径(仅测试用)。
func writeTestCA(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成测试密钥: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "imtree Root CA", Organization: []string{"imtree"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("自签测试根: %v", err)
	}
	path := filepath.Join(t.TempDir(), "root_ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("写测试根: %v", err)
	}
	return path
}

func TestCertFingerprintFormat(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("imtree-test")}
	fp := CertFingerprint(cert)
	parts := strings.Split(fp, ":")
	if len(parts) != 32 {
		t.Fatalf("SHA-256 指纹应有 32 段,得 %d: %s", len(parts), fp)
	}
	hexPair := regexp.MustCompile(`^[0-9A-F]{2}$`)
	for _, p := range parts {
		if !hexPair.MatchString(p) {
			t.Fatalf("指纹段 %q 非大写两位十六进制: %s", p, fp)
		}
	}
}

func TestRunTrustCA(t *testing.T) {
	if err := RunTrustCA(TrustOptions{}, &bytes.Buffer{}); err == nil {
		t.Fatal("缺 --ca 应报错")
	}
	if err := RunTrustCA(TrustOptions{CAPath: filepath.Join(t.TempDir(), "nope.crt")}, &bytes.Buffer{}); err == nil {
		t.Fatal("不存在的 CA 文件应报错")
	}

	// PrintOnly:任何平台都只打印指引,不执行 certutil。
	var buf bytes.Buffer
	path := writeTestCA(t)
	if err := RunTrustCA(TrustOptions{CAPath: path, PrintOnly: true}, &buf); err != nil {
		t.Fatalf("RunTrustCA(--print): %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"SHA-256:",
		"TOFU 提示",
		"certutil -addstore -user Root",
		"imtree Root CA",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("指引缺 %q:\n%s", want, out)
		}
	}
}
