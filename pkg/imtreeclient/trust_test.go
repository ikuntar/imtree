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

// writeTestCAPEM 生成一张自签根 PEM 字节(与 writeTestCA 同模板,便于拼多证书)。
func writeTestCAPEM(t *testing.T) []byte {
	t.Helper()
	path := writeTestCA(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读测试根: %v", err)
	}
	return data
}

func TestTrustCAFingerprint(t *testing.T) {
	path := writeTestCA(t)
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读测试根: %v", err)
	}
	certs, err := parseCertsFromPEM(pemBytes)
	if err != nil || len(certs) != 1 {
		t.Fatalf("解析测试根: %v(%d 张)", err, len(certs))
	}
	fp := CertFingerprint(certs[0])
	// 归一化:小写 + 冒号换成空格,仍应匹配。
	messy := strings.ToLower(strings.ReplaceAll(fp, ":", " "))
	var buf bytes.Buffer
	if err := RunTrustCA(TrustOptions{CAPath: path, PrintOnly: true, Fingerprint: messy}, &buf); err != nil {
		t.Fatalf("指纹匹配但报错: %v", err)
	}

	var bad bytes.Buffer
	if err := RunTrustCA(TrustOptions{CAPath: path, PrintOnly: true, Fingerprint: "AA:BB"}, &bad); err == nil {
		t.Fatal("指纹不匹配应报错")
	}
	if strings.Contains(bad.String(), "certutil -addstore") {
		t.Fatalf("指纹不匹配时不应打印安装指引:\n%s", bad.String())
	}

	var badWindows bytes.Buffer
	if err := RunTrustCA(TrustOptions{CAPath: path, Fingerprint: "AA:BB"}, &badWindows); err == nil {
		t.Fatal("指纹不匹配(非 PrintOnly)应报错")
	}
}

func TestTrustCAMultiCertFingerprint(t *testing.T) {
	data := append(writeTestCAPEM(t), writeTestCAPEM(t)...)
	path := filepath.Join(t.TempDir(), "two_ca.crt")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("写双证书 PEM: %v", err)
	}
	err := RunTrustCA(TrustOptions{CAPath: path, PrintOnly: true, Fingerprint: "AA:BB"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "多张证书") {
		t.Fatalf("多证书 + 指纹应报「多张证书」错,得 %v", err)
	}
}

func TestTrustCAInteractiveConfirm(t *testing.T) {
	oldGOOS, oldExec := trustGOOS, runExec
	defer func() { trustGOOS, runExec = oldGOOS, oldExec }()
	trustGOOS = "windows"
	var calls [][]string
	runExec = func(timeout time.Duration, name string, args ...string) (string, error) {
		calls = append(calls, append([]string{name}, args...))
		return "ok", nil
	}
	path := writeTestCA(t)

	var noBuf bytes.Buffer
	if err := RunTrustCA(TrustOptions{CAPath: path, In: strings.NewReader("n\n")}, &noBuf); err == nil {
		t.Fatal("非 yes 回答应中止")
	}
	if len(calls) != 0 {
		t.Fatalf("中止时不应调用 certutil,实际 %v", calls)
	}
	if !strings.Contains(noBuf.String(), "确认指纹") {
		t.Fatalf("未打印确认提示:\n%s", noBuf.String())
	}

	var yesBuf bytes.Buffer
	if err := RunTrustCA(TrustOptions{CAPath: path, In: strings.NewReader("yes\n")}, &yesBuf); err != nil {
		t.Fatalf("yes 应继续安装: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("应调用 certutil 一次,实际 %v", calls)
	}
	if joined := strings.Join(calls[0], " "); !strings.Contains(joined, "-addstore") {
		t.Fatalf("certutil 参数缺 -addstore: %v", calls[0])
	}
	if !strings.Contains(yesBuf.String(), "确认指纹") {
		t.Fatalf("未打印确认提示:\n%s", yesBuf.String())
	}
}
