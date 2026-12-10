package tlsx

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// writePair 现场生成一套自签证书写入 certPath/keyPath,并把 mtime 钉到 mtime
// 参数(避开同秒改写命中同一指纹,也不依赖 FS 的 mtime 粒度)。
// 返回 error 而非直接 t.Fatalf:并发用例里要在非测试 goroutine 中调用。
func writePair(certPath, keyPath string, serial int64, mtime time.Time) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("生成密钥: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "imtree-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return fmt.Errorf("签证书: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("编码私钥: %w", err)
	}
	if err := writeFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), mtime); err != nil {
		return err
	}
	return writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), mtime)
}

func writeFile(path string, data []byte, mtime time.Time) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("写 %s: %w", path, err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		return fmt.Errorf("改 %s mtime: %w", path, err)
	}
	return nil
}

func mustPair(t *testing.T, certPath, keyPath string, serial int64, mtime time.Time) {
	t.Helper()
	if err := writePair(certPath, keyPath, serial, mtime); err != nil {
		t.Fatal(err)
	}
}

// leafSerial 走一次 GetCertificate 并返回叶证书序列号。
func leafSerial(t *testing.T, r *Reloader) int64 {
	t.Helper()
	cert, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("解析叶证书: %v", err)
	}
	return leaf.SerialNumber.Int64()
}

// TestNewReloader_FailFast:配错的证书必须在启动时报错,不得静默回落自签。
func TestNewReloader_FailFast(t *testing.T) {
	if _, err := NewReloader("", ""); err == nil {
		t.Fatal("两路径都空应报错")
	}
	if _, err := NewReloader("/nonexistent/cert.pem", "/nonexistent/key.pem"); err == nil {
		t.Fatal("文件不存在应在启动时报错(fail fast)")
	}
	// 只配一个:NewReloader 自身也拒(配置层 Validate 已挡,这里作第二道闸)
	if _, err := NewReloader("/tmp/cert.pem", ""); err == nil {
		t.Fatal("只配证书不配私钥应报错")
	}

	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	now := time.Now()
	mustPair(t, certPath, keyPath, 1, now)

	// 证书与私钥不匹配(换成另一套私钥)也必须启动失败。
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(otherKey)
	if err != nil {
		t.Fatalf("编码私钥: %v", err)
	}
	if err := writeFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), now); err != nil {
		t.Fatal(err)
	}
	if _, err := NewReloader(certPath, keyPath); err == nil {
		t.Fatal("证书/私钥不匹配应在启动时报错")
	}
}

// TestReloader_HotReload:①初始=A ②换文件后=B ③坏 PEM 仍=B(不失败)④修复=C。
func TestReloader_HotReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	base := time.Now().Add(-time.Hour)

	mustPair(t, certPath, keyPath, 111, base) // 证书 A
	r, err := NewReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	fpA := r.Fingerprint()
	if fpA == "" {
		t.Fatal("启动后指纹不应为空")
	}

	// ① 初次握手 = 证书 A
	if got := leafSerial(t, r); got != 111 {
		t.Fatalf("初次握手应为证书 A(序列号 111),实际 %d", got)
	}

	// ② 替换文件(mtime 前进)→ 新握手热加载为证书 B
	mustPair(t, certPath, keyPath, 222, base.Add(time.Minute))
	if got := leafSerial(t, r); got != 222 {
		t.Fatalf("替换文件后应为证书 B(序列号 222),实际 %d", got)
	}
	if r.Fingerprint() == fpA {
		t.Fatal("热加载后证书指纹应变化")
	}

	// ③ 文件写成非法 PEM → 握手仍返回 B(不回退、不报错),只记录最后错误
	if err := writeFile(certPath,
		[]byte("-----BEGIN CERTIFICATE-----\nnot-a-cert\n-----END CERTIFICATE-----\n"),
		base.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := leafSerial(t, r); got != 222 {
		t.Fatalf("非法 PEM 后应继续用证书 B,实际序列号 %d", got)
	}
	if r.LastError() == nil {
		t.Fatal("重载失败应记录 LastError")
	}

	// ④ 文件修复(再次换指纹)→ 恢复正常热加载,LastError 清空
	mustPair(t, certPath, keyPath, 333, base.Add(3*time.Minute))
	if got := leafSerial(t, r); got != 333 {
		t.Fatalf("修复后应加载证书 C(序列号 333),实际 %d", got)
	}
	if r.LastError() != nil {
		t.Fatalf("恢复后 LastError 应清空,实际 %v", r.LastError())
	}
}

// TestReloader_ConcurrentHandshakeAndSwap:8 goroutine 反复握手,期间不断替换
// 证书文件;任何时刻只能拿到 A 或 B(不得拿到半份/空证书),且不 panic。
func TestReloader_ConcurrentHandshakeAndSwap(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	base := time.Now().Add(-time.Hour)
	mustPair(t, certPath, keyPath, 1, base)

	r, err := NewReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}

	const workers, iters, swaps = 8, 200, 12
	errCh := make(chan string, workers*iters+swaps)

	var swapper sync.WaitGroup
	swapper.Add(1)
	go func() { // 模拟 certbot 续期:握手进行中不断换证书文件
		defer swapper.Done()
		for i := 0; i < swaps; i++ {
			serial := int64(i%2 + 1)
			if err := writePair(certPath, keyPath, serial, base.Add(time.Duration(i+1)*time.Minute)); err != nil {
				errCh <- "替换证书文件失败: " + err.Error()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				cert, err := r.GetCertificate(nil)
				if err != nil {
					errCh <- "GetCertificate 出错: " + err.Error()
					return
				}
				if cert == nil || len(cert.Certificate) == 0 {
					errCh <- "拿到空证书(半份状态)"
					return
				}
				leaf, err := x509.ParseCertificate(cert.Certificate[0])
				if err != nil {
					errCh <- "叶证书解析失败: " + err.Error()
					return
				}
				if s := leaf.SerialNumber.Int64(); s != 1 && s != 2 {
					errCh <- fmt.Sprintf("拿到非预期证书序列号 %d", s)
					return
				}
			}
		}()
	}
	wg.Wait()
	swapper.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}
}

// TestReloader_BackoffRetryOnError:重载失败后即使文件指纹不再变化,到退避期后也能自动重试。
func TestReloader_BackoffRetryOnError(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	base := time.Now().Add(-time.Hour)
	mustPair(t, certPath, keyPath, 1, base)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	r, err := NewReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	r.nowFn = func() time.Time { return now }

	// 1. 写入损坏私钥触发失败;保留旧证书并记录 LastError。
	if err := os.WriteFile(keyPath, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetCertificate(nil); err != nil {
		t.Fatalf("失败时应回落旧证书: %v", err)
	}
	if r.LastError() == nil {
		t.Fatal("期望记录 LastError")
	}

	// 2. 用新证书覆盖但保持 mtime 不变前先退避期未到:不重试。
	mustPair(t, certPath, keyPath, 2, base.Add(time.Minute))
	fp, err := fileFingerprint(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	st := r.cur.Load()
	st.fileFP = fp // 模拟"指纹未再变化"的场景
	r.cur.Store(st)

	if c, err := r.GetCertificate(nil); err != nil || c.Leaf.SerialNumber.Int64() != 1 {
		t.Fatalf("退避期内不应提前重试,期望 serial=1, got=%v err=%v", c, err)
	}

	// 3. 推进时钟越过 1s 退避窗:即使指纹未变,也应自动重试并切换到 serial=2。
	now = now.Add(2 * time.Second)
	c, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("退避后 GetCertificate: %v", err)
	}
	if c.Leaf.SerialNumber.Int64() != 2 {
		t.Fatalf("退避重试后期望 serial=2, got %d", c.Leaf.SerialNumber.Int64())
	}
	if r.LastError() != nil {
		t.Fatalf("成功重载后 LastError 应清零, got %v", r.LastError())
	}
}
