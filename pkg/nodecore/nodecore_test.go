// nodecore_test.go:New 校验、共享目录 WebDAV 绑定/HTTP 探测、Run/Stop 生命周期、
// 内存凭据/元数据映射回归。
package nodecore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testCreds struct {
	caPEM   []byte
	certPEM []byte
	keyPEM  []byte
}

func newTestCreds(t *testing.T) testCreds {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nodecore-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafPub, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "node-1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, leafPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return testCreds{caPEM: caPEM, certPEM: certPEM, keyPEM: keyPEM}
}

func baseConfig(t *testing.T) Config {
	t.Helper()
	c := newTestCreds(t)
	return Config{
		CloudAddr:     "127.0.0.1:8445",
		CAPEM:         c.caPEM,
		NodeID:        "node-1",
		Owner:         "user-owner",
		ClientCertPEM: c.certPEM,
		ClientKeyPEM:  c.keyPEM,
		Services:      []Service{{ID: "node:echo", Name: "echo", Proto: "tcp", LocalAddr: "127.0.0.1:9000"}},
	}
}

func TestNewValidation(t *testing.T) {
	notDir := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(cfg *Config, t *testing.T)
	}{
		{"缺 CloudAddr", func(c *Config, _ *testing.T) { c.CloudAddr = "  " }},
		{"缺 NodeID", func(c *Config, _ *testing.T) { c.NodeID = "" }},
		{"NodeID 大写非法", func(c *Config, _ *testing.T) { c.NodeID = "Node-1" }},
		{"NodeID 非法字符", func(c *Config, _ *testing.T) { c.NodeID = "node_1" }},
		{"NodeID 超长", func(c *Config, _ *testing.T) { c.NodeID = strings.Repeat("a", 60) }},
		{"缺 Owner", func(c *Config, _ *testing.T) { c.Owner = " " }},
		{"缺 CA", func(c *Config, _ *testing.T) { c.CAPEM = nil; c.CAPath = "" }},
		{"客户端证书 PEM 半边", func(c *Config, _ *testing.T) { c.ClientCertPEM = nil }},
		{"客户端证书路径半边", func(c *Config, _ *testing.T) {
			c.ClientCertPEM, c.ClientKeyPEM = nil, nil
			c.ClientCertPath, c.ClientKeyPath = "/tmp/cert.pem", ""
		}},
		{"客户端证书完全缺失", func(c *Config, _ *testing.T) {
			c.ClientCertPEM, c.ClientKeyPEM = nil, nil
			c.ClientCertPath, c.ClientKeyPath = "", ""
		}},
		{"空服务共享", func(c *Config, _ *testing.T) { c.Services = nil; c.Shares = nil }},
		{"服务 ID 空", func(c *Config, _ *testing.T) {
			c.Services = []Service{{ID: "  ", LocalAddr: "127.0.0.1:1"}}
		}},
		{"共享 Name 空", func(c *Config, t *testing.T) {
			c.Shares = []Share{{Name: " ", Path: t.TempDir()}}
		}},
		{"共享 Path 空", func(c *Config, _ *testing.T) {
			c.Shares = []Share{{Name: "docs", Path: ""}}
		}},
		{"共享 Path 非绝对路径", func(c *Config, _ *testing.T) {
			c.Shares = []Share{{Name: "docs", Path: "relative/dir"}}
		}},
		{"共享 Path 不存在", func(c *Config, _ *testing.T) {
			c.Shares = []Share{{Name: "docs", Path: filepath.Join(t.TempDir(), "missing")}}
		}},
		{"共享 Path 非目录", func(c *Config, _ *testing.T) {
			c.Shares = []Share{{Name: "docs", Path: notDir}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseConfig(t)
			tc.mutate(&cfg, t)
			n, err := New(cfg)
			if err == nil {
				if n != nil {
					_ = n.Stop(context.Background())
				}
				t.Fatal("New 应返回校验错误")
			}
			if n != nil {
				t.Fatalf("校验失败时 Node 应为 nil,实际 %+v", n)
			}
		})
	}
}

func TestShareServiceAndWebDAV(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig(t)
	cfg.NodeID = "node-share"
	cfg.Shares = []Share{{Name: "docs", Path: dir, BindConv: "c-1", ReadOnly: true}}
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = n.Stop(context.Background()) }()

	shareID := "share:node-share:docs"
	addr := n.core.Services[shareID]
	if addr == "" || !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("共享服务本地地址非法: %q", addr)
	}
	if len(n.core.SvcShares) != 1 {
		t.Fatalf("SvcShares 应 1 条,实际 %d", len(n.core.SvcShares))
	}
	if got := n.core.SvcShares[0]; got.Name != "docs" || got.Path != dir || got.BindConv != "c-1" {
		t.Fatalf("SvcShares 内容不符: %+v", got)
	}
	if meta := n.core.SvcMeta[shareID]; meta.Name != "docs" {
		t.Fatalf("共享服务 SvcMeta.Name 应为 docs,实际 %+v", meta)
	}
	if n.core.SvcBinds[shareID] != "c-1" {
		t.Fatalf("共享服务 SvcBinds 应为 c-1,实际 %q", n.core.SvcBinds[shareID])
	}
	if n.core.SvcProto[shareID] != "tcp" {
		t.Fatalf("共享服务 SvcProto 应为 tcp,实际 %q", n.core.SvcProto[shareID])
	}
	if st := n.State(); st.Connected {
		t.Fatalf("New 后初始状态应未连接: %+v", st)
	}

	client := &http.Client{Timeout: 3 * time.Second}

	// OPTIONS 200 + DAV Class 1。
	req, err := http.NewRequest(http.MethodOptions, "http://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("OPTIONS 失败: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("OPTIONS 状态应为 200,实际 %d", resp.StatusCode)
	}
	if got := resp.Header.Get("DAV"); got != "1" {
		t.Fatalf("DAV 头应为 1,实际 %q", got)
	}

	// PROPFIND 207。
	req2, err := http.NewRequest("PROPFIND", "http://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Depth", "1")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("PROPFIND 失败: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusMultiStatus {
		t.Fatalf("PROPFIND 状态应为 207,实际 %d", resp2.StatusCode)
	}

	// 只读共享:PUT 应 403。
	req3, err := http.NewRequest(http.MethodPut, "http://"+addr+"/new.txt", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("PUT 请求失败: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("只读共享 PUT 应 403,实际 %d", resp3.StatusCode)
	}

	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.Stop(sctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	waitPortClosed(t, addr, 2*time.Second)
	if err := n.Stop(sctx); err != nil {
		t.Fatalf("Stop 二次调用应幂等: %v", err)
	}
	if n.State().Connected {
		t.Fatal("Stop 后 Connected 应为 false")
	}
}

// TestRunCancelStopsShares 覆盖状态回调、ctx 取消后 Run 退出以及共享目录端口释放。
func TestRunCancelStopsShares(t *testing.T) {
	dir := t.TempDir()
	cfg := baseConfig(t)
	cfg.NodeID = "node-run"
	cfg.CloudAddr = "127.0.0.1:1" // 连接拒绝:可重试错误,直到 ctx 取消
	cfg.Shares = []Share{{Name: "data", Path: dir}}
	var mu sync.Mutex
	var events []State
	cfg.OnState = func(s State) {
		mu.Lock()
		events = append(events, s)
		mu.Unlock()
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = n.Stop(context.Background()) }()

	addr := n.core.Services["share:node-run:data"]
	if addr == "" {
		t.Fatal("共享服务地址为空")
	}

	ctx, cancel := context.WithCancel(context.Background())
	runCh := make(chan error, 1)
	go func() { runCh <- n.Run(ctx) }()

	// 等首次拨号失败触发 OnState 回调。
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		got := len(events)
		mu.Unlock()
		if got > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("等待 OnState 回调超时")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-runCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("调用方取消后 Run 应返回 context.Canceled,实际 %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run 未在 ctx 取消后退出")
	}
	waitPortClosed(t, addr, 2*time.Second)

	if st := n.State(); st.Connected {
		t.Fatalf("Run 退出后 Connected 应为 false: %+v", st)
	}
	if err := n.Run(context.Background()); err == nil {
		t.Fatal("停止后再次 Run 应报错")
	}
	if err := n.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := n.Stop(context.Background()); err != nil {
		t.Fatalf("Stop 二次调用应幂等: %v", err)
	}
}

func TestStartStopIdempotent(t *testing.T) {
	cfg := baseConfig(t)
	cfg.NodeID = "node-start"
	cfg.CloudAddr = "127.0.0.1:1"
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := n.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := n.Start(context.Background()); err == nil {
		t.Fatal("重复 Start 应报错")
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.Stop(sctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := n.Stop(sctx); err != nil {
		t.Fatalf("Stop 二次调用应幂等: %v", err)
	}
	if err := n.Run(context.Background()); err == nil {
		t.Fatal("Stop 后 Run 应报错")
	}
}

func TestCredentialAndMetadataMapping(t *testing.T) {
	creds := newTestCreds(t)
	cfg := Config{
		CloudAddr:      " cloud.example:8445 ",
		CAPEM:          creds.caPEM,
		CAPath:         "/path/ca.pem",
		NodeID:         "node-map",
		Owner:          "u-owner",
		ClientCertPEM:  creds.certPEM,
		ClientKeyPEM:   creds.keyPEM,
		ClientCertPath: "/path/cert.pem",
		ClientKeyPath:  "/path/key.pem",
		Services: []Service{{
			ID: "node:echo", Name: "echo", Proto: "tcp",
			LocalAddr: "127.0.0.1:9001", BindConv: "c-bind",
			RequiredScope: "svc:connect", Access: "auth",
			DirectHint: "relay", Desc: "echo svc", LanAddr: "192.168.1.5:9001",
		}},
		LanRelay: &LanRelay{
			Listen: "0.0.0.0:9443", Advertise: "192.168.1.5:9443",
			CertPEM: []byte("lan-cert-pem"), KeyPEM: []byte("lan-key-pem"),
			CertPath: "/path/lan.crt", KeyPath: "/path/lan.key",
		},
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = n.Stop(context.Background()) }()

	core := n.core
	if core.CloudAddr != "cloud.example:8445" {
		t.Fatalf("CloudAddr 未映射: %q", core.CloudAddr)
	}
	if !bytes.Equal(core.CAPEM, creds.caPEM) || core.CAPath != "/path/ca.pem" {
		t.Fatal("CA 内存/路径字段映射错误")
	}
	if !bytes.Equal(core.ClientCertPEM, creds.certPEM) || !bytes.Equal(core.ClientKeyPEM, creds.keyPEM) {
		t.Fatal("客户端证书内存字段映射错误")
	}
	if core.ClientCertPath != "/path/cert.pem" || core.ClientKeyPath != "/path/key.pem" {
		t.Fatal("客户端证书路径字段映射错误")
	}
	if core.LanRelayListen != "0.0.0.0:9443" || core.LanRelayAdvertise != "192.168.1.5:9443" {
		t.Fatal("LanRelay 监听/通告映射错误")
	}
	if string(core.LanRelayCertPEM) != "lan-cert-pem" || string(core.LanRelayKeyPEM) != "lan-key-pem" {
		t.Fatal("LanRelay PEM 字段映射错误")
	}
	if core.LanRelayCertPath != "/path/lan.crt" || core.LanRelayKeyPath != "/path/lan.key" {
		t.Fatal("LanRelay 路径字段映射错误")
	}
	if core.Services["node:echo"] != "127.0.0.1:9001" {
		t.Fatalf("Services 映射错误: %q", core.Services["node:echo"])
	}
	if core.SvcProto["node:echo"] != "tcp" || core.SVCLan["node:echo"] != "192.168.1.5:9001" {
		t.Fatal("SvcProto/SVCLan 映射错误")
	}
	if core.SvcBinds["node:echo"] != "c-bind" {
		t.Fatalf("SvcBinds 映射错误: %q", core.SvcBinds["node:echo"])
	}
	meta := core.SvcMeta["node:echo"]
	if meta.Name != "echo" || meta.RequiredScope != "svc:connect" || meta.Access != "auth" ||
		meta.DirectHint != "relay" || meta.Desc != "echo svc" {
		t.Fatalf("SvcMeta 映射错误: %+v", meta)
	}

	// New 复制配置:修改调用方原始切片不得影响 Node。
	orig := core.CAPEM[0]
	cfg.CAPEM[0] ^= 0xff
	if core.CAPEM[0] != orig {
		t.Fatal("New 未隔离调用方 CA 切片修改")
	}
}

func TestPathCredentialMapping(t *testing.T) {
	cfg := Config{
		CloudAddr:      "127.0.0.1:8445",
		CAPath:         "/ca/root.pem",
		NodeID:         "node-path",
		Owner:          "u",
		ClientCertPath: "/ca/cert.pem",
		ClientKeyPath:  "/ca/key.pem",
		Services:       []Service{{ID: "node:x", LocalAddr: "127.0.0.1:1"}},
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = n.Stop(context.Background()) }()
	if n.core.CAPath != "/ca/root.pem" || n.core.ClientCertPath != "/ca/cert.pem" ||
		n.core.ClientKeyPath != "/ca/key.pem" {
		t.Fatal("路径凭据字段映射错误")
	}
	if n.core.CAPEM != nil || n.core.ClientCertPEM != nil || n.core.ClientKeyPEM != nil {
		t.Fatal("未提供内存凭据时对应字段应为空")
	}
}

func waitPortClosed(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		if time.Now().After(deadline) {
			t.Fatalf("端口 %s 在 %v 内未关闭", addr, timeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
