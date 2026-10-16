// mTLS 测试(安全红线三):签发 EKU=ClientAuth 叶 → 本地 tls.Listen+Dial 双向
// 校验成功路径;不带客户端证书的连入必须被拒——堵住「泄露节点口令即冒节点」。
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"testing"
	"time"
)

// leafKeyPair 签发一张叶并组装 tls.Certificate(Ed25519 私钥按 PKCS8 PEM 编码,
// 与网关/节点生产路径的加载方式一致)。
func leafKeyPair(t *testing.T, ca *CA, cn string, clientOnly bool) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成叶密钥: %v", err)
	}
	leafPEM, _, err := ca.IssueLeaf(LeafRequest{
		CommonName: cn,
		DNSNames:   []string{"localhost"},
		IPs:        []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		PublicKey:  pub,
		ClientOnly: clientOnly,
	})
	if err != nil {
		t.Fatalf("IssueLeaf(%s): %v", cn, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}

// TestIssueLeaf_ClientOnlyEKU:ClientOnly 叶 EKU 只含 ClientAuth(客户端专用,
// 不能冒充服务端);默认叶保持 ServerAuth+ClientAuth 双用(现有调用方兼容)。
func TestIssueLeaf_ClientOnlyEKU(t *testing.T) {
	ca, _ := newTestCA(t)

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	clientPEM, _, err := ca.IssueLeaf(LeafRequest{CommonName: "imtree-node-client", PublicKey: pub, ClientOnly: true})
	if err != nil {
		t.Fatalf("IssueLeaf 客户端专用: %v", err)
	}
	client, err := ParseLeafPEM(clientPEM)
	if err != nil {
		t.Fatalf("ParseLeafPEM: %v", err)
	}
	hasClient, hasServer := false, false
	for _, eku := range client.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageClientAuth:
			hasClient = true
		case x509.ExtKeyUsageServerAuth:
			hasServer = true
		}
	}
	if !hasClient || hasServer {
		t.Fatalf("ClientOnly 叶 EKU 应只含 ClientAuth: %v", client.ExtKeyUsage)
	}

	// 默认形态(不传 ClientOnly)= 双用,老调用方语义不变
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	bothPEM, _, err := ca.IssueLeaf(LeafRequest{CommonName: "imtree-both", PublicKey: pub2})
	if err != nil {
		t.Fatalf("IssueLeaf 默认: %v", err)
	}
	both, err := ParseLeafPEM(bothPEM)
	if err != nil {
		t.Fatalf("ParseLeafPEM: %v", err)
	}
	var sawS, sawC bool
	for _, eku := range both.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			sawS = true
		}
		if eku == x509.ExtKeyUsageClientAuth {
			sawC = true
		}
	}
	if !sawS || !sawC {
		t.Fatalf("默认叶应 ServerAuth+ClientAuth 双用: %v", both.ExtKeyUsage)
	}
}

// hsRes 服务端一側观测结果:成功=客户端证书 CN;失败=握手/读错误。
type hsRes struct {
	cn  string
	err error
}

// TestMTLS_MutualHandshake 网关语义复刻:tls.Config 带服务端叶 +
// ClientAuth=RequireAndVerifyClientCert + ClientCAs=根池。①持证节点拨入成功,
// 服务端可见其客户端证书 CN;②裸连(无客户端证书)被拒。
func TestMTLS_MutualHandshake(t *testing.T) {
	ca, _ := newTestCA(t)
	srvCert := leafKeyPair(t, ca, "imtree-test-server", false) // 服务端叶(双用)
	cliCert := leafKeyPair(t, ca, "imtree-node-7", true)       // 客户端专用叶(mTLS 红线三)

	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert, // 网关节点口策略(交付二同款)
		ClientCAs:    ca.RootCertPool(),              // 仅信自家根签出的客户端叶
		MinVersion:   tls.VersionTLS13,               // §1 钉死 TLS 1.3
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	results := make(chan hsRes, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tc := c.(*tls.Conn)
			go func() {
				defer tc.Close()
				if err := tc.Handshake(); err != nil {
					results <- hsRes{err: err}
					return
				}
				buf := make([]byte, 1)
				if _, err := tc.Read(buf); err != nil { // 回显驱动完成双向确认
					results <- hsRes{err: err}
					return
				}
				_, _ = tc.Write(buf)
				certs := tc.ConnectionState().PeerCertificates
				if len(certs) == 0 {
					results <- hsRes{err: errors.New("对端无客户端证书")}
					return
				}
				results <- hsRes{cn: certs[0].Subject.CommonName}
			}()
		}
	}()

	waitRes := func(what string) hsRes {
		t.Helper()
		select {
		case r := <-results:
			return r
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: 等待服务端结果超时", what)
			return hsRes{}
		}
	}

	// ---- ① 正路:持证客户端 → 双向校验成功 ----
	okCfg := &tls.Config{
		RootCAs:      ca.RootCertPool(),
		Certificates: []tls.Certificate{cliCert},
		MinVersion:   tls.VersionTLS13,
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), okCfg)
	if err != nil {
		t.Fatalf("持证拨入 TLS 握手失败: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{0x01}); err != nil {
		t.Fatalf("持证拨入写入: %v", err)
	}
	b := make([]byte, 1)
	if _, err := conn.Read(b); err != nil || b[0] != 0x01 {
		t.Fatalf("持证拨入回显不符: b=%v err=%v", b, err)
	}
	_ = conn.Close()
	if r := waitRes("正路"); r.err != nil || r.cn != "imtree-node-7" {
		t.Fatalf("正路服务端观测异常: cn=%q err=%v", r.cn, r.err)
	}

	// ---- ② 反路:无客户端证书 → 必须被拒(TLS1.3 下失败可能在拨入侧
	// 握手即现,也可能推迟到首笔 IO;两侧任一报错即拒连成立) ----
	bareCfg := &tls.Config{RootCAs: ca.RootCertPool(), MinVersion: tls.VersionTLS13}
	bare, err := tls.Dial("tcp", ln.Addr().String(), bareCfg)
	if err == nil {
		_ = bare.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = bare.Write([]byte{0x01})
		if err == nil {
			b := make([]byte, 1)
			_, err = bare.Read(b)
		}
		_ = bare.Close()
		if err == nil {
			t.Fatalf("裸连未在任何一侧被拒(红线三失效)")
		}
	}
	if r := waitRes("反路"); r.err == nil {
		t.Fatalf("裸连竟被服务端接受(应 RequireAndVerifyClientCert 拒绝)")
	}
}

// TestIssueLeaf_ServerOnlyEKU —— 审计 C2-F8:ServerOnly 叶 EKU 只含 ServerAuth
// (服务端叶不得再具 ClientAuth);ServerOnly 优先于 ClientOnly。
func TestIssueLeaf_ServerOnlyEKU(t *testing.T) {
	ca, _ := newTestCA(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	srvPEM, _, err := ca.IssueLeaf(LeafRequest{
		CommonName: "imtree-server-only", PublicKey: pub, ServerOnly: true})
	if err != nil {
		t.Fatalf("IssueLeaf 服务端专用: %v", err)
	}
	srv, err := ParseLeafPEM(srvPEM)
	if err != nil {
		t.Fatalf("ParseLeafPEM: %v", err)
	}
	hasClient, hasServer := false, false
	for _, eku := range srv.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageClientAuth:
			hasClient = true
		case x509.ExtKeyUsageServerAuth:
			hasServer = true
		}
	}
	if !hasServer || hasClient {
		t.Fatalf("ServerOnly 叶 EKU 应只含 ServerAuth: %v", srv.ExtKeyUsage)
	}

	// ServerOnly 与 ClientOnly 同时置位:ServerOnly 优先
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	bothPEM, _, err := ca.IssueLeaf(LeafRequest{
		CommonName: "imtree-both-flags", PublicKey: pub2, ServerOnly: true, ClientOnly: true})
	if err != nil {
		t.Fatalf("IssueLeaf 双标志: %v", err)
	}
	both, err := ParseLeafPEM(bothPEM)
	if err != nil {
		t.Fatalf("ParseLeafPEM: %v", err)
	}
	for _, eku := range both.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			t.Fatalf("ServerOnly 应优先于 ClientOnly,不应含 ClientAuth: %v", both.ExtKeyUsage)
		}
	}
}
