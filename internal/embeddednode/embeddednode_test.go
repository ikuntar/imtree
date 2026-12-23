// embeddednode_test.go:内置资源节点装配回归(真 TLS mTLS + yamux + 帧协议假云端)。
// 断言:走标准 NodeCore 注册路径(SVC_REG 载荷),自动补 node:webdav 服务与
// shares,bind_conv/svc_lan_map 按配置传递;非回环 WebDAV 无 opt-in 拒绝启动。
package embeddednode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"imtree/internal/config"
	"imtree/internal/frame"
	"imtree/internal/pki"
	"imtree/internal/tunnel"
)

func testCA(t *testing.T) (*pki.CA, string) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		t.Fatalf("pki.LoadOrInit: %v", err)
	}
	return ca, filepath.Join(cfg.DataDir, "pki", "root_ca.crt")
}

func issueCert(t *testing.T, ca *pki.CA, req pki.LeafRequest) ([]byte, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	req.PublicKey = pub
	certPEM, _, err := ca.IssueLeaf(req)
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// fakeTunnelCloud 真 TLS mTLS 节点口:完成 AUTH→AUTH_OK、SVC_REG→ACK,
// 把 SVC_REG 载荷交给测试后持续读帧直到连接关闭。
func fakeTunnelCloud(t *testing.T, ca *pki.CA) (addr string, regCh <-chan frame.SvcRegPayload) {
	t.Helper()
	certPEM, keyPEM := issueCert(t, ca, pki.LeafRequest{
		CommonName: "localhost",
		DNSNames:   []string{"localhost"},
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
		ServerOnly: true,
	})
	srvCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("服务端证书: %v", err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.RootCertPool(),
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	out := make(chan frame.SvcRegPayload, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		ts, err := tunnel.NewServer(c, tunnel.DefaultConfig())
		if err != nil {
			_ = c.Close()
			return
		}
		defer ts.Close()
		ctrl, err := ts.Control()
		if err != nil {
			return
		}
		var b [1]byte
		if _, err := ctrl.Read(b[:]); err != nil || b[0] != frame.TransportID {
			return
		}
		if _, err := ctrl.Write([]byte{frame.TransportID}); err != nil {
			return
		}
		af, err := frame.ReadFrame(ctrl)
		if err != nil || af.Type != frame.TypeAuth {
			return
		}
		var ap frame.AuthPayload
		if err := af.DecodeJSON(&ap); err != nil || ap.Method == nil || *ap.Method != "node_cert" ||
			ap.DeviceID == nil || !strings.HasPrefix(*ap.DeviceID, "node:") ||
			ap.Username != "" || ap.Password != "" {
			return
		}
		sid, uid, exp := "test-session", "user:u-node", "2099-01-01T00:00:00Z"
		mfb, hb := int64(1<<24), 25
		if err := frame.WriteFrame(ctrl, frame.MustJSONFrame(frame.TypeAuthOK, af.RID,
			frame.AuthOKPayload{SessionID: &sid, UserID: &uid, ExpiresAt: &exp,
				MaxFrameBytes: &mfb, HeartbeatInterval: &hb})); err != nil {
			return
		}
		rf, err := frame.ReadFrame(ctrl)
		if err != nil || rf.Type != frame.TypeSvcReg {
			return
		}
		var payload frame.SvcRegPayload
		if err := rf.DecodeJSON(&payload); err != nil {
			return
		}
		ref := uint64(rf.RID)
		ok := true
		if err := frame.WriteFrame(ctrl, frame.MustJSONFrame(frame.TypeAck, rf.RID,
			frame.AckPayload{RIDRef: &ref, OK: &ok})); err != nil {
			return
		}
		select {
		case out <- payload:
		default:
		}
		// 持有控制权直到测试 Stop 关闭连接(读循环自然退出)。
		for {
			if _, err := frame.ReadFrame(ctrl); err != nil {
				return
			}
		}
	}()
	return ln.Addr().String(), out
}

// TestStartRegistersThroughProtocol 内置节点经标准协议注册:服务/共享/直传提示齐备。
func TestStartRegistersThroughProtocol(t *testing.T) {
	ca, caPath := testCA(t)
	cloudAddr, regCh := fakeTunnelCloud(t, ca)

	dir := t.TempDir()
	shareRoot := filepath.Join(dir, "dav")
	if err := os.MkdirAll(shareRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	nodeCertPEM, nodeKeyPEM := issueCert(t, ca, pki.LeafRequest{CommonName: "emb-1", ClientOnly: true})
	certFile := filepath.Join(dir, "node.crt")
	keyFile := filepath.Join(dir, "node.key")
	if err := os.WriteFile(certFile, nodeCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, nodeKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	node, err := Start(ctx, Options{
		Node: config.EmbeddedNode{
			Enabled:  true,
			ID:       "emb-1",
			Owner:    "owner-uid",
			Services: map[string]string{"node:echo": "127.0.0.1:9000"},
			SVCLan:   map[string]string{"node:echo": "192.168.1.10:9000"},
			SvcBinds: map[string]string{"node:echo": "c-1"},
			Shares:   []config.EmbeddedShare{{Name: "docs", Path: "/srv/docs", BindConv: "c-2"}},
			WebDAV:   &config.EmbeddedWebDAV{Root: shareRoot},
		},
		CloudAddr: cloudAddr,
		CAPath:    caPath,
		CertFile:  certFile,
		KeyFile:   keyFile,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer node.Stop()

	var payload frame.SvcRegPayload
	select {
	case payload = <-regCh:
	case <-time.After(5 * time.Second):
		t.Fatal("等待 SVC_REG 超时")
	}
	if payload.NodeID == nil || *payload.NodeID != "emb-1" {
		t.Fatalf("SVC_REG node_id = %v,期望 emb-1", payload.NodeID)
	}
	if payload.Owner != "owner-uid" {
		t.Fatalf("SVC_REG owner = %q,期望真实属主 owner-uid", payload.Owner)
	}
	byID := map[string]frame.SvcEntry{}
	for _, e := range payload.Services {
		byID[e.ID] = e
	}
	if len(byID) != 2 {
		t.Fatalf("应注册 2 个服务(node:echo + 自动 node:webdav),实际 %+v", payload.Services)
	}
	echo, ok := byID["node:echo"]
	if !ok {
		t.Fatalf("缺 node:echo: %+v", payload.Services)
	}
	if echo.DirectHint != "lan" || echo.Node["lan"] != "192.168.1.10:9000" || echo.Node["id"] != "emb-1" {
		t.Fatalf("node:echo 直传通告不符: %+v", echo)
	}
	if echo.BindConv != "c-1" {
		t.Fatalf("node:echo bind_conv 应 c-1,实际 %q", echo.BindConv)
	}
	dav, ok := byID["node:webdav"]
	if !ok {
		t.Fatalf("缺自动注册的 node:webdav: %+v", payload.Services)
	}
	if dav.DirectHint != "relay" {
		t.Fatalf("未配 svc_lan_map 的 node:webdav 应 relay,实际 %q", dav.DirectHint)
	}
	if _, hasLAN := dav.Node["lan"]; hasLAN {
		t.Fatalf("relay 服务不应带 lan 地址: %+v", dav.Node)
	}
	if len(payload.Shares) != 1 || payload.Shares[0].Name != "docs" ||
		payload.Shares[0].Path != "/srv/docs" || payload.Shares[0].BindConv != "c-2" {
		t.Fatalf("shares = %+v", payload.Shares)
	}
}

// TestStartRejectsInvalid 启动期错误快速失败(非回环 WebDAV 无 opt-in/无服务/缺属主)。
func TestStartRejectsInvalid(t *testing.T) {
	ctx := context.Background()
	if _, err := Start(ctx, Options{}); err == nil || !strings.Contains(err.Error(), "CloudAddr") {
		t.Fatalf("空 CloudAddr 应报错,实际 %v", err)
	}
	if _, err := Start(ctx, Options{
		Node:      config.EmbeddedNode{Enabled: true, Services: map[string]string{"node:echo": "127.0.0.1:1"}},
		CloudAddr: "127.0.0.1:1", CAPath: "x", CertFile: "c", KeyFile: "k",
	}); err == nil || !strings.Contains(err.Error(), "Owner") {
		t.Fatalf("缺 owner 应报错,实际 %v", err)
	}
	_, err := Start(ctx, Options{
		Node: config.EmbeddedNode{Enabled: true, Owner: "u-owner", Services: map[string]string{"node:echo": "127.0.0.1:1"},
			WebDAV: &config.EmbeddedWebDAV{Root: t.TempDir(), Addr: "0.0.0.0:0"}},
		CloudAddr: "127.0.0.1:1", CAPath: "x", CertFile: "c", KeyFile: "k",
	})
	if err == nil || !strings.Contains(err.Error(), "WebDAV") {
		t.Fatalf("非回环 WebDAV 未 opt-in 应启动失败,实际 %v", err)
	}
	if _, err := Start(ctx, Options{
		Node: config.EmbeddedNode{Enabled: true, Owner: "u-owner"}, CloudAddr: "127.0.0.1:1",
		CAPath: "x", CertFile: "c", KeyFile: "k",
	}); err == nil || !strings.Contains(err.Error(), "未配置") {
		t.Fatalf("无服务应报错,实际 %v", err)
	}
}
