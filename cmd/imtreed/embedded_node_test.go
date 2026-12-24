// embedded_node_test.go:内置节点启动装配的单元回归(属主解析/证书签发/拨号地址)。
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imtree/internal/config"
	"imtree/internal/pki"
)

// TestEmbeddedNodeDialAddr 监听地址 → 本机拨号地址推导(wildcard/空 host 走回环).
func TestEmbeddedNodeDialAddr(t *testing.T) {
	cases := []struct {
		in, want string
		bad      bool
	}{
		{"127.0.0.1:8445", "127.0.0.1:8445", false},
		{"0.0.0.0:8445", "127.0.0.1:8445", false},
		{":8445", "127.0.0.1:8445", false},
		{"[::]:8445", "127.0.0.1:8445", false},
		{"[::1]:8445", "[::1]:8445", false},
		{"bad", "", true},
	}
	for _, tc := range cases {
		got, err := embeddedNodeDialAddr(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("embeddedNodeDialAddr(%q) 应报错,得 %q", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("embeddedNodeDialAddr(%q) = (%q, %v),期望 %q", tc.in, got, err, tc.want)
		}
	}
}

// TestResolveEmbeddedNodeOwner 节点属主解析:显式 id/用户名/停用/不存在 + 缺省首个活跃 admin。
func TestResolveEmbeddedNodeOwner(t *testing.T) {
	db := newBootstrapTestDB(t)
	ctx := context.Background()

	// 库内无 admin:留空必须明确失败(提示初始化或显式 owner)。
	if _, err := resolveEmbeddedNodeOwner(ctx, db, ""); err == nil || !strings.Contains(err.Error(), "无活跃 admin") {
		t.Fatalf("无 admin 且未配 owner 应报错,实际 %v", err)
	}
	// 种子:停用 admin(更早)、活跃 member、活跃 admin u-admin、第二活跃 admin。
	if _, err := db.ExecRaw(ctx,
		`INSERT INTO users(id,name,pass_hash,role,disabled,created_at) VALUES
		 ('u-dead','dead-admin','x','admin',1,1),
		 ('u-owner','owner','x','member',0,5),
		 ('u-admin','admin','x','admin',0,10),
		 ('u-admin2','admin2','x','admin',0,20)`); err != nil {
		t.Fatal(err)
	}
	// 留空 → 首个活跃 admin(跳过停用 admin 与普通 member)。
	if got, err := resolveEmbeddedNodeOwner(ctx, db, "  "); err != nil || got != "u-admin" {
		t.Fatalf("默认属主 = (%q, %v),期望 u-admin", got, err)
	}
	for _, tc := range []struct{ ident, want string }{
		{"u-owner", "u-owner"},      // 用户 id
		{"owner", "u-owner"},        // 用户名
		{"admin", "u-admin"},        // 用户名命中 admin
		{"user:u-owner", "u-owner"}, // 带 user: 前缀
		{" u-admin2 ", "u-admin2"},  // 去空白
	} {
		got, err := resolveEmbeddedNodeOwner(ctx, db, tc.ident)
		if err != nil || got != tc.want {
			t.Errorf("resolve(%q) = (%q, %v),期望 %q", tc.ident, got, err, tc.want)
		}
	}
	for _, ident := range []string{"ghost", "u-dead", "dead-admin"} {
		if _, err := resolveEmbeddedNodeOwner(ctx, db, ident); err == nil ||
			!strings.Contains(err.Error(), "不存在或已停用") {
			t.Errorf("无效属主 %q 应明确报错,实际 %v", ident, err)
		}
	}
}

// TestWriteEmbeddedNodeCert 证书签发:CN/ClientOnly/私钥 0600/文件可重复覆盖。
func TestWriteEmbeddedNodeCert(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, err := writeEmbeddedNodeCert(cfg.DataDir, "emb-node", ca)
	if err != nil {
		t.Fatalf("writeEmbeddedNodeCert: %v", err)
	}
	if filepath.Base(certPath) != "embedded-node.crt" || filepath.Base(keyPath) != "embedded-node.key" {
		t.Fatalf("证书路径不符: %s / %s", certPath, keyPath)
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("私钥权限应 0600,实际 %o", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("证书 PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "emb-node" {
		t.Fatalf("证书 CN 应 emb-node,实际 %q", cert.Subject.CommonName)
	}
	hasClient, hasServer := false, false
	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageClientAuth:
			hasClient = true
		case x509.ExtKeyUsageServerAuth:
			hasServer = true
		}
	}
	if !hasClient || hasServer {
		t.Fatalf("节点客户端叶应仅含 ClientAuth: client=%v server=%v", hasClient, hasServer)
	}
	// 再签一次覆盖同一组路径(模拟重启)。
	if _, _, err := writeEmbeddedNodeCert(cfg.DataDir, "emb-node", ca); err != nil {
		t.Fatalf("重复签发应覆盖成功: %v", err)
	}
}

// TestWriteEmbeddedLanRelayCert 内置节点 LAN 入口证书:ServerAuth-only、CN 与
// DNS SAN 均为 nodeID(客户端按 ServerName=nodeID 校验)、私钥 0600。
func TestWriteEmbeddedLanRelayCert(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath, err := writeEmbeddedLanRelayCert(cfg.DataDir, "emb-lan", ca)
	if err != nil {
		t.Fatalf("writeEmbeddedLanRelayCert: %v", err)
	}
	if filepath.Base(certPath) != "embedded-lan-relay.crt" || filepath.Base(keyPath) != "embedded-lan-relay.key" {
		t.Fatalf("证书路径不符: %s / %s", certPath, keyPath)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("私钥权限应 0600: err=%v", err)
	}
	raw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("证书 PEM 解析失败")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "emb-lan" || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "emb-lan" {
		t.Fatalf("CN/DNS SAN 应为 emb-lan: CN=%q SAN=%v", cert.Subject.CommonName, cert.DNSNames)
	}
	hasClient, hasServer := false, false
	for _, eku := range cert.ExtKeyUsage {
		switch eku {
		case x509.ExtKeyUsageClientAuth:
			hasClient = true
		case x509.ExtKeyUsageServerAuth:
			hasServer = true
		}
	}
	if !hasServer || hasClient {
		t.Fatalf("LAN 入口叶应仅含 ServerAuth: client=%v server=%v", hasClient, hasServer)
	}
}
