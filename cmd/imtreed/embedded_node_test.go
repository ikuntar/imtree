// embedded_node_test.go:内置节点启动装配的单元回归(凭证解析/账号维护/证书签发/拨号地址)。
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"imtree/internal/auth"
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

// TestProvisionEmbeddedNodeAccount 自动内部账号:建号/刷新随机口令/停用拒绝/占用拒绝。
func TestProvisionEmbeddedNodeAccount(t *testing.T) {
	db := newBootstrapTestDB(t)
	ctx := context.Background()

	user, pass1, err := provisionEmbeddedNodeAccount(ctx, db)
	if err != nil {
		t.Fatalf("首次 provision: %v", err)
	}
	if user != embeddedNodeAccountName || len(pass1) < 32 {
		t.Fatalf("账号/口令形态不符: user=%q passlen=%d", user, len(pass1))
	}
	var (
		name, role, hash string
		disabled         int
	)
	if err := db.QueryRow(ctx,
		`SELECT name, role, pass_hash, COALESCE(disabled,0) FROM users WHERE id=?`,
		embeddedNodeAccountID).Scan(&name, &role, &hash, &disabled); err != nil {
		t.Fatalf("读内部账号: %v", err)
	}
	if name != embeddedNodeAccountName || role != "member" || disabled != 0 {
		t.Fatalf("内部账号行不符: name=%q role=%q disabled=%d", name, role, disabled)
	}
	if !auth.VerifyPasswordHash(hash, pass1) {
		t.Fatal("内部账号哈希无法用返回口令校验")
	}

	// 二次启动:刷新口令(旧口令失效),不重复建号。
	_, pass2, err := provisionEmbeddedNodeAccount(ctx, db)
	if err != nil {
		t.Fatalf("二次 provision: %v", err)
	}
	if pass2 == pass1 {
		t.Fatal("每次启动应刷新随机口令")
	}
	if err := db.QueryRow(ctx, `SELECT pass_hash FROM users WHERE id=?`, embeddedNodeAccountID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !auth.VerifyPasswordHash(hash, pass2) || auth.VerifyPasswordHash(hash, pass1) {
		t.Fatal("二次启动应只接受新口令")
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, embeddedNodeAccountID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("内部账号应恰 1 行: n=%d err=%v", n, err)
	}

	// 内部账号被停用 → 拒绝启动(由人决定恢复或改配）。
	if _, err := db.ExecRaw(ctx, `UPDATE users SET disabled=1 WHERE id=?`, embeddedNodeAccountID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := provisionEmbeddedNodeAccount(ctx, db); err == nil || !strings.Contains(err.Error(), "停用") {
		t.Fatalf("停用的内部账号应报错,实际 %v", err)
	}
	// 保留 id 被他人占用 → 拒绝启动。
	if _, err := db.ExecRaw(ctx, `UPDATE users SET name='someone-else' WHERE id=?`, embeddedNodeAccountID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := provisionEmbeddedNodeAccount(ctx, db); err == nil || !strings.Contains(err.Error(), "占用") {
		t.Fatalf("保留 id 被占用应报错,实际 %v", err)
	}
}

// TestVerifyEmbeddedNodeAccount 显式节点账号:存在/口令/停用/不存在四条路径。
func TestVerifyEmbeddedNodeAccount(t *testing.T) {
	db := newBootstrapTestDB(t)
	ctx := context.Background()
	hash, err := auth.HashPassword("nodepw-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx,
		`INSERT INTO users(id,name,pass_hash,role,disabled,created_at) VALUES('u-node','nodeagent',?,'member',0,1)`,
		hash); err != nil {
		t.Fatal(err)
	}
	if err := verifyEmbeddedNodeAccount(ctx, db, "nodeagent", "nodepw-123"); err != nil {
		t.Fatalf("正确账号口令应通过: %v", err)
	}
	if err := verifyEmbeddedNodeAccount(ctx, db, "u-node", "nodepw-123"); err != nil {
		t.Fatalf("按用户 id 也应定位: %v", err)
	}
	if err := verifyEmbeddedNodeAccount(ctx, db, "nodeagent", "wrong"); err == nil || !strings.Contains(err.Error(), "不匹配") {
		t.Fatalf("错口令应报错,实际 %v", err)
	}
	if err := verifyEmbeddedNodeAccount(ctx, db, "ghost", "x"); err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("不存在账号应报错,实际 %v", err)
	}
	if _, err := db.ExecRaw(ctx, `UPDATE users SET disabled=1 WHERE id='u-node'`); err != nil {
		t.Fatal(err)
	}
	if err := verifyEmbeddedNodeAccount(ctx, db, "nodeagent", "nodepw-123"); err == nil || !strings.Contains(err.Error(), "停用") {
		t.Fatalf("停用账号应报错,实际 %v", err)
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
