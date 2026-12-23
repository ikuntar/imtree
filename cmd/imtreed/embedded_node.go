// embedded_node.go:imtreed 同进程内置资源节点的启动装配(凭证/证书/拨号地址)。
//
// 生命周期接线(main.go):节点监听就绪后启动 → 优雅退出时先 Stop(取消并等隧道/
// WebDAV 收敛)→ 再关节点监听/store。具体隧道与注册复用 internal/noded,
// 共享目录复用 internal/sharewebdav(见 internal/embeddednode)。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/embeddednode"
	"imtree/internal/pki"
	"imtree/internal/store"
)

const (
	// 自动内部账号:node.username/password 留空时由启动期维护(随机口令只活在进程内).
	embeddedNodeAccountID   = "u-imtree-node"
	embeddedNodeAccountName = "imtree-node"
)

// startEmbeddedNode 按 config.node 启动内置节点;未启用返回 (nil, nil)。
func startEmbeddedNode(ctx context.Context, cfg *config.Config, db *store.DB, ca *pki.CA, logger *slog.Logger) (*embeddednode.Node, error) {
	if cfg == nil || !cfg.Node.Enabled {
		return nil, nil
	}
	nd := cfg.Node
	if strings.TrimSpace(nd.ID) == "" {
		nd.ID = "embedded"
	}
	username, password, err := resolveEmbeddedNodeCredentials(ctx, db, nd)
	if err != nil {
		return nil, err
	}
	certFile, keyFile, err := writeEmbeddedNodeCert(cfg.DataDir, nd.ID, ca)
	if err != nil {
		return nil, err
	}
	dialAddr, err := embeddedNodeDialAddr(cfg.NodeAddr)
	if err != nil {
		return nil, err
	}
	node, err := embeddednode.Start(ctx, embeddednode.Options{
		Node:      nd,
		CloudAddr: dialAddr,
		CAPath:    filepath.Join(cfg.DataDir, "pki", "root_ca.crt"),
		CertFile:  certFile,
		KeyFile:   keyFile,
		Username:  username,
		Password:  password,
		Logger:    logger,
	})
	if err != nil {
		return nil, err
	}
	logger.Info("内置资源节点启动", "node_id", nd.ID, "cloud", dialAddr,
		"services", len(nd.Services), "shares", len(nd.Shares),
		"account", username)
	return node, nil
}

// resolveEmbeddedNodeCredentials:配置了 username/password → 校验既有账号;留空 →
// 自动维护内部账号(每次启动随机口令,改更新 users.pass_hash,不落明文)。
func resolveEmbeddedNodeCredentials(ctx context.Context, db *store.DB, nd config.EmbeddedNode) (string, string, error) {
	if strings.TrimSpace(nd.Username) != "" {
		if err := verifyEmbeddedNodeAccount(ctx, db, strings.TrimSpace(nd.Username), nd.Password); err != nil {
			return "", "", err
		}
		return strings.TrimSpace(nd.Username), nd.Password, nil
	}
	return provisionEmbeddedNodeAccount(ctx, db)
}

// lookupNodeAccount 按 users.name 再 users.id 定位(与 adapters.authPassword 的
// 非邮箱登录口径一致;NodeCore AUTH 只发 Username)。
func lookupNodeAccount(ctx context.Context, db *store.DB, ident string) (id, passHash string, disabled int, err error) {
	ident = strings.TrimSpace(ident)
	if ident == "" {
		return "", "", 0, errors.New("账号为空")
	}
	err = db.QueryRow(ctx,
		`SELECT id, pass_hash, COALESCE(disabled,0) FROM users WHERE name=? LIMIT 1`, ident).
		Scan(&id, &passHash, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		err = db.QueryRow(ctx,
			`SELECT id, pass_hash, COALESCE(disabled,0) FROM users WHERE id=? LIMIT 1`, ident).
			Scan(&id, &passHash, &disabled)
	}
	return id, passHash, disabled, err
}

// verifyEmbeddedNodeAccount 启动前校验显式节点账号(不存在/停用/口令不符立即失败,
// 避免内置节点后台无限退避重连却没人知道是配置错)。
func verifyEmbeddedNodeAccount(ctx context.Context, db *store.DB, ident, password string) error {
	if password == "" {
		return errors.New("node.password 不能为空")
	}
	_, hash, disabled, err := lookupNodeAccount(ctx, db, ident)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("node.username %q 不存在(需先建号;或留空 username/password 使用自动内部账号)", ident)
	}
	if err != nil {
		return fmt.Errorf("查 node.username %q: %w", ident, err)
	}
	if disabled != 0 {
		return fmt.Errorf("node.username %q 已停用", ident)
	}
	if !auth.VerifyPasswordHash(hash, password) {
		return fmt.Errorf("node.username %q 与 node.password 不匹配", ident)
	}
	return nil
}

// provisionEmbeddedNodeAccount 维护内置节点内部账号:
//   - 没有则建 users(id=u-imtree-node,name=imtree-node,role=member);
//   - 已有则仅刷新 pass_hash(不改 role/disabled;disabled=1 直接报错由人决定);
//   - 目标 id 被非本系统账号占用 → 拒绝启动,要求改配 node.username/node.password。
//
// 明文口令只生成在内存并返回给同进程 NodeCore;库内只有 argon2id 哈希。
func provisionEmbeddedNodeAccount(ctx context.Context, db *store.DB) (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("生成内置节点账号口令: %w", err)
	}
	password := hex.EncodeToString(raw)
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", "", fmt.Errorf("内置节点账号口令哈希: %w", err)
	}
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		var name string
		var disabled int
		e := tx.QueryRowContext(ctx,
			`SELECT name, COALESCE(disabled,0) FROM users WHERE id=?`, embeddedNodeAccountID).
			Scan(&name, &disabled)
		switch {
		case e == nil:
			if name != embeddedNodeAccountName {
				return fmt.Errorf("保留内部账号 id=%s 已被用户 %q 占用;请在 config node.username/node.password 指定节点账号", embeddedNodeAccountID, name)
			}
			if disabled != 0 {
				return fmt.Errorf("内置节点内部账号 %s 已被停用;请恢复该账号或改配 node.username/node.password", embeddedNodeAccountID)
			}
			_, e = tx.ExecContext(ctx, `UPDATE users SET pass_hash=? WHERE id=?`, hash, embeddedNodeAccountID)
			return e
		case errors.Is(e, sql.ErrNoRows):
			if _, e2 := tx.ExecContext(ctx,
				`INSERT INTO users(id,name,pass_hash,role,disabled,created_at) VALUES(?,?,?,'member',0,?)`,
				embeddedNodeAccountID, embeddedNodeAccountName, hash, time.Now().Unix()); e2 != nil {
				return fmt.Errorf("创建内置节点内部账号(name=%s 若已被占用请改配 node.username): %w", embeddedNodeAccountName, e2)
			}
			return nil
		default:
			return e
		}
	})
	if err != nil {
		return "", "", fmt.Errorf("准备内置节点内部账号: %w", err)
	}
	return embeddedNodeAccountName, password, nil
}

// writeEmbeddedNodeCert 为内置节点签发 mTLS 客户端叶(ClientAuth,CN=node_id)。
// 每次启动重签并原子落盘(DataDir/pki/embedded-node.crt|.key,0600):叶证书无状态,
// 重启即换新;私钥不离开本机。
func writeEmbeddedNodeCert(dataDir, nodeID string, ca *pki.CA) (certPath, keyPath string, err error) {
	if ca == nil {
		return "", "", errors.New("内置节点证书: CA 为空")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("内置节点密钥生成: %w", err)
	}
	certPEM, _, err := ca.IssueLeaf(pki.LeafRequest{
		CommonName: nodeID,
		PublicKey:  pub,
		ClientOnly: true, // 与 imtree-certgen 同口径:仅 ClientAuth
	})
	if err != nil {
		return "", "", fmt.Errorf("内置节点叶证书签发: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("内置节点私钥编码: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("创建 pki 目录: %w", err)
	}
	certPath = filepath.Join(dir, "embedded-node.crt")
	keyPath = filepath.Join(dir, "embedded-node.key")
	if err := writeAtomic0600(certPath, certPEM); err != nil {
		return "", "", fmt.Errorf("写内置节点证书: %w", err)
	}
	if err := writeAtomic0600(keyPath, keyPEM); err != nil {
		return "", "", fmt.Errorf("写内置节点私钥: %w", err)
	}
	return certPath, keyPath, nil
}

// writeAtomic0600 同目录临时文件(0600)→ Rename 原子发布。
func writeAtomic0600(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// embeddedNodeDialAddr 由节点监听地址推导本机拨号地址:
// 空 host/0.0.0.0/:: → 127.0.0.1(同机回环),其余保留原 host。
func embeddedNodeDialAddr(listenAddr string) (string, error) {
	addr := strings.TrimSpace(listenAddr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("解析 node_addr %q 失败: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("node_addr %q 缺少端口", addr)
	}
	switch strings.TrimSpace(host) {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}
