// embedded_node.go:imtreed 同进程内置资源节点的启动装配(属主/证书/拨号地址)。
//
// 生命周期接线(main.go):节点监听就绪后启动 → 优雅退出时先 Stop(取消并等隧道/
// WebDAV 收敛)→ 再关节点监听/store。具体隧道与注册复用 internal/noded,
// 共享目录复用 internal/sharewebdav(见 internal/embeddednode)。
//
// 身份/归属:节点经 mTLS 节点证书(PROTOCOL §3.3,CN=id)鉴权,不建用户账号;
// 资源属主来自 config node.owner(真实账号;缺省首个活跃 admin),经 SVC_REG.owner
// 上报,services.registered_by / shares.owner_id / nodes.owner_id 均落属主账号。
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"

	"imtree/internal/config"
	"imtree/internal/embeddednode"
	"imtree/internal/pki"
	"imtree/internal/store"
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
	ownerUID, err := resolveEmbeddedNodeOwner(ctx, db, nd.Owner)
	if err != nil {
		return nil, err
	}
	nd.Owner = ownerUID
	certFile, keyFile, err := writeEmbeddedNodeCert(cfg.DataDir, nd.ID, ca)
	if err != nil {
		return nil, err
	}
	var lanCertFile, lanKeyFile string
	if nd.LanRelay != nil && nd.LanRelay.Enabled {
		lanCertFile, lanKeyFile, err = writeEmbeddedLanRelayCert(cfg.DataDir, nd.ID, ca)
		if err != nil {
			return nil, err
		}
	}
	dialAddr, err := embeddedNodeDialAddr(cfg.NodeAddr)
	if err != nil {
		return nil, err
	}
	node, err := embeddednode.Start(ctx, embeddednode.Options{
		Node:             nd,
		CloudAddr:        dialAddr,
		CAPath:           filepath.Join(cfg.DataDir, "pki", "root_ca.crt"),
		CertFile:         certFile,
		KeyFile:          keyFile,
		LanRelayCertFile: lanCertFile,
		LanRelayKeyFile:  lanKeyFile,
		Logger:           logger,
	})
	if err != nil {
		return nil, err
	}
	lanRelayLog := ""
	if nd.LanRelay != nil && nd.LanRelay.Enabled {
		lanRelayLog = nd.LanRelay.Advertise
	}
	logger.Info("内置资源节点启动", "node_id", nd.ID, "cloud", dialAddr,
		"services", len(nd.Services), "shares", len(nd.Shares),
		"owner", ownerUID, "lan_relay", lanRelayLog)
	return node, nil
}

// resolveEmbeddedNodeOwner 解析内置节点资源属主(真实账号,非节点账号):
//   - node.owner 非空:按用户 id 或用户名解析活跃账号(不存在/停用明确报错);
//   - 留空:取库内首个活跃 admin(created_at,id 升序);无 admin 报错提示先初始化
//     或显式配置。
//
// 返回裸 user_id;节点启动后经 SVC_REG.owner 上报,服务/共享/节点属主均落它。
func resolveEmbeddedNodeOwner(ctx context.Context, db *store.DB, ident string) (string, error) {
	ident = strings.TrimSpace(ident)
	if ident != "" {
		uid, found, err := db.ResolveActiveUser(ctx, ident)
		if err != nil {
			return "", fmt.Errorf("解析 node.owner %q: %w", ident, err)
		}
		if !found || uid == "" {
			return "", fmt.Errorf("node.owner %q 不存在或已停用(须为现有活跃账号 id 或用户名)", ident)
		}
		return uid, nil
	}
	var uid string
	err := db.QueryRow(ctx,
		`SELECT id FROM users WHERE role='admin' AND COALESCE(disabled,0)=0 ORDER BY created_at ASC, id ASC LIMIT 1`).
		Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("node.enabled=true 但未配置 node.owner 且库内无活跃 admin(请先完成初始化或显式配置 node.owner 为真实账号)")
	}
	if err != nil {
		return "", fmt.Errorf("查内置节点默认属主(首个活跃 admin): %w", err)
	}
	return uid, nil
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

// writeEmbeddedLanRelayCert 为内置节点签发 LAN 转发入口 TLS 服务端叶:
// ServerAuth-only,CN=node_id,DNS SAN=[node_id](客户端按 ServerName=node_id
// 校验)。每次启动重签并原子落盘(DataDir/pki/embedded-lan-relay.crt|.key,0600)。
func writeEmbeddedLanRelayCert(dataDir, nodeID string, ca *pki.CA) (certPath, keyPath string, err error) {
	if ca == nil {
		return "", "", errors.New("内置节点 LAN 证书: CA 为空")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("内置节点 LAN 密钥生成: %w", err)
	}
	certPEM, _, err := ca.IssueLeaf(pki.LeafRequest{
		CommonName: nodeID,
		DNSNames:   []string{nodeID},
		PublicKey:  pub,
		ServerOnly: true, // 仅 ServerAuth(服务端叶,不得冒充客户端)
	})
	if err != nil {
		return "", "", fmt.Errorf("内置节点 LAN 叶证书签发: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("内置节点 LAN 私钥编码: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := filepath.Join(dataDir, "pki")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("创建 pki 目录: %w", err)
	}
	certPath = filepath.Join(dir, "embedded-lan-relay.crt")
	keyPath = filepath.Join(dir, "embedded-lan-relay.key")
	if err := writeAtomic0600(certPath, certPEM); err != nil {
		return "", "", fmt.Errorf("写内置节点 LAN 证书: %w", err)
	}
	if err := writeAtomic0600(keyPath, keyPEM); err != nil {
		return "", "", fmt.Errorf("写内置节点 LAN 私钥: %w", err)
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
