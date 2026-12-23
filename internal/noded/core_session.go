// core_session.go:单次隧道会话生命周期(拨号→握手→注册→帧循环)。
// 与 core.go 同包拆分:文件保持可读,语义仍是"一条会话 = sessionOnce 一次调用"。
package noded

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"imtree/internal/frame"
	"imtree/internal/tunnel"
)

// ridRef 是控制流上的请求关联 ID 计数器(帧头 rid,应答回填)。
// 单 goroutine 帧循环独占,无需原子。
type ridRef struct{ next uint32 }

func (r *ridRef) rid() uint32 { r.next++; return r.next }

// sessionOnce 跑完一条完整会话;任何 IO/协议错误原样上抛给 Run 做退避重连。
// context 取消 → 中断 Dial 与帧循环,返回 ctx.Err()。
func (n *NodeCore) sessionOnce(ctx context.Context) error {
	log := n.logger()
	// 1. 出站连接:TLS(根 CA 校验,严禁 InsecureSkipVerify)
	dial := n.tlsDial
	if n.testDial != nil {
		dial = n.testDial
	}
	conn, err := dial(ctx)
	if err != nil {
		return fmt.Errorf("noded: 拨云端失败: %w", err)
	}
	// yamux 会话建立后由 client 持有 conn;失败路径统一在此关。
	client, err := tunnel.NewClient(conn, tunnel.DefaultConfig())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("noded: yamux 会话失败: %w", err)
	}
	defer func() { _ = client.Close() }()

	// 2. 控制流(约定:节点主动开的首条流 = 控制流,§6)
	ctrl, err := client.OpenControl()
	if err != nil {
		return fmt.Errorf("noded: 开控制流失败: %w", err)
	}
	// ctx 取消时掐断整条 yamux 会话,解除帧循环的阻塞读(会话级看门狗)。
	// 注意:v0.1.2 流 Close 只表示"写完"(#131 语义),不解本地读阻塞,
	// 必须关整个会话(client.Close 幂等,defer 同关无害)。
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-watchDone:
		}
	}()

	rid := &ridRef{}
	// 3. transport ID 握手(§2.1):双向写读 0x49
	if err := handshake(ctrl); err != nil {
		return err
	}
	// 4. AUTH(method=node_cert,mTLS 证书 CN=node_id)→ 等 AUTH_OK
	if err := n.auth(ctrl, rid); err != nil {
		return err
	}
	// 5. SVC_REG 全量注册(带 owner=真实属主账号)→ 等 ACK
	if err := n.svcReg(ctrl, rid); err != nil {
		return err
	}
	log.Info("noded: 隧道会话就绪", "cloud", n.CloudAddr, "node", n.NodeID,
		"services", len(n.Services))
	// 6. 帧循环直到断线/协议错
	return n.frameLoop(ctx, ctrl, rid)
}

// tlsDial 出站 TLS 拨号:RootCAs = 指定根 CA,InsecureSkipVerify 恒为 false。
// 安全红线三:配置了 ClientCertPath+ClientKeyPath 时装载客户端叶(网关节点口
// mTLS 双向认证);两者缺一则不装载(旧部署形态兼容,握手成败取决于网关策略)。
func (n *NodeCore) tlsDial(ctx context.Context) (net.Conn, error) {
	caPEM, err := os.ReadFile(n.CAPath)
	if err != nil {
		return nil, fmt.Errorf("读取根 CA 失败: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("根 CA PEM 解析失败")
	}
	cfg := &tls.Config{
		RootCAs:    pool, // 仅信自家 CA 链
		MinVersion: tls.VersionTLS13,
		// 严禁 InsecureSkipVerify:置 true 即跳过证书链校验,协议红线(DESIGN §3.3)
	}
	// 客户端叶(mTLS):成对提供才装载,读取/解析失败即报错(半残配置不静默降级)。
	if n.ClientCertPath != "" && n.ClientKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(n.ClientCertPath, n.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("装载客户端证书失败: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	return d.DialContext(ctx, "tcp", n.CloudAddr)
}

// handshake transport ID 协商:写 0x49 → 读 1B 必须 0x49(§2.1,同 transport 测试语义)。
func handshake(ctrl net.Conn) error {
	if _, err := ctrl.Write([]byte{frame.TransportID}); err != nil {
		return fmt.Errorf("noded: 写 transport ID: %w", err)
	}
	var b [1]byte
	if _, err := io.ReadFull(ctrl, b[:]); err != nil {
		return fmt.Errorf("noded: 读 transport ID 应答: %w", err)
	}
	if b[0] != frame.TransportID {
		return fmt.Errorf("%w: 云端应答 0x%02X", frame.ErrTransportMismatch, b[0])
	}
	return nil
}
