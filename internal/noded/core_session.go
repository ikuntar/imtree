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
	"strings"

	"imtree/internal/frame"
	"imtree/internal/tunnel"
)

// ridRef 是控制流上的请求关联 ID 计数器(帧头 rid,应答回填)。
// 单 goroutine 帧循环独占,无需原子。
type ridRef struct{ next uint32 }

func (r *ridRef) rid() uint32 { r.next++; return r.next }

// sessionOnce 跑完一条完整会话;任何 IO/协议错误原样上抛给 Run 做退避重连。
// context 取消 → 中断 Dial 与帧循环,返回 ctx.Err()。
// 状态:会话就绪(svcReg 成功)置 Connected=true;任何退出路径(含拨号失败)
// 在 defer 中置 Connected=false 并记录本次错误。
func (n *NodeCore) sessionOnce(ctx context.Context) (retErr error) {
	log := n.logger()
	defer func() {
		n.setState(false, retErr)
	}()
	// 1. 出站连接:TLS(根 CA 校验,严禁 InsecureSkipVerify)
	dial := n.tlsDial
	if n.testDial != nil {
		dial = n.testDial
	}
	conn, err := dial(ctx)
	if err != nil {
		werr := fmt.Errorf("noded: 拨云端失败: %w", err)
		if isPermanentTLSError(err) {
			return fmt.Errorf("%w: %w", ErrPermanentAuth, werr)
		}
		return werr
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
	n.setState(true, nil)
	log.Info("noded: 隧道会话就绪", "cloud", n.CloudAddr, "node", n.NodeID,
		"services", len(n.Services))
	// 6. 帧循环直到断线/协议错
	return n.frameLoop(ctx, ctrl, rid)
}

// tlsDial 出站 TLS 拨号:RootCAs = 指定根 CA,InsecureSkipVerify 恒为 false。
// 根 CA:CAPEM 非空优先,否则读 CAPath;两者都空报错(均视为不可重试配置错误)。
// 安全红线三:客户端叶证书优先用内存 ClientCertPEM+ClientKeyPEM(必须成对),
// 否则用路径 ClientCertPath+ClientKeyPath(必须成对或都空;单边配置报错,
// 不再静默跳过)。读取/解析/配置错误视为不可重试(包装 ErrPermanentAuth)。
func (n *NodeCore) tlsDial(ctx context.Context) (net.Conn, error) {
	var caPEM []byte
	var err error
	if len(n.CAPEM) > 0 {
		caPEM = n.CAPEM
	} else if strings.TrimSpace(n.CAPath) != "" {
		caPEM, err = os.ReadFile(strings.TrimSpace(n.CAPath))
		if err != nil {
			return nil, fmt.Errorf("%w: 读取根 CA 失败: %w", ErrPermanentAuth, err)
		}
	} else {
		return nil, fmt.Errorf("%w: 根 CA 未配置(CAPEM 与 CAPath 均为空)", ErrPermanentAuth)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: 根 CA PEM 解析失败", ErrPermanentAuth)
	}
	cfg := &tls.Config{
		RootCAs:    pool, // 仅信自家 CA 链
		MinVersion: tls.VersionTLS13,
		// 严禁 InsecureSkipVerify:置 true 即跳过证书链校验,协议红线(DESIGN §3.3)
	}
	// 客户端叶(mTLS):内存凭据优先且必须成对;否则路径凭据成对或都空。
	pemCertSet := len(n.ClientCertPEM) > 0 || len(n.ClientKeyPEM) > 0
	certPath := strings.TrimSpace(n.ClientCertPath)
	keyPath := strings.TrimSpace(n.ClientKeyPath)
	switch {
	case pemCertSet:
		if len(n.ClientCertPEM) == 0 || len(n.ClientKeyPEM) == 0 {
			return nil, fmt.Errorf("%w: 装载客户端证书失败: ClientCertPEM 与 ClientKeyPEM 必须成对提供", ErrPermanentAuth)
		}
		cert, err := tls.X509KeyPair(n.ClientCertPEM, n.ClientKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("%w: 装载客户端证书失败: %w", ErrPermanentAuth, err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	case certPath != "" || keyPath != "":
		if certPath == "" || keyPath == "" {
			return nil, fmt.Errorf("%w: 装载客户端证书失败: ClientCertPath 与 ClientKeyPath 必须成对提供(不允许单边配置)", ErrPermanentAuth)
		}
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("%w: 装载客户端证书失败: %w", ErrPermanentAuth, err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	return d.DialContext(ctx, "tcp", n.CloudAddr)
}

// isPermanentTLSError 识别 TLS 证书校验类不可重试错误(根不受信/证书无效/域名不符)。
func isPermanentTLSError(err error) bool {
	if err == nil {
		return false
	}
	var cvErr *tls.CertificateVerificationError
	if errors.As(err, &cvErr) {
		return true
	}
	var unk x509.UnknownAuthorityError
	if errors.As(err, &unk) {
		return true
	}
	var inv x509.CertificateInvalidError
	if errors.As(err, &inv) {
		return true
	}
	var hnErr x509.HostnameError
	if errors.As(err, &hnErr) {
		return true
	}
	return false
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
