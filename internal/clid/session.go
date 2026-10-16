// session.go:单次云端会话生命周期(TLS 拨号→握手→AUTH→SVC_LIST→映射监听)。
// 与 clid.go 同包拆分:一条会话 = sessionOnce 一次调用。
package clid

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"imtree/internal/pki"
)

// tlsDial 出站 TLS 拨号:RootCAs = 指定根 CA,InsecureSkipVerify 恒为 false。
// 审计 C2-F8:在「只信自家根」之上再断言 ①(可选)链根 SPKI 命中配置 pin;
// ②服务端叶 EKU 必含 ServerAuth 且不含 ClientAuth——纵深:即便偷到节点客户端叶
// 也无法冒充消息面服务端。
func (c *Client) tlsDial(ctx context.Context) (net.Conn, error) {
	caPEM, err := os.ReadFile(c.CAPath)
	if err != nil {
		return nil, fmt.Errorf("读取根 CA 失败: %w", err)
	}
	cfg, err := c.tlsConfig(caPEM)
	if err != nil {
		return nil, err
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	return d.DialContext(ctx, "tcp", c.CloudAddr)
}

// tlsConfig 组装客户端 TLS:根 pin + 服务端叶 EKU 断言(审计 C2-F8)。
func (c *Client) tlsConfig(caPEM []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("根 CA PEM 解析失败")
	}
	pin := strings.ToLower(strings.TrimSpace(c.RootSPKIPin))
	// 配置了根 SPKI pin 时:本地加载的根证书里至少一张指纹须命中(启动即校验,
	// 防误配/被替换的 CA 文件;实连链层在 VerifyPeerCertificate 再核对一次)。
	if pin != "" {
		roots, err := parseCertsFromPEM(caPEM)
		if err != nil {
			return nil, err
		}
		matched := false
		for _, r := range roots {
			if pki.SpkiFingerprint(r) == pin {
				matched = true
				break
			}
		}
		if !matched {
			return nil, errors.New("根 CA SPKI pin 不匹配(配置 pin 未命中加载的根)")
		}
	}
	return &tls.Config{
		RootCAs:    pool, // 仅信自家 CA 链
		MinVersion: tls.VersionTLS13,
		// 严禁 InsecureSkipVerify:置 true 即跳过证书链校验,协议红线(DESIGN §3.3)
		VerifyPeerCertificate: func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
			return verifyServerChain(chains, pin)
		},
	}, nil
}

// verifyServerChain 链级断言(审计 C2-F8):服务端叶 EKU 必含 ServerAuth 且不含
// ClientAuth;配置 pin 时,链根 SPKI 须命中 pin。空链=标准校验已失败,直接拒。
func verifyServerChain(chains [][]*x509.Certificate, pinHex string) error {
	if len(chains) == 0 || len(chains[0]) == 0 {
		return errors.New("clid: 无有效证书链(服务端叶校验失败)")
	}
	leaf := chains[0][0]
	var hasServer, hasClient bool
	for _, e := range leaf.ExtKeyUsage {
		switch e {
		case x509.ExtKeyUsageServerAuth:
			hasServer = true
		case x509.ExtKeyUsageClientAuth:
			hasClient = true
		}
	}
	if !hasServer {
		return errors.New("clid: 服务端叶 EKU 缺 ServerAuth,拒收")
	}
	if hasClient {
		return errors.New("clid: 服务端叶 EKU 含 ClientAuth(双用纵深削弱),拒收")
	}
	if pinHex != "" {
		root := chains[0][len(chains[0])-1]
		if pki.SpkiFingerprint(root) != pinHex {
			return errors.New("clid: 链根 SPKI pin 不匹配")
		}
	}
	return nil
}

// parseCertsFromPEM 解出 PEM 中所有 CERTIFICATE 块(x509.CertPool 不暴露证书,
// 复用同一份 CA 文件解析以取 SPKI 指纹)。
func parseCertsFromPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := pemBytes
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cr, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("clid: 解析根证书: %w", err)
		}
		out = append(out, cr)
	}
	if len(out) == 0 {
		return nil, errors.New("clid: CA 文件无 CERTIFICATE 块")
	}
	return out, nil
}

// sessionOnce 跑完一条完整会话;IO/协议错误原样上抛给 Run 做退避重连。
func (c *Client) sessionOnce(ctx context.Context) error {
	dial := c.tlsDial
	if c.testDial != nil {
		dial = c.testDial
	}
	conn, err := dial(ctx)
	if err != nil {
		return fmt.Errorf("clid: 拨云端失败: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// ctx 取消时掐断连接,解除帧循环阻塞读(会话级看门狗)。
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-watchDone:
		}
	}()

	s := &sess{conn: conn, deviceID: c.deviceID()}
	pend := newPending() // 读者循环在 serveMappings 内启动,ACK/ERR 经此分发
	// 1. transport ID 握手(§2.1):双向写读 0x49
	if err := s.handshake(); err != nil {
		return err
	}
	// 2. AUTH(首会话 l1_token;重连有 refresh → access_token 再认证)→ AUTH_OK
	if err := c.auth(s); err != nil {
		return err
	}
	// 3. SVC_LIST 服务发现并打印
	if err := c.svcList(s); err != nil {
		return err
	}
	if c.ListOnly {
		return errListDone // 只列服务,不映射
	}
	// 4. 每映射起本地回环监听;串行处理(单活跃流过渡态,见包注)。
	return c.serveMappings(ctx, s, pend)
}

// deviceID 稳定设备号,未配置给默认值。
func (c *Client) deviceID() string {
	if c.DeviceID != "" {
		return c.DeviceID
	}
	return "clid"
}

// ensureKeys 惰性生成本会话设备 Ed25519 密钥对(跨重连复用,保 kid 稳定,
// 防换 kid 被服务端判 ERR_DEVICE_MISMATCH,§3.2/TV-12)。
func (c *Client) ensureKeys() error {
	if c.priv != nil {
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("clid: 生成 Ed25519 密钥失败: %w", err)
	}
	c.priv = priv
	// pubkey = base64url 无填充裸 32B(与 auth.KidFingerprint 口径一致)
	c.pubB64 = base64.RawURLEncoding.EncodeToString(pub)
	return nil
}
