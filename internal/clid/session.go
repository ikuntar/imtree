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
	"errors"
	"fmt"
	"net"
	"os"
)

// tlsDial 出站 TLS 拨号:RootCAs = 指定根 CA,InsecureSkipVerify 恒为 false。
func (c *Client) tlsDial(ctx context.Context) (net.Conn, error) {
	caPEM, err := os.ReadFile(c.CAPath)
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
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	return d.DialContext(ctx, "tcp", c.CloudAddr)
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
