// session.go:单次云端会话生命周期(TLS 拨号→握手→AUTH→SVC_LIST→映射监听)。
// 与 clid.go 同包拆分:一条会话 = sessionOnce 一次调用。
package imtreeclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"imtree/internal/pki"
)

// tlsDial 出站 TLS 拨号:RootCAs = 指定根 CA,InsecureSkipVerify 恒为 false。
// 审计 C2-F8:在「只信自家根」之上再断言 ①(可选)链根 SPKI 命中配置 pin;
// ②服务端叶 EKU 必含 ServerAuth 且不含 ClientAuth——纵深:即便偷到节点客户端叶
// 也无法冒充消息面服务端。
func (c *Client) tlsDial(ctx context.Context) (net.Conn, error) {
	var cfg *tls.Config
	var err error
	if c.UseSystemRoots {
		cfg, err = c.tlsConfigPublic()
	} else {
		caPEM, e := c.loadCAPEM()
		if e != nil {
			return nil, e
		}
		cfg, err = c.tlsConfig(caPEM)
	}
	if err != nil {
		return nil, err
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	return d.DialContext(ctx, "tcp", c.CloudAddr)
}

// tlsConfigPublic 公网证书路线：RootCAs 留空（Go 使用系统根），仍强制 TLS1.3
// 与服务端叶 EKU 断言（ServerAuth 且不含 ClientAuth）。
func (c *Client) tlsConfigPublic() (*tls.Config, error) {
	return &tls.Config{
		RootCAs:    nil,
		MinVersion: tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
			return verifyServerChain(chains, "")
		},
	}, nil
}

// loadCAPEM 取根 CA PEM 字节:CAPEM 内嵌字节优先(移动/嵌入宿主无文件系统约定),
// 否则按 CAPath 读文件。两种来源此后走同一套解析与 pin 校验。
func (c *Client) loadCAPEM() ([]byte, error) {
	if len(c.CAPEM) > 0 {
		return c.CAPEM, nil
	}
	b, err := os.ReadFile(c.CAPath)
	if err != nil {
		return nil, fmt.Errorf("读取根 CA 失败: %w", err)
	}
	return b, nil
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
	// 事件:state=connecting(每次发起云端会话前,含退避重连的每一次)。
	c.noteState(StateConnecting)
	c.emit(Event{Kind: KindState, State: StateConnecting})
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
	c.noteDevice(s.deviceID) // Status 快照用本会话真实设备号
	pend := newPending()     // 读者循环在 serveMappings 内启动,ACK/ERR 经此分发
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

// deviceID 稳定设备号:三级回退,保证跨进程重启恒定且多机不撞号。
//
//  1. 显式配置 c.DeviceID 优先(运维指定;同时保留旧部署的迁移能力);
//  2. Store 里已落盘的设备号(重启后不变);
//  3. 生成 "eng-" + 16 位小写十六进制(8 字节 crypto/rand);Store 非空时立即落盘,
//     Save 失败只记日志、仍返回生成值——设备号落盘失败不能阻断启动(仅内存会话)。
//
// 旧默认值 "clid" 已废弃:多台机器共用同一默认号会在服务端互相顶号。
func (c *Client) deviceID() string {
	if c.DeviceID != "" {
		return c.DeviceID
	}
	st := c.loadState()
	if st != nil && st.DeviceID != "" {
		return st.DeviceID
	}
	id := c.newDeviceID()
	if c.Store != nil {
		next := c.snapshot(id, c.refresh)
		if st != nil {
			next = mergeState(*st, next) // 保留磁盘已有私钥/refresh,只补设备号
		}
		if err := c.Store.Save(next); err != nil {
			c.logger().Warn("clid: 设备号落盘失败,本次仅内存使用", "device_id", id, "err", err)
		}
	}
	return id
}

// newDeviceID 生成 "eng-" + 16 位小写十六进制(8 字节 crypto/rand)。
// 熵源不可用时退化时间派生(仅记日志):设备号生成绝不能阻断启动。
func (c *Client) newDeviceID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		c.logger().Error("clid: 设备号熵源失败,退化为时间派生", "err", err)
		binary.BigEndian.PutUint64(buf, uint64(time.Now().UnixNano()))
	}
	return "eng-" + hex.EncodeToString(buf)
}

// ensureKeys 确保本会话设备密钥与续期凭证就绪(跨重启稳定,保 kid 不变,
// 防换 kid 被服务端判 ERR_DEVICE_MISMATCH,§3.2/TV-12):
//
//  1. Store 非空 → 先恢复 refresh(重连直接走 access_token,不必再要新 L1),
//     有可用私钥则恢复私钥并由它推导公钥(磁盘公钥只做一致性断言,不符以私钥为准);
//  2. 无状态/私钥解析失败 → 生成新密钥,Store 非空时落盘初始状态(含设备号);
//  3. Store 为空 → 保持纯内存行为(每次进程生成新密钥)。
func (c *Client) ensureKeys() error {
	st := c.loadState()
	if st != nil {
		if c.refresh == "" && st.Refresh != "" {
			c.refresh = st.Refresh // 重启即恢复续期凭证:不再需要新 L1
		}
		// 恢复短时 access token(重连优先复用,refresh 轮换次数最少)。内存已有
		// 值时以内存为准:磁盘只在 Save 成功后才会更新,不会比内存新。
		if c.accessToken == "" {
			c.accessToken, c.accessExpiresAt = st.AccessToken, st.AccessExpiresAt
		}
	}
	if c.priv != nil {
		return nil
	}
	if st != nil {
		if st.PrivKeyB64 != "" {
			priv, err := decodePrivKey(st.PrivKeyB64)
			if err == nil {
				c.priv = priv
				pub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
				if st.PubKeyB64 != "" && st.PubKeyB64 != pub {
					c.logger().Warn("clid: 持久化公钥与私钥不符,以私钥推导为准",
						"stored", st.PubKeyB64, "derived", pub)
				}
				c.pubB64 = pub // pubkey = base64url 无填充裸 32B(与 auth.KidFingerprint 口径一致)
				return nil
			}
			c.logger().Warn("clid: 持久化设备私钥不可用,将重新生成", "err", err)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("clid: 生成 Ed25519 密钥失败: %w", err)
	}
	c.priv = priv
	// pubkey = base64url 无填充裸 32B(与 auth.KidFingerprint 口径一致)
	c.pubB64 = base64.RawURLEncoding.EncodeToString(pub)
	if c.Store != nil {
		// 首次落盘一次写全:设备号 + 私钥 + 已知 refresh(设备号不单独落一次盘)。
		id := c.DeviceID
		if id == "" && st != nil {
			id = st.DeviceID
		}
		if id == "" {
			id = c.newDeviceID()
		}
		next := State{
			DeviceID: id, PrivKeyB64: c.privB64(), PubKeyB64: c.pubB64,
			Refresh: c.refresh, AccessToken: c.accessToken, AccessExpiresAt: c.accessExpiresAt,
		}
		if st != nil {
			next = mergeState(*st, next)
		}
		if err := c.Store.Save(next); err != nil {
			c.logger().Warn("clid: 初始密钥落盘失败,本次仅内存使用", "err", err)
		}
	}
	return nil
}
