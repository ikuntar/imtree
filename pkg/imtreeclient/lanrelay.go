// lanrelay.go:客户端 LAN 节点转发模式(§6.4)——解析 STREAM_OPEN 的 ACK detail
// (见 frame.AckPayload),
// 直连节点 relay_addr 做 TLS1.3 校验 + hello 票据握手,成功后本地连接 ↔ 节点
// TLS 双向透传;握手/校验/节点拒绝任一失败由调用方在未读取本地业务字节前回落
// 普通云端 relay。
//
// 安全口径:节点证书只信云端根 CA(loadCAPEM)且 ServerName=node_id,严禁
// InsecureSkipVerify;relay_addr 复用 validateLANAddr 限制私网 IP 字面量(测试
// 开关仅放行回环);ticket 只进 hello 载荷,不写入日志/事件/错误串;读应答行
// 逐字节上限 1024B,不预读后续透传字节。
package imtreeclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"

	"imtree/internal/frame"
)

// LAN 节点转发超时与协议上限。
const (
	lanRelayDialTimeout      = 2 * time.Second // 拨节点 relay_addr 超时
	lanRelayHandshakeTimeout = 2 * time.Second // TLS1.3 握手期限
	lanRelayHelloTimeout     = 5 * time.Second // 发 hello / 读应答行期限
	lanRelayHelloMaxBytes    = 1024            // 节点应答行最大字节数(含换行)
)

// lanRelayTarget 校验通过的 ACK detail 目标(不含 transport 等其余字段)。
type lanRelayTarget struct {
	nodeID    string // 证书 ServerName 与 SAN 匹配目标
	relayAddr string // 节点 LAN 转发入口 host:port
	ticket    string // 一次性票据(仅进 hello,不落日志)
}

// ackDetail 解析 ACK 载荷的 detail 字段;旧服务端/无 detail/坏载荷返回 nil
// (保持旧行为:按普通云端 relay 继续本次开流)。
func ackDetail(f *frame.Frame) map[string]any {
	var ack frame.AckPayload
	if err := json.Unmarshal(f.Payload, &ack); err != nil {
		return nil
	}
	return ack.Detail
}

// detailString 取 detail 的字符串字段(缺失/非字符串返回空串)。
func detailString(detail map[string]any, key string) string {
	if detail == nil {
		return ""
	}
	s, _ := detail[key].(string)
	return s
}

// detailInt64 把 JSON 解出的数字(默认 float64;兼容 json.Number/整型)转 int64。
// 只接受非负整数且在 2^62 内(epoch 毫秒足够,避免 float 边界歧义)。
func detailInt64(v any) (int64, bool) {
	const maxSafe = int64(1) << 62
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || n < 1 || n > float64(maxSafe) {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < 1 || i > maxSafe {
			return 0, false
		}
		return i, true
	case int:
		if n < 1 || int64(n) > maxSafe {
			return 0, false
		}
		return int64(n), true
	case int64:
		if n < 1 || n > maxSafe {
			return 0, false
		}
		return n, true
	case uint64:
		if n < 1 || n > uint64(maxSafe) {
			return 0, false
		}
		return int64(n), true
	default:
		return 0, false
	}
}

// parseLanRelayDetail 解析并校验 transport=lan_relay 的 ACK detail:
// relay_addr 必须是合法私网 IP 字面量(复用 validateLANAddr;测试开关放行回环)、
// node_id/ticket 非空、service_id 与本次请求一致、expires_at 为正毫秒时间戳且
// 未过期。任一不合法返回错误(调用方回落普通云端 relay)。
func (c *Client) parseLanRelayDetail(detail map[string]any, svcID string) (lanRelayTarget, error) {
	var t lanRelayTarget
	if detail == nil {
		return t, errors.New("lan relay: ACK detail 缺失")
	}
	if tr := detailString(detail, "transport"); tr != "lan_relay" {
		return t, fmt.Errorf("lan relay: transport 非法 %q", tr)
	}
	relayAddr := detailString(detail, "relay_addr")
	if relayAddr == "" {
		return t, errors.New("lan relay: 缺 relay_addr")
	}
	if err := validateLANAddr(relayAddr, c.testAllowLoopbackDirect); err != nil {
		return t, fmt.Errorf("lan relay: relay_addr 非法: %w", err)
	}
	nodeID := detailString(detail, "node_id")
	if strings.TrimSpace(nodeID) == "" {
		return t, errors.New("lan relay: 缺 node_id")
	}
	ticket := detailString(detail, "ticket")
	if strings.TrimSpace(ticket) == "" {
		return t, errors.New("lan relay: 缺 ticket")
	}
	gotSvc := detailString(detail, "service_id")
	if gotSvc == "" || gotSvc != svcID {
		return t, fmt.Errorf("lan relay: service_id 非法 %q", gotSvc)
	}
	expiresAt, ok := detailInt64(detail["expires_at"])
	if !ok {
		return t, errors.New("lan relay: expires_at 非法")
	}
	if expiresAt <= time.Now().UnixMilli() {
		return t, errors.New("lan relay: 票据已过期")
	}
	return lanRelayTarget{nodeID: nodeID, relayAddr: relayAddr, ticket: ticket}, nil
}

// tryLanRelay 尝试建立节点 LAN 转发连接:校验 detail → 以云端根 CA 构建
// CertPool 且 ServerName=node_id 拨 TLS1.3 → 发送 hello 行并读 ok=true 应答行。
// 成功返回可透传的 TLS 连接与节点入口地址;任何失败返回错误(调用方尚未读取
// 本地连接任何字节,可安全回落普通云端 relay)。ctx 取消时关闭连接,防阻塞与
// goroutine 泄漏。错误串不含 ticket。
func (c *Client) tryLanRelay(ctx context.Context, detail map[string]any, svcID string) (net.Conn, string, error) {
	tgt, err := c.parseLanRelayDetail(detail, svcID)
	if err != nil {
		return nil, "", err
	}
	caPEM, err := c.loadCAPEM()
	if err != nil {
		return nil, "", fmt.Errorf("lan relay: 读取根 CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, "", errors.New("lan relay: 根 CA PEM 解析失败")
	}
	// 严禁 InsecureSkipVerify(零值 false):必须由云根 CA 签发且证书 SAN 匹配
	// node_id(ServerName 校验)。
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: tgt.nodeID,
	}
	d := &net.Dialer{Timeout: lanRelayDialTimeout}
	raw, err := d.DialContext(ctx, "tcp", tgt.relayAddr)
	if err != nil {
		return nil, "", fmt.Errorf("lan relay: 连接节点 %s 失败: %w", tgt.relayAddr, err)
	}
	tlsConn := tls.Client(raw, cfg)
	// ctx 取消时关闭连接(握手/hello/后续透传的阻塞读都能被解除)。
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = tlsConn.Close()
		case <-stop:
		}
	}()
	fail := func(err error) (net.Conn, string, error) {
		close(stop)
		_ = tlsConn.Close()
		return nil, "", err
	}
	if err := tlsConn.SetDeadline(time.Now().Add(lanRelayHandshakeTimeout)); err != nil {
		return fail(fmt.Errorf("lan relay: 设置握手期限失败: %w", err))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fail(fmt.Errorf("lan relay: 节点 TLS 握手失败: %w", err))
	}
	if err := lanRelayHello(tlsConn, tgt.ticket); err != nil {
		return fail(err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return fail(fmt.Errorf("lan relay: 清除期限失败: %w", err))
	}
	close(stop)
	return tlsConn, tgt.relayAddr, nil
}

// lanRelayHello 发送一行 {"v":1,"ticket":"..."}\n 并读取节点一行应答
// (≤1024B、期限 5s),仅 {"ok":true} 算成功。应答行逐字节读到换行,不预读
// 后续字节;错误串只描述阶段,不回显载荷/票据。
func lanRelayHello(conn net.Conn, ticket string) error {
	hello, err := json.Marshal(struct {
		V      int    `json:"v"`
		Ticket string `json:"ticket"`
	}{V: 1, Ticket: ticket})
	if err != nil {
		return errors.New("lan relay: 编码 hello 失败")
	}
	hello = append(hello, '\n')
	if err := conn.SetDeadline(time.Now().Add(lanRelayHelloTimeout)); err != nil {
		return fmt.Errorf("lan relay: 设置 hello 期限失败: %w", err)
	}
	if _, err := conn.Write(hello); err != nil {
		return fmt.Errorf("lan relay: 发送 hello 失败: %w", err)
	}
	resp := make([]byte, 0, 64)
	var one [1]byte
	for {
		if len(resp) >= lanRelayHelloMaxBytes {
			return fmt.Errorf("lan relay: 节点应答超过 %d 字节", lanRelayHelloMaxBytes)
		}
		n, rerr := conn.Read(one[:])
		if n > 0 {
			resp = append(resp, one[0])
			if one[0] == '\n' {
				break
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return errors.New("lan relay: 节点应答提前 EOF")
			}
			return fmt.Errorf("lan relay: 读节点应答失败: %w", rerr)
		}
	}
	var ack struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(resp), &ack); err != nil {
		return errors.New("lan relay: 节点应答 JSON 非法")
	}
	if !ack.OK {
		return errors.New("lan relay: 节点拒绝转发")
	}
	return nil
}

// pumpLanRelay LAN 握手成功后本地连接 ↔ 节点 TLS 双向透传。此后中途失败只
// 关闭本连接,不重试、不迁移;ctx 取消时关闭两侧解除阻塞,goroutine 随之退出。
func pumpLanRelay(ctx context.Context, local, node net.Conn) {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = local.Close()
			_ = node.Close()
		case <-stop:
		}
	}()
	errCh := make(chan error, 2)
	go func() { _, err := io.Copy(node, local); errCh <- err }()
	go func() { _, err := io.Copy(local, node); errCh <- err }()
	<-errCh
	_ = node.Close()
}
