// Package tunnel 封装 yamux 隧道会话(PROTOCOL §6/Q2 拍板):
// 局域网资源节点向云端出站建一条长连接,TLS 之上跑 yamux 多路复用。
// 约定:第一个被建立的流 = 控制流(跑应用协议帧 STREAM_OPEN/SVC_REG/DATA 过渡态),
// 其余流为数据流(每流一条 yamux 流,多流升级为预留方向)。
// 本包只管理"一条隧道会话的生命周期";断线退避重连、ERR_NODE_OFFLINE 语义归上层。
package tunnel

import (
	"errors"
	"io"
	"log"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

// 隧道参数(Q2 拍板,固定于此,便于上层引用)。
const (
	// keepAliveInterval 显式 KeepAlive,规格取 20s(允许区间 15-30s)。
	keepAliveInterval = 20 * time.Second
	// maxStreamWindowSize 统一 512KiB。分级 hook 预留:后续按流类型
	// (控制流小窗/数据流大窗)分级时,调用方克隆 DefaultConfig() 改此值即可。
	maxStreamWindowSize = 512 * 1024
	// streamOpenTimeout 开流超时,防止半开死流占位。
	streamOpenTimeout = 10 * time.Second
	// connectionWriteTimeout 底层连接写超时,防对端卡死拖垮隧道。
	connectionWriteTimeout = 10 * time.Second
)

// DefaultConfig 返回按 Q2 参数钉死的 yamux 配置(依赖钉 v0.1.2;
// 若字段与 v0.1.2 实际 API 有出入,以主会话编译结果为准修正)。
func DefaultConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true // 显式开启,不依赖默认值
	cfg.KeepAliveInterval = keepAliveInterval
	cfg.MaxStreamWindowSize = maxStreamWindowSize
	cfg.StreamOpenTimeout = streamOpenTimeout
	cfg.ConnectionWriteTimeout = connectionWriteTimeout
	// 日志接标准库 log 并丢弃,避免 yamux 默认 logger 刷 stderr;
	// 上层若要接管可在克隆的配置上替换 Logger。v0.1.2 禁 Logger/LogOutput
	// 双设(会 NewClient 报错),必须把 DefaultConfig 自带的 LogOutput 清掉。
	cfg.Logger = log.New(io.Discard, "", 0)
	cfg.LogOutput = nil
	return cfg
}

// SetStreamDeadline 给 yamux 流设置读+写综合 deadline(yamux.Stream 实现
// net.Conn,SetDeadline 自始存在;若实际编译不支持,上层需改为带超时的
// reader/writer 包装——保留此签名作唯一入口,防死流,Q2 要求)。
// d<=0 表示清除 deadline。
func SetStreamDeadline(conn net.Conn, d time.Duration) error {
	var until time.Time
	if d > 0 {
		until = time.Now().Add(d)
	}
	return conn.SetDeadline(until)
}

// closeSession 关闭 yamux 会话并保证幂等:重复 Close 把
// ErrSessionShutdown 吞掉返回 nil。
func closeSession(sess *yamux.Session) error {
	err := sess.Close()
	// v0.1.2 无 ErrRemoteShutdown(后版本引入);远端关闭同归 ErrSessionShutdown
	if errors.Is(err, yamux.ErrSessionShutdown) {
		return nil
	}
	return err
}
