// ops.go:小客户端会话操作层——帧收发封装、L1 登录、服务发现、本地口映射转发。
// 单活跃流过渡态(与云端 stream.go 同语义):DATA 无 stream_id 归属,客户端
// 全局一把流闸(streamGate)保证同一时刻仅一路活跃流;多路并发等 yamux
// 数据流升级后放开,协议与本文件转发逻辑届时不受影响。
package clid

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"time"

	"imtree/internal/frame"
)

// sess 一条云端帧会话的薄封装(写互斥 + rid 计数)。
type sess struct {
	conn     net.Conn
	deviceID string

	wmu sync.Mutex
	rid uint32
}

// nextRID 递增请求 id(并发安全)。
func (s *sess) nextRID() uint32 {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.rid++
	return s.rid
}

// send 写一帧。
func (s *sess) send(f *frame.Frame) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return frame.WriteFrame(s.conn, f)
}

// recv 读一帧(单读者:reader 循环独占)。
func (s *sess) recv() (*frame.Frame, error) { return frame.ReadFrame(s.conn) }

// handshake transport ID 协商(§2.1)。
func (s *sess) handshake() error {
	if _, err := s.conn.Write([]byte{frame.TransportID}); err != nil {
		return fmt.Errorf("clid: 写 transport ID: %w", err)
	}
	var b [1]byte
	if _, err := io.ReadFull(s.conn, b[:]); err != nil {
		return fmt.Errorf("clid: 读 transport ID 应答: %w", err)
	}
	if b[0] != frame.TransportID {
		return fmt.Errorf("clid: transport 应答不匹配 0x%02X", b[0])
	}
	return nil
}

// pending 响应等待表(rid → 一次 chan;reader 循环投递 ACK/ERR)。
type pending struct {
	mu sync.Mutex
	m  map[uint32]chan *frame.Frame
}

func newPending() *pending { return &pending{m: map[uint32]chan *frame.Frame{}} }

func (p *pending) wait(rid uint32) chan *frame.Frame {
	ch := make(chan *frame.Frame, 1)
	p.mu.Lock()
	p.m[rid] = ch
	p.mu.Unlock()
	return ch
}

func (p *pending) deliver(rid uint32, f *frame.Frame) {
	p.mu.Lock()
	ch, ok := p.m[rid]
	delete(p.m, rid)
	p.mu.Unlock()
	if ok {
		ch <- f
	}
}

// ---------------------------------------------------------------- 登录/发现

// auth L1 一次性码登录(首用 Proof.Pubkey 绑 kid;重连用 refresh 续期)。
func (c *Client) auth(s *sess) error {
	if err := c.ensureKeys(); err != nil {
		return err
	}
	method, token := "l1_token", c.L1Code
	if c.refresh != "" {
		method, token = "access_token", c.refresh // 断线重连:refresh 换新对(§3.1)
	}
	v := 1
	d := s.deviceID
	rid := s.nextRID()
	if err := s.send(frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &v,
		Method:       &method,
		DeviceID:     &d,
		Token:        token,
		Proof:        &frame.AuthProof{Pubkey: c.pubB64}, // kid=指纹首用绑定(TV-12)
	})); err != nil {
		return err
	}
	f, err := s.recv()
	if err != nil {
		return err
	}
	if f.Type == frame.TypeErr {
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(f.Payload, &e)
		return fmt.Errorf("clid: 登录被拒: %s %s", e.Code, e.Message)
	}
	if f.Type != frame.TypeAuthOK {
		return fmt.Errorf("clid: 登录应答帧型异常 0x%02X", f.Type)
	}
	var ok struct {
		UserID       string `json:"user_id"`
		ExpiresAt    string `json:"expires_at"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(f.Payload, &ok); err != nil {
		return fmt.Errorf("clid: AUTH_OK 载荷非法: %w", err)
	}
	if ok.RefreshToken != "" {
		c.refresh = ok.RefreshToken // 保续期凭证(§3.1)
	}
	fmt.Fprintf(c.out(), "登录成功 user=%s 到期=%s\n", ok.UserID, ok.ExpiresAt)
	return nil
}

// svcList 拉服务发现信封并打印服务表(§6.3)。
func (c *Client) svcList(s *sess) error {
	rid := s.nextRID()
	if err := s.send(frame.MustJSONFrame(frame.TypeSvcList, rid, frame.SvcListPayload{})); err != nil {
		return err
	}
	{
		f, err := s.recv() // 内联收:reader 循环尚未启动(在 serveMappings 里)
		if err != nil {
			return err
		}
		if f.Type == frame.TypeErr {
			var e struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(f.Payload, &e)
			return fmt.Errorf("clid: 服务发现失败: %s", e.Code)
		}
		var list frame.SvcListPayload
		if err := json.Unmarshal(f.Payload, &list); err != nil {
			return fmt.Errorf("clid: SVC_LIST 载荷非法: %w", err)
		}
		fmt.Fprintf(c.out(), "服务表(%d 条):\n", len(list.Services))
		for _, svc := range list.Services {
			lan := "-"
			if svc.Node != nil {
				if v, ok := svc.Node["lan"].(string); ok {
					lan = v
				}
			}
			fmt.Fprintf(c.out(), "  %-24s proto=%-5s lan=%-22s direct=%s\n",
				svc.ID, svc.Proto, lan, svc.DirectHint)
		}
		return nil
	}
}

// ---------------------------------------------------------------- 本地映射

// serveMappings 每映射起本地回环监听;连接经 STREAM 进云,字节双向搬运。
// 单活跃流:全局流闸串行化(见包注)。
func (c *Client) serveMappings(ctx context.Context, s *sess, p *pending) error {
	keys := make([]string, 0, len(c.Mappings))
	for k := range c.Mappings {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	gate := make(chan struct{}, 1) // 流闸:容量 1=同时仅一路活跃流
	gate <- struct{}{}

	var sinkMu sync.Mutex
	sink := net.Conn(nil) // 当前活跃本地连接(DATA 下行落点)

	// 读者循环:DATA → 活跃本地连接;ACK/ERR → 等待者。
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			f, err := s.recv()
			if err != nil {
				return
			}
			switch f.Type {
			case frame.TypeData:
				sinkMu.Lock()
				cn := sink
				sinkMu.Unlock()
				if cn != nil {
					if _, werr := cn.Write(f.Payload); werr != nil {
						_ = cn.Close()
					}
				}
			case frame.TypeAck, frame.TypeErr:
				p.deliver(f.RID, f)
			default:
				// 其余帧型容忍(向前兼容,§版本化)
			}
		}
	}()

	lns := make([]net.Listener, 0, len(keys))
	for _, k := range keys {
		addr := "127.0.0.1:" + c.Mappings[k]
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range lns {
				_ = l.Close()
			}
			return fmt.Errorf("clid: 监听 %s 失败: %w", addr, err)
		}
		lns = append(lns, ln)
		fmt.Fprintf(c.out(), "映射 %s → %s\n", k, addr)
		go func(svcID string, ln net.Listener) {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return // 监听关闭=退出
				}
				go c.handleLocal(ctx, s, p, gate, &sinkMu, &sink, svcID, conn)
			}
		}(k, ln)
	}

	// ctx 取消:关监听与活跃连接,收 reader 循环。
	<-ctx.Done()
	for _, l := range lns {
		_ = l.Close()
	}
	sinkMu.Lock()
	if sink != nil {
		_ = sink.Close()
	}
	sinkMu.Unlock()
	_ = s.conn.Close()
	<-readerDone
	return ctx.Err()
}

// handleLocal 单路本地连接:开流→双向泵→关流(流闸内串行,单活跃流)。
func (c *Client) handleLocal(ctx context.Context, s *sess, p *pending,
	gate chan struct{}, sinkMu *sync.Mutex, sink *net.Conn, svcID string, local net.Conn) {
	select {
	case <-gate:
	case <-ctx.Done():
		_ = local.Close()
		return
	}
	defer func() { gate <- struct{}{} }() // 还闸
	defer local.Close()

	streamID := fmt.Sprintf("c-%d", time.Now().UnixNano())
	// STREAM_OPEN → ACK
	rid := s.nextRID()
	ch := p.wait(rid)
	sid, svc := streamID, svcID
	if err := s.send(frame.MustJSONFrame(frame.TypeStreamOpen, rid, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	})); err != nil {
		return
	}
	select {
	case f := <-ch:
		if f.Type == frame.TypeErr {
			var e struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(f.Payload, &e)
			fmt.Fprintf(c.out(), "开流失败 %s: %s %s\n", svcID, e.Code, e.Message)
			return
		}
	case <-time.After(streamOpenTimeout):
		fmt.Fprintf(c.out(), "开流超时 %s\n", svcID)
		return
	}

	// 登记下行落点(单活跃)
	sinkMu.Lock()
	*sink = local
	sinkMu.Unlock()
	defer func() {
		sinkMu.Lock()
		*sink = nil
		sinkMu.Unlock()
	}()

	// 上行泵:本地字节 → DATA 帧(32KiB 一帧,哑管道原样)
	buf := make([]byte, bridgeChunk)
	for {
		n, err := local.Read(buf)
		if n > 0 {
			b := make([]byte, n)
			copy(b, buf[:n])
			d := &frame.Frame{
				Header:  frame.Header{Ver: 1, Type: frame.TypeData, RID: s.nextRID()},
				Payload: b,
			}
			if serr := s.send(d); serr != nil {
				return
			}
		}
		if err != nil {
			break // 本地断 → CLOSE
		}
	}
	// CLOSE → ACK(短超时,尽力而为)
	rid = s.nextRID()
	ch = p.wait(rid)
	if err := s.send(frame.MustJSONFrame(frame.TypeClose, rid, frame.ClosePayload{StreamID: &sid})); err != nil {
		return
	}
	select {
	case <-ch:
	case <-time.After(closeAckTimeout):
	}
}
