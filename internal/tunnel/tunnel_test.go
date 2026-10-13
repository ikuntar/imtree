package tunnel

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// newPair 用本地 TCP loopback(非真网外联)建立一对已连接的 net.Conn,
// 返回节点侧 Client 与云端侧 Server(默认配置),清理挂到 t.Cleanup。
func newPair(t *testing.T) (*Client, *Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		ch <- res{c, err}
	}()
	nodeConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	got := <-ch
	if got.err != nil {
		t.Fatalf("accept: %v", got.err)
	}
	client, err := NewClient(nodeConn, DefaultConfig())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	server, err := NewServer(got.c, DefaultConfig())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	cleanup := func() {
		_ = client.Close()
		_ = server.Close()
		_ = ln.Close()
	}
	t.Cleanup(cleanup)
	return client, server
}

// TestConfigDefaults 验证 Q2 参数确实落到 yamux 配置上。
func TestConfigDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.EnableKeepAlive {
		t.Error("EnableKeepAlive 应显式开启")
	}
	if cfg.KeepAliveInterval != 20*time.Second {
		t.Errorf("KeepAliveInterval=%v, 期望 20s", cfg.KeepAliveInterval)
	}
	if cfg.MaxStreamWindowSize != 512*1024 {
		t.Errorf("MaxStreamWindowSize=%d, 期望 512KiB", cfg.MaxStreamWindowSize)
	}
	if cfg.StreamOpenTimeout != 10*time.Second {
		t.Errorf("StreamOpenTimeout=%v, 期望 10s", cfg.StreamOpenTimeout)
	}
	if cfg.ConnectionWriteTimeout != 10*time.Second {
		t.Errorf("ConnectionWriteTimeout=%v, 期望 10s", cfg.ConnectionWriteTimeout)
	}
	if cfg.Logger == nil {
		t.Error("Logger 不应为 nil(应接 discard)")
	}
}

// TestControlStream 控制流双向收发 + "首个 Accept=控制流"约定 + 重复
// Control() 返回同一条流。
func TestControlStream(t *testing.T) {
	client, server := newPair(t)

	cc, err := client.OpenControl()
	if err != nil {
		t.Fatalf("OpenControl: %v", err)
	}
	sc, err := server.Control()
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	// 节点→云端
	if _, err := cc.Write([]byte("STREAM_OPEN")); err != nil {
		t.Fatalf("node write: %v", err)
	}
	buf := make([]byte, 16)
	n, err := sc.Read(buf)
	if err != nil || string(buf[:n]) != "STREAM_OPEN" {
		t.Fatalf("server read=%q err=%v", buf[:n], err)
	}
	// 云端→节点
	if _, err := sc.Write([]byte("OK")); err != nil {
		t.Fatalf("server write: %v", err)
	}
	rbuf := make([]byte, 8)
	n, err = cc.Read(rbuf)
	if err != nil || string(rbuf[:n]) != "OK" {
		t.Fatalf("node read=%q err=%v", rbuf[:n], err)
	}
	// 重复 Control/OpenControl 幂等(同一条流)
	sc2, err := server.Control()
	if err != nil || sc2 != sc {
		t.Errorf("重复 Control 应返回同一流: err=%v", err)
	}
	cc2, err := client.OpenControl()
	if err != nil || cc2 != cc {
		t.Errorf("重复 OpenControl 应返回同一流: err=%v", err)
	}
}

// TestConcurrentDataStreams 开 8 条数据流并发各传 64KiB 随机数据,
// 对端原样回显,验证流间互不串流(yamux 多路复用核心正确性)。
func TestConcurrentDataStreams(t *testing.T) {
	client, server := newPair(t)

	// 先占住控制流(约定:首条=控制流),数据流从第二条起算。
	if _, err := client.OpenControl(); err != nil {
		t.Fatalf("OpenControl: %v", err)
	}
	if _, err := server.Control(); err != nil {
		t.Fatalf("Control: %v", err)
	}

	const (
		nStreams = 8
		chunk    = 64 * 1024
	)
	// 服务端:循环 AcceptData 并回显(后台 goroutine)。
	done := make(chan error, nStreams)
	go func() {
		for i := 0; i < nStreams; i++ {
			ds, err := server.AcceptData()
			if err != nil {
				done <- err
				return
			}
			go func() {
				_, err := io.Copy(ds, ds) // echo 回显
				done <- err
			}()
		}
	}()

	// 节点侧:8 条流并发,各自 64KiB 独立随机载荷,写满后半关闭读回显。
	var wg sync.WaitGroup
	errs := make(chan error, nStreams)
	for i := 0; i < nStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := make([]byte, chunk)
			if _, err := rand.Read(payload); err != nil {
				errs <- err
				return
			}
			ds, err := client.OpenStream()
			if err != nil {
				errs <- err
				return
			}
			// 写入并等回显:先并发读,防窗口死锁(512KiB 窗口 > 64KiB,
			// 直写直读亦安全,这里保守用 goroutine 收)。
			rec := make([]byte, chunk)
			rerr := make(chan error, 1)
			go func() {
				_, err := io.ReadFull(ds, rec)
				rerr <- err
			}()
			if _, err := ds.Write(payload); err != nil {
				errs <- err
				return
			}
			if err := <-rerr; err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(payload, rec) {
				errs <- errors.New("回显数据与发送不一致(疑似串流)")
				return
			}
			_ = ds.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("数据流校验失败: %v", err)
	}
	for i := 0; i < nStreams; i++ {
		if err := <-done; err != nil {
			t.Fatalf("echo 端失败: %v", err)
		}
	}
}

// TestSetStreamDeadline 流 deadline 生效:设 50ms 后无人写入,Read 须报超时
// (Q2 防死流要求)。
func TestSetStreamDeadline(t *testing.T) {
	client, server := newPair(t)
	_ = server
	cc, err := client.OpenControl()
	if err != nil {
		t.Fatalf("OpenControl: %v", err)
	}
	if err := SetStreamDeadline(cc, 50*time.Millisecond); err != nil {
		t.Fatalf("SetStreamDeadline: %v", err)
	}
	// 无人向该流写数据:Read 应在 deadline 附近返回错误。用 goroutine
	// 隔离,防止个别 yamux 版本 Read 不支持 deadline 时挂死测试。
	type rerr struct {
		n   int
		err error
	}
	ch := make(chan rerr, 1)
	start := time.Now()
	go func() {
		n, err := cc.Read(make([]byte, 1))
		ch <- rerr{n, err}
	}()
	select {
	case r := <-ch:
		if r.err == nil {
			t.Fatal("期望 deadline 超时错误,实际读到数据")
		}
		var ne net.Error
		if errors.As(r.err, &ne) && !ne.Timeout() {
			t.Errorf("Read 错误非超时类: %v", r.err)
		}
		if !errors.As(r.err, &ne) {
			t.Logf("Read err=%v (%T),接受非 net.Error 形态", r.err, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SetStreamDeadline 后 Read 未按 deadline 返回(该版本可能不支持流级 deadline)")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("deadline 未按时生效,耗时 %v", elapsed)
	}
	// 清除 deadline(d<=0)不应报错
	if err := SetStreamDeadline(cc, 0); err != nil {
		t.Errorf("清除 deadline 失败: %v", err)
	}
}

// TestCloseIdempotent Client/Server 重复 Close 返回 nil;Close 后再开流报错。
func TestCloseIdempotent(t *testing.T) {
	client, server := newPair(t)
	if err := client.Close(); err != nil {
		t.Fatalf("首次 client.Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Errorf("重复 client.Close 应幂等返回 nil,得 %v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatalf("首次 server.Close: %v", err)
	}
	if err := server.Close(); err != nil {
		t.Errorf("重复 server.Close 应幂等返回 nil,得 %v", err)
	}
	// 关闭后 API 须立刻失败,不得悬挂
	if _, err := client.OpenStream(); !errors.Is(err, yamux.ErrSessionShutdown) {
		t.Errorf("Close 后 OpenStream 应报 ErrSessionShutdown,得 %v", err)
	}
	if _, err := server.OpenStream(); !errors.Is(err, yamux.ErrSessionShutdown) {
		t.Errorf("Close 后 OpenStream 应报 ErrSessionShutdown,得 %v", err)
	}
	if _, err := server.AcceptData(); !errors.Is(err, yamux.ErrSessionShutdown) {
		t.Errorf("Close 后 AcceptData 应报 ErrSessionShutdown,得 %v", err)
	}
	if _, err := server.Control(); !errors.Is(err, yamux.ErrSessionShutdown) {
		t.Errorf("Close 后 Control 应报 ErrSessionShutdown,得 %v", err)
	}
	if _, err := client.OpenControl(); !errors.Is(err, yamux.ErrSessionShutdown) {
		t.Errorf("Close 后 OpenControl 应报 ErrSessionShutdown,得 %v", err)
	}
}

// TestServerFirstAcceptIsControl 验证约定对侧语义:节点 Open 的第一条流
// 被 Server.Control() 拿到,第二条流才进 AcceptData。
func TestServerFirstAcceptIsControl(t *testing.T) {
	client, server := newPair(t)
	s1, err := client.OpenStream() // 故意先开普通流也当作首条
	if err != nil {
		t.Fatalf("open s1: %v", err)
	}
	s2, err := client.OpenStream()
	if err != nil {
		t.Fatalf("open s2: %v", err)
	}
	sc, err := server.Control() // 应拿到 s1
	if err != nil {
		t.Fatalf("Control: %v", err)
	}
	if _, err := s1.Write([]byte("first")); err != nil {
		t.Fatalf("write s1: %v", err)
	}
	buf := make([]byte, 8)
	n, err := sc.Read(buf)
	if err != nil || string(buf[:n]) != "first" {
		t.Fatalf("Control 未拿到首条流: read=%q err=%v", buf[:n], err)
	}
	// AcceptData 拿到的必须是第二条 s2
	if _, err := s2.Write([]byte("second")); err != nil {
		t.Fatalf("write s2: %v", err)
	}
	dc, err := server.AcceptData()
	if err != nil {
		t.Fatalf("AcceptData: %v", err)
	}
	n, err = dc.Read(buf)
	if err != nil || string(buf[:n]) != "second" {
		t.Fatalf("AcceptData 未拿到第二条流: read=%q err=%v", buf[:n], err)
	}
}
