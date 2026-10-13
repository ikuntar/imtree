// regress_test.go:Q2 选型挂钩回归(钩子一/二)。钩子三(断线 5s 恢复)需
// noded 未导出测试桩,置于 internal/noded/reconnect_regress_test.go。
// 方法学与阈值出处见同目录 README.md。
package regress

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"imtree/internal/tunnel"
)

// ---------------------------------------------------------------- 钩子一

// TestRegress_写停滞30s不挂死:对端停读 30s(写停滞),yamux 窗口耗尽后
// 写方阻塞但会话不死;恢复消费后余量传完、字节一致(选拍板原值 30s)。
func TestRegress_写停滞30s不挂死(t *testing.T) {
	c1, c2 := tcpPair(t)
	ts, err := tunnel.NewServer(c1, tunnel.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()
	tc, err := tunnel.NewClient(c2, tunnel.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	wr, err := tc.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	rd, err := ts.AcceptData()
	if err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 1<<20) // 1MiB,超 512KiB 窗口必触发流控
	_, _ = rand.Read(payload)

	writeErr := make(chan error, 1)
	go func() {
		_, err := wr.Write(payload) // 窗口耗尽后阻塞,恢复后继续——不得死锁
		_ = wr.Close()              // 写完关流 → 对端 io.Copy 见 EOF 收敛(测试语义)
		writeErr <- err
	}()

	// 先消费 256KiB,再停读 30s(写停滞窗口),再消费余量
	head := make([]byte, 256<<10)
	if _, err := io.ReadFull(rd, head); err != nil {
		t.Fatalf("停读前消费: %v", err)
	}
	time.Sleep(30 * time.Second) // 拍板原值:30s 停滞

	got := bytes.NewBuffer(head)
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(got, rd)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("恢复后消费: %v", err)
		}
	case <-time.After(15 * time.Second):
		// 取证:写方状态(区分「写方已死」与「双向停滞」)
		var werr error = errors.New("(写方仍在阻塞)")
		select {
		case werr = <-writeErr:
		case <-time.After(time.Second):
		}
		t.Fatalf("恢复后 15s 内未传完——停滞挂死(违反 Q2 钩子);写方=%v 已收=%d/1MiB", werr, got.Len())
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("写方报错: %v", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("字节不一致: got=%d want=%d", got.Len(), len(payload))
	}
}

// ---------------------------------------------------------------- 钩子二

// lossyConn 丢包代理近似:TCP 语义下真丢包无意义(TCP 已重传),故注入
// 随机延迟/短停顿/短读模拟劣化链路(README 申报近似边界)。
type lossyConn struct {
	net.Conn
	mu sync.Mutex
}

func (l *lossyConn) Read(p []byte) (int, error) {
	l.jitter()
	// 1% 概率 80ms 停顿(突发劣化)
	if randByte()%100 == 0 {
		time.Sleep(80 * time.Millisecond)
	}
	n := len(p)
	if n > 512 && randByte()%2 == 0 {
		n = 512 // 随机短读(调用方须循环读,考察健壮性)
	}
	return l.Conn.Read(p[:n])
}

func (l *lossyConn) Write(p []byte) (int, error) {
	l.jitter()
	if randByte()%100 == 0 {
		time.Sleep(80 * time.Millisecond)
	}
	return l.Conn.Write(p)
}

// jitter 随机延迟 0-50ms(均匀)。
func (l *lossyConn) jitter() {
	time.Sleep(time.Duration(randByte()%51) * time.Millisecond)
}

func randByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

// TestRegress_丢包代理交互延迟:劣化链路上 ping-pong 200 轮,往返 p95
// 应 < 500ms(宽松阈值防 flake;拍板精神=交互可用)。
func TestRegress_丢包代理交互延迟(t *testing.T) {
	c1, c2 := tcpPair(t)
	ts, err := tunnel.NewServer(&lossyConn{Conn: c1}, tunnel.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()
	tc, err := tunnel.NewClient(&lossyConn{Conn: c2}, tunnel.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()

	ping, err := tc.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	pong, err := ts.AcceptData()
	if err != nil {
		t.Fatal(err)
	}
	// echo 侧
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := io.ReadFull(pong, buf); err != nil {
				return
			}
			if _, err := pong.Write(buf); err != nil {
				return
			}
		}
	}()

	rtts := make([]time.Duration, 0, 200)
	msg := make([]byte, 64)
	for i := 0; i < 200; i++ {
		_, _ = rand.Read(msg)
		start := time.Now()
		if _, err := ping.Write(msg); err != nil {
			t.Fatalf("第 %d 轮写: %v", i, err)
		}
		if _, err := io.ReadFull(ping, msg); err != nil {
			t.Fatalf("第 %d 轮读: %v", i, err)
		}
		rtts = append(rtts, time.Since(start))
	}
	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	p95 := rtts[int(math.Ceil(0.95*float64(len(rtts))))-1]
	if p95 > 500*time.Millisecond {
		t.Fatalf("交互 p95=%v 超 500ms(劣化链路下交互不可用)", p95)
	}
	t.Logf("交互 p95=%v(样本 %d,最大 %v)", p95, len(rtts), rtts[len(rtts)-1])
}

// tcpPair 本地 TCP 回环对(测试常驻手法)。
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		ch <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	if b == nil {
		t.Fatal("回环对建立失败")
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b
}
