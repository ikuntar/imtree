//go:build !windows

// daemon_parent_test.go:--parent-pid 父进程看门(第二批需求 5a)。
// 宿主进程消失后引擎须在 ≤5s 内自行退出,不留孤儿占端口/会话。
package imtreeclient

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"testing"
	"time"
)

func TestDaemonExitsWhenParentDies(t *testing.T) {
	fc := newFakeCloud(t)

	// 用一个「假父进程」:它活着时引擎正常运行,被 kill 后引擎应自退。
	parent := exec.Command("sleep", "60")
	if err := parent.Start(); err != nil {
		t.Fatalf("起假父进程: %v", err)
	}
	pid := parent.Process.Pid

	d, err := NewDaemon(Config{
		CloudAddr: fc.addr(),
		CAPath:    "unused",
		L1Code:    "L1-TEST",
		DeviceID:  "parent-test",
		ParentPID: pid,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnEvent:   func(Event) {},
		testDial: func(ctx context.Context) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", fc.addr())
		},
	}, t.TempDir()+"/ctl.sock")
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- d.Run(context.Background()) }()

	// 等控制面就绪(地址非空)再杀父进程,避免测到启动竞态。
	deadline := time.Now().Add(3 * time.Second)
	for d.Addr() == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d.Addr() == "" {
		t.Fatal("控制面未就绪")
	}

	if err := parent.Process.Kill(); err != nil {
		t.Fatalf("杀假父进程: %v", err)
	}
	_ = parent.Wait()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("父进程消失应优雅退出(返回 nil),实际 %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("父进程消失后 5s 内引擎未退出")
	}
}

// TestParentAliveBasics 存活探测的基本口径(pid<=0 恒假;init 恒真)。
func TestParentAliveBasics(t *testing.T) {
	if !parentWatchSupported {
		t.Fatal("unix 平台应支持父进程看门")
	}
	if !parentAlive(1) {
		t.Fatal("pid=1(init)应判定为存活")
	}
	if parentAlive(0) || parentAlive(-1) {
		t.Fatal("非正 pid 应判定为不存活")
	}
}
