package regress

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"imtree/internal/tunnel"
)

// TestProbe_BigTransfer:超窗口(512KiB)纯传输探针——定位钩子一挂死是
// 窗口流控本身坏还是停滞路径坏(临时诊断,留作常驻回归)。
func TestProbe_BigTransfer(t *testing.T) {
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
	payload := make([]byte, 600<<10) // 超 512KiB 窗口
	_, _ = rand.Read(payload)
	go func() {
		if _, err := wr.Write(payload); err != nil {
			t.Errorf("写: %v", err)
		}
	}()
	got := bytes.NewBuffer(nil)
	buf := make([]byte, 32<<10)
	deadline := make(chan struct{})
	go func() {
		for {
			n, err := rd.Read(buf)
			got.Write(buf[:n])
			if err != nil {
				close(deadline)
				return
			}
			if got.Len() >= len(payload) {
				close(deadline)
				return
			}
		}
	}()
	<-deadline
	if !bytes.Equal(got.Bytes()[:len(payload)], payload) {
		t.Fatalf("传输失真: got=%d want=%d", got.Len(), len(payload))
	}
	_ = io.Discard
}
