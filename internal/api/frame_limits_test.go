// frame_limits_test.go:超限帧「先回 ERR 后断连」回归(审计 M-4 违例 ③)。
package api

import (
	"encoding/binary"
	"testing"
	"time"

	"imtree/internal/frame"
)

// TestFrameTooLargeErrThenClose §2.1:长度前缀声明 20MiB(>16MiB 上限)时,
// 客户端必须先收到 ERR_FRAME_TOO_LARGE 再看到连接关闭,而不是静默 EOF。
// 修复点:ServeConn 的 defer Close 会抢在 writer 写出 ERR 前关连接,故
// failFrame 走 closeAfterFlush 同步等 writerDone。
func TestFrameTooLargeErrThenClose(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := start(t, srv)

	var prefix [4]byte
	const declared = 20 << 20 // 20MiB > frame.MaxFrameBytes(16MiB)
	if declared <= int(frame.MaxFrameBytes) {
		t.Fatalf("前提不成立:声明长度 %d 未超上限 %d", declared, frame.MaxFrameBytes)
	}
	binary.BigEndian.PutUint32(prefix[:], declared)
	if _, err := s.c.Write(prefix[:]); err != nil {
		t.Fatalf("写超限长度前缀: %v", err)
	}

	code, rid := s.nextErr(t)
	if code != ErrFrameTooLargeCode {
		t.Fatalf("期望 %s,实际 %s(rid=%d)", ErrFrameTooLargeCode, code, rid)
	}

	// ERR 之后必须断连(不再有帧,泵报到 EOF/错误)
	select {
	case r := <-s.outc:
		if r.err == nil {
			t.Fatalf("ERR 后应断连,却又收到帧 0x%02X", r.f.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ERR 后等待断连超时")
	}
}
