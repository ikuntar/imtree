// protocol_state_test.go:已鉴权连接重复 AUTH → ERR_PROTOCOL_STATE(§7 拆码)。
// 追溯矩阵 ERR-07 指出该分支零断言(server.go 发出、无测试),这里补上。
package api

import (
	"testing"

	"imtree/internal/frame"
)

func TestDuplicateAuthReturnsProtocolState(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{})
	s := login(t, srv, 1, "d1") // 首次 AUTH_OK

	// 同一连接再发一次 AUTH → 必须 ERR_PROTOCOL_STATE,且不得重签会话。
	s.send(t, authFrame(2, "d1"))
	f := s.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("重复 AUTH 应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrProtocolStateCode {
		t.Fatalf("应回 %s,实际 %v", ErrProtocolStateCode, ep.Code)
	}
}
