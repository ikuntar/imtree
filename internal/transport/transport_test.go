// transport_test.go:TCP 与 WS 双绑定冒烟(握手 0x49 → AUTH → AUTH_OK,
// 真 api.Server 会话循环,仅存储/鉴权桩)。
package transport

import (
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"imtree/internal/api"
	"imtree/internal/frame"
)

// ---------------------------------------------------------------- 桩

// stubAuth 恒通过:回 AUTH_OK 形态。
type stubAuth struct{}

func (stubAuth) Authenticate(_ string, _ *frame.AuthPayload) (*api.AuthenticateResult, error) {
	return &api.AuthenticateResult{
		AuthResult: api.AuthResult{UserID: "user:t", SessionID: "s-t", ExpiresAt: "2030-01-01T00:00:00Z"},
		OK:         &frame.AuthOKPayload{},
	}, nil
}

// stubStore 七方法最小桩(本测试不走消息路径)。
type stubStore struct{}

func (stubStore) InsertMessage(_, _, _, _, _, _, _ string, _ int64) (uint64, bool, error) {
	return 1, false, nil
}
func (stubStore) RevokeTarget(_ string, _ uint64, _ int64) (uint64, error) { return 1, nil }
func (stubStore) ConvState(_ string) (bool, bool, bool, error)             { return false, false, true, nil }

func (stubStore) MessageMeta(_ string, _ uint64) (string, int64, bool, error) {
	return "", 0, true, nil
}
func (stubStore) UserRole(_ string) (string, error) { return "member", nil }
func (stubStore) ConvExists(_ string) (bool, error) { return true, nil }
func (stubStore) EditMessage(_, _ string, _ uint64, _, _ string, _ int64) (bool, bool, int64, error) {
	return true, true, 1, nil
}
func (stubStore) AdvanceReadSeq(_, _ string, _ uint64) error { return nil }
func (stubStore) LastReadSeq(_, _ string) (uint64, error)    { return 0, nil }
func (stubStore) CheckGrant(_, _, _, _ string, _ int64) (bool, error) {
	return false, nil
}
func (stubStore) IsMember(_, _ string) (bool, error)   { return true, nil }
func (stubStore) MemberIDs(_ string) ([]string, error) { return []string{"user:t"}, nil }
func (stubStore) PullMessages(_ string, _ uint64, _ int) ([]api.MsgRow, uint64, error) {
	return nil, 0, nil
}
func (stubStore) MaxSeq(_ string) (uint64, error) { return 0, nil }

// 群成员管理/附件(接口扩展;本测试不走这些路径,恒 no-op)。
func (stubStore) ConvType(_ string) (string, error)                     { return "grp", nil }
func (stubStore) MemberRole(_, _ string) (string, error)                { return "owner", nil }
func (stubStore) MemberCount(_ string) (int, error)                     { return 1, nil }
func (stubStore) AddMembers(_ string, _ []string, _ int64) (int, error) { return 0, nil }
func (stubStore) RemoveMember(_, _ string) error                        { return nil }
func (stubStore) LeaveConv(_, _ string) error                           { return nil }
func (stubStore) Members(_ string) ([]string, error)                    { return []string{"t"}, nil }
func (stubStore) AttachMessage(_, _, _, _, _, _, _ string, _ []string, _ int64) (uint64, api.AttachResult, error) {
	return 1, api.AttachOK, nil
}

// ---------------------------------------------------------------- 帧小工具

// readFrame 从字节流读一帧(TCP 侧)。
func readFrame(r io.Reader) (*frame.Frame, error) { return frame.ReadFrame(r) }

// authFrame AUTH 帧。
func authFrame() *frame.Frame {
	v, m, d := 1, "password", "dev-t"
	return frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &v, Method: &m, DeviceID: &d, Username: "u-t",
	})
}

// assertAuthOK 断言下一帧是 AUTH_OK。
func assertAuthOK(t *testing.T, f *frame.Frame, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("读帧: %v", err)
	}
	if f.Type != frame.TypeAuthOK {
		t.Fatalf("期望 AUTH_OK(0x%02X),实际 0x%02X 载荷 %s", frame.TypeAuthOK, f.Type, f.Payload)
	}
	var ok frame.AuthOKPayload
	if err := json.Unmarshal(f.Payload, &ok); err != nil {
		t.Fatalf("AUTH_OK 载荷非法: %v", err)
	}
}

// ---------------------------------------------------------------- 用例

// TestTCPSmoke:裸 TCP 全程(握手→AUTH→AUTH_OK)。
func TestTCPSmoke(t *testing.T) {
	srv := api.NewServer(stubStore{}, stubAuth{})
	tcp := NewTCPServer(srv)
	if err := tcp.Listen("127.0.0.1:0", nil); err != nil {
		t.Fatal(err)
	}
	go func() { _ = tcp.Serve() }()
	t.Cleanup(func() { _ = tcp.Shutdown() })

	conn, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{frame.TransportID}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != frame.TransportID {
		t.Fatalf("握手应答 %x err=%v", b, err)
	}
	if err := frame.WriteFrame(conn, authFrame()); err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(conn)
	assertAuthOK(t, f, err)
}

// TestWSSmoke:WS 绑定全程(升级→首条消息握手字节→AUTH→AUTH_OK)。
func TestWSSmoke(t *testing.T) {
	srv := api.NewServer(stubStore{}, stubAuth{})
	ws := NewWSServer(srv)
	hs := httptest.NewServer(ws.Handler())
	t.Cleanup(hs.Close)

	u := "ws" + strings.TrimPrefix(hs.URL, "http")
	c, _, err := websocket.DefaultDialer.Dial(u, nil)
	if err != nil {
		t.Fatalf("WS 升级: %v", err)
	}
	defer c.Close()
	// 首条二进制消息 = transport 握手字节(§2.1)
	if err := c.WriteMessage(websocket.BinaryMessage, []byte{frame.TransportID}); err != nil {
		t.Fatal(err)
	}
	_, msg, err := c.ReadMessage()
	if err != nil || len(msg) != 1 || msg[0] != frame.TransportID {
		t.Fatalf("握手应答 %x err=%v", msg, err)
	}
	// 每条二进制消息恰好一帧
	f := authFrame()
	if err := c.WriteMessage(websocket.BinaryMessage, f.Bytes()); err != nil {
		t.Fatal(err)
	}
	_, msg, err = c.ReadMessage()
	if err != nil {
		t.Fatalf("读回帧: %v", err)
	}
	rf, err := frame.ReadFrame(strings.NewReader(string(msg)))
	if err != nil {
		t.Fatalf("消息内帧解析: %v", err)
	}
	assertAuthOK(t, rf, nil)
}
