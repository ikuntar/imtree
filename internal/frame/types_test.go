// types_test.go:各帧 payload Validate 必填校验回归(三层修复之 a)。
// 表驱动:每个用例缺一个标 * 必填字段,断言 Validate 返回错误且**不 panic**。
// 缺 client_msg_id 的 MSG 是审计 P0 复现点(此前 Validate 漏检 → handler 里
// *p.ClientMsgID nil 解引用崩进程)。
package frame

import (
	"errors"
	"strings"
	"testing"
)

// 指针构造辅助(避免各用例重复取址)。
func sptr(s string) *string   { return &s }
func iptr(v int) *int         { return &v }
func i64ptr(v int64) *int64   { return &v }
func u64ptr(v uint64) *uint64 { return &v }
func bptr(v bool) *bool       { return &v }

// validateNoPanic 执行 fn,panic 即记 fail;返回 error 供断言。
func validateNoPanic(t *testing.T, name string, fn func() error) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s: Validate panic(应返回错误):%v", name, r)
		}
	}()
	return fn()
}

func TestValidateRequiredFields(t *testing.T) {
	v := int(Version)
	tests := []struct {
		name string
		fn   func() error
		ok   bool // true=期望通过;false=期望报错
	}{
		// ---- MSG(0x10):conv_id/client_msg_id/kind 三个必填 ----
		{"MSG 缺 client_msg_id", func() error { return (&MsgPayload{ConvID: sptr("c"), Kind: sptr("text")}).Validate() }, false},
		{"MSG 缺 conv_id", func() error { return (&MsgPayload{ClientMsgID: sptr("u"), Kind: sptr("text")}).Validate() }, false},
		{"MSG 缺 kind", func() error { return (&MsgPayload{ConvID: sptr("c"), ClientMsgID: sptr("u")}).Validate() }, false},
		{"MSG client_msg_id 空串", func() error {
			return (&MsgPayload{ConvID: sptr("c"), ClientMsgID: sptr(""), Kind: sptr("text")}).Validate()
		}, false},
		{"MSG kind 非白名单", func() error {
			return (&MsgPayload{ConvID: sptr("c"), ClientMsgID: sptr("u"), Kind: sptr("hack")}).Validate()
		}, false},
		{"MSG 携带 seq", func() error {
			return (&MsgPayload{ConvID: sptr("c"), ClientMsgID: sptr("u"), Kind: sptr("text"), Seq: u64ptr(1)}).Validate()
		}, false},
		{"MSG 齐全", func() error {
			return (&MsgPayload{ConvID: sptr("c"), ClientMsgID: sptr("u"), Kind: sptr("text")}).Validate()
		}, true},
		// ---- AUTH(0x01) ----
		{"AUTH 缺 proto_version", func() error { return (&AuthPayload{Method: sptr("password"), DeviceID: sptr("d")}).Validate() }, false},
		{"AUTH 缺 method", func() error { return (&AuthPayload{ProtoVersion: iptr(v), DeviceID: sptr("d")}).Validate() }, false},
		{"AUTH 缺 device_id", func() error { return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password")}).Validate() }, false},
		{"AUTH 版本不符", func() error {
			return (&AuthPayload{ProtoVersion: iptr(99), Method: sptr("password"), DeviceID: sptr("d")}).Validate()
		}, false},
		{"AUTH 齐全", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("d")}).Validate()
		}, true},
		// ---- AUTH_OK(0x02):session_id/user_id/expires_at/max_frame_bytes/heartbeat ----
		{"AUTH_OK 缺 session_id", func() error {
			return (&AuthOKPayload{UserID: sptr("u"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, false},
		{"AUTH_OK 缺 user_id", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, false},
		{"AUTH_OK 缺 expires_at", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, false},
		{"AUTH_OK 缺 max_frame_bytes", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), ExpiresAt: sptr("t"), HeartbeatInterval: iptr(1)}).Validate()
		}, false},
		{"AUTH_OK 缺 heartbeat", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1)}).Validate()
		}, false},
		{"AUTH_OK 齐全", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, true},
		// ---- ERR(0x03) ----
		{"ERR 缺 code", func() error { return (&ErrPayload{}).Validate() }, false},
		{"ERR 齐全", func() error { return (&ErrPayload{Code: sptr("ERR_INTERNAL")}).Validate() }, true},
		// ---- MSG_ACK(0x11):五个字段均必填 ----
		{"MSG_ACK 缺 client_msg_id", func() error {
			return (&MsgAckPayload{Seq: u64ptr(1), ConvID: sptr("c"), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, false},
		{"MSG_ACK 缺 seq", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("u"), ConvID: sptr("c"), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, false},
		{"MSG_ACK 缺 conv_id", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("u"), Seq: u64ptr(1), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, false},
		{"MSG_ACK 缺 status", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("u"), Seq: u64ptr(1), ConvID: sptr("c"), MsgTs: i64ptr(1)}).Validate()
		}, false},
		{"MSG_ACK 缺 msg_ts", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("u"), Seq: u64ptr(1), ConvID: sptr("c"), Status: sptr("ok")}).Validate()
		}, false},
		{"MSG_ACK 齐全", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("u"), Seq: u64ptr(1), ConvID: sptr("c"), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, true},
		// ---- PULL(0x12) ----
		{"PULL 缺 conv_id", func() error { return (&PullPayload{SinceSeq: u64ptr(1)}).Validate() }, false},
		{"PULL 缺 since_seq", func() error { return (&PullPayload{ConvID: sptr("c")}).Validate() }, false},
		{"PULL 齐全", func() error { return (&PullPayload{ConvID: sptr("c"), SinceSeq: u64ptr(1)}).Validate() }, true},
		// ---- NOTE(0x20) ----
		{"NOTE 缺 conv_id", func() error { return (&NotePayload{Type: sptr("read")}).Validate() }, false},
		{"NOTE 缺 type", func() error { return (&NotePayload{ConvID: sptr("c")}).Validate() }, false},
		{"NOTE 齐全", func() error { return (&NotePayload{ConvID: sptr("c"), Type: sptr("read")}).Validate() }, true},
		// ---- STREAM_OPEN(0x30) ----
		{"STREAM_OPEN 缺 stream_id", func() error { return (&StreamOpenPayload{ServiceID: sptr("svc")}).Validate() }, false},
		{"STREAM_OPEN 缺 service_id", func() error { return (&StreamOpenPayload{StreamID: sptr("s1")}).Validate() }, false},
		{"STREAM_OPEN 齐全", func() error { return (&StreamOpenPayload{StreamID: sptr("s1"), ServiceID: sptr("svc")}).Validate() }, true},
		// ---- CLOSE(0x31) ----
		{"CLOSE 缺 stream_id", func() error { return (&ClosePayload{}).Validate() }, false},
		{"CLOSE 齐全", func() error { return (&ClosePayload{StreamID: sptr("s1")}).Validate() }, true},
		// ---- SVC_REG(0x90) ----
		{"SVC_REG 缺 node_id", func() error { return (&SvcRegPayload{}).Validate() }, false},
		{"SVC_REG 齐全", func() error { return (&SvcRegPayload{NodeID: sptr("n1")}).Validate() }, true},
		{"SVC_REG lan_relay 合法", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: "192.168.1.5:9443"}).Validate()
		}, true},
		{"SVC_REG lan_relay 255 字符通过", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: strings.Repeat("a", 255)}).Validate()
		}, true},
		{"SVC_REG lan_relay 256 字符超限", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: strings.Repeat("a", 256)}).Validate()
		}, false},
		{"SVC_REG lan_relay 含空白", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: "192.168.1.5 :9443"}).Validate()
		}, false},
		{"SVC_REG lan_relay 含控制符", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: "192.168.1.5\n:9443"}).Validate()
		}, false},
		// ---- LAN_AUTH_REQ(0x92) ----
		{"LAN_AUTH_REQ 缺 ticket", func() error { return (&LanAuthReqPayload{}).Validate() }, false},
		{"LAN_AUTH_REQ ticket 空串", func() error { return (&LanAuthReqPayload{Ticket: sptr("")}).Validate() }, false},
		{"LAN_AUTH_REQ 齐全", func() error { return (&LanAuthReqPayload{Ticket: sptr("t-1")}).Validate() }, true},
		{"LAN_AUTH_REQ ticket 256 字符通过", func() error {
			return (&LanAuthReqPayload{Ticket: sptr(strings.Repeat("a", 256))}).Validate()
		}, true},
		{"LAN_AUTH_REQ ticket 257 字符超限", func() error {
			return (&LanAuthReqPayload{Ticket: sptr(strings.Repeat("a", 257))}).Validate()
		}, false},
		// ---- LAN_AUTH_RESP(0x93) ----
		{"LAN_AUTH_RESP 缺 ok", func() error { return (&LanAuthRespPayload{}).Validate() }, false},
		{"LAN_AUTH_RESP 齐全", func() error { return (&LanAuthRespPayload{OK: bptr(true)}).Validate() }, true},
		{"LAN_AUTH_RESP ok=false 通过", func() error { return (&LanAuthRespPayload{OK: bptr(false)}).Validate() }, true},
		// ---- ACK(0x32) ----
		{"ACK 缺 rid_ref", func() error { return (&AckPayload{}).Validate() }, false},
		{"ACK 齐全", func() error { return (&AckPayload{RIDRef: u64ptr(1)}).Validate() }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNoPanic(t, tc.name, tc.fn)
			if tc.ok {
				if err != nil {
					t.Fatalf("%s: 期望通过,实际 %v", tc.name, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s: 期望报错,实际 nil", tc.name)
			}
		})
	}
}

// TestMsgMissingClientMsgID_ValidateIsBadFrame P0 定点回归:缺 client_msg_id
// 的 MSG 经 DecodeJSON 后 Validate 必须回 ErrBadFrame(而非放行到 handler panic)。
func TestMsgMissingClientMsgID_ValidateIsBadFrame(t *testing.T) {
	var p MsgPayload
	if err := jsonDecode(`{"conv_id":"c1","kind":"text","body":"x"}`, &p); err != nil {
		t.Fatalf("解码失败: %v", err)
	}
	if p.ClientMsgID != nil {
		t.Fatalf("前提不成立:client_msg_id 应为 nil")
	}
	err := validateNoPanic(t, "MSG 缺 client_msg_id", p.Validate)
	if !errors.Is(err, ErrBadFrame) {
		t.Fatalf("缺 client_msg_id 应 ErrBadFrame,实际 %v", err)
	}
}

// TestAuthPayloadNewFieldsRoundTrip 2C 新字段编解码与省略:
// password 携带 identifier(不序列化 email/code);email_code 携带 email/code
// (不序列化 identifier);两者经帧编解码往返后字段一致且 Validate 通过。
func TestAuthPayloadNewFieldsRoundTrip(t *testing.T) {
	v := int(Version)
	tests := []struct {
		name        string
		payload     AuthPayload
		wantPresent map[string]string
		wantAbsent  []string
	}{
		{
			name: "password+identifier",
			payload: AuthPayload{
				ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("d"),
				Identifier: "alice@example.com", Password: "pw",
			},
			wantPresent: map[string]string{"identifier": "alice@example.com"},
			wantAbsent:  []string{"email", "code"},
		},
		{
			name: "email_code",
			payload: AuthPayload{
				ProtoVersion: iptr(v), Method: sptr("email_code"), DeviceID: sptr("d"),
				Email: "alice@example.com", Code: "123456",
			},
			wantPresent: map[string]string{"email": "alice@example.com", "code": "123456"},
			wantAbsent:  []string{"identifier"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := MustJSONFrame(TypeAuth, 0, &tc.payload)
			var raw map[string]any
			if err := f.DecodeJSON(&raw); err != nil {
				t.Fatalf("载荷非合法 JSON 对象: %v", err)
			}
			for k, want := range tc.wantPresent {
				if got, ok := raw[k]; !ok || got != want {
					t.Fatalf("字段 %s 期望 %q,实际 %v(present=%v)", k, want, got, ok)
				}
			}
			for _, k := range tc.wantAbsent {
				if _, ok := raw[k]; ok {
					t.Fatalf("字段 %s 应省略,实际出现", k)
				}
			}
			var got AuthPayload
			if err := f.DecodeJSON(&got); err != nil {
				t.Fatalf("解码失败: %v", err)
			}
			if got.Identifier != tc.payload.Identifier || got.Email != tc.payload.Email || got.Code != tc.payload.Code {
				t.Fatalf("往返字段不一致: got=%+v", got)
			}
			if err := got.Validate(); err != nil {
				t.Fatalf("new fields should not break Validate: %v", err)
			}
		})
	}
}

// TestLanRelayPayloadRoundTrip LAN 转发新增字段/帧型编解码保真:
// STREAM_OPEN.lan_relay 与 SVC_REG.lan_relay 按 omitempty 省略零值;
// LAN_AUTH_REQ/RESP 往返字段一致且 Validate 通过。
func TestLanRelayPayloadRoundTrip(t *testing.T) {
	// STREAM_OPEN:lan_relay=true 出现,缺省省略。
	sid, svc := "s1", "node:echo"
	so := StreamOpenPayload{StreamID: &sid, ServiceID: &svc, LanRelay: true}
	f := MustJSONFrame(TypeStreamOpen, 1, &so)
	var raw map[string]any
	if err := f.DecodeJSON(&raw); err != nil {
		t.Fatal(err)
	}
	if raw["lan_relay"] != true {
		t.Fatalf("STREAM_OPEN.lan_relay 应序列化为 true,实际 %v", raw["lan_relay"])
	}
	var soOut StreamOpenPayload
	if err := f.DecodeJSON(&soOut); err != nil {
		t.Fatal(err)
	}
	if !soOut.LanRelay || soOut.StreamID == nil || *soOut.StreamID != sid {
		t.Fatalf("STREAM_OPEN 往返失真: %+v", soOut)
	}
	f2 := MustJSONFrame(TypeStreamOpen, 2, &StreamOpenPayload{StreamID: &sid, ServiceID: &svc})
	raw = nil
	if err := f2.DecodeJSON(&raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["lan_relay"]; ok {
		t.Fatal("STREAM_OPEN.lan_relay=false 应被 omitempty 省略")
	}

	// SVC_REG:节点 LAN 转发入口通告往返保真。
	nid := "n1"
	sr := SvcRegPayload{NodeID: &nid, LanRelay: "192.168.1.5:9443"}
	f = MustJSONFrame(TypeSvcReg, 3, &sr)
	raw = nil
	if err := f.DecodeJSON(&raw); err != nil {
		t.Fatal(err)
	}
	if raw["lan_relay"] != "192.168.1.5:9443" {
		t.Fatalf("SVC_REG.lan_relay 不符: %v", raw["lan_relay"])
	}
	var srOut SvcRegPayload
	if err := f.DecodeJSON(&srOut); err != nil {
		t.Fatal(err)
	}
	if srOut.LanRelay != sr.LanRelay || srOut.NodeID == nil || *srOut.NodeID != nid {
		t.Fatalf("SVC_REG 往返失真: %+v", srOut)
	}
	if err := srOut.Validate(); err != nil {
		t.Fatalf("SVC_REG lan_relay 往返后应通过 Validate: %v", err)
	}

	// LAN_AUTH_REQ:新 JSON 帧型(0x92)可编解码。
	tk := "t-abc"
	req := LanAuthReqPayload{Ticket: &tk}
	f = MustJSONFrame(TypeLanAuthReq, 4, &req)
	var reqOut LanAuthReqPayload
	if err := f.DecodeJSON(&reqOut); err != nil {
		t.Fatalf("LAN_AUTH_REQ 解码失败: %v", err)
	}
	if reqOut.Ticket == nil || *reqOut.Ticket != tk {
		t.Fatalf("LAN_AUTH_REQ 往返失真: %+v", reqOut)
	}
	if err := reqOut.Validate(); err != nil {
		t.Fatalf("LAN_AUTH_REQ Validate: %v", err)
	}

	// LAN_AUTH_RESP:新 JSON 帧型(0x93)可编解码(成功/失败两形态)。
	resp := LanAuthRespPayload{OK: bptr(true), ServiceID: "node:echo"}
	f = MustJSONFrame(TypeLanAuthResp, 5, &resp)
	var respOut LanAuthRespPayload
	if err := f.DecodeJSON(&respOut); err != nil {
		t.Fatalf("LAN_AUTH_RESP 解码失败: %v", err)
	}
	if respOut.OK == nil || !*respOut.OK || respOut.ServiceID != "node:echo" {
		t.Fatalf("LAN_AUTH_RESP 往返失真: %+v", respOut)
	}
	fail := LanAuthRespPayload{OK: bptr(false), Code: "ERR_SCOPE_DENIED", Message: "denied"}
	f = MustJSONFrame(TypeLanAuthResp, 6, &fail)
	raw = nil
	if err := f.DecodeJSON(&raw); err != nil {
		t.Fatal(err)
	}
	if raw["ok"] != false || raw["code"] != "ERR_SCOPE_DENIED" || raw["message"] != "denied" {
		t.Fatalf("LAN_AUTH_RESP 失败形态字段不符: %v", raw)
	}
}

// TestAuthPayloadLegacyClientCompat 旧客户端不带新字段:解码成功、新字段为空,
// 重新序列化不出现 identifier/email/code;method=email_code 在帧层也不校验 email/code。
func TestAuthPayloadLegacyClientCompat(t *testing.T) {
	const legacy = `{"proto_version":1,"method":"password","username":"alice","password":"pw","device_id":"d"}`
	var p AuthPayload
	if err := jsonDecode(legacy, &p); err != nil {
		t.Fatalf("旧客户端载荷解码失败: %v", err)
	}
	if p.Identifier != "" || p.Email != "" || p.Code != "" {
		t.Fatalf("旧载荷新字段应为空: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("旧载荷应通过 Validate: %v", err)
	}
	f := MustJSONFrame(TypeAuth, 0, &p)
	var raw map[string]any
	if err := f.DecodeJSON(&raw); err != nil {
		t.Fatalf("重编码载荷非合法 JSON: %v", err)
	}
	for _, k := range []string{"identifier", "email", "code"} {
		if _, ok := raw[k]; ok {
			t.Fatalf("旧客户端序列化不应出现 %s", k)
		}
	}
	if err := (&AuthPayload{
		ProtoVersion: iptr(int(Version)), Method: sptr("email_code"), DeviceID: sptr("d"),
	}).Validate(); err != nil {
		t.Fatalf("Validate 不校验 method 专属必填(email_code 缺 email/code 应通过帧层): %v", err)
	}
}
