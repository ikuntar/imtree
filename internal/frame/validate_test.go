// validate_test.go:帧层 Validate 必填/词表/方向的回归与 fuzz(审计 D2 清单 #15)。
// 覆盖 Auth/Msg/Pull/Note/StreamOpen/Close/SvcReg 全部 Validate(并顺带
// AuthOK/Err/MsgAck/Ack),逐必填字段置空/nil 断言 ErrBadFrame;词表负例、
// 客户端 MSG 带 seq 拒(edit 例外)、版本不符;fuzz 断言任意随机 JSON 下
// Validate 不 panic 且「必填缺失恒非 nil 错」(fail-closed)。
//
// 复用同包 types_test.go 的 sptr/iptr/i64ptr/u64ptr/validateNoPanic。
package frame

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// ptrNonEmpty 判 *string 非 nil 且非空(必填字符串字段的通过条件)。
func ptrNonEmpty(s *string) bool { return s != nil && *s != "" }

// ---------------------------------------------------------------- 表驱动回归

func TestFrameValidateRequiredFields(t *testing.T) {
	v := int(Version)

	cases := []struct {
		name string
		fn   func() error
		want error // nil = 期望通过;非 nil = 期望 errors.Is 命中
	}{
		// ---------------- AUTH(0x01):proto_version/method/device_id ----------------
		{"AUTH 齐全", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("d")}).Validate()
		}, nil},
		{"AUTH 缺 proto_version", func() error {
			return (&AuthPayload{Method: sptr("password"), DeviceID: sptr("d")}).Validate()
		}, ErrBadFrame},
		{"AUTH 缺 method", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), DeviceID: sptr("d")}).Validate()
		}, ErrBadFrame},
		{"AUTH method 空串", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr(""), DeviceID: sptr("d")}).Validate()
		}, ErrBadFrame},
		{"AUTH 缺 device_id", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password")}).Validate()
		}, ErrBadFrame},
		{"AUTH device_id 空串", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("")}).Validate()
		}, ErrBadFrame},
		{"AUTH device_id 64 字符通过", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr(strings.Repeat("a", 64))}).Validate()
		}, nil},
		{"AUTH device_id node:n1 通过", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("node_cert"), DeviceID: sptr("node:n1")}).Validate()
		}, nil},
		{"AUTH device_id 65 字符超限", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr(strings.Repeat("a", 65))}).Validate()
		}, ErrBadFrame},
		{"AUTH device_id 含空格", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("dev 1")}).Validate()
		}, ErrBadFrame},
		{"AUTH device_id 含 NUL", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("dev\x001")}).Validate()
		}, ErrBadFrame},
		{"AUTH device_id 含换行", func() error {
			return (&AuthPayload{ProtoVersion: iptr(v), Method: sptr("password"), DeviceID: sptr("dev\n1")}).Validate()
		}, ErrBadFrame},
		{"AUTH version 0", func() error {
			return (&AuthPayload{ProtoVersion: iptr(0), Method: sptr("password"), DeviceID: sptr("d")}).Validate()
		}, ErrVersionMismatch},
		{"AUTH version 2 不符", func() error {
			return (&AuthPayload{ProtoVersion: iptr(2), Method: sptr("password"), DeviceID: sptr("d")}).Validate()
		}, ErrVersionMismatch},

		// ---------------- MSG(0x10):conv_id/kind/client_msg_id + seq 方向 ----------------
		{"MSG 齐全", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), ClientMsgID: sptr("m1"), Kind: sptr("text")}).Validate()
		}, nil},
		{"MSG 缺 conv_id", func() error {
			return (&MsgPayload{ClientMsgID: sptr("m1"), Kind: sptr("text")}).Validate()
		}, ErrBadFrame},
		{"MSG conv_id 空串", func() error {
			return (&MsgPayload{ConvID: sptr(""), ClientMsgID: sptr("m1"), Kind: sptr("text")}).Validate()
		}, ErrBadFrame},
		{"MSG 缺 kind", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), ClientMsgID: sptr("m1")}).Validate()
		}, ErrBadFrame},
		{"MSG kind 非白名单", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), ClientMsgID: sptr("m1"), Kind: sptr("hack")}).Validate()
		}, ErrBadFrame},
		{"MSG 缺 client_msg_id", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), Kind: sptr("text")}).Validate()
		}, ErrBadFrame},
		{"MSG client_msg_id 空串", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), ClientMsgID: sptr(""), Kind: sptr("text")}).Validate()
		}, ErrBadFrame},
		{"MSG 客户端携带 seq 拒", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), ClientMsgID: sptr("m1"), Kind: sptr("text"), Seq: u64ptr(7)}).Validate()
		}, ErrBadFrame},
		{"MSG kind=edit 已移除(旧编辑帧形状)", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), Kind: sptr("edit"), Seq: u64ptr(42)}).Validate()
		}, ErrBadFrame},
		{"MSG kind=edit 已移除(带 client_msg_id)", func() error {
			return (&MsgPayload{ConvID: sptr("c1"), ClientMsgID: sptr("m1"), Kind: sptr("edit")}).Validate()
		}, ErrBadFrame},

		// ---------------- PULL(0x12):conv_id/since_seq ----------------
		{"PULL 齐全", func() error {
			return (&PullPayload{ConvID: sptr("c1"), SinceSeq: u64ptr(1)}).Validate()
		}, nil},
		{"PULL 缺 conv_id", func() error {
			return (&PullPayload{SinceSeq: u64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"PULL 缺 since_seq", func() error {
			return (&PullPayload{ConvID: sptr("c1")}).Validate()
		}, ErrBadFrame},

		// ---------------- NOTE(0x20):conv_id/type 词表 ----------------
		{"NOTE 齐全", func() error {
			return (&NotePayload{ConvID: sptr("c1"), Type: sptr("read")}).Validate()
		}, nil},
		{"NOTE 缺 conv_id", func() error {
			return (&NotePayload{Type: sptr("read")}).Validate()
		}, ErrBadFrame},
		{"NOTE 缺 type", func() error {
			return (&NotePayload{ConvID: sptr("c1")}).Validate()
		}, ErrBadFrame},
		{"NOTE 未知 type 放行(§2.2 忽略+ACK,由 api 层处理)", func() error {
			return (&NotePayload{ConvID: sptr("c1"), Type: sptr("evil")}).Validate()
		}, nil},
		{"NOTE type 空串拒", func() error {
			return (&NotePayload{ConvID: sptr("c1"), Type: sptr("")}).Validate()
		}, ErrBadFrame},

		// ---------------- STREAM_OPEN(0x30):stream_id/service_id ----------------
		{"STREAM_OPEN 齐全", func() error {
			return (&StreamOpenPayload{StreamID: sptr("s1"), ServiceID: sptr("svc1")}).Validate()
		}, nil},
		{"STREAM_OPEN 缺 stream_id", func() error {
			return (&StreamOpenPayload{ServiceID: sptr("svc1")}).Validate()
		}, ErrBadFrame},
		{"STREAM_OPEN stream_id 空串", func() error {
			return (&StreamOpenPayload{StreamID: sptr(""), ServiceID: sptr("svc1")}).Validate()
		}, ErrBadFrame},
		{"STREAM_OPEN 缺 service_id", func() error {
			return (&StreamOpenPayload{StreamID: sptr("s1")}).Validate()
		}, ErrBadFrame},

		// ---------------- CLOSE(0x31):stream_id ----------------
		{"CLOSE 齐全", func() error {
			return (&ClosePayload{StreamID: sptr("s1")}).Validate()
		}, nil},
		{"CLOSE 缺 stream_id", func() error {
			return (&ClosePayload{}).Validate()
		}, ErrBadFrame},
		{"CLOSE stream_id 空串", func() error {
			return (&ClosePayload{StreamID: sptr("")}).Validate()
		}, ErrBadFrame},

		// ---------------- SVC_REG(0x90):node_id ----------------
		{"SVC_REG 齐全", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1")}).Validate()
		}, nil},
		{"SVC_REG 缺 node_id", func() error {
			return (&SvcRegPayload{}).Validate()
		}, ErrBadFrame},
		{"SVC_REG node_id 空串", func() error {
			return (&SvcRegPayload{NodeID: sptr("")}).Validate()
		}, ErrBadFrame},
		{"SVC_REG owner 合法", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), Owner: "u-owner"}).Validate()
		}, nil},
		{"SVC_REG owner 过长", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), Owner: strings.Repeat("a", 129)}).Validate()
		}, ErrBadFrame},
		{"SVC_REG owner 含控制符", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), Owner: "u\nowner"}).Validate()
		}, ErrBadFrame},
		{"SVC_REG lan_relay 合法", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: "192.168.1.5:9443"}).Validate()
		}, nil},
		{"SVC_REG lan_relay 过长", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: strings.Repeat("a", 256)}).Validate()
		}, ErrBadFrame},
		{"SVC_REG lan_relay 含空白", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: "192.168.1.5 :9443"}).Validate()
		}, ErrBadFrame},
		{"SVC_REG lan_relay 含控制符", func() error {
			return (&SvcRegPayload{NodeID: sptr("n1"), LanRelay: "192.168.1.5\n:9443"}).Validate()
		}, ErrBadFrame},

		// ---------------- LAN_AUTH_REQ(0x92)/LAN_AUTH_RESP(0x93) ----------------
		{"LAN_AUTH_REQ 齐全", func() error {
			return (&LanAuthReqPayload{Ticket: sptr("t-1")}).Validate()
		}, nil},
		{"LAN_AUTH_REQ 缺 ticket", func() error {
			return (&LanAuthReqPayload{}).Validate()
		}, ErrBadFrame},
		{"LAN_AUTH_REQ ticket 空串", func() error {
			return (&LanAuthReqPayload{Ticket: sptr("")}).Validate()
		}, ErrBadFrame},
		{"LAN_AUTH_REQ ticket 过长", func() error {
			return (&LanAuthReqPayload{Ticket: sptr(strings.Repeat("a", 257))}).Validate()
		}, ErrBadFrame},
		{"LAN_AUTH_RESP 齐全", func() error {
			ok := true
			return (&LanAuthRespPayload{OK: &ok, ServiceID: "node:echo"}).Validate()
		}, nil},
		{"LAN_AUTH_RESP ok=false 通过", func() error {
			ok := false
			return (&LanAuthRespPayload{OK: &ok, Code: "ERR_SCOPE_DENIED"}).Validate()
		}, nil},
		{"LAN_AUTH_RESP 缺 ok", func() error {
			return (&LanAuthRespPayload{}).Validate()
		}, ErrBadFrame},

		// ---------------- 顺带覆盖其余 *Payload 的 Validate ----------------
		{"AUTH_OK 齐全", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), ExpiresAt: sptr("t"),
				MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, nil},
		{"AUTH_OK 缺 session_id", func() error {
			return (&AuthOKPayload{UserID: sptr("u"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, ErrBadFrame},
		{"AUTH_OK 缺 user_id", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, ErrBadFrame},
		{"AUTH_OK 缺 expires_at", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), MaxFrameBytes: i64ptr(1), HeartbeatInterval: iptr(1)}).Validate()
		}, ErrBadFrame},
		{"AUTH_OK 缺 max_frame_bytes", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), ExpiresAt: sptr("t"), HeartbeatInterval: iptr(1)}).Validate()
		}, ErrBadFrame},
		{"AUTH_OK 缺 heartbeat_interval", func() error {
			return (&AuthOKPayload{SessionID: sptr("s"), UserID: sptr("u"), ExpiresAt: sptr("t"), MaxFrameBytes: i64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"ERR 齐全", func() error {
			return (&ErrPayload{Code: sptr("ERR_INTERNAL")}).Validate()
		}, nil},
		{"ERR 缺 code", func() error {
			return (&ErrPayload{}).Validate()
		}, ErrBadFrame},
		{"MSG_ACK 齐全", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("m1"), Seq: u64ptr(1), ConvID: sptr("c1"),
				Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, nil},
		{"MSG_ACK 缺 client_msg_id", func() error {
			return (&MsgAckPayload{Seq: u64ptr(1), ConvID: sptr("c1"), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"MSG_ACK 缺 seq", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("m1"), ConvID: sptr("c1"), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"MSG_ACK 缺 conv_id", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("m1"), Seq: u64ptr(1), Status: sptr("ok"), MsgTs: i64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"MSG_ACK 缺 status", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("m1"), Seq: u64ptr(1), ConvID: sptr("c1"), MsgTs: i64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"MSG_ACK status 非 ok|duplicate", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("m1"), Seq: u64ptr(1), ConvID: sptr("c1"),
				Status: sptr("nope"), MsgTs: i64ptr(1)}).Validate()
		}, ErrBadFrame},
		{"MSG_ACK 缺 msg_ts", func() error {
			return (&MsgAckPayload{ClientMsgID: sptr("m1"), Seq: u64ptr(1), ConvID: sptr("c1"), Status: sptr("ok")}).Validate()
		}, ErrBadFrame},
		{"ACK 齐全", func() error {
			return (&AckPayload{RIDRef: u64ptr(1)}).Validate()
		}, nil},
		{"ACK 缺 rid_ref", func() error {
			return (&AckPayload{}).Validate()
		}, ErrBadFrame},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNoPanic(t, tc.name, tc.fn)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("%s: 期望通过,实际 %v", tc.name, err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s: 期望 %v,实际 %v", tc.name, tc.want, err)
			}
		})
	}
}

// ---------------------------------------------------------------- fuzz

// 各 *Payload 的「必填满足」判据,严格镜像 Validate 的通过条件;用于 fuzz 断言
// 「必填缺失 ⇒ 恒非 nil 错」(fail-closed,杜绝缺字段直达 handler 的 nil 解引用)。

func authReqOK(p *AuthPayload) bool {
	return p.ProtoVersion != nil && *p.ProtoVersion == int(Version) &&
		ptrNonEmpty(p.Method) && p.DeviceID != nil && validDeviceID(*p.DeviceID)
}

func authOKReqOK(p *AuthOKPayload) bool {
	return ptrNonEmpty(p.SessionID) && ptrNonEmpty(p.UserID) && ptrNonEmpty(p.ExpiresAt) &&
		p.MaxFrameBytes != nil && p.HeartbeatInterval != nil
}

func msgReqOK(p *MsgPayload) bool {
	if p.ConvID == nil || *p.ConvID == "" || p.Kind == nil || !msgKinds[*p.Kind] {
		return false
	}
	return ptrNonEmpty(p.ClientMsgID) && p.Seq == nil // 发送方向禁带 seq
}

func msgAckReqOK(p *MsgAckPayload) bool {
	return ptrNonEmpty(p.ClientMsgID) && p.Seq != nil && ptrNonEmpty(p.ConvID) &&
		p.Status != nil && (*p.Status == "ok" || *p.Status == "duplicate") && p.MsgTs != nil
}

func errReqOK(p *ErrPayload) bool { return p.Code != nil && *p.Code != "" }

func pullReqOK(p *PullPayload) bool { return ptrNonEmpty(p.ConvID) && p.SinceSeq != nil }

func noteReqOK(p *NotePayload) bool {
	// type 值不做白名单硬拒(未知 enum=忽略+ACK),只要求出现且非空。
	return ptrNonEmpty(p.ConvID) && p.Type != nil && *p.Type != ""
}

func streamOpenReqOK(p *StreamOpenPayload) bool {
	return ptrNonEmpty(p.StreamID) && ptrNonEmpty(p.ServiceID)
}

func closeReqOK(p *ClosePayload) bool { return ptrNonEmpty(p.StreamID) }

func ackReqOK(p *AckPayload) bool { return p.RIDRef != nil }

func svcRegReqOK(p *SvcRegPayload) bool {
	return ptrNonEmpty(p.NodeID) && validLanRelayAddr(p.LanRelay)
}

func lanAuthReqReqOK(p *LanAuthReqPayload) bool {
	return p.Ticket != nil && *p.Ticket != "" && len(*p.Ticket) <= 256
}

func lanAuthRespReqOK(p *LanAuthRespPayload) bool { return p.OK != nil }

// FuzzFrameValidate:把任意 JSON 字节喂给每个 *Payload 的 Validate,断言
// ①不 panic;②必填缺失(判据为 false)时 Validate 必返回非 nil 错(fail-closed)。
// 常规 go test 只跑种子语料;go test -fuzz=FuzzFrameValidate 走随机探索。
func FuzzFrameValidate(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"proto_version":1,"method":"password","device_id":"d1"}`),
		[]byte(`{"proto_version":2,"method":"password","device_id":"d1"}`),
		[]byte(`{"conv_id":"c1","client_msg_id":"m1","kind":"text"}`),
		[]byte(`{"conv_id":"c1","kind":"edit","seq":42}`),
		[]byte(`{"conv_id":"c1","client_msg_id":"m1","kind":"text","seq":5}`),
		[]byte(`{"conv_id":"c1","kind":"hack"}`),
		[]byte(`{"conv_id":"c1","type":"read"}`),
		[]byte(`{"conv_id":"c1","type":"evil"}`),
		[]byte(`{"conv_id":"c1","since_seq":1}`),
		[]byte(`{"stream_id":"s1","service_id":"svc1"}`),
		[]byte(`{"stream_id":"s1"}`),
		[]byte(`{"node_id":"n1","services":[]}`),
		[]byte(`{"node_id":"n1","services":[],"lan_relay":"192.168.1.5:9443"}`),
		[]byte(`{"ticket":"t-1"}`),
		[]byte(`{"ok":true,"service_id":"node:echo"}`),
		[]byte(`{"session_id":"s","user_id":"u","expires_at":"t","max_frame_bytes":1,"heartbeat_interval":1}`),
		[]byte(`{"conv_id":"c1","client_msg_id":"m1","seq":1,"status":"ok","msg_ts":1}`),
		[]byte(`{"code":"ERR_INTERNAL"}`),
		[]byte(`{"rid_ref":1}`),
		[]byte(`not json`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		check := func(name string, reqOK bool, validate func() error) {
			err := validateNoPanic(t, name, validate)
			if !reqOK && err == nil {
				t.Fatalf("%s: 必填缺失但 Validate 放行(nil),未 fail-closed;input=%q", name, data)
			}
		}

		var auth AuthPayload
		if json.Unmarshal(data, &auth) == nil {
			check("AUTH", authReqOK(&auth), auth.Validate)
		}
		var authOK AuthOKPayload
		if json.Unmarshal(data, &authOK) == nil {
			check("AUTH_OK", authOKReqOK(&authOK), authOK.Validate)
		}
		var msg MsgPayload
		if json.Unmarshal(data, &msg) == nil {
			check("MSG", msgReqOK(&msg), msg.Validate)
		}
		var msgAck MsgAckPayload
		if json.Unmarshal(data, &msgAck) == nil {
			check("MSG_ACK", msgAckReqOK(&msgAck), msgAck.Validate)
		}
		var pull PullPayload
		if json.Unmarshal(data, &pull) == nil {
			check("PULL", pullReqOK(&pull), pull.Validate)
		}
		var note NotePayload
		if json.Unmarshal(data, &note) == nil {
			check("NOTE", noteReqOK(&note), note.Validate)
		}
		var so StreamOpenPayload
		if json.Unmarshal(data, &so) == nil {
			check("STREAM_OPEN", streamOpenReqOK(&so), so.Validate)
		}
		var cl ClosePayload
		if json.Unmarshal(data, &cl) == nil {
			check("CLOSE", closeReqOK(&cl), cl.Validate)
		}
		var ack AckPayload
		if json.Unmarshal(data, &ack) == nil {
			check("ACK", ackReqOK(&ack), ack.Validate)
		}
		var sr SvcRegPayload
		if json.Unmarshal(data, &sr) == nil {
			check("SVC_REG", svcRegReqOK(&sr), sr.Validate)
		}
		var lr LanAuthReqPayload
		if json.Unmarshal(data, &lr) == nil {
			check("LAN_AUTH_REQ", lanAuthReqReqOK(&lr), lr.Validate)
		}
		var lresp LanAuthRespPayload
		if json.Unmarshal(data, &lresp) == nil {
			check("LAN_AUTH_RESP", lanAuthRespReqOK(&lresp), lresp.Validate)
		}
		var e ErrPayload
		if json.Unmarshal(data, &e) == nil {
			check("ERR", errReqOK(&e), e.Validate)
		}
	})
}
