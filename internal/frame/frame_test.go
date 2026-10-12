// 帧层协议一致性测试(对照 PROTOCOL §8 TV-11:字节级全等/2 进 2 出不粘不拆/容错语义)。
package frame

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestTV11ByteExact TV-11:同一样本序列化字节全等——长度前缀含头不含己、大端,
// 任何小端实现即 FAIL(§8 TV-11 判定)。
func TestTV11ByteExact(t *testing.T) {
	p := PingPayload{Nonce: "a"}
	f := MustJSONFrame(TypePing, 0x0000002A, p)
	got := f.Bytes()
	// 前缀 00 00 00 15(=8B 头+13B 载荷)+ 头 01 F0 00 00 00 00 00 2A + {"nonce":"a"}
	want, err := hex.DecodeString("00000015" + "01f000000000002a" + "7b226e6f6e6365223a2261227d")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("字节不全等:\n got %x\nwant %x", got, want)
	}
}

// TestRoundTripStickySplit TV-11:两段一读与逐字节慢读都得原帧(帧边界自描述,不粘不拆)。
func TestRoundTripStickySplit(t *testing.T) {
	f1 := MustJSONFrame(TypePing, 1, PingPayload{Nonce: "one"})
	f2 := MustJSONFrame(TypePong, 2, PongPayload{Nonce: "two"})
	stream := append(f1.Bytes(), f2.Bytes()...)

	// 一次读整段 → 连续解出两帧
	r := bytes.NewReader(stream)
	for i, want := range []*Frame{f1, f2} {
		got, err := ReadFrame(r)
		if err != nil {
			t.Fatalf("第 %d 帧: %v", i+1, err)
		}
		if got.RID != want.RID || !bytes.Equal(got.Payload, want.Payload) {
			t.Fatalf("第 %d 帧内容不符", i+1)
		}
	}

	// 逐字节慢读(模拟粘包/半包到达)
	r2 := &slowReader{data: stream}
	for i := 0; i < 2; i++ {
		if _, err := ReadFrame(r2); err != nil {
			t.Fatalf("慢读第 %d 帧: %v", i+1, err)
		}
	}
	if _, err := ReadFrame(r2); !errors.Is(err, io.EOF) {
		t.Fatalf("流末应 io.EOF,得到 %v", err)
	}
}

type slowReader struct {
	data []byte
	off  int
}

func (s *slowReader) Read(p []byte) (int, error) {
	if s.off >= len(s.data) {
		return 0, io.EOF
	}
	p[0] = s.data[s.off] // 每次只吐 1 字节
	s.off++
	return 1, nil
}

// TestBadFrameSemantics §7 容错铁律:长度前缀非法/帧体截断=ErrBadFrame(断连),
// 超限=ErrFrameToo_LARGE(断连);JSON 语法错=ErrBadFrame。
func TestBadFrameSemantics(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"前缀小于帧头", []byte{0, 0, 0, 4}, ErrBadFrame},
		{"前缀超限", []byte{0x02, 0, 0, 0}, ErrFrameTooLarge},
		{"帧体截断", append([]byte{0, 0, 0, 20}, make([]byte, 5)...), ErrBadFrame},
	}
	for _, c := range cases {
		if _, err := ReadFrame(bytes.NewReader(c.in)); !errors.Is(err, c.want) {
			t.Errorf("%s: 期望 %v,得到 %v", c.name, c.want, err)
		}
	}

	// JSON 语法错
	bad := MustJSONFrame(TypeMsg, 1, PingPayload{})
	bad.Payload = []byte("{坏的")
	var v MsgPayload
	if err := bad.DecodeJSON(&v); !errors.Is(err, ErrBadFrame) {
		t.Errorf("JSON 语法错应 ErrBadFrame,得到 %v", err)
	}

	// 版本不符
	raw := MustJSONFrame(TypePing, 1, PingPayload{}).Bytes()
	raw[4] = 0x09 // 帧头 ver 位
	if _, err := ReadFrame(bytes.NewReader(raw)); !errors.Is(err, ErrVersionMismatch) {
		t.Errorf("ver 不符应 ErrVersionMismatch,得到 %v", err)
	}
}

// TestJSONRoundTrip 代表帧结构体序列化-反序列化字段保真(含 MSG 不带 seq 的防御)。
func TestJSONRoundTrip(t *testing.T) {
	kind := "text"
	cm := "uuid-1"
	cv := "c1"
	body := "你好,世界"
	m := MustJSONFrame(TypeMsg, 7, MsgPayload{ConvID: &cv, ClientMsgID: &cm, Kind: &kind, Body: body})
	var out MsgPayload
	if err := m.DecodeJSON(&out); err != nil {
		t.Fatal(err)
	}
	if out.ConvID == nil || *out.ConvID != cv || out.Body != body || out.Seq != nil {
		t.Fatalf("字段保真失败: %+v", out)
	}
	// 客户端携带 seq → 非法
	var bad MsgPayload
	if err := jsonDecode(`{"conv_id":"c","client_msg_id":"u","kind":"text","seq":5}`, &bad); err == nil {
		if e := bad.Validate(); e == nil || !errors.Is(e, ErrBadFrame) {
			t.Errorf("携带 seq 应 ErrBadFrame,得到 %v", e)
		}
	}
}

// jsonDecode 测试辅助:从原始 JSON 字符串解帧载荷。
func jsonDecode(s string, v any) error {
	f := &Frame{Header: Header{Ver: Version, Type: TypeMsg}, Payload: []byte(s)}
	return f.DecodeJSON(v)
}

var _ = strings.TrimSpace // 保留 strings 导入位(后续向量用)
