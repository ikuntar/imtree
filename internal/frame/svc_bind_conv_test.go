// svc_bind_conv_test.go:v1.1 可选字段 bind_conv 的帧层回归 —— 有值时 JSON
// 往返回原型,无值(旧节点/v1 载荷)时字段被 omitempty 省略,旧载荷解码为空串。
package frame

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestSvcEntryBindConvRoundTrip 带 bind_conv 的条目 JSON 往返:编码带字段、
// 解码回原值;嵌在 SVC_REG 信封里同样成立(线上形态)。
func TestSvcEntryBindConvRoundTrip(t *testing.T) {
	e := SvcEntry{ID: "node:webdav", Name: "webdav", Proto: "tcp", BindConv: "c-1"}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("编码: %v", err)
	}
	if !strings.Contains(string(b), `"bind_conv":"c-1"`) {
		t.Fatalf("编码应含 bind_conv=c-1,实际 %s", b)
	}
	var back SvcEntry
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("解码: %v", err)
	}
	if back.BindConv != "c-1" || back.ID != e.ID || back.Proto != e.Proto {
		t.Fatalf("往返不一致: %+v", back)
	}

	// 信封形态:SVC_REG 的服务条目同样带得出该字段(节点 → 云端路径)。
	nid := "n1"
	p := SvcRegPayload{NodeID: &nid, Services: []SvcEntry{e}}
	pb, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("编码信封: %v", err)
	}
	if !strings.Contains(string(pb), `"bind_conv":"c-1"`) {
		t.Fatalf("SVC_REG 信封应含 bind_conv,实际 %s", pb)
	}
	var pBack SvcRegPayload
	if err := json.Unmarshal(pb, &pBack); err != nil {
		t.Fatalf("解码信封: %v", err)
	}
	if len(pBack.Services) != 1 || pBack.Services[0].BindConv != "c-1" {
		t.Fatalf("信封往返不一致: %+v", pBack)
	}
}

// TestSvcEntryBindConvOmitted 空值不输出(omitempty):v1 客户端/旧节点的帧字节
// 形态不变;显式空串与字段缺省等价。
func TestSvcEntryBindConvOmitted(t *testing.T) {
	for _, tc := range []struct {
		name string
		ent  SvcEntry
	}{
		{"字段缺省", SvcEntry{ID: "node:a", Proto: "tcp"}},
		{"显式空串", SvcEntry{ID: "node:a", Proto: "tcp", BindConv: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.ent)
			if err != nil {
				t.Fatalf("编码: %v", err)
			}
			if strings.Contains(string(b), "bind_conv") {
				t.Fatalf("空值不应输出 bind_conv,实际 %s", b)
			}
		})
	}

	// 向后兼容:旧载荷(无该字段)解码为空串,不报错。
	var e SvcEntry
	if err := json.Unmarshal([]byte(`{"id":"node:a","proto":"tcp","desc":"旧"}`), &e); err != nil {
		t.Fatalf("解码旧载荷: %v", err)
	}
	if e.ID != "node:a" || e.BindConv != "" {
		t.Fatalf("旧载荷应解出空 BindConv,实际 %+v", e)
	}
}
