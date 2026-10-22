// svc_bind_conv_test.go:节点侧服务绑群(v1.1 bind_conv)的 SVC_REG 载荷回归 ——
// SvcBinds 命中即带 bind_conv;未配置/空值时不发该字段(帧字节与 v1 一致);
// 环境变量 IMTREE_SVC_BINDS(JSON)在 SvcBinds 为空时生效。
package noded

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"imtree/internal/frame"
)

// captureSvcReg 走 net.Pipe 直调 svcReg:假云端收 SVC_REG → 回 ACK → 交回
// 解码后的载荷与原始 JSON(原始串用于断言 omitempty 是否生效)。
func captureSvcReg(t *testing.T, n *NodeCore) (frame.SvcRegPayload, string) {
	t.Helper()
	ctrl, peer := net.Pipe()
	defer ctrl.Close()
	type result struct {
		p   frame.SvcRegPayload
		raw string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		f, err := frame.ReadFrame(peer)
		if err != nil {
			ch <- result{err: err}
			return
		}
		if f.Type != frame.TypeSvcReg {
			ch <- result{err: errors.New("期望 SVC_REG 帧")}
			return
		}
		var p frame.SvcRegPayload
		if err := f.DecodeJSON(&p); err != nil {
			ch <- result{err: err}
			return
		}
		ref, ok := uint64(f.RID), true
		if werr := frame.WriteFrame(peer, frame.MustJSONFrame(frame.TypeAck, f.RID,
			frame.AckPayload{RIDRef: &ref, OK: &ok})); werr != nil {
			ch <- result{err: werr}
			return
		}
		ch <- result{p: p, raw: string(f.Payload)}
	}()
	if err := n.svcReg(ctrl, &ridRef{}); err != nil {
		t.Fatalf("svcReg 失败: %v", err)
	}
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatal(res.err)
		}
		return res.p, res.raw
	case <-time.After(5 * time.Second):
		t.Fatal("等待 SVC_REG 载荷超时")
		return frame.SvcRegPayload{}, ""
	}
}

// TestSvcRegBindConv SVC_REG 按服务带 bind_conv;空值=字段省略(向后兼容)。
func TestSvcRegBindConv(t *testing.T) {
	cases := []struct {
		name  string
		binds map[string]string
		env   string            // IMTREE_SVC_BINDS(空=不设)
		want  map[string]string // service_id → 期望 bind_conv(""=应省略)
	}{
		{
			name:  "显式绑定按服务下发",
			binds: map[string]string{"node:a": "c-1", "node:b": "c-2"},
			want:  map[string]string{"node:a": "c-1", "node:b": "c-2"},
		},
		{
			name:  "仅部分服务绑定",
			binds: map[string]string{"node:a": "c-1"},
			want:  map[string]string{"node:a": "c-1", "node:b": ""},
		},
		{
			name:  "空串视为不绑",
			binds: map[string]string{"node:a": "  ", "node:b": ""},
			want:  map[string]string{"node:a": "", "node:b": ""},
		},
		{
			name: "未配置全不绑(v1 行为)",
			want: map[string]string{"node:a": "", "node:b": ""},
		},
		{
			name: "环境变量兜底",
			env:  `{"node:b":"c-env"}`,
			want: map[string]string{"node:a": "", "node:b": "c-env"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("IMTREE_SVC_BINDS", tc.env) // 空串=显式清空,避免宿主环境串味
			n := &NodeCore{
				NodeID: "n-test", Username: "svc-node", Password: "pw",
				Services: map[string]string{"node:a": "127.0.0.1:1", "node:b": "127.0.0.1:2"},
				SvcBinds: tc.binds,
				Logger:   discardLogger(),
			}
			p, raw := captureSvcReg(t, n)
			if len(p.Services) != 2 {
				t.Fatalf("应注册 2 条服务,实际 %d", len(p.Services))
			}
			bound := 0
			for _, e := range p.Services {
				want, known := tc.want[e.ID]
				if !known {
					t.Errorf("出现意外服务 %s", e.ID)
					continue
				}
				if e.BindConv != want {
					t.Errorf("%s bind_conv 应为 %q,实际 %q", e.ID, want, e.BindConv)
				}
				if want != "" {
					bound++
				}
			}
			// omitempty:原始帧里 bind_conv 只应出现在确实绑定的条目上。
			if got := strings.Count(raw, `"bind_conv"`); got != bound {
				t.Fatalf("原始载荷含 %d 个 bind_conv,期望 %d(空值必须省略)\n%s", got, bound, raw)
			}
		})
	}
}

// TestSvcBindsPrefersExplicitField 显式 SvcBinds 优先于环境变量(装配处已解析的
// 配置不该被环境串覆盖)。
func TestSvcBindsPrefersExplicitField(t *testing.T) {
	t.Setenv("IMTREE_SVC_BINDS", `{"node:a":"c-env"}`)
	n := &NodeCore{NodeID: "n-test", Services: map[string]string{"node:a": "127.0.0.1:1"},
		SvcBinds: map[string]string{"node:a": "c-field"}, Logger: discardLogger()}
	p, _ := captureSvcReg(t, n)
	if len(p.Services) != 1 || p.Services[0].BindConv != "c-field" {
		t.Fatalf("显式配置应优先,实际 %+v", p.Services)
	}
}

// TestSvcBindsEnvInvalidDegrades 非法 IMTREE_SVC_BINDS:按「不绑会话」处理(注册
// 不得因可选增强的坏配置而失败)。
func TestSvcBindsEnvInvalidDegrades(t *testing.T) {
	t.Setenv("IMTREE_SVC_BINDS", "node:a=c-1") // 非 JSON
	n := &NodeCore{NodeID: "n-test", Services: map[string]string{"node:a": "127.0.0.1:1"},
		Logger: discardLogger()}
	p, raw := captureSvcReg(t, n)
	if len(p.Services) != 1 || p.Services[0].BindConv != "" {
		t.Fatalf("非法配置应退化为不绑,实际 %+v", p.Services)
	}
	if strings.Contains(raw, "bind_conv") {
		t.Fatalf("退化为不绑后不应出现 bind_conv: %s", raw)
	}
}
