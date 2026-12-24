// main_test.go:imtree-node 共享目录声明的纯函数回归(不启动进程、不碰网络)。
package main

import (
	"encoding/json"
	"strings"
	"testing"

	"imtree/internal/frame"
	"imtree/internal/noded"
)

// TestResolveSharesNone 文件与 env 皆空 → 不声明(nil → 帧里省略 shares)。
func TestResolveSharesNone(t *testing.T) {
	got, err := resolveShares(nil, "")
	if err != nil {
		t.Fatalf("无配置不应报错: %v", err)
	}
	if got != nil {
		t.Fatalf("无配置应返回 nil(不声明),实际 %+v", got)
	}
	if got, err := resolveShares(nil, "   "); err != nil || got != nil {
		t.Fatalf("空白 env 应按未设置处理,got=%+v err=%v", got, err)
	}
}

// TestResolveSharesFromFileJSON 文件 shares 数组(含 bind_conv)经 fileConfig 解码后按序装配。
func TestResolveSharesFromFileJSON(t *testing.T) {
	const raw = `{
		"node_id": "n-1",
		"shares": [
			{"name": " docs ", "path": "/srv/docs", "bind_conv": "c-abc"},
			{"name": "media", "path": "/srv/media"}
		]
	}`
	var fc fileConfig
	if err := json.Unmarshal([]byte(raw), &fc); err != nil {
		t.Fatalf("fileConfig 解码 shares 失败: %v", err)
	}
	got, err := resolveShares(fc.Shares, "")
	if err != nil {
		t.Fatalf("解析文件 shares 失败: %v", err)
	}
	want := []frame.SvcShare{
		{Name: "docs", Path: "/srv/docs", BindConv: "c-abc"},
		{Name: "media", Path: "/srv/media"},
	}
	if len(got) != len(want) {
		t.Fatalf("共享目录数 = %d,期望 %d(%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 项 = %+v,期望 %+v", i+1, got[i], want[i])
		}
	}
}

// TestResolveSharesEnvOverridesFile env 非空整体覆盖文件值(不合并)。
func TestResolveSharesEnvOverridesFile(t *testing.T) {
	file := []frame.SvcShare{{Name: "file", Path: "/srv/file"}}
	got, err := resolveShares(file, `[{"name":"env","path":"/srv/env","bind_conv":"c-9"}]`)
	if err != nil {
		t.Fatalf("env 覆盖不应报错: %v", err)
	}
	if len(got) != 1 || got[0].Name != "env" || got[0].Path != "/srv/env" || got[0].BindConv != "c-9" {
		t.Fatalf("env 应整体覆盖文件值,实际 %+v", got)
	}
}

// TestResolveSharesEnvEmptyArray env=[] 表示显式「不声明」,同样覆盖文件值。
func TestResolveSharesEnvEmptyArray(t *testing.T) {
	got, err := resolveShares([]frame.SvcShare{{Name: "file"}}, " [] ")
	if err != nil {
		t.Fatalf("空数组不应报错: %v", err)
	}
	if got != nil {
		t.Fatalf("env=[] 应覆盖为不声明(nil),实际 %+v", got)
	}
}

// TestResolveSharesInvalidEnvJSON 非法 JSON 必须报错,不得静默退成「不声明」。
func TestResolveSharesInvalidEnvJSON(t *testing.T) {
	for _, raw := range []string{`[{]`, `{"name":"docs"}`, `"docs"`, `null`} {
		if got, err := resolveShares(nil, raw); err == nil {
			t.Fatalf("env %q 应报错,实际 got=%+v err=nil", raw, got)
		}
	}
}

// TestResolveSharesBlankName name 空白=非法配置,报错须指明第几项(不静默跳过)。
func TestResolveSharesBlankName(t *testing.T) {
	_, err := resolveShares([]frame.SvcShare{{Name: "ok"}, {Name: "  "}}, "")
	if err == nil || !strings.Contains(err.Error(), "第 2 项") {
		t.Fatalf("文件第 2 项 name 为空应报错并指明序号,实际 err=%v", err)
	}
	_, err = resolveShares(nil, `[{"name":"","path":"/srv/x"}]`)
	if err == nil || !strings.Contains(err.Error(), "第 1 项") {
		t.Fatalf("env 第 1 项 name 为空应报错并指明序号,实际 err=%v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "IMTREE_NODE_SHARES") {
		t.Fatalf("env 来源的错误应点名 IMTREE_NODE_SHARES,实际 err=%v", err)
	}
}

// TestValidateLanRelayFields 独立节点 LAN 入口配置校验:四字段必填、
// advertise 端口不得为 0/通配,listen 可为通配。
func TestValidateLanRelayFields(t *testing.T) {
	if err := validateLanRelayFields("0.0.0.0:19445", "192.168.1.10:19445", "/c", "/k"); err != nil {
		t.Fatalf("合法配置应通过: %v", err)
	}
	bad := []struct {
		name                    string
		listen, advertise, c, k string
	}{
		{"缺 listen", "", "192.168.1.10:19445", "/c", "/k"},
		{"缺 advertise", "0.0.0.0:19445", "", "/c", "/k"},
		{"缺 cert", "0.0.0.0:19445", "192.168.1.10:19445", "", "/k"},
		{"缺 key", "0.0.0.0:19445", "192.168.1.10:19445", "/c", ""},
		{"advertise 端口 0", "0.0.0.0:19445", "192.168.1.10:0", "/c", "/k"},
		{"advertise 通配", "0.0.0.0:19445", "0.0.0.0:19445", "/c", "/k"},
	}
	for _, tc := range bad {
		if err := validateLanRelayFields(tc.listen, tc.advertise, tc.c, tc.k); err == nil {
			t.Fatalf("%s 应报错", tc.name)
		}
	}
}

func TestValidateRequiresOwnerAndCerts(t *testing.T) {
	base := func() *noded.NodeCore {
		return &noded.NodeCore{
			CloudAddr:      "127.0.0.1:8445",
			CAPath:         "/ca.crt",
			NodeID:         "n1",
			Owner:          "u-owner",
			ClientCertPath: "/n.crt",
			ClientKeyPath:  "/n.key",
			Services:       map[string]string{"node:a": "127.0.0.1:1"},
		}
	}
	if err := validate(base()); err != nil {
		t.Fatalf("完整配置应通过: %v", err)
	}
	for name, mut := range map[string]func(*noded.NodeCore){
		"缺 owner": func(n *noded.NodeCore) { n.Owner = "" },
		"缺 cert":  func(n *noded.NodeCore) { n.ClientCertPath = "" },
		"缺 key":   func(n *noded.NodeCore) { n.ClientKeyPath = "" },
	} {
		n := base()
		mut(n)
		if err := validate(n); err == nil {
			t.Fatalf("%s 应报错", name)
		}
	}
}
