// node_embedded_test.go:config.json "node" 节(内置资源节点)解析与校验回归。
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadEmbeddedNodeConfig 文件解析 + 默认值(未配 id → embedded;webdav.addr 默认回环).
func TestLoadEmbeddedNodeConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	t.Setenv("IMTREE_SVC_BINDS", "")
	path := filepath.Join(dir, "config.json")
	body := `{
  "node": {
    "enabled": true,
    "owner": " u-admin ",
    "services": {"node:echo": "127.0.0.1:9000"},
	    "svc_lan_map": {"node:echo": "192.168.1.10:9000"},
	    "svc_binds": {"node:echo": "c-1"},
	    "shares": [{"name": "docs", "path": "/srv/docs", "bind_conv": "c-2"}],
	    "webdav": {"root": "/srv/dav", "read_only": true}
	  }
	}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	nd := c.Node
	if !nd.Enabled || nd.ID != "embedded" {
		t.Fatalf("node.enabled/id = %v/%q,期望 true/embedded", nd.Enabled, nd.ID)
	}
	if nd.Owner != "u-admin" {
		t.Fatalf("node.owner = %q,期望去空白后 u-admin", nd.Owner)
	}
	if got := nd.Services["node:echo"]; got != "127.0.0.1:9000" {
		t.Fatalf("services[node:echo] = %q", got)
	}
	if got := nd.SVCLan["node:echo"]; got != "192.168.1.10:9000" {
		t.Fatalf("svc_lan_map[node:echo] = %q", got)
	}
	if got := nd.SvcBinds["node:echo"]; got != "c-1" {
		t.Fatalf("svc_binds[node:echo] = %q", got)
	}
	if len(nd.Shares) != 1 || nd.Shares[0].Name != "docs" || nd.Shares[0].Path != "/srv/docs" || nd.Shares[0].BindConv != "c-2" {
		t.Fatalf("shares = %+v", nd.Shares)
	}
	if nd.WebDAV == nil || nd.WebDAV.Root != "/srv/dav" || !nd.WebDAV.ReadOnly || nd.WebDAV.Addr != "127.0.0.1:0" {
		t.Fatalf("webdav = %+v", nd.WebDAV)
	}
	if Default().Node.Enabled {
		t.Fatal("默认配置不应启用内置节点")
	}
}

// TestEmbeddedNodeValidate 覆盖合法/非法边界(半残配置必须启动前拒绝)。
func TestEmbeddedNodeValidate(t *testing.T) {
	ok := func() *Config {
		c := Default()
		c.Node = EmbeddedNode{Enabled: true, Services: map[string]string{"node:echo": "127.0.0.1:9000"}}
		return c
	}
	c := ok()
	if err := c.Validate(); err != nil {
		t.Fatalf("合法内置节点配置应通过: %v", err)
	}
	if c.Node.ID != "embedded" {
		t.Fatalf("空 id 应归一为 embedded,实际 %q", c.Node.ID)
	}
	if c.Node.Services["node:echo"] != "127.0.0.1:9000" {
		t.Fatalf("services 归一后丢失: %+v", c.Node.Services)
	}

	bad := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"非法 id 字符", func(c *Config) { c.Node.ID = "bad id" }, "node.id"},
		{"owner 含控制字符", func(c *Config) { c.Node.Owner = "u\nx" }, "node.owner"},
		{"owner 过长", func(c *Config) { c.Node.Owner = strings.Repeat("a", 129) }, "node.owner"},
		{"无服务无共享", func(c *Config) { c.Node.Services = nil }, "未配置"},
		{"服务地址为空", func(c *Config) { c.Node.Services = map[string]string{"node:x": " "} }, "本地地址为空"},
		{"共享 name 为空", func(c *Config) { c.Node.Shares = []EmbeddedShare{{Name: " "}} }, "name 为空"},
		{"共享重名", func(c *Config) {
			c.Node.Shares = []EmbeddedShare{{Name: "a"}, {Name: "a"}}
		}, "重复 name"},
		{"webdav 空 root", func(c *Config) { c.Node.WebDAV = &EmbeddedWebDAV{} }, "webdav.root"},
		{"webdav 非法 addr", func(c *Config) {
			c.Node.WebDAV = &EmbeddedWebDAV{Root: "/srv/d", Addr: "bad"}
		}, "webdav.addr"},
		{"webdav 非回环未 opt-in", func(c *Config) {
			c.Node.WebDAV = &EmbeddedWebDAV{Root: "/srv/d", Addr: "0.0.0.0:8080"}
		}, "allow_nonloopback"},
		{"webdav 空 host 未 opt-in", func(c *Config) {
			c.Node.WebDAV = &EmbeddedWebDAV{Root: "/srv/d", Addr: ":8080"}
		}, "allow_nonloopback"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			c := ok()
			tc.mut(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("期望校验失败(%s),实际通过", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误 %q 未包含 %q", err.Error(), tc.want)
			}
		})
	}

	// 非回环 WebDAV 显式 opt-in 可通过;未启用时字段不校验。
	c = ok()
	c.Node.WebDAV = &EmbeddedWebDAV{Root: "/srv/d", Addr: "0.0.0.0:8080", AllowNonLoopback: true}
	if err := c.Validate(); err != nil {
		t.Fatalf("显式 opt-in 的非回环 WebDAV 应通过: %v", err)
	}
	c = Default()
	c.Node = EmbeddedNode{Enabled: false, Owner: "only-owner", WebDAV: &EmbeddedWebDAV{}}
	if err := c.Validate(); err != nil {
		t.Fatalf("未启用时不应校验 node 节: %v", err)
	}
}

// TestEmbeddedNodeLanRelayConfig 校验 node.lan_relay(§6.4):enabled 时 listen/
// advertise 规则、advertise 可推导与端口 0 拒绝;默认关闭。
func TestEmbeddedNodeLanRelayConfig(t *testing.T) {
	base := func() *Config {
		c := Default()
		c.Node = EmbeddedNode{
			Enabled:  true,
			Services: map[string]string{"node:echo": "127.0.0.1:9000"},
			LanRelay: &EmbeddedLanRelay{Enabled: true, Listen: "192.168.1.10:19445"},
		}
		return c
	}
	c := base()
	if err := c.Validate(); err != nil {
		t.Fatalf("合法 lan_relay 配置应通过: %v", err)
	}
	if got := c.Node.LanRelay.Advertise; got != "192.168.1.10:19445" {
		t.Fatalf("advertise 应由非通配 listen 推导,实际 %q", got)
	}
	c = base()
	c.Node.LanRelay.Listen = "0.0.0.0:19445"
	c.Node.LanRelay.Advertise = "192.168.1.10:19445"
	if err := c.Validate(); err != nil {
		t.Fatalf("通配 listen + 显式 advertise 应通过: %v", err)
	}
	bad := []struct {
		name string
		lr   *EmbeddedLanRelay
		want string
	}{
		{"enabled 缺 listen", &EmbeddedLanRelay{Enabled: true, Advertise: "192.168.1.10:1"}, "listen"},
		{"通配 listen 缺 advertise", &EmbeddedLanRelay{Enabled: true, Listen: "0.0.0.0:19445"}, "advertise"},
		{"advertise 通配", &EmbeddedLanRelay{Enabled: true, Listen: "192.168.1.10:19445", Advertise: "0.0.0.0:19445"}, "advertise"},
		{"advertise 端口 0", &EmbeddedLanRelay{Enabled: true, Listen: "192.168.1.10:19445", Advertise: "192.168.1.10:0"}, "端口不能为 0"},
		{"listen 推导端口 0", &EmbeddedLanRelay{Enabled: true, Listen: "192.168.1.10:0"}, "端口为 0"},
		{"listen 非法", &EmbeddedLanRelay{Enabled: true, Listen: "bad"}, "listen"},
		{"advertise 含空白", &EmbeddedLanRelay{Enabled: true, Listen: "192.168.1.10:19445", Advertise: "192.168.1.10 :19445"}, "advertise"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			c.Node.LanRelay = tc.lr
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("期望错误含 %q,实际 %v", tc.want, err)
			}
		})
	}
}
