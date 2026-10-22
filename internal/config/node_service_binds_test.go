// node_service_binds_test.go:节点侧服务绑群配置(v1.1 bind_conv)的解析回归 ——
// 配置文件 node_service_binds 可读;IMTREE_SVC_BINDS(JSON)整体覆盖文件值;
// 非法 JSON 必须报错(配置打错不能静默退回「不绑会话」)。
package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadNodeServiceBinds 配置文件里的 node_service_binds 解析成 map。
func TestLoadNodeServiceBinds(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	t.Setenv("IMTREE_SVC_BINDS", "")
	path := filepath.Join(dir, "config.json")
	body := `{"node_service_binds":{"node:webdav":"c-1","node:ssh":"c-2"}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if got := c.NodeServiceBinds["node:webdav"]; got != "c-1" {
		t.Fatalf("node:webdav 应绑 c-1,实际 %q(%+v)", got, c.NodeServiceBinds)
	}
	if got := c.NodeServiceBinds["node:ssh"]; got != "c-2" {
		t.Fatalf("node:ssh 应绑 c-2,实际 %q", got)
	}
	// 未配置 → nil(节点侧据此不发 bind_conv,行为与 v1 一致)。
	if d := Default(); d.NodeServiceBinds != nil {
		t.Fatalf("默认配置不应有服务绑定,实际 %+v", d.NodeServiceBinds)
	}
}

// TestLoadNodeServiceBindsEnvOverrides 环境变量 IMTREE_SVC_BINDS(JSON)整体覆盖
// 文件值(环境变量优先,与其他关键运维字段同风格)。
func TestLoadNodeServiceBindsEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	t.Setenv("IMTREE_SVC_BINDS", `{"node:webdav":"c-env"}`)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"node_service_binds":{"node:webdav":"c-file"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if got := c.NodeServiceBinds["node:webdav"]; got != "c-env" {
		t.Fatalf("环境变量应覆盖文件值,实际 %q", got)
	}
}

// TestLoadNodeServiceBindsEnvInvalid 非法 JSON 必须报错(而不是静默不绑会话)。
func TestLoadNodeServiceBindsEnvInvalid(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	t.Setenv("IMTREE_SVC_BINDS", `node:webdav=c-1`) // 非 JSON
	if _, err := Load(""); err == nil {
		t.Fatal("非法 IMTREE_SVC_BINDS 应报错")
	}
}
