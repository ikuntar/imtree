package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestValidateTLSBothOrNeither:外部证书两路径必须成对出现,只配一个必须报错
// (静默回落自签会让浏览器告警而运维以为已切换成功)。
func TestValidateTLSBothOrNeither(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("默认(都不配)应通过: %v", err)
	}

	c.TLS.CertFile = "/etc/letsencrypt/live/ip/fullchain.pem"
	if err := c.Validate(); err == nil {
		t.Fatal("只配 cert_file 应报错")
	}

	c = Default()
	c.TLS.KeyFile = "/etc/letsencrypt/live/ip/privkey.pem"
	if err := c.Validate(); err == nil {
		t.Fatal("只配 key_file 应报错")
	}

	// 两都配(含前后空格)应通过,且被 TrimSpace 归一。
	c = Default()
	c.TLS.CertFile = "  /etc/letsencrypt/live/ip/fullchain.pem "
	c.TLS.KeyFile = "/etc/letsencrypt/live/ip/privkey.pem\n"
	if err := c.Validate(); err != nil {
		t.Fatalf("两路径都配应通过: %v", err)
	}
	if c.TLS.CertFile != "/etc/letsencrypt/live/ip/fullchain.pem" ||
		c.TLS.KeyFile != "/etc/letsencrypt/live/ip/privkey.pem" {
		t.Fatalf("路径未归一: %q / %q", c.TLS.CertFile, c.TLS.KeyFile)
	}
}

// TestLoadTLSFromFileAndEnv:config.json 的 tls 段可读,IMTREE_TLS_* 可分别覆盖。
func TestLoadTLSFromFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	t.Setenv("IMTREE_TLS_CERT_FILE", "")
	t.Setenv("IMTREE_TLS_KEY_FILE", "")

	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"tls":{"cert_file":"/c1.pem","key_file":"/k1.pem"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.TLS.CertFile != "/c1.pem" || c.TLS.KeyFile != "/k1.pem" {
		t.Fatalf("文件配置未生效: %q / %q", c.TLS.CertFile, c.TLS.KeyFile)
	}

	// 环境变量覆盖其中一项;另一项继承文件值 → 仍是成对配置。
	t.Setenv("IMTREE_TLS_CERT_FILE", "/c2.pem")
	c, err = Load(path)
	if err != nil {
		t.Fatalf("Load(env 覆盖): %v", err)
	}
	if c.TLS.CertFile != "/c2.pem" || c.TLS.KeyFile != "/k1.pem" {
		t.Fatalf("环境变量覆盖未生效: %q / %q", c.TLS.CertFile, c.TLS.KeyFile)
	}

	// 只设环境变量里的证书、配置文件也没有私钥 → 必须报错。
	path2 := filepath.Join(dir, "config2.json")
	if err := os.WriteFile(path2, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path2); err == nil {
		t.Fatal("只有 IMTREE_TLS_CERT_FILE 应报错")
	}
}
