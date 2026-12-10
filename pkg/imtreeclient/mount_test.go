// mount_test.go:Windows 挂载体验纯函数单测(.reg 文本 / URL 拼接 / 盘符 / UNC)。
package imtreeclient

import (
	"bytes"
	"net/url"
	"runtime"
	"strings"
	"testing"
)

func TestNormalizeDrive(t *testing.T) {
	ok := []struct{ in, want string }{
		{"", "W:"},
		{"w", "W:"},
		{"W:", "W:"},
		{`w:\`, "W:"},
		{" Z: ", "Z:"},
		{"y", "Y:"},
	}
	for _, c := range ok {
		got, err := NormalizeDrive(c.in)
		if err != nil {
			t.Fatalf("NormalizeDrive(%q) 意外报错: %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("NormalizeDrive(%q) = %q,期望 %q", c.in, got, c.want)
		}
	}
	bad := []string{"C:", "c", "A:", "B:", "WW:", "1:", "W::"}
	for _, in := range bad {
		if got, err := NormalizeDrive(in); err == nil {
			t.Fatalf("NormalizeDrive(%q) 应报错,得 %q", in, got)
		}
	}
}

func TestValidateServiceID(t *testing.T) {
	for _, in := range []string{"node:webdav", "a.b-c_d:1"} {
		if err := ValidateServiceID(in); err != nil {
			t.Fatalf("ValidateServiceID(%q) 应通过: %v", in, err)
		}
	}
	bad := []string{
		"",
		strings.Repeat("a", 129),
		"node:webdav\r\nInjected",
		"a..b",
		".abc",
		"abc.",
		":abc",
		"abc:",
		"a/b",
		"a b",
	}
	for _, in := range bad {
		if err := ValidateServiceID(in); err == nil {
			t.Fatalf("ValidateServiceID(%q) 应报错", in)
		}
	}
}

func TestJoinWebDAVURL(t *testing.T) {
	got, err := JoinWebDAVURL("127.0.0.1:18080", "", false)
	if err != nil {
		t.Fatalf("JoinWebDAVURL 回环: %v", err)
	}
	if got != "http://127.0.0.1:18080/" {
		t.Fatalf("回环 URL = %q,期望 http://127.0.0.1:18080/", got)
	}

	// 网关:补 https、拼 /proxy/<svc>/、保留显式端口。
	gw, err := JoinWebDAVURL("gw.example.com:8443/", "node:webdav", true)
	if err != nil {
		t.Fatalf("JoinWebDAVURL 网关: %v", err)
	}
	u, err := url.Parse(gw)
	if err != nil {
		t.Fatalf("解析网关 URL: %v", err)
	}
	if u.Scheme != "https" || u.Host != "gw.example.com:8443" {
		t.Fatalf("网关 URL scheme/host = %s/%s", u.Scheme, u.Host)
	}
	if u.Path != "/proxy/node:webdav/" {
		t.Fatalf("网关 URL path = %q,期望 /proxy/node:webdav/", u.Path)
	}

	if _, err := JoinWebDAVURL("", "", false); err == nil {
		t.Fatal("空基准地址应报错")
	}
	if _, err := JoinWebDAVURL("ftp://x/y", "", false); err == nil {
		t.Fatal("非 http/https 应报错")
	}
	if _, err := JoinWebDAVURL("gw.example.com:8443", "node:webdav\r\n[Injected]", true); err == nil {
		t.Fatal("网关 service id 换行注入应报错")
	}
}

func TestUNCFromWebDAV(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://gw.example.com/", `\\gw.example.com@SSL@443\DavWWWRoot`},
		{"https://gw.example.com:8443/proxy/node:webdav/", `\\gw.example.com@SSL@8443\DavWWWRoot\proxy\node:webdav`},
		{"http://127.0.0.1:18080/", `\\127.0.0.1@18080\DavWWWRoot`},
		{"http://node.lan/share/", `\\node.lan@80\DavWWWRoot\share`},
	}
	for _, c := range cases {
		got, err := UNCFromWebDAV(c.in)
		if err != nil {
			t.Fatalf("UNCFromWebDAV(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("UNCFromWebDAV(%q) = %q,期望 %q", c.in, got, c.want)
		}
	}
	if _, err := UNCFromWebDAV("not a url"); err == nil {
		t.Fatal("非法 URL 应报错")
	}
}

// TestRegMultiSZ "a" → 61,00(字符)+00,00(串尾)+00,00(表尾)。
func TestRegMultiSZ(t *testing.T) {
	if got, want := regMultiSZ([]string{"a"}), "hex(7):61,00,00,00,00,00"; got != want {
		t.Fatalf("regMultiSZ = %q,期望 %q", got, want)
	}
	got := regMultiSZ([]string{"a", "b"})
	if want := "hex(7):61,00,00,00,62,00,00,00,00,00"; got != want {
		t.Fatalf("regMultiSZ 两串 = %q,期望 %q", got, want)
	}
}

func TestRegFileText(t *testing.T) {
	ep, err := BuildEndpoint(MountOptions{LocalAddr: "127.0.0.1:18080", Drive: "w"})
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	text := RegFileText(RegOptions{Endpoint: ep})

	for _, want := range []string{
		"Windows Registry Editor Version 5.00\r\n",
		`[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient]`,
		`"Start"=dword:00000002`,
		`[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient\Parameters]`,
		`"FileSizeLimitInBytes"=dword:03200000`, // 50MB 默认
		`"BasicAuthLevel"=dword:00000002`,
		`"AuthForwardServerList"=hex(7):`,
		"; service=node:webdav drive=W: mode=relay",
		"; unc=\\\\127.0.0.1@18080\\DavWWWRoot",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf(".reg 文本缺关键行 %q:\n%s", want, text)
		}
	}
	// 只列本端点主机,不写通配。
	if strings.Contains(text, "*.") {
		t.Fatalf(".reg 不应含通配主机:\n%s", text)
	}
}

func TestRegFileTextSizeLimitClamp(t *testing.T) {
	ep := Endpoint{ServiceID: DefaultServiceID, Drive: "W:", Mode: "relay", URL: "http://127.0.0.1:1/", Host: "127.0.0.1"}
	big := RegFileText(RegOptions{Endpoint: ep, SizeLimit: 8 << 30}) // 8GiB → 硬顶
	if !strings.Contains(big, `"FileSizeLimitInBytes"=dword:ffffffff`) {
		t.Fatalf("超限应夹到 4GiB-1:\n%s", big)
	}
	neg := RegFileText(RegOptions{Endpoint: ep, SizeLimit: -1})
	if !strings.Contains(neg, `"FileSizeLimitInBytes"=dword:03200000`) {
		t.Fatalf("负值应回落默认 50MB:\n%s", neg)
	}
	if got := ClampSizeLimit(100 << 20); got != 100<<20 {
		t.Fatalf("合法值不该被改: %d", got)
	}
}

func TestRegFileTextSanitizes(t *testing.T) {
	text := RegFileText(RegOptions{Endpoint: Endpoint{
		ServiceID: "a\nb",
		URL:       "http://h/\r\n[evil]",
		UNC:       `\\h\x` + "\r\n",
		Mode:      "relay\x01",
		Host:      "h\r\n[evil]",
		Drive:     "W:",
	}})
	if !strings.HasPrefix(text, "Windows Registry Editor Version 5.00\r\n") {
		t.Fatalf(".reg 头被破坏:\n%q", text)
	}
	for _, bad := range []string{"a\nb", "\r\n[evil]", "relay\x01"} {
		if strings.Contains(text, bad) {
			t.Fatalf(".reg 文本仍含未净化内容 %q:\n%s", bad, text)
		}
	}
}

func TestBuildEndpointPrecedence(t *testing.T) {
	ep, err := BuildEndpoint(MountOptions{
		LocalAddr: "127.0.0.1:18080",
		LANAddr:   "192.168.1.50:8081",
		Gateway:   "gw.example.com",
	})
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	if ep.Mode != "relay" || ep.URL != "http://127.0.0.1:18080/" {
		t.Fatalf("回环映射应优先: mode=%s url=%s", ep.Mode, ep.URL)
	}
	if ep.ServiceID != DefaultServiceID || ep.Drive != DefaultDrive {
		t.Fatalf("默认服务/盘符未生效: %+v", ep)
	}
	if ep.UNC != `\\127.0.0.1@18080\DavWWWRoot` {
		t.Fatalf("UNC = %q", ep.UNC)
	}

	gw, err := BuildEndpoint(MountOptions{Gateway: "gw.example.com:8443", ServiceID: "node:webdav", Drive: "Z:"})
	if err != nil {
		t.Fatalf("BuildEndpoint 网关: %v", err)
	}
	if gw.Mode != "gateway" || gw.Host != "gw.example.com" || gw.Drive != "Z:" {
		t.Fatalf("网关端点字段不对: %+v", gw)
	}

	if _, err := BuildEndpoint(MountOptions{}); err == nil {
		t.Fatal("无来源应报错")
	}
	if _, err := BuildEndpoint(MountOptions{LocalAddr: "127.0.0.1:1", Drive: "C:"}); err == nil {
		t.Fatal("C: 应被拒")
	}
	if _, err := BuildEndpoint(MountOptions{LocalAddr: "127.0.0.1:1", ServiceID: "node:webdav\n[evil]"}); err == nil {
		t.Fatal("service id 换行注入应被拒")
	}
}

// TestRunMountNonWindows 非 Windows 必须给友好错 + rclone/URL 指引,且不改系统。
func TestRunMountNonWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上会真执行 net use,跳过")
	}
	var buf bytes.Buffer
	err := RunMount(MountOptions{LocalAddr: "127.0.0.1:18080"}, &buf)
	if err == nil {
		t.Fatal("非 Windows 应返回友好错")
	}
	for _, want := range []string{"rclone", "http://127.0.0.1:18080/", "mount 只在 Windows"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("错误缺 %q: %v", want, err)
		}
	}
	if !strings.Contains(buf.String(), "WebDAV URL: http://127.0.0.1:18080/") {
		t.Fatalf("未打印端点信息: %s", buf.String())
	}
}
