package sharewebdav

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newTestServer 用 httptest 起一个内存 WebDAV 服务,不真占端口。
// root 为临时目录;secret 写到 root 的上级,用于逃逸用例验证不泄露。
func newTestServer(t *testing.T, readOnly bool) (*httptest.Server, string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "share")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	// 根外敏感文件:若路径逃逸成功会被读到。
	secret := filepath.Join(base, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP-SECRET-OUTSIDE-ROOT"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	srv := New(root, "127.0.0.1:0")
	srv.SetReadOnly(readOnly)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, root
}

// do 发起一次请求并返回响应(不自动关 body 时由调用方负责)。
func do(t *testing.T, method, url, body string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	return resp
}

// 用例一:读写模式基本 WebDAV 操作全链路。
func TestReadWriteFlow(t *testing.T) {
	ts, _ := newTestServer(t, false)

	// MKCOL 建目录 -> 201
	if resp := do(t, "MKCOL", ts.URL+"/dir", ""); resp.StatusCode != http.StatusCreated {
		t.Errorf("MKCOL = %d, 期望 201", resp.StatusCode)
	}

	// PUT 文件 -> 201(新资源)
	content := "hello imtree webdav"
	resp := do(t, http.MethodPut, ts.URL+"/dir/hello.txt", content)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		t.Errorf("PUT = %d, 期望 201", resp.StatusCode)
	}

	// GET 内容一致 -> 200
	resp = do(t, http.MethodGet, ts.URL+"/dir/hello.txt", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET = %d, 期望 200", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != content {
		t.Errorf("GET body = %q, 期望 %q", got, content)
	}

	// PROPFIND 目录 -> 207 且响应体含文件名
	req, _ := http.NewRequest("PROPFIND", ts.URL+"/dir/", strings.NewReader(
		`<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>`))
	req.Header.Set("Depth", "1")
	// x/net/webdav 要求 PROPFIND 请求体为 XML,否则直接 415。
	req.Header.Set("Content-Type", "application/xml")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PROPFIND: %v", err)
	}
	pbody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 207 { // Multi-Status
		t.Fatalf("PROPFIND = %d, 期望 207", resp.StatusCode)
	}
	if !strings.Contains(string(pbody), "hello.txt") {
		t.Errorf("PROPFIND 响应体未含文件名 hello.txt: %s", pbody)
	}

	// DELETE -> 204
	if resp := do(t, http.MethodDelete, ts.URL+"/dir/hello.txt", ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE = %d, 期望 204", resp.StatusCode)
	}
}

// 用例二:只读模式写方法全拒 403,GET 仍 200。
func TestReadOnlyMode(t *testing.T) {
	ts, root := newTestServer(t, true)
	// 预置一个可读文件(root 为绝对路径,测试允许直接落盘)
	if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("readonly-ok"), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	for _, m := range []string{http.MethodPut, "MKCOL", http.MethodDelete, "MOVE", "COPY", "PROPPATCH"} {
		resp := do(t, m, ts.URL+"/note.txt", "x")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("只读模式 %s = %d, 期望 403", m, resp.StatusCode)
		}
	}

	// GET 仍 200
	resp := do(t, http.MethodGet, ts.URL+"/note.txt", "")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("只读模式 GET = %d, 期望 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "readonly-ok" {
		t.Errorf("只读模式 GET body = %q", body)
	}
}

// 用例三:路径逃逸尝试不得泄露根外内容(返回 404/403,绝不含秘密文本)。
func TestPathTraversalBlocked(t *testing.T) {
	ts, _ := newTestServer(t, false)

	// 方式 A:普通客户端带 ../ 请求(http.Client 会先规范化 URL)。
	resp := do(t, http.MethodGet, ts.URL+"/../secret.txt", "")
	assertNoLeak(t, "GET/../A", resp)

	// 方式 B:原始 socket 发送未规范化的 "/../../secret.txt" 目标,
	// 绕过 http.Client 的 cleanPath,验证 webdav.Dir 自身净化能力。
	u := strings.TrimPrefix(ts.URL, "http://")
	host, port, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn,
		"GET /../../secret.txt HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u); err != nil {
		t.Fatalf("write request: %v", err)
	}
	body, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if bytes.Contains(body, []byte("TOP-SECRET-OUTSIDE-ROOT")) {
		t.Fatalf("原始路径逃逸请求泄露了根外内容:\n%s", body)
	}
	// 响应码应为 4xx(规范化后根内不存在该文件 -> 404;或净化拒绝 -> 400/403)。
	statusLine := string(body)
	if len(statusLine) > 30 {
		statusLine = statusLine[:30]
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 4") {
		t.Errorf("逃逸请求状态行 = %q, 期望 4xx", statusLine)
	}
}

// assertNoLeak 断言响应不含根外秘密且状态码为 4xx(404/403 等)。
func assertNoLeak(t *testing.T, label string, resp *http.Response) {
	t.Helper()
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if bytes.Contains(b, []byte("TOP-SECRET-OUTSIDE-ROOT")) {
		t.Fatalf("%s: 泄露根外内容", label)
	}
	if resp.StatusCode < 400 || resp.StatusCode > 499 {
		t.Errorf("%s: 状态码 = %d, 期望 4xx(404/403)", label, resp.StatusCode)
	}
}

// TestRunGracefulShutdown 验证 Run 的生命周期:真实监听(127.0.0.1:0 临时端口,
// 不固定占口),ctx 取消后优雅关闭并返回 nil。
func TestRunGracefulShutdown(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "share")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := New(root, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(ctx) }()

	// 轮询等待监听就绪并验证 GET(最多 ~5s;:0 端口由 boundAddr 获取)。
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b := s.BoundAddr(); b != "" {
			resp, err := http.Get("http://" + b + "/a.txt")
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK && string(body) == "alpha" {
					ready = true
					break
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("Run 启动后服务未就绪")
	}

	cancel()
	if err := <-runErr; err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("Run 返回错误 = %v, 期望 nil 或 context.Canceled", err)
	}
}

// TestShutdownNotStarted 未启动时 Shutdown 应报错。
func TestShutdownNotStarted(t *testing.T) {
	s := New(t.TempDir(), "127.0.0.1:0")
	if err := s.Shutdown(); err == nil {
		t.Error("未启动的 Shutdown 应返回错误")
	}
}
