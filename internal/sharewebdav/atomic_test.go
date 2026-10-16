package sharewebdav

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 审计缺陷 C3-07:写入非原子 + symlink 跨根逃逸。
// 复用 server_test.go 的 newTestServer/do 辅助函数(同包)。

// (1) PUT 完成后:目标内容 = 写入内容,且共享树下无 .imtree_tmp_* 残留。
func TestAtomicPutCommitsAndLeavesNoTemp(t *testing.T) {
	ts, root := newTestServer(t, false)

	if resp := do(t, "MKCOL", ts.URL+"/d", ""); resp.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL = %d, 期望 201", resp.StatusCode)
	}

	content := strings.Repeat("imtree-atomic-write-", 64) // 跨多次 Write 的大体量
	resp := do(t, http.MethodPut, ts.URL+"/d/f.txt", content)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT = %d, 期望 201/204", resp.StatusCode)
	}

	got, err := os.ReadFile(filepath.Join(root, "d", "f.txt"))
	if err != nil {
		t.Fatalf("读取目标文件: %v", err)
	}
	if string(got) != content {
		t.Errorf("目标内容长度 %d,期望 %d", len(got), len(content))
	}
	assertNoTempResidue(t, root)

	// 覆写既有文件同样走原子替换,不残留临时文件。
	resp = do(t, http.MethodPut, ts.URL+"/d/f.txt", "second-write")
	resp.Body.Close()
	got, err = os.ReadFile(filepath.Join(root, "d", "f.txt"))
	if err != nil {
		t.Fatalf("读回覆写后文件: %v", err)
	}
	if string(got) != "second-write" {
		t.Errorf("覆写后内容 = %q, 期望 second-write", got)
	}
	assertNoTempResidue(t, root)
}

// assertNoTempResidue 递归断言共享树下无原子写临时文件残留。
func assertNoTempResidue(t *testing.T, root string) {
	t.Helper()
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(filepath.Base(p), tmpPrefix) {
			t.Errorf("残留临时文件: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk root: %v", err)
	}
}

// (2) 共享树内指向根外的 symlink:GET/PUT 经该路径被拒(403/404),
// 且根外文件既不被读出也不被改写。
func TestSymlinkEscapeBlocked(t *testing.T) {
	ts, root := newTestServer(t, false)
	outside := filepath.Dir(root) // newTestServer 把 secret.txt 放在 root 的上级

	// 文件符号链接:root/escape.txt -> 根外 secret.txt(已存在)。
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "escape.txt")); err != nil {
		t.Fatalf("建文件符号链接: %v", err)
	}
	// 目录符号链接:root/escape_dir -> 根外目录。
	outDir := filepath.Join(outside, "outside_dir")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "x.txt"), []byte("OUTSIDE-SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(root, "escape_dir")); err != nil {
		t.Fatalf("建目录符号链接: %v", err)
	}
	// 悬挂符号链接:指向根外不存在的路径,也不得被当作可写目标。
	if err := os.Symlink(filepath.Join(outside, "ghost.txt"), filepath.Join(root, "dangling.txt")); err != nil {
		t.Fatalf("建悬挂符号链接: %v", err)
	}

	assertRejectedAndNoLeak(t, "GET 文件符号链接", do(t, http.MethodGet, ts.URL+"/escape.txt", ""))
	assertRejectedAndNoLeak(t, "GET 目录符号链接", do(t, http.MethodGet, ts.URL+"/escape_dir/x.txt", ""))
	assertRejectedAndNoLeak(t, "PROPFIND 目录符号链接", propfind(t, ts.URL+"/escape_dir/"))
	assertRejectedAndNoLeak(t, "PUT 文件符号链接", do(t, http.MethodPut, ts.URL+"/escape.txt", "OVERWRITTEN-BY-ATTACKER"))
	assertRejectedAndNoLeak(t, "PUT 悬挂符号链接", do(t, http.MethodPut, ts.URL+"/dangling.txt", "x"))

	// 根外常量文件内容必须保持原样(未被经符号链接改写)。
	b, err := os.ReadFile(filepath.Join(outside, "secret.txt"))
	if err != nil {
		t.Fatalf("读回根外文件: %v", err)
	}
	if string(b) != "TOP-SECRET-OUTSIDE-ROOT" {
		t.Errorf("根外文件被改写: %q", b)
	}
	// 不得经符号链接在根外目录落地新文件。
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "x.txt" {
		t.Errorf("根外目录被写入,entries = %v", entries)
	}
}

// propfind 发起一次 Depth:1 的 PROPFIND 请求。
func propfind(t *testing.T, dirURL string) *http.Response {
	t.Helper()
	body := `<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>`
	req, err := http.NewRequest("PROPFIND", dirURL, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new PROPFIND: %v", err)
	}
	req.Header.Set("Depth", "1")
	req.Header.Set("Content-Type", "application/xml")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PROPFIND %s: %v", dirURL, err)
	}
	return resp
}

// assertRejectedAndNoLeak 断言被拒(4xx/403/404)且响应体不泄露根外内容。
func assertRejectedAndNoLeak(t *testing.T, label string, resp *http.Response) {
	t.Helper()
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 400 || resp.StatusCode > 499 {
		t.Errorf("%s: 状态码 = %d, 期望 4xx(403/404)", label, resp.StatusCode)
	}
	if bytes.Contains(body, []byte("TOP-SECRET-OUTSIDE-ROOT")) ||
		bytes.Contains(body, []byte("OUTSIDE-SECRET")) {
		t.Errorf("%s: 泄露根外内容: %s", label, body)
	}
}

// (3) 提交语义:Close 之前目标文件仍是旧内容,Close 之后才生效。
func TestWriteInvisibleUntilClose(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "f.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}

	fs := newAtomicFS(root)
	f, err := fs.OpenFile(context.Background(), "/f.txt", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		t.Fatalf("OpenFile 写打开: %v", err)
	}
	if _, err := io.WriteString(f, "NEW-CONTENT"); err != nil {
		t.Fatalf("写临时文件: %v", err)
	}

	// Close 前:目标文件仍是旧内容(新内容只存在于同目录临时文件)。
	if b, err := os.ReadFile(target); err != nil {
		t.Fatalf("读回目标: %v", err)
	} else if string(b) != "OLD" {
		t.Errorf("Close 前目标 = %q, 期望旧内容 OLD", b)
	}

	if err := f.Close(); err != nil {
		t.Fatalf("Close 提交: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil {
		t.Fatalf("Close 后读回目标: %v", err)
	} else if string(b) != "NEW-CONTENT" {
		t.Errorf("Close 后目标 = %q, 期望 NEW-CONTENT", b)
	}
	assertNoTempResidue(t, root)
}

// TestAtomicWritePreservesExistingMode 覆写既有文件时沿用其权限位。
func TestAtomicWritePreservesExistingMode(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "f.txt")
	if err := os.WriteFile(target, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := newAtomicFS(root)
	f, err := fs.OpenFile(context.Background(), "/f.txt", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if _, err := io.WriteString(f, "NEW"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("覆写后权限 = %v, 期望 0600(沿用既有)", fi.Mode().Perm())
	}
}

// 审计缺陷 C3-08:非回环绑定默认拒绝。

// 非回环 addr 未 opt-in 时 Run 直接返回 error,且不监听。
func TestRunRejectsNonLoopbackWithoutOptIn(t *testing.T) {
	root := t.TempDir()
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.1:0", "[::]:0"} {
		s := New(root, addr)
		err := s.Run(context.Background())
		if err == nil {
			t.Errorf("Run(%q) 未 opt-in 应返回错误(非回环)", addr)
		} else if !strings.Contains(err.Error(), "非回环") {
			t.Errorf("Run(%q) 错误 = %v, 期望含“非回环”", addr, err)
		}
		if got := s.BoundAddr(); got != "" {
			t.Errorf("Run(%q) 被拒后不应监听,bound = %q", addr, got)
		}
	}
}

// 回环地址不受影响(仍可正常启动并优雅退出)。
func TestRunLoopbackUnaffected(t *testing.T) {
	root := t.TempDir()
	s := New(root, "127.0.0.1:0")
	s.SetAllowNonLoopback(true) // 置位不改变回环地址行为
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && s.BoundAddr() == "" {
		time.Sleep(20 * time.Millisecond)
	}
	if s.BoundAddr() == "" {
		cancel()
		t.Fatal("回环监听未就绪")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("Run 返回 %v", err)
	}
}

// opt-in 后非回环地址应越过地址守卫(环境不允许绑定时跳过)。
func TestNonLoopbackOptInBypassesGuard(t *testing.T) {
	s := New(t.TempDir(), "0.0.0.0:0")
	s.SetAllowNonLoopback(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && s.BoundAddr() == "" {
		select {
		case err := <-done:
			if err != nil {
				// 仅当错误不是地址守卫时跳过(说明是环境绑定限制)。
				if strings.Contains(err.Error(), "非回环") {
					t.Fatalf("opt-in 后仍被地址守卫拒绝: %v", err)
				}
				t.Skipf("环境不允许绑定 0.0.0.0:0,跳过: %v", err)
			}
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.BoundAddr() == "" {
		t.Skip("0.0.0.0:0 监听未就绪,跳过")
	}
	cancel()
	<-done
}
