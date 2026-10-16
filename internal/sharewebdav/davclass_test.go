package sharewebdav

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 审计缺陷 #8:剥离 DAV Class 2 锁——只宣告 DAV Class 1,LOCK/UNLOCK 一律 403。
// 复用 server_test.go 的 newTestServer/do 辅助函数(同包)。

// (a) OPTIONS 响应头必须只宣告 DAV Class 1(库默认写 "1, 2",须被外层覆写)。
func TestOPTIONSAdvertisesDAVClass1(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		ts, _ := newTestServer(t, readOnly)
		resp := do(t, http.MethodOptions, ts.URL+"/", "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("OPTIONS(readOnly=%v) = %d, 期望 200", readOnly, resp.StatusCode)
		}
		if got := resp.Header.Get("DAV"); got != "1" {
			t.Errorf("OPTIONS(readOnly=%v) DAV = %q, 期望 \"1\"", readOnly, got)
		}
	}
}

// (b)(c) LOCK/UNLOCK 外层直接拒绝 403(读写两种模式),不落入库。
func TestLockMethodsForbidden(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		ts, _ := newTestServer(t, readOnly)
		for _, m := range []string{"LOCK", "UNLOCK"} {
			resp := do(t, m, ts.URL+"/", "")
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s(readOnly=%v) = %d, 期望 403", m, readOnly, resp.StatusCode)
			}
			// 即便拒绝,DAV 头仍应统一为 "1"。
			if got := resp.Header.Get("DAV"); got != "1" {
				t.Errorf("%s(readOnly=%v) DAV = %q, 期望 \"1\"", m, readOnly, got)
			}
		}
	}
}

// (d) 只读模式 GET/PROPFIND 只读行为不回归(带 DAV: 1 头)。
func TestReadOnlyReadMethodsNotRegressed(t *testing.T) {
	ts, root := newTestServer(t, true)
	if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("dav-class1"), 0o644); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	// GET -> 200 且内容一致,DAV 头为 "1"。
	resp := do(t, http.MethodGet, ts.URL+"/note.txt", "")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET = %d, 期望 200", resp.StatusCode)
	}
	if string(body) != "dav-class1" {
		t.Errorf("GET body = %q", body)
	}
	if got := resp.Header.Get("DAV"); got != "1" {
		t.Errorf("GET DAV = %q, 期望 \"1\"", got)
	}

	// PROPFIND -> 207 且含文件名,DAV 头为 "1"。
	req, err := http.NewRequest("PROPFIND", ts.URL+"/", strings.NewReader(
		`<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/></d:prop></d:propfind>`))
	if err != nil {
		t.Fatalf("new PROPFIND: %v", err)
	}
	req.Header.Set("Depth", "1")
	req.Header.Set("Content-Type", "application/xml")
	presp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PROPFIND: %v", err)
	}
	pbody, _ := io.ReadAll(presp.Body)
	presp.Body.Close()
	if presp.StatusCode != 207 {
		t.Fatalf("PROPFIND = %d, 期望 207", presp.StatusCode)
	}
	if !strings.Contains(string(pbody), "note.txt") {
		t.Errorf("PROPFIND 响应体未含 note.txt: %s", pbody)
	}
	if got := presp.Header.Get("DAV"); got != "1" {
		t.Errorf("PROPFIND DAV = %q, 期望 \"1\"", got)
	}
}
