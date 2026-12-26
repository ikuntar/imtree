package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// TestWebStaticHardening 覆盖 L-30:缺失 /assets/* 返回 404(不回落 index.html)、
// 点文件/越根符号链接拒绝、保留前缀拒绝、SPA 路由回落 index.html。
func TestWebStaticHardening(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<html>index</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("SECRET=1"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	h := newWebStaticHandler(root)
	do := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	if w := do("/assets/missing.js"); w.Code != http.StatusNotFound {
		t.Fatalf("missing asset expected 404, got %d %s", w.Code, w.Body.String())
	}
	if w := do("/assets/app.js"); w.Code != http.StatusOK {
		t.Fatalf("existing asset expected 200, got %d", w.Code)
	}
	if w := do("/.env"); w.Code != http.StatusNotFound || w.Body.Len() < 0 {
		t.Fatalf("dotfile expected 404, got %d %q", w.Code, w.Body.String())
	}
	if w := do("/leak.txt"); w.Body.String() == "top-secret" {
		t.Fatal("symlink escaping web root must not be served")
	}
	if w := do("/ws/foo"); w.Code != http.StatusNotFound {
		t.Fatalf("reserved /ws/ expected 404, got %d", w.Code)
	}
	if w := do("/convs/123"); w.Code != http.StatusOK || w.Body.String() != "<html>index</html>" {
		t.Fatalf("SPA route expected index 200, got %d %q", w.Code, w.Body.String())
	}
}
