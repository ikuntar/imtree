package sharewebdav

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShareWebDAVRejectsBackslashAndColonPaths(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "share")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "secret.txt"), []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := New(root, "127.0.0.1:0")
	h := srv.Handler()

	for _, rawPath := range []string{
		`/..%5csecret.txt`,
		`/a\..\..\secret.txt`,
		`/C:/Windows/win.ini`,
		`/file.txt:ads`,
	} {
		req := httptest.NewRequest(http.MethodGet, rawPath, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("路径 %q 应回 403,实际 %d (%s)", rawPath, rec.Code, rec.Body.String())
		}
	}
}

func TestShareWebDAVPutRootDoesNotWriteParentTempFile(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "share")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := New(root, "127.0.0.1:0")
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader("payload"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK || rec.Code == http.StatusCreated || rec.Code == http.StatusNoContent {
		t.Fatalf("PUT / 不得成功,实际 %d", rec.Code)
	}

	// 直接调 openAtomic 对 root 也必须被拒
	fs := newAtomicFS(root)
	if _, err := fs.openAtomic(context.Background(), fs.root, 0o644); err == nil {
		t.Fatal("openAtomic(fs.root) 必须拒绝")
	}

	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			t.Fatalf("父目录不应产生临时文件: %s", e.Name())
		}
	}
}

func TestShareWebDAVDeleteSymlinkDoesNotDeleteTargetDir(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "docs")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(targetDir, "keep.txt")
	if err := os.WriteFile(targetFile, []byte("important"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "docs-link")
	if err := os.Symlink(targetDir, linkPath); err != nil {
		t.Skipf("当前环境不支持 symlink: %v", err)
	}

	srv := New(root, "127.0.0.1:0")
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodDelete, "/docs-link", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent && rec.Code != http.StatusOK {
		t.Fatalf("DELETE symlink 应成功移除链接自身,实际 %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Lstat(linkPath); !os.IsNotExist(err) {
		t.Fatalf("symlink 应已被删,err=%v", err)
	}
	got, err := os.ReadFile(targetFile)
	if err != nil || string(got) != "important" {
		t.Fatalf("DELETE symlink 不得删除目标目录内容: got=%q err=%v", got, err)
	}
}

func TestShareWebDAVMoveDestinationTraversalRejected(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "share")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := New(root, "127.0.0.1:0")
	h := srv.Handler()

	req := httptest.NewRequest("MOVE", "/a.txt", nil)
	req.Header.Set("Destination", "http://127.0.0.1/..%5cout.txt")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("MOVE 越界 Destination 应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
}
