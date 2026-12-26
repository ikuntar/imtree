package adminapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"imtree/internal/files"
)

func TestAdminOverviewAndUserQuota(t *testing.T) {
	env := newEmailTestEnv(t, false)
	env.h.storage = &StorageLimits{MaxFileBytes: 100 << 20, HardCapBytes: 4 << 30, DefaultQuota: 2 << 30}
	env.h.onlineStatsFn = func() (int, int, int) { return 3, 1, 2 }
	env.h.diskStateFn = func() any { return &files.DiskState{} }
	env.h.startedAt = time.Now().Add(-120 * time.Second)

	adminUID := "u-admin-ov"
	aliceUID := "u-alice-ov"
	adminTok := env.seedUserAndToken(t, adminUID, "admin1", "admin@example.com", "AdminPass#123", "admin", "dev-admin")
	_ = env.seedUserAndToken(t, aliceUID, "alice1", "alice@example.com", "AlicePass#123", "member", "dev-alice")

	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		env.h.ServeHTTP(w, req)
		return w
	}

	// 1. Overview
	w := do("GET", "/v1/admin/overview", "")
	if w.Code != 200 {
		t.Fatalf("overview failed: %d %s", w.Code, w.Body.String())
	}
	var ov struct {
		Online struct {
			Users  int `json:"users"`
			Agents int `json:"agents"`
			Nodes  int `json:"nodes"`
		} `json:"online"`
		Counts struct {
			UsersTotal    int `json:"users_total"`
			SchemaVersion int `json:"schema_version"`
		} `json:"counts"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Online.Users != 3 || ov.Online.Agents != 1 || ov.Online.Nodes != 2 {
		t.Fatalf("unexpected online stats: %+v", ov.Online)
	}
	if ov.Counts.UsersTotal < 2 || ov.Counts.SchemaVersion < 21 {
		t.Fatalf("unexpected counts: %+v", ov.Counts)
	}
	// F-01:DiskState 必须序列化出 level,而不是 {}
	if !strings.Contains(w.Body.String(), `"disk":{"level":"ok"}`) {
		t.Fatalf("overview disk should serialize level, got %s", w.Body.String())
	}

	// 2. Default user detail shows quota_is_custom=false, effective=2GiB
	w = do("GET", "/v1/admin/users/"+aliceUID, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"quota_is_custom":false`) {
		t.Fatalf("expected default quota detail: %d %s", w.Code, w.Body.String())
	}

	// 3. Explicit 0-byte quota -> quota_is_custom=true, effective=0
	w = do("PUT", "/v1/admin/users/"+aliceUID+"/quota", `{"quota_bytes":0}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"quota_is_custom":true`) || !strings.Contains(w.Body.String(), `"effective_quota_bytes":0`) {
		t.Fatalf("set 0 quota failed: %d %s", w.Code, w.Body.String())
	}

	// 4. Negative quota -> 400; {} / 缺字段 / 超上限 -> 400 且不重置既有配额
	w = do("PUT", "/v1/admin/users/"+aliceUID+"/quota", `{"quota_bytes":-1}`)
	if w.Code != 400 {
		t.Fatalf("expected 400 for negative quota: %d %s", w.Code, w.Body.String())
	}
	for _, body := range []string{`{}`, `{"quota_bytes":1e30}`, `{"quota_bytes":"123"}`, `{"quota_bytes":1.5}`} {
		w = do("PUT", "/v1/admin/users/"+aliceUID+"/quota", body)
		if w.Code != 400 {
			t.Fatalf("expected 400 for %s, got %d %s", body, w.Code, w.Body.String())
		}
	}
	// 前面 0 配额仍应保持自定义,没有被 {} 静默重置
	w = do("GET", "/v1/admin/users/"+aliceUID, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"quota_is_custom":true`) {
		t.Fatalf("{} must not reset quota: %d %s", w.Code, w.Body.String())
	}

	// 5. Reset to default -> quota_is_custom=false, effective=2GiB
	w = do("PUT", "/v1/admin/users/"+aliceUID+"/quota", `{"quota_bytes":null}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"quota_is_custom":false`) {
		t.Fatalf("reset quota failed: %d %s", w.Code, w.Body.String())
	}
}
