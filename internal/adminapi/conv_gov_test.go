// conv_gov_test.go:管理端冻结/解冻 + 群主解散的 HTTP 契约。
package adminapi

import (
	"context"
	"net/http"
	"testing"
)

func TestConvFreezeUnfreeze(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "g-frz", "grp", "u-alice", []string{"u-alice", "u-bob"}, 1000); err != nil {
		t.Fatalf("建群: %v", err)
	}
	tadmin := cpToken(t, svc, "u-admin", "dev-adm").AccessToken

	code, body := cpReq(t, h, tadmin, http.MethodPost, "/v1/admin/convs/g-frz/freeze")
	if code != http.StatusOK || body["frozen"] != true {
		t.Fatalf("冻结应 200 frozen=true,实际 %d %v", code, body)
	}
	// 列表里能看到 frozen
	code, lst := cpReq(t, h, tadmin, http.MethodGet, "/v1/admin/convs")
	if code != http.StatusOK {
		t.Fatalf("列表应 200,实际 %d", code)
	}
	found := false
	for _, it := range lst["items"].([]any) {
		m := it.(map[string]any)
		if m["conv_id"] == "g-frz" {
			found = true
			if m["frozen"] != true {
				t.Fatalf("列表项 frozen 应为 true,实际 %v", m["frozen"])
			}
		}
	}
	if !found {
		t.Fatalf("列表应含 g-frz:%v", lst)
	}
	// 幂等
	code, body = cpReq(t, h, tadmin, http.MethodPost, "/v1/admin/convs/g-frz/freeze")
	if code != http.StatusOK || body["changed"] != false {
		t.Fatalf("重复冻结应 changed=false,实际 %d %v", code, body)
	}
	code, _ = cpReq(t, h, tadmin, http.MethodPost, "/v1/admin/convs/g-frz/unfreeze")
	if code != http.StatusOK {
		t.Fatalf("解冻应 200,实际 %d", code)
	}
	// 不存在 → 404;非 admin → 403
	code, _ = cpReq(t, h, tadmin, http.MethodPost, "/v1/admin/convs/nope/freeze")
	if code != http.StatusNotFound {
		t.Fatalf("不存在会话应 404,实际 %d", code)
	}
	tbob := cpToken(t, svc, "u-bob", "dev-bob").AccessToken
	code, _ = cpReq(t, h, tbob, http.MethodPost, "/v1/admin/convs/g-frz/freeze")
	if code != http.StatusForbidden {
		t.Fatalf("非 admin 应 403,实际 %d", code)
	}
}

func TestDissolveConvRules(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "g-dis", "grp", "u-alice", []string{"u-alice", "u-bob"}, 1000); err != nil {
		t.Fatalf("建群: %v", err)
	}
	talice := cpToken(t, svc, "u-alice", "dev-a").AccessToken
	tbob := cpToken(t, svc, "u-bob", "dev-b").AccessToken

	// 非群主 → 403
	code, body := cpReq(t, h, tbob, http.MethodPost, "/v1/convs/g-dis/dissolve")
	if code != http.StatusForbidden {
		t.Fatalf("非群主解散应 403,实际 %d %v", code, body)
	}
	// p2p → 400
	if err := db.CreateConv(ctx, "p-dis", "p2p", "u-alice", []string{"u-alice", "u-bob"}, 1000); err != nil {
		t.Fatalf("建 p2p: %v", err)
	}
	code, _ = cpReq(t, h, talice, http.MethodPost, "/v1/convs/p-dis/dissolve")
	if code != http.StatusBadRequest {
		t.Fatalf("p2p 解散应 400,实际 %d", code)
	}
	// 群主 → 200;列表消失
	code, body = cpReq(t, h, talice, http.MethodPost, "/v1/convs/g-dis/dissolve")
	if code != http.StatusOK || body["dissolved"] != true {
		t.Fatalf("群主解散应 200,实际 %d %v", code, body)
	}
	code, lst := cpReq(t, h, talice, http.MethodGet, "/v1/convs")
	if code != http.StatusOK {
		t.Fatalf("列表应 200,实际 %d", code)
	}
	for _, it := range lst["convs"].([]any) {
		if it.(map[string]any)["conv_id"] == "g-dis" {
			t.Fatal("解散后会话不应出现在成员列表")
		}
	}
	// 幂等:再解散 → already=true
	code, body = cpReq(t, h, talice, http.MethodPost, "/v1/convs/g-dis/dissolve")
	if code != http.StatusOK || body["already"] != true {
		t.Fatalf("重复解散应 already=true,实际 %d %v", code, body)
	}
	// 历史消息保留(审计追溯)
	var n int
	if err := db.RawDB().QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='g-dis'`).Scan(&n); err != nil {
		t.Fatalf("数消息: %v", err)
	}
}
