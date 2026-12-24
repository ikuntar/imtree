// conv_changes_test.go:第三批 #2 变更同步端点 + #5 my_role 的行为契约。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// cpReq 以 Bearer access 调 imtreed HTTP 面(复用 controlplane_test 的 cpToken)。
func cpReq(t *testing.T, h *Handler, tok, method, path string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out
}

// TestConvsMyRole 建群者 owner、被加入者 member(前端据此决定按钮显隐)。
func TestConvsMyRole(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "g-role", "grp", "u-alice", []string{"u-alice", "u-bob"}, 1000); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}
	ta := cpToken(t, svc, "u-alice", "dev-a").AccessToken
	tb := cpToken(t, svc, "u-bob", "dev-b").AccessToken

	roleOf := func(tok, want string) {
		t.Helper()
		code, body := cpReq(t, h, tok, http.MethodGet, "/v1/convs")
		if code != http.StatusOK {
			t.Fatalf("列表应 200,实际 %d:%v", code, body)
		}
		convs, _ := body["convs"].([]any)
		for _, c := range convs {
			m := c.(map[string]any)
			if m["conv_id"] == "g-role" {
				if m["my_role"] != want {
					t.Fatalf("my_role 应为 %q,实际 %v", want, m["my_role"])
				}
				return
			}
		}
		t.Fatalf("列表里没有 g-role:%v", body)
	}
	roleOf(ta, "owner")
	roleOf(tb, "member")
}

// TestConvChangesSync 离线期间的撤回能通过 rev 游标补到(核心诉求)。
func TestConvChangesSync(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-chg", "p2p", "u-alice", []string{"u-alice", "u-bob"}, 1000); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}
	seq1, _, err := db.InsertMessage(ctx, "c-chg", "u-alice", "cm-1", "text", "要撤回的", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息 1: %v", err)
	}
	seq2, _, err := db.InsertMessage(ctx, "c-chg", "u-alice", "cm-2", "text", "也将撤回", "", "", 2100)
	if err != nil {
		t.Fatalf("插消息 2: %v", err)
	}
	tb := cpToken(t, svc, "u-bob", "dev-b").AccessToken

	// 首拉:没有变更(rev=0)。
	code, body := cpReq(t, h, tb, http.MethodGet, "/v1/convs/c-chg/changes?since_rev=0")
	if code != http.StatusOK {
		t.Fatalf("changes 应 200,实际 %d:%v", code, body)
	}
	if n := len(body["changes"].([]any)); n != 0 {
		t.Fatalf("未变更时应 0 条,实际 %d", n)
	}

	// bob 离线期间:alice 撤回 seq1、seq2(消息不可编辑,原地变更只有撤回)。
	if err := db.RevokeMessage(ctx, "c-chg", seq1, 3000); err != nil {
		t.Fatalf("撤回 seq1: %v", err)
	}
	if err := db.RevokeMessage(ctx, "c-chg", seq2, 3100); err != nil {
		t.Fatalf("撤回 seq2: %v", err)
	}

	code, body = cpReq(t, h, tb, http.MethodGet, "/v1/convs/c-chg/changes?since_rev=0")
	if code != http.StatusOK {
		t.Fatalf("changes 应 200,实际 %d:%v", code, body)
	}
	changes, _ := body["changes"].([]any)
	if len(changes) != 2 {
		t.Fatalf("应有 2 条变更(两个撤回),实际 %d:%v", len(changes), body)
	}
	bySeq := map[int64]map[string]any{}
	for _, c := range changes {
		m := c.(map[string]any)
		bySeq[int64(m["seq"].(float64))] = m
	}
	if m := bySeq[seq1]; m == nil || m["kind"] != "revoke" {
		t.Fatalf("seq=%d 应为 revoke 墓碑,实际 %v", seq1, bySeq[seq1])
	}
	if m := bySeq[seq2]; m == nil || m["kind"] != "revoke" || m["body"] != "" ||
		m["updated_at"].(float64) == 0 || m["edited_at"] != nil || m["edit_count"] != nil {
		t.Fatalf("seq=%d 应为墓碑且无编辑元数据,实际 %v", seq2, bySeq[seq2])
	}
	curRev := int64(body["rev"].(float64))
	if curRev <= 0 {
		t.Fatalf("会话 rev 应 >0,实际 %d", curRev)
	}

	// 用新游标再拉:应为空(幂等应用后不重复)。
	code, body = cpReq(t, h, tb, http.MethodGet,
		"/v1/convs/c-chg/changes?since_rev="+itoa(curRev))
	if code != http.StatusOK {
		t.Fatalf("二次 changes 应 200,实际 %d", code)
	}
	if n := len(body["changes"].([]any)); n != 0 {
		t.Fatalf("新游标应 0 条,实际 %d", n)
	}
	if int64(body["rev"].(float64)) != curRev {
		t.Fatalf("无变更时 rev 应保持 %d,实际 %v", curRev, body["rev"])
	}
}

// TestConvChangesAuthz 非成员 404;非法 since_rev 400。
func TestConvChangesAuthz(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-priv", "p2p", "u-alice", []string{"u-alice", "u-bob"}, 1000); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}
	tadmin := cpToken(t, svc, "u-admin", "dev-adm").AccessToken
	if code, _ := cpReq(t, h, tadmin, http.MethodGet, "/v1/convs/c-priv/changes?since_rev=0"); code != http.StatusNotFound {
		t.Fatalf("非成员应 404,实际 %d", code)
	}
	tb := cpToken(t, svc, "u-bob", "dev-b2").AccessToken
	if code, _ := cpReq(t, h, tb, http.MethodGet, "/v1/convs/c-priv/changes?since_rev=-1"); code != http.StatusBadRequest {
		t.Fatalf("since_rev 负数应 400,实际 %d", code)
	}
	if code, _ := cpReq(t, h, tb, http.MethodGet, "/v1/convs/c-priv/changes?since_rev=0&limit=0"); code != http.StatusBadRequest {
		t.Fatalf("limit=0 应 400,实际 %d", code)
	}
}

// itoa 小工具(避免为一个用例引入 strconv 之外的依赖)。
func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
