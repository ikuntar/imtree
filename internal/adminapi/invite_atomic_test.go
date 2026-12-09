package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TestInviteRedeemAtomicAndNoEnum 验证 C-1 修复:
// 1. 无效邀请码 + 已存在用户名 → 统一 400(不泄露用户名是否存在);
// 2. 并发双花同一有效邀请码 → 仅 1 次成功,失败方回滚建号不留孤儿用户;
// 3. 有效邀请码 + 已存在用户名 → 409 且邀请码仍为 pending 可继续核销。
func TestInviteRedeemAtomicAndNoEnum(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	adminTok := cpToken(t, svc, "u-admin", "dev-c1").AccessToken

	// 1) 无效邀请码 + 已存在用户名 "Alice" → 400(不回 409 泄露重名)
	rec := cpDo(h, http.MethodPost, "/v1/invites/redeem",
		`{"invite_code":"9999-9999-9999-9999","username":"Alice","password":"pw-123456"}`, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("无效邀请+重名应统一 400,实际 %d %s", rec.Code, rec.Body.String())
	}

	// 2) 有效邀请码 + 已存在用户名 → 409,邀请保持 pending 且随后可核销成功
	rec = cpDo(h, http.MethodPost, "/v1/admin/invites", `{"note":"c1-atomic"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("发邀请码: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inv); err != nil || inv.Code == "" {
		t.Fatalf("解析邀请码失败: %v %s", err, rec.Body.String())
	}
	rec = cpDo(h, http.MethodPost, "/v1/invites/redeem",
		`{"invite_code":"`+inv.Code+`","username":"Alice","password":"pw-123456"}`, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("有效邀请+重名应 409,实际 %d %s", rec.Code, rec.Body.String())
	}

	// 3) 并发双花核销同一邀请码:只成 1 次,users 表只多 1 人(无孤儿)
	var beforeUsers int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&beforeUsers); err != nil {
		t.Fatalf("查 users: %v", err)
	}
	const N = 5
	var wg sync.WaitGroup
	codes := make([]int, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body := `{"invite_code":"` + inv.Code + `","username":"raceuser` + string(rune('a'+idx)) + `","password":"pw-123456"}`
			req := httptest.NewRequest(http.MethodPost, "/v1/invites/redeem", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			codes[idx] = w.Code
		}(i)
	}
	wg.Wait()

	okCount, badCount := 0, 0
	for _, c := range codes {
		if c == http.StatusOK {
			okCount++
		} else if c == http.StatusBadRequest {
			badCount++
		}
	}
	if okCount != 1 || badCount != N-1 {
		t.Fatalf("并发双花应 1 个 200 + %d 个 400,实际 %v", N-1, codes)
	}
	var afterUsers int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&afterUsers); err != nil {
		t.Fatalf("查 users: %v", err)
	}
	if afterUsers != beforeUsers+1 {
		t.Fatalf("并发核销失败分支不得残留孤儿账号:before=%d after=%d", beforeUsers, afterUsers)
	}
}
