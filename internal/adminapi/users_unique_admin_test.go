// users_unique_admin_test.go:用户名唯一(G-17)在 HTTP 面的表现。
// 覆盖:①管理员建号重名 → 409 ERR_CONFLICT;②邀请核销建号重名 → 409 且不留号;
// ③新名字正常 200。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestUserNameConflictIs409(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	adminTok := cpToken(t, svc, "u-admin", "dev-uq").AccessToken

	// 种子用户里有 Alice(cpNewHandler 建),重名建号应 409 而非 500。
	rec := cpDo(h, http.MethodPost, "/v1/admin/users",
		`{"name":"Alice","password":"pw-123456","role":"member"}`, adminTok)
	if rec.Code != http.StatusConflict {
		t.Fatalf("重名建号应 409,实际 %d %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error.Code != ErrConflict {
		t.Fatalf("码应为 %s,实际 %s(err=%v)", ErrConflict, env.Error.Code, err)
	}

	// 新名字正常 200,且落库。
	rec = cpDo(h, http.MethodPost, "/v1/admin/users",
		`{"name":"Carol","password":"pw-123456","role":"member"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("新名建号应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE name='Carol'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("Carol 应落库 1 行,实际 %d(err=%v)", n, err)
	}
}

func TestUserNameConflictOnInviteRedeem(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	adminTok := cpToken(t, svc, "u-admin", "dev-uq2").AccessToken

	rec := cpDo(h, http.MethodPost, "/v1/admin/invites", `{"note":"unique-name"}`, adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("发邀请码: %d %s", rec.Code, rec.Body.String())
	}
	var inv struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inv); err != nil || inv.Code == "" {
		t.Fatalf("邀请码解析失败(err=%v): %s", err, rec.Body.String())
	}

	rec = cpDo(h, http.MethodPost, "/v1/invites/redeem",
		`{"invite_code":"`+inv.Code+`","username":"Alice","password":"pw-123456"}`, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("核销建号重名应 409,实际 %d %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE name='Alice'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("重名核销不应新建账号,Alice 行数应仍为 1,实际 %d(err=%v)", n, err)
	}
}
