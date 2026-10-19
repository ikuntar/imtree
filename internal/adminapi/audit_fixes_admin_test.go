// audit_fixes_admin_test.go:管理面错误语义修复回归(M-3④⑤⑥)。
//   - 重复 conv_id → 409 ERR_CONFLICT,message 不含 UNIQUE/store: 串;
//   - 删不存在设备 → 404(见 adminapi_test.go TestRevokeDevice 同步更新);
//   - 重复撤销邀请 → 幂等 200;不存在 → 404;已核销 → 400。
package adminapi

import (
	"net/http"
	"strings"
	"testing"

	"imtree/internal/auth"
)

// TestCreateConvDuplicate409 重复 conv_id:409 + 通用文案(不泄 SQL UNIQUE 串)。
func TestCreateConvDuplicate409(t *testing.T) {
	h, _, _ := newTestHandler(t)
	body := `{"conv_id":"c-dup","type":"grp","members":["u-admin"]}`
	if rec := doReq(h, http.MethodPost, "/v1/admin/convs", body, "u-admin"); rec.Code != http.StatusOK {
		t.Fatalf("首次建会话应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	rec := doReq(h, http.MethodPost, "/v1/admin/convs", body, "u-admin")
	if rec.Code != http.StatusConflict {
		t.Fatalf("重复 conv_id 应 409,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), ErrConflict) {
		t.Fatalf("应回 %s: %s", ErrConflict, rec.Body.String())
	}
	assertNoSQLLeak(t, rec.Body.String())
}

// TestRevokeInviteIdempotent 重复撤销:已 revoked 再撤 → 200(幂等)。
func TestRevokeInviteIdempotent(t *testing.T) {
	h, cred, _ := newTestHandler(t)
	for i := 0; i < 2; i++ {
		rec := doReq(h, http.MethodDelete, "/v1/admin/invites/inv-1", "", "u-admin")
		if rec.Code != http.StatusOK {
			t.Fatalf("第 %d 次撤销应 200(幂等),得到 %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if len(cred.revokeIDs) != 2 {
		t.Fatalf("幂等撤销仍应触达凭证面 2 次,得到 %v", cred.revokeIDs)
	}
}

// TestRevokeInviteErrors 不存在 → 404;已核销 → 400。
func TestRevokeInviteErrors(t *testing.T) {
	h, cred, _ := newTestHandler(t)

	cred.revokeInviteErr = auth.ErrInviteNotFound
	rec := doReq(h, http.MethodDelete, "/v1/admin/invites/ghost", "", "u-admin")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("撤销不存在邀请应 404,得到 %d: %s", rec.Code, rec.Body.String())
	}

	cred.revokeInviteErr = &auth.Error{Code: auth.ErrCodeBadRequest, Message: "邀请已核销"}
	rec = doReq(h, http.MethodDelete, "/v1/admin/invites/used", "", "u-admin")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("撤销已核销邀请应 400,得到 %d: %s", rec.Code, rec.Body.String())
	}
}

// assertNoSQLLeak 响应体不得含 SQL/内部串(M-3 通则)。
func assertNoSQLLeak(t *testing.T, body string) {
	t.Helper()
	low := strings.ToLower(body)
	for _, bad := range []string{"unique", "constraint", "store:", "sqlite"} {
		if strings.Contains(low, bad) {
			t.Fatalf("响应体泄露内部串 %q: %s", bad, body)
		}
	}
}
