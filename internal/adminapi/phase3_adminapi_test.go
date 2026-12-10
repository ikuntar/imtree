package adminapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

func TestPhase3_AdminAPIDefects(t *testing.T) {
	// M-3: writeErr sanitizes 500 errors
	rec := httptest.NewRecorder()
	writeErr(rec, newErr(ErrInternal, "sqlite3: no such table: secret_internal"))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "secret_internal") || strings.Contains(rec.Body.String(), "sqlite3") {
		t.Fatalf("500 response leaked internal error: %s", rec.Body.String())
	}

	h, _, db := newTestHandler(t)
	WithLimiter(ratelimit.New(ratelimit.DefaultRules()))(h)
	WithConvs(&stubChangesConvs{})(h)

	// M-1: dissolveConv returns 404 for non-member on both grp and p2p
	ctx := context.Background()
	_, _ = db.ExecContext(ctx, `ALTER TABLE conversations ADD COLUMN frozen INTEGER DEFAULT 0`)
	_, _ = db.ExecContext(ctx, `ALTER TABLE conversations ADD COLUMN dissolved_at INTEGER`)
	_, _ = db.ExecContext(ctx, `ALTER TABLE conversations ADD COLUMN dissolved_by TEXT`)
	_, _ = db.ExecContext(ctx, `INSERT INTO users(id,name,pass_hash,role,created_at) VALUES('u-stranger','stranger','h','member',1)`)
	_, _ = db.ExecContext(ctx, `INSERT INTO conversations(id,type,created_by,created_at) VALUES('c-p2p-enum','p2p','u-alice',1)`)
	_, _ = db.ExecContext(ctx, `INSERT INTO conversation_members(conv_id,user_id,role,joined_at) VALUES('c-p2p-enum','u-alice','owner',1)`)
	req := httptest.NewRequest(http.MethodPost, "/v1/convs/c-p2p-enum/dissolve", nil)
	req.Header.Set("Authorization", "Bearer tok-u-stranger")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("non-member dissolve p2p status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}

	// M-2: short passwords rejected on createUser, redeemInvite, changePassword
	r := doReq(h, http.MethodPost, "/v1/admin/users", `{"name":"shortpw","password":"123","role":"member"}`, "u-admin")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("createUser short pw = %d, want 400", r.Code)
	}
	r = doReq(h, http.MethodPost, "/v1/invites/redeem", `{"invite_code":"abcdefghjk","username":"shortpw2","password":"123"}`, "")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("redeemInvite short pw = %d, want 400", r.Code)
	}
	r = doReq(h, http.MethodPost, "/v1/password", `{"old_password":"old","new_password":"123"}`, "u-alice")
	if r.Code != http.StatusBadRequest {
		t.Fatalf("changePassword short pw = %d, want 400", r.Code)
	}

	// M-2: POST /v1/password rate limit
	rules := ratelimit.DefaultRules()
	rules[ratelimit.KindLogin] = ratelimit.Rule{Cap: 1, Per: 1, Period: time.Minute}
	WithLimiter(ratelimit.New(rules))(h)
	_ = doReq(h, http.MethodPost, "/v1/password", `{"old_password":"old","new_password":"newpass123"}`, "u-alice")
	r = doReq(h, http.MethodPost, "/v1/password", `{"old_password":"old","new_password":"newpass123"}`, "u-alice")
	if r.Code != http.StatusTooManyRequests {
		t.Fatalf("2nd /v1/password status = %d, want 429", r.Code)
	}

	// M-4: renameConv fails closed on frozen conv even when h.admin == nil
	WithLimiter(nil)(h)
	_, _ = db.ExecContext(ctx, `INSERT INTO conversations(id,type,created_by,created_at,frozen) VALUES('c-frz','grp','u-alice',1,1)`)
	_, _ = db.ExecContext(ctx, `INSERT INTO conversation_members(conv_id,user_id,role,joined_at) VALUES('c-frz','u-alice','owner',1)`)
	r = doReq(h, http.MethodPost, "/v1/convs/c-frz/name", `{"name":"newname"}`, "u-alice")
	if r.Code != http.StatusForbidden {
		t.Fatalf("renameConv frozen with admin=nil status = %d, want 403", r.Code)
	}
}

type stubChangesConvs struct {
	ConvStore
	rows []store.ChangeRow
	rev  int64
}

func (s *stubChangesConvs) IsMember(context.Context, string, string) (bool, error) {
	return true, nil
}
func (s *stubChangesConvs) ListChangesSince(context.Context, string, int64, int) ([]store.ChangeRow, int64, error) {
	return s.rows, s.rev, nil
}

func TestPhase3_ConvChangesHasMore(t *testing.T) {
	h, _, _ := newTestHandler(t)
	st := &stubChangesConvs{
		rows: []store.ChangeRow{{Seq: 1, Rev: 2}, {Seq: 2, Rev: 3}},
		rev:  3,
	}
	WithConvs(st)(h)

	// Exact page: last row rev == conv rev -> has_more=false
	r := doReq(h, http.MethodGet, "/v1/convs/c1/changes?since_rev=0&limit=2", "", "u-alice")
	if r.Code != http.StatusOK {
		t.Fatalf("status = %d", r.Code)
	}
	var out map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &out)
	if out["has_more"] != false {
		t.Fatalf("exact page has_more = %v, want false", out["has_more"])
	}

	// Truncated page: last row rev < conv rev -> has_more=true
	st.rev = 5
	r = doReq(h, http.MethodGet, "/v1/convs/c1/changes?since_rev=0&limit=2", "", "u-alice")
	_ = json.Unmarshal(r.Body.Bytes(), &out)
	if out["has_more"] != true {
		t.Fatalf("truncated page has_more = %v, want true", out["has_more"])
	}
	_ = errors.New
	_ = sql.ErrNoRows
}
