// grants_test.go:grants 端点 httptest(签发属主校验/撤销签发者校验/列表)。
package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"imtree/internal/store"
)

// stubGrants 内存授权桩。
type stubGrants struct {
	rows    map[string][4]string // id→{principal,resource,perm,issuedBy}
	expiry  map[string]int64
	revoked map[string]bool
	cnf     map[string]string // id→cnf 绑定公钥(空=不绑定设备)
}

func newStubGrants() *stubGrants {
	return &stubGrants{rows: map[string][4]string{}, expiry: map[string]int64{},
		revoked: map[string]bool{}, cnf: map[string]string{}}
}

func (s *stubGrants) InsertGrant(_ context.Context, id, principal, resource, perm, _, issuedBy string, exp int64) error {
	return s.InsertGrantBound(context.Background(), id, principal, resource, perm, "", issuedBy, "", exp)
}
func (s *stubGrants) InsertGrantBound(_ context.Context, id, principal, resource, perm, _, issuedBy, cnfPubkey string, exp int64) error {
	s.rows[id] = [4]string{principal, resource, perm, issuedBy}
	s.expiry[id] = exp
	s.cnf[id] = cnfPubkey
	return nil
}
func (s *stubGrants) RevokeGrant(_ context.Context, id, issuedBy string) (bool, error) {
	r, ok := s.rows[id]
	if !ok || s.revoked[id] || r[3] != issuedBy {
		return false, nil
	}
	s.revoked[id] = true
	return true, nil
}
func (s *stubGrants) ListGrantsByPrincipal(_ context.Context, principal string) ([]store.GrantRow, error) {
	var out []store.GrantRow
	for id, r := range s.rows {
		if r[0] == principal {
			out = append(out, store.GrantRow{ID: id, Principal: r[0], Resource: r[1], Perm: r[2],
				Exp: s.expiry[id], Revoked: s.revoked[id]})
		}
	}
	return out, nil
}
func (s *stubGrants) ListGrantsByResource(_ context.Context, resource string) ([]store.GrantRow, error) {
	return nil, nil
}

// CheckGrant cnf 语义:绑定行的设备公钥须相符(空 devicePubkey 不匹配)。
func (s *stubGrants) CheckGrant(_ context.Context, principal, resource, perm, devicePubkey string, now int64) (bool, error) {
	for id, r := range s.rows {
		if r[0] != principal || r[1] != resource || r[2] != perm || s.revoked[id] || s.expiry[id] <= now {
			continue
		}
		if cnf := s.cnf[id]; cnf == "" || (devicePubkey != "" && cnf == devicePubkey) {
			return true, nil
		}
	}
	return false, nil
}

// TestGrantsEndpoints 属主签发/非属主拒/撤销仅签发者/列表。
func TestGrantsEndpoints(t *testing.T) {
	h, _, _ := newTestHandler(t)
	gs := newStubGrants()
	ownerOK := false
	h.grants = gs
	h.ownerOf = func(resource string) (string, bool) {
		if ownerOK {
			return "u-alice", true
		}
		return "", false
	}

	// 未注入属主校验(服务不存在):拒。
	rec := doReq(h, http.MethodPost, "/v1/grants",
		`{"resource":"svc:node:echo","principal":"u-bob","exp_seconds":600}`, "u-alice")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("服务不存在应 400,实际 %d", rec.Code)
	}
	// 属主签发:200(带 cnf 设备绑定,回显绑定值)。
	pub := base64.RawURLEncoding.EncodeToString(make([]byte, 32)) // 合法 base64url 32B
	ownerOK = true
	rec = doReq(h, http.MethodPost, "/v1/grants",
		`{"resource":"svc:node:echo","principal":"u-bob","exp_seconds":600,"device_pubkey":"`+pub+`"}`, "u-alice")
	if rec.Code != http.StatusOK {
		t.Fatalf("属主签发应 200,实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID        string `json:"id"`
		CnfPubkey string `json:"cnf_pubkey"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.ID == "" {
		t.Fatal("应返回 grant id")
	}
	if out.CnfPubkey != pub {
		t.Fatalf("响应应回显 cnf_pubkey=%q,实际 %q", pub, out.CnfPubkey)
	}
	if gs.cnf[out.ID] != pub {
		t.Fatalf("授权行应写入 cnf 绑定,实际 %q", gs.cnf[out.ID])
	}
	// 非法 device_pubkey:400(不静默降级为不绑定)。
	rec = doReq(h, http.MethodPost, "/v1/grants",
		`{"resource":"svc:node:echo","principal":"u-bob","exp_seconds":600,"device_pubkey":"not-a-key"}`, "u-alice")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 device_pubkey 应 400,实际 %d", rec.Code)
	}
	// 非属主签发:拒(ownerOf 返回他人)。
	h.ownerOf = func(string) (string, bool) { return "u-carol", true }
	rec = doReq(h, http.MethodPost, "/v1/grants",
		`{"resource":"svc:node:echo","principal":"u-dave","exp_seconds":600}`, "u-alice")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非属主签发应 400,实际 %d", rec.Code)
	}
	// 撤销:非签发者 false,签发者 true。
	rec = doReq(h, http.MethodDelete, "/v1/grants/"+out.ID, "", "u-bob")
	var rv struct {
		Revoked bool `json:"revoked"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rv)
	if rv.Revoked {
		t.Fatal("非签发者撤销应 revoked:false")
	}
	rec = doReq(h, http.MethodDelete, "/v1/grants/"+out.ID, "", "u-alice")
	_ = json.Unmarshal(rec.Body.Bytes(), &rv)
	if !rv.Revoked {
		t.Fatal("签发者撤销应 revoked:true")
	}
	// 列表(持侧)。
	rec = doReq(h, http.MethodGet, "/v1/grants", "", "u-bob")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表应 200,实际 %d", rec.Code)
	}
}
