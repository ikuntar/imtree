// grants_test.go:grants 端点 httptest(签发属主校验/撤销签发者校验/列表)。
package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"imtree/internal/store"
)

// stubGrants 内存授权桩。
type stubGrants struct {
	rows    map[string][4]string // id→{principal,resource,perm,issuedBy}
	expiry  map[string]int64
	revoked map[string]bool
	cnf     map[string]string // id→cnf 绑定公钥(空=不绑定设备)
	kind    map[string]string // id→kind(token|acl)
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

// InsertGrantKind:测试桩只需要记录 kind(acl 行的 exp 由调用方置 0)。
func (s *stubGrants) InsertGrantKind(_ context.Context, id, principal, resource, perm, _, issuedBy, cnfPubkey, kind string, exp int64) error {
	if s.kind == nil {
		s.kind = map[string]string{}
	}
	s.kind[id] = kind
	return s.InsertGrantBound(context.Background(), id, principal, resource, perm, "", issuedBy, cnfPubkey, exp)
}
func (s *stubGrants) RevokeGrant(_ context.Context, id, issuedBy string) (bool, bool, error) {
	r, ok := s.rows[id]
	if !ok {
		return false, false, nil
	}
	if s.revoked[id] || r[3] != issuedBy {
		return false, true, nil
	}
	s.revoked[id] = true
	return true, true, nil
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
func (s *stubGrants) ListGrantsIssuedBy(_ context.Context, issuedBy string) ([]store.GrantRow, error) {
	var out []store.GrantRow
	for id, r := range s.rows {
		if r[3] == issuedBy {
			out = append(out, store.GrantRow{ID: id, Principal: r[0], Resource: r[1], Perm: r[2],
				Exp: s.expiry[id], Revoked: s.revoked[id], CnfPubkey: s.cnf[id]})
		}
	}
	return out, nil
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

// TestConvGrantSharingEndpoints conv 型(服务分享到会话)签发/时效/撤销:
//   - 签发者非该会话成员 → 400;入群后可签发;
//   - 默认时效 3650 天(不套 user/agent 的 2h 上限),显式正数原样生效;
//   - 非资源属主一律拒;user 型 2h 夹取不回归;
//   - 撤销后 GET 的「我签发的」列表标 revoked=true。
func TestConvGrantSharingEndpoints(t *testing.T) {
	h, _, db := newTestHandler(t)
	gs := newStubGrants()
	h.grants = gs
	h.ownerOf = func(string) (string, bool) { return "u-alice", true }
	now := time.Unix(1_700_000_000, 0)
	h.Now = func() time.Time { return now }

	post := func(body string) (int, map[string]any) {
		rec := doReq(h, http.MethodPost, "/v1/grants", body, "u-alice")
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// ① 签发者不在会话 → 400(不能把服务分享进自己不在的群)。
	code, _ := post(`{"resource":"svc:node:echo","principal":"conv:c9"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("非会话成员签发 conv 分享应 400,实际 %d", code)
	}
	// ② 入群后签发成功:默认 3650 天(315360000s),不套 2h。
	if _, err := db.Exec(`INSERT INTO conversation_members
		(conv_id,user_id,role,last_read_seq,joined_at) VALUES('c9','u-alice','member',0,1)`); err != nil {
		t.Fatalf("种会话成员: %v", err)
	}
	code, out := post(`{"resource":"svc:node:echo","principal":"conv:c9"}`)
	if code != http.StatusOK {
		t.Fatalf("会话成员签发 conv 分享应 200,实际 %d %+v", code, out)
	}
	id, _ := out["id"].(string)
	exp, _ := out["exp"].(float64)
	if want := float64(now.Unix() + 3650*24*3600); exp != want {
		t.Fatalf("conv 默认时效应 %v(3650 天),实际 %v", want, exp)
	}
	if gs.rows[id][0] != "conv:c9" {
		t.Fatalf("授权行 principal 应 conv:c9,实际 %q", gs.rows[id][0])
	}
	// ③ 显式正数原样生效(超过 2h 也不夹取)。
	code, out = post(`{"resource":"svc:node:echo","principal":"conv:c9","exp_seconds":2592000}`)
	if code != http.StatusOK {
		t.Fatalf("显式 exp 的 conv 分享应 200,实际 %d", code)
	}
	convID2, _ := out["id"].(string)
	if got, want := gs.expiry[convID2], now.Unix()+2592000; got != want {
		t.Fatalf("显式 exp 应原样生效:%d != %d", got, want)
	}
	// ④ 非资源属主拒(即使签发者是会话成员)。
	h.ownerOf = func(string) (string, bool) { return "u-carol", true }
	if code, _ := post(`{"resource":"svc:node:echo","principal":"conv:c9"}`); code != http.StatusBadRequest {
		t.Fatalf("非属主签发 conv 分享应 400,实际 %d", code)
	}
	h.ownerOf = func(string) (string, bool) { return "u-alice", true }
	// ⑤ user 型 2h 夹取不回归。
	code, out = post(`{"resource":"svc:node:echo","principal":"u-bob","exp_seconds":999999}`)
	if code != http.StatusOK {
		t.Fatalf("user 型签发应 200,实际 %d", code)
	}
	if got, want := gs.expiry[out["id"].(string)], now.Unix()+7200; got != want {
		t.Fatalf("user 型时效应夹取到 2h:%d != %d", got, want)
	}
	// ⑥ 撤销 conv 行(仅签发者),GET 的「我签发的」列表反映 revoked。
	rec := doReq(h, http.MethodDelete, "/v1/grants/"+id, "", "u-bob")
	var rv struct {
		Revoked bool `json:"revoked"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rv)
	if rv.Revoked {
		t.Fatal("非签发者撤销 conv 分享应 revoked:false")
	}
	rec = doReq(h, http.MethodDelete, "/v1/grants/"+id, "", "u-alice")
	_ = json.Unmarshal(rec.Body.Bytes(), &rv)
	if !rv.Revoked {
		t.Fatal("签发者撤销 conv 分享应 revoked:true")
	}
	rec = doReq(h, http.MethodGet, "/v1/grants", "", "u-alice")
	if rec.Code != http.StatusOK {
		t.Fatalf("列表应 200,实际 %d", rec.Code)
	}
	var list struct {
		Issued []struct {
			ID        string `json:"id"`
			Principal string `json:"principal"`
			Revoked   bool   `json:"revoked"`
		} `json:"issued"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("解析签发列表: %v", err)
	}
	var found bool
	for _, g := range list.Issued {
		if g.ID == id && g.Principal == "conv:c9" && g.Revoked {
			found = true
		}
	}
	if !found {
		t.Fatalf("「我签发的」应含已撤 conv 行:%s", rec.Body.String())
	}
	// L-5: 用户级服务授权禁止 kind="acl" (永久授权)。
	if code, out := post(`{"resource":"svc:node:echo","principal":"user:u-bob","kind":"acl"}`); code != http.StatusBadRequest {
		t.Fatalf("user svc kind=acl 应 400,实际 %d %+v", code, out)
	}
}
