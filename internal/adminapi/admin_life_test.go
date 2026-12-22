// admin_life_test.go:管理端生命周期五个动作的单测(真库 + 真凭证服务)。
// 说明:这些 handler 需要 admin 登录态,但登录态/路由/Bearer 已由 routes.go 覆盖,
// 这里直接同包调用未导出方法,只验业务护栏与库状态。
package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/auth"
	"imtree/internal/store"
)

// lifeLogin 模拟一次登录:先登记设备、再签发 L2。
// 顺序不能反——UpsertDevice 会把同 device_id 的活跃凭证置 superseded(顶号)。
func lifeLogin(t *testing.T, svc *auth.Service, uid, dev string) *auth.TokenPair {
	t.Helper()
	if _, err := svc.UpsertDevice(context.Background(), uid, dev, "hash-"+dev, "test/1.0"); err != nil {
		t.Fatalf("UpsertDevice(%s/%s): %v", uid, dev, err)
	}
	return cpToken(t, svc, uid, dev)
}

// lifeCall 直接调一个 admin/users/{id}/<action> 处理器(路由与 Bearer 由 routes.go 覆盖)。
func lifeCall(fn func(http.ResponseWriter, *http.Request, string, string),
	actor, id, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/admin/users/"+id, strings.NewReader(body))
	rec := httptest.NewRecorder()
	fn(rec, req, actor, id)
	return rec
}

// lifeErrCode 取错误响应的 §7 码(非错误响应回空串)。
func lifeErrCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	cpJSON(t, rec, &env)
	return env.Error.Code
}

// lifeDevKicker 记录按设备踢线调用。
type lifeDevKicker struct{ ids []string }

func (k *lifeDevKicker) KickDevice(uid, id string) { k.ids = append(k.ids, uid+":"+id) }

// lifeAllKicker 同时实现 SessionKicker / UserKicker / UserExceptKicker,测 WithSessionKicker 自动接线。
type lifeAllKicker struct {
	devCalls    []string
	userCalls   []string
	exceptCalls []string
}

func (k *lifeAllKicker) KickDevice(uid, id string) { k.devCalls = append(k.devCalls, uid+":"+id) }
func (k *lifeAllKicker) KickUser(uid, code, msg string) int {
	k.userCalls = append(k.userCalls, uid+"/"+code+"/"+msg)
	return 1
}
func (k *lifeAllKicker) KickUserExcept(uid, exceptDev, code, msg string) int {
	k.exceptCalls = append(k.exceptCalls, uid+"/"+exceptDev+"/"+code+"/"+msg)
	return 1
}

type lifeSharesStub struct{ owner string }

func (s *lifeSharesStub) ListSharesForUser(context.Context, string) ([]store.ShareRow, error) {
	return nil, nil
}
func (s *lifeSharesStub) ShareOwner(context.Context, string) (string, bool, error) {
	return s.owner, true, nil
}

// lifeUserKicker 记录按用户踢线调用,并回一个可断言的数量。
type lifeUserKicker struct {
	n     int
	calls []string // uid/code/message
}

func (k *lifeUserKicker) KickUser(uid, code, msg string) int {
	k.calls = append(k.calls, uid+"/"+code+"/"+msg)
	return k.n
}

// TestAdminDisableUser_RevokesEverything:停用=标志位 + 凭证全 revoked + 设备撤销
// (access 是 JWT,不吊销就还有 2 小时有效期,只置标志位等于假停用)。
func TestAdminDisableUser_RevokesEverything(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	lifeLogin(t, svc, "u-alice", "dev-a1")
	lifeLogin(t, svc, "u-alice", "dev-a2")

	// 停用前:两次签发 = 4 条 active 凭证(access+refresh)。
	var activeBefore int
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u-alice' AND status='active'`).
		Scan(&activeBefore); err != nil {
		t.Fatalf("数停用前活跃凭证: %v", err)
	}
	if activeBefore != 4 {
		t.Fatalf("停用前应有 4 条活跃凭证,实际 %d", activeBefore)
	}

	rec := lifeCall(h.disableUser, "u-admin", "u-alice", `{"reason":"违规刷接口"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("停用应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID             string `json:"id"`
		Disabled       bool   `json:"disabled"`
		RevokedDevices int    `json:"revoked_devices"`
		RevokedTokens  int    `json:"revoked_tokens"`
		Kicked         int    `json:"kicked"`
	}
	cpJSON(t, rec, &out)
	if out.ID != "u-alice" || !out.Disabled {
		t.Fatalf("回执形态不符: %+v", out)
	}
	if out.RevokedDevices != 2 || out.RevokedTokens != 4 {
		t.Fatalf("撤销计数应 2 台/4 条,实际 %d/%d", out.RevokedDevices, out.RevokedTokens)
	}
	if out.Kicked != 0 {
		t.Fatalf("未注入踢线面时 kicked 应为 0,实际 %d", out.Kicked)
	}

	var disabled int
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT disabled FROM users WHERE id='u-alice'`).Scan(&disabled); err != nil {
		t.Fatalf("读 users.disabled: %v", err)
	}
	if disabled != 1 {
		t.Fatalf("users.disabled 应 1,实际 %d", disabled)
	}
	var active, revokedDevs int
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u-alice' AND status='active'`).
		Scan(&active); err != nil {
		t.Fatalf("数活跃凭证: %v", err)
	}
	if active != 0 {
		t.Fatalf("停用后不应有 active 凭证,实际 %d", active)
	}
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM devices WHERE user_id='u-alice' AND revoked=1`).
		Scan(&revokedDevs); err != nil {
		t.Fatalf("数已撤销设备: %v", err)
	}
	if revokedDevs != 2 {
		t.Fatalf("两台设备都应撤销,实际 %d", revokedDevs)
	}
}

// TestAdminDisableUser_KicksSessions:注入了按用户踢线面时,停用同时断连,
// 并用 ERR_ACCOUNT_DISABLED 告知客户端(别重连——凭证已吊销)。
func TestAdminDisableUser_KicksSessions(t *testing.T) {
	h, _, _ := cpNewHandler(t)
	uk := &lifeUserKicker{n: 3}
	h.ukicker = uk

	rec := lifeCall(h.disableUser, "u-admin", "u-alice", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("停用应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Kicked int `json:"kicked"`
	}
	cpJSON(t, rec, &out)
	if out.Kicked != 3 || len(uk.calls) != 1 {
		t.Fatalf("应踢一次并回 3,实际 calls=%v kicked=%d", uk.calls, out.Kicked)
	}
	if !strings.HasPrefix(uk.calls[0], "u-alice/"+lifeKickCodeDisabled+"/") {
		t.Fatalf("踢线码应 %s,实际 %s", lifeKickCodeDisabled, uk.calls[0])
	}
}

// TestAdminDisableUser_SelfForbidden:停用自己=自锁(凭证随即被吊销,无法自救)。
func TestAdminDisableUser_SelfForbidden(t *testing.T) {
	h, db, _ := cpNewHandler(t)
	rec := lifeCall(h.disableUser, "u-admin", "u-admin", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("停用自己应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := lifeErrCode(t, rec); code != ErrScopeDenied {
		t.Fatalf("错误码应 %s,实际 %s", ErrScopeDenied, code)
	}
	var disabled int
	if err := db.RawDB().QueryRow(`SELECT disabled FROM users WHERE id='u-admin'`).Scan(&disabled); err != nil {
		t.Fatalf("读 users.disabled: %v", err)
	}
	if disabled != 0 {
		t.Fatalf("拒停用后不应改库,实际 disabled=%d", disabled)
	}
}

// TestAdminDisableUser_LastAdminForbidden:库内只有一个 admin(u-admin)时不得停用。
// 库内种子只有一个管理员,所以即便 actor 不是管理员(真实入口由 requireAdmin
// 保证)也能命中最末管理员护栏——这两条护栏是独立的,必须各自可测。
func TestAdminDisableUser_LastAdminForbidden(t *testing.T) {
	h, db, _ := cpNewHandler(t)
	rec := lifeCall(h.disableUser, "u-alice", "u-admin", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("停用最后一个管理员应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := lifeErrCode(t, rec); code != ErrScopeDenied {
		t.Fatalf("错误码应 %s,实际 %s", ErrScopeDenied, code)
	}
	var disabled int
	if err := db.RawDB().QueryRow(`SELECT disabled FROM users WHERE id='u-admin'`).Scan(&disabled); err != nil {
		t.Fatalf("读 users.disabled: %v", err)
	}
	if disabled != 0 {
		t.Fatalf("拒停用后不应改库,实际 disabled=%d", disabled)
	}
}

// TestAdminDisableUser_Idempotent:第二次停用 200 且撤销计数为 0(不重复动数据)。
func TestAdminDisableUser_Idempotent(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	lifeLogin(t, svc, "u-bob", "dev-b1")

	if rec := lifeCall(h.disableUser, "u-admin", "u-bob", ""); rec.Code != http.StatusOK {
		t.Fatalf("首次停用应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	rec := lifeCall(h.disableUser, "u-admin", "u-bob", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("重复停用应 200(幂等),实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Disabled       bool `json:"disabled"`
		RevokedDevices int  `json:"revoked_devices"`
		RevokedTokens  int  `json:"revoked_tokens"`
		Kicked         int  `json:"kicked"`
	}
	cpJSON(t, rec, &out)
	if !out.Disabled || out.RevokedDevices != 0 || out.RevokedTokens != 0 || out.Kicked != 0 {
		t.Fatalf("幂等回执应 0 撤销: %+v", out)
	}
	var devices int
	if err := db.RawDB().QueryRow(
		`SELECT COUNT(*) FROM devices WHERE user_id='u-bob'`).Scan(&devices); err != nil || devices != 1 {
		t.Fatalf("幂等不应改动设备行(err=%v n=%d)", err, devices)
	}
}

// TestAdminDisableUser_NotFound:不存在的用户 → 404(不是 401,避免误报凭证失效)。
func TestAdminDisableUser_NotFound(t *testing.T) {
	h, _, _ := cpNewHandler(t)
	rec := lifeCall(h.disableUser, "u-admin", "u-ghost", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在用户应 404,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := lifeErrCode(t, rec); code != ErrNotFound {
		t.Fatalf("错误码应 %s,实际 %s", ErrNotFound, code)
	}
}

// TestAdminEnableUser_KeepsDevicesRevoked:恢复只复位标志位,凭证/设备不复活。
func TestAdminEnableUser_KeepsDevicesRevoked(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	lifeLogin(t, svc, "u-alice", "dev-e1")

	if rec := lifeCall(h.disableUser, "u-admin", "u-alice", ""); rec.Code != http.StatusOK {
		t.Fatalf("前置停用应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	rec := lifeCall(h.enableUser, "u-admin", "u-alice", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("恢复应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Disabled bool `json:"disabled"`
	}
	cpJSON(t, rec, &out)
	if out.Disabled {
		t.Fatalf("恢复后 disabled 应 false: %+v", out)
	}
	var disabled, revokedDevs, active int
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT disabled FROM users WHERE id='u-alice'`).Scan(&disabled); err != nil {
		t.Fatalf("读 users.disabled: %v", err)
	}
	if disabled != 0 {
		t.Fatalf("users.disabled 应 0,实际 %d", disabled)
	}
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM devices WHERE user_id='u-alice' AND revoked=1`).
		Scan(&revokedDevs); err != nil {
		t.Fatalf("数已撤销设备: %v", err)
	}
	if revokedDevs != 1 {
		t.Fatalf("恢复不复活凭证:设备应仍为 revoked,实际 revoked=%d", revokedDevs)
	}
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u-alice' AND status='active'`).
		Scan(&active); err != nil {
		t.Fatalf("数活跃凭证: %v", err)
	}
	if active != 0 {
		t.Fatalf("恢复不恢复凭证:active 应 0,实际 %d", active)
	}

	// 幂等:再次恢复仍 200。
	if rec := lifeCall(h.enableUser, "u-admin", "u-alice", ""); rec.Code != http.StatusOK {
		t.Fatalf("重复恢复应 200(幂等),实际 %d %s", rec.Code, rec.Body.String())
	}
}

// TestAdminSetUserRole_Guards:升管理员 / 同角色幂等 / 自改 403 / 降级最后管理员 403。
func TestAdminSetUserRole_Guards(t *testing.T) {
	h, db, _ := cpNewHandler(t)

	rec := lifeCall(h.setUserRole, "u-admin", "u-alice", `{"role":"admin"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("升管理员应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var role string
	if err := db.RawDB().QueryRow(`SELECT role FROM users WHERE id='u-alice'`).Scan(&role); err != nil {
		t.Fatalf("读 role: %v", err)
	}
	if role != "admin" {
		t.Fatalf("u-alice 应升为 admin,实际 %q", role)
	}

	// 同角色幂等。
	if rec := lifeCall(h.setUserRole, "u-admin", "u-alice", `{"role":"admin"}`); rec.Code != http.StatusOK {
		t.Fatalf("同角色应 200(幂等),实际 %d %s", rec.Code, rec.Body.String())
	}

	// 改自己的角色 → 403(否则可能把自己降权后失去管理面入口)。
	rec = lifeCall(h.setUserRole, "u-alice", "u-alice", `{"role":"member"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("改自己角色应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := lifeErrCode(t, rec); code != ErrScopeDenied {
		t.Fatalf("错误码应 %s,实际 %s", ErrScopeDenied, code)
	}

	// 非法角色值 → 400。
	rec = lifeCall(h.setUserRole, "u-admin", "u-bob", `{"role":"owner"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法角色应 400,实际 %d %s", rec.Code, rec.Body.String())
	}

	// 现役管理员 2 人(u-admin/u-alice):降 u-admin 允许(降完仍剩 1 人)。
	if rec := lifeCall(h.setUserRole, "u-alice", "u-admin", `{"role":"member"}`); rec.Code != http.StatusOK {
		t.Fatalf("降一个管理员(仍剩 1)应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	// 此时只剩 u-alice 一个管理员,再降它 → 403。
	rec = lifeCall(h.setUserRole, "u-admin", "u-alice", `{"role":"member"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("降级最后一个管理员应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	if err := db.RawDB().QueryRow(`SELECT role FROM users WHERE id='u-alice'`).Scan(&role); err != nil {
		t.Fatalf("读 role: %v", err)
	}
	if role != "admin" {
		t.Fatalf("拒降级后角色应仍为 admin,实际 %q", role)
	}

	// 停用账号不许改角色(先恢复再改)。
	lifeCall(h.disableUser, "u-admin", "u-bob", "")
	rec = lifeCall(h.setUserRole, "u-alice", "u-bob", `{"role":"admin"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("停用账号改角色应 400,实际 %d %s", rec.Code, rec.Body.String())
	}
}

// TestAdminResetPassword_ExplicitAndGenerated:显式口令/临时口令两条路径。
func TestAdminResetPassword_ExplicitAndGenerated(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	lifeLogin(t, svc, "u-alice", "dev-p1")

	var hashBefore string
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT pass_hash FROM users WHERE id='u-alice'`).Scan(&hashBefore); err != nil {
		t.Fatalf("读初始 pass_hash: %v", err)
	}

	rec := lifeCall(h.resetUserPassword, "u-admin", "u-alice", `{"password":"newpass1234"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("重置口令应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Password  string `json:"password"`
		Generated bool   `json:"generated"`
	}
	cpJSON(t, rec, &out)
	if out.Password != "newpass1234" || out.Generated {
		t.Fatalf("显式口令回执不符: %+v", out)
	}
	var hashAfter string
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT pass_hash FROM users WHERE id='u-alice'`).Scan(&hashAfter); err != nil {
		t.Fatalf("读重置后 pass_hash: %v", err)
	}
	if hashAfter == hashBefore || hashAfter == "" {
		t.Fatalf("pass_hash 应变化:before=%q after=%q", hashBefore, hashAfter)
	}
	var active int
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u-alice' AND status='active'`).
		Scan(&active); err != nil {
		t.Fatalf("数活跃凭证: %v", err)
	}
	if active != 0 {
		t.Fatalf("重置口令应吊销旧凭证,active=%d", active)
	}

	// 口令过短 → 400,且不改库。
	rec = lifeCall(h.resetUserPassword, "u-admin", "u-alice", `{"password":"short"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("短口令应 400,实际 %d %s", rec.Code, rec.Body.String())
	}
	var hashAfterShort string
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT pass_hash FROM users WHERE id='u-alice'`).Scan(&hashAfterShort); err != nil {
		t.Fatalf("读 pass_hash: %v", err)
	}
	if hashAfterShort != hashAfter {
		t.Fatalf("400 不应改库")
	}

	// 空体/{"password":null} → 生成一次性临时口令。
	for _, body := range []string{"", `{"password":null}`, `{"password":""}`} {
		rec = lifeCall(h.resetUserPassword, "u-admin", "u-alice", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("body=%q 应生成口令并 200,实际 %d %s", body, rec.Code, rec.Body.String())
		}
		cpJSON(t, rec, &out)
		if !out.Generated || len([]rune(out.Password)) < lifeMinPassword {
			t.Fatalf("body=%q 应回生成的临时口令: %+v", body, out)
		}
	}

	// 不存在用户 → 404。
	rec = lifeCall(h.resetUserPassword, "u-admin", "u-ghost", `{"password":"newpass1234"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在用户应 404,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := lifeErrCode(t, rec); code != ErrNotFound {
		t.Fatalf("错误码应 %s,实际 %s", ErrNotFound, code)
	}
}

// TestAdminKickUser_NoCredentialChange:踢线只断连接,不吊销凭证(重连仍可用)。
func TestAdminKickUser_NoCredentialChange(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	lifeLogin(t, svc, "u-alice", "dev-k1")
	lifeLogin(t, svc, "u-alice", "dev-k2")

	// 不存在 → 404。
	rec := lifeCall(h.kickUser, "u-admin", "u-ghost", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在用户应 404,实际 %d %s", rec.Code, rec.Body.String())
	}

	// 降级路径:只有按设备踢线面时逐台踢,计数=未撤销设备数。
	dk := &lifeDevKicker{}
	h.kicker = dk
	rec = lifeCall(h.kickUser, "u-admin", "u-alice", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("踢线应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Kicked int `json:"kicked"`
	}
	cpJSON(t, rec, &out)
	if len(dk.ids) != 2 || out.Kicked != 2 {
		t.Fatalf("应逐台踢 2 台,实际 calls=%v kicked=%d", dk.ids, out.Kicked)
	}

	// 首选路径:注入了按用户踢线面时一次踢掉全部连接。
	uk := &lifeUserKicker{n: 5}
	h.ukicker = uk
	rec = lifeCall(h.kickUser, "u-admin", "u-alice", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("按用户踢线应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	cpJSON(t, rec, &out)
	if out.Kicked != 5 || len(uk.calls) != 1 {
		t.Fatalf("应按用户踢一次并回 5,实际 calls=%v kicked=%d", uk.calls, out.Kicked)
	}
	if !strings.HasPrefix(uk.calls[0], "u-alice/"+lifeKickCodeKick+"/") {
		t.Fatalf("踢线码应 %s,实际 %s", lifeKickCodeKick, uk.calls[0])
	}

	// 凭证不动:active 仍 4 条、设备未撤销。
	var active, revokedDevs int
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM issued_tokens WHERE user_id='u-alice' AND status='active'`).
		Scan(&active); err != nil {
		t.Fatalf("数活跃凭证: %v", err)
	}
	if active != 4 {
		t.Fatalf("踢线不应吊销凭证,active=%d", active)
	}
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM devices WHERE user_id='u-alice' AND revoked=1`).
		Scan(&revokedDevs); err != nil {
		t.Fatalf("数已撤销设备: %v", err)
	}
	if revokedDevs != 0 {
		t.Fatalf("踢线不应撤销设备,revoked=%d", revokedDevs)
	}
}

// TestAdminResetPassword_KicksUser:重置口令成功后触发按用户踢线。
func TestAdminResetPassword_KicksUser(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	lifeLogin(t, svc, "u-alice", "dev-r1")
	uk := &lifeUserKicker{n: 2}
	h.ukicker = uk

	rec := lifeCall(h.resetUserPassword, "u-admin", "u-alice", `{"password":"newpass1234"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("重置口令应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	if len(uk.calls) != 1 || !strings.HasPrefix(uk.calls[0], "u-alice/"+ErrTokenRevoked+"/") {
		t.Fatalf("重置口令应触发 KickUser(u-alice, %s),实际 %v", ErrTokenRevoked, uk.calls)
	}
}

// TestChangePassword_KicksOtherDevices:改密通过 KickUserExcept 踢其他设备且保留 curDevice。
func TestChangePassword_KicksOtherDevices(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	kicker := &lifeAllKicker{}
	WithSessionKicker(kicker)(h)

	hash, err := auth.HashPassword("oldpass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := db.RawDB().Exec(`UPDATE users SET pass_hash=? WHERE id='u-alice'`, hash); err != nil {
		t.Fatalf("写初始口令: %v", err)
	}
	pair := lifeLogin(t, svc, "u-alice", "dev-keep")

	rec := cpDo(h, http.MethodPost, "/v1/password",
		`{"old_password":"oldpass123","new_password":"newpass456"}`, pair.AccessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("改密应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	if len(kicker.exceptCalls) != 1 || !strings.HasPrefix(kicker.exceptCalls[0], "u-alice/dev-keep/"+ErrTokenRevoked+"/") {
		t.Fatalf("改密应调用 KickUserExcept 保留 dev-keep,实际 %v", kicker.exceptCalls)
	}
}

// TestLogout_KicksCurrentDevice:登出调用 KickDevice(uid, deviceID)。
func TestLogout_KicksCurrentDevice(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	dk := &lifeDevKicker{}
	WithSessionKicker(dk)(h)

	pair := cpToken(t, svc, "u-alice", "dev-out")
	rec := cpDo(h, http.MethodPost, "/v1/logout", "", pair.AccessToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("登出应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	if len(dk.ids) != 1 || dk.ids[0] != "u-alice:dev-out" {
		t.Fatalf("登出应调用 KickDevice(u-alice, dev-out),实际 %v", dk.ids)
	}
}

// TestAdminConcurrentLastAdminRace:并发停用/降级最后两名管理员时,至多一人变更,剩余活跃管理员≥1。
func TestAdminConcurrentLastAdminRace(t *testing.T) {
	h, db, _ := cpNewHandler(t)
	if rec := lifeCall(h.setUserRole, "u-admin", "u-alice", `{"role":"admin"}`); rec.Code != http.StatusOK {
		t.Fatalf("前置升 admin 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}

	var wg sync.WaitGroup
	codes := make([]int, 2)
	errCodes := make([]string, 2)
	startCh := make(chan struct{})

	wg.Add(2)
	go func() {
		defer wg.Done()
		<-startCh
		rec := lifeCall(h.disableUser, "u-admin", "u-alice", "")
		codes[0] = rec.Code
		if rec.Code != http.StatusOK {
			errCodes[0] = lifeErrCode(t, rec)
		}
	}()
	go func() {
		defer wg.Done()
		<-startCh
		rec := lifeCall(h.setUserRole, "u-alice", "u-admin", `{"role":"member"}`)
		codes[1] = rec.Code
		if rec.Code != http.StatusOK {
			errCodes[1] = lifeErrCode(t, rec)
		}
	}()
	close(startCh)
	wg.Wait()

	var admins int
	if err := db.RawDB().QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&admins); err != nil {
		t.Fatalf("统计活跃管理员: %v", err)
	}
	if admins != 1 {
		t.Fatalf("并发竞争后必须保留 1 名活跃管理员,实际 %d (codes=%v errCodes=%v)", admins, codes, errCodes)
	}
	if !((codes[0] == http.StatusOK && codes[1] == http.StatusForbidden && errCodes[1] == ErrScopeDenied) ||
		(codes[1] == http.StatusOK && codes[0] == http.StatusForbidden && errCodes[0] == ErrScopeDenied)) {
		t.Fatalf("并发竞争应恰有一方成功、另一方 %s,实际 codes=%v errCodes=%v", ErrScopeDenied, codes, errCodes)
	}
}

// TestGrants_AgentRestrictionsAndSameIdentity:验证 sameIdentity 区分 user/agent,
// 且 agent 授权禁止 kind=acl、share 默认退为 token 且 exp_seconds 夹取 ≤ 3600。
func TestGrants_AgentRestrictionsAndSameIdentity(t *testing.T) {
	if sameIdentity("agent:alice", "user:alice") {
		t.Fatal("sameIdentity 不应把 agent:alice 与 user:alice 视为同一主体")
	}
	if sameIdentity("agent:alice", "alice") {
		t.Fatal("sameIdentity 不应把 agent:alice 与裸 alice 视为同一主体")
	}
	if !sameIdentity("alice", "user:alice") {
		t.Fatal("sameIdentity 应将裸 alice 与 user:alice 视为同一用户")
	}

	h, _, svc := cpNewHandler(t)
	now := time.Unix(1_700_000_000, 0)
	h.Now = func() time.Time { return now }
	h.ownerOf = func(string) (string, bool) { return "u-alice", true }
	h.shares = &lifeSharesStub{owner: "u-alice"}
	tok := cpToken(t, svc, "u-alice", "dev-g1").AccessToken

	// agent 显式 kind=acl 必须 400
	rec := cpDo(h, http.MethodPost, "/v1/grants",
		`{"resource":"svc:node:echo","principal":"agent:a1","kind":"acl"}`, tok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("agent 签发 acl 应 400,实际 %d %s", rec.Code, rec.Body.String())
	}

	// share 资源下 agent 默认 kind 必须为 token(非 acl),且 exp 夹取 ≤ 3600
	rec = cpDo(h, http.MethodPost, "/v1/grants",
		`{"resource":"share:s1","principal":"agent:a1","exp_seconds":9999}`, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("agent 签发 share token 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Kind string `json:"kind"`
		Exp  int64  `json:"exp"`
	}
	cpJSON(t, rec, &out)
	if out.Kind != "token" || out.Exp != now.Unix()+agentGrantMaxExpSeconds {
		t.Fatalf("agent share 授权应为 kind=token 且 exp=%d,实际 %+v", now.Unix()+agentGrantMaxExpSeconds, out)
	}
}

// TestAdminDisableUser_RevokesEmailCodes:停用须在同一事务内把该用户所有未消费
// 邮箱验证码置 consumed_at(否则停用前发出的登录/改密码在恢复后仍可用)。
func TestAdminDisableUser_RevokesEmailCodes(t *testing.T) {
	_, db, svc := cpNewHandler(t)
	ctx := context.Background()
	if _, _, _, err := svc.CreateEmailCode(ctx,
		"alice-disabled@example.com", "u-alice", auth.EmailPurposeLogin); err != nil {
		t.Fatalf("CreateEmailCode: %v", err)
	}
	found, _, _, _, err := db.DisableUserAtomic(ctx, "u-alice", 1760000000)
	if err != nil {
		t.Fatalf("DisableUserAtomic: %v", err)
	}
	if !found {
		t.Fatal("DisableUserAtomic 应命中 u-alice(found=true)")
	}
	var consumedAt int64
	if err := db.RawDB().QueryRowContext(ctx,
		`SELECT COALESCE(consumed_at,0) FROM email_codes WHERE email=? AND purpose='login'`,
		"alice-disabled@example.com").Scan(&consumedAt); err != nil {
		t.Fatalf("读 email_codes.consumed_at: %v", err)
	}
	if consumedAt <= 0 {
		t.Fatalf("停用后验证码应置 consumed_at>0,实际 %d", consumedAt)
	}
}
