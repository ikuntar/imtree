// services_list_test.go:GET /v1/services 集成测试(真 *store.DB + 真凭证 + 真注册表)。
// 覆盖:属主可见、无关用户不可见(空数组不是 null)、有效/过期/撤销 grant、
// bind_conv 成员(conv_share)、多源去重与优先级、共享目录 ACL(share_acl)、未登录 401。
package adminapi

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"imtree/internal/auth"
	"imtree/internal/frame"
	"imtree/internal/services"
	"imtree/internal/store"
)

// svcHandler 复用 cpNewHandler 的真库/真凭证,再注入服务注册表活表。
func svcHandler(t *testing.T, reg *services.Registry) (*Handler, *store.DB, *auth.Service) {
	t.Helper()
	_, db, svc := cpNewHandler(t)
	return NewHandler(svc, db, WithServiceRegistry(reg)), db, svc
}

// svcExec 执行一条写 SQL(走单写队列)。
func svcExec(t *testing.T, db *store.DB, q string, args ...any) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(q, args...)
		return e
	})
	if err != nil {
		t.Fatalf("SQL 失败(%s): %v", q, err)
	}
}

// svcReg 向注册表登记一条服务(单节点单服务;owner 用 user:<uid> 形态)。
func svcReg(t *testing.T, reg *services.Registry, nodeID, owner, id, name, proto, lan string, online bool) {
	t.Helper()
	node := map[string]any{}
	if lan != "" {
		node["lan"] = lan
	}
	err := reg.Register(nodeID, owner,
		[]frame.SvcEntry{{ID: id, Name: name, Proto: proto, Node: node}},
		services.Provider{Alive: func() bool { return online }})
	if err != nil {
		t.Fatalf("reg.Register: %v", err)
	}
}

// svcSeed 落 nodes + services 两行(DDL 必填列齐;bindConv 空=未绑定会话)。
func svcSeed(t *testing.T, db *store.DB, nodeID, svcID, name, bindConv, owner string) {
	t.Helper()
	svcExec(t, db, `INSERT INTO nodes(id,name,addr,type,tunnel_status,pubkey,last_seen,created_at)
		VALUES(?,?,?,'lan','up','k',1,1)
		ON CONFLICT(id) DO UPDATE SET tunnel_status='up'`, nodeID, nodeID, "10.0.0.1:4433")
	var bind any
	if bindConv != "" {
		bind = bindConv
	}
	svcExec(t, db, `INSERT INTO services(id,node_id,name,proto,local_addr,bind_conv,registered_by,registered_at)
		VALUES(?,?,?,'http','10.0.0.2:8080',?,?,1)`, svcID, nodeID, name, bind, owner)
}

// svcGrant 插一条 svc:connect 授权(exp 为绝对 unix 秒;revoked 0|1)。
func svcGrant(t *testing.T, db *store.DB, id, principal, resource string, exp int64, revoked int) {
	t.Helper()
	svcExec(t, db, `INSERT INTO grants(id,principal,resource,perm,exp,jti,issued_by,revoked,issued_at)
		VALUES(?,?,?,'svc:connect',?,?,'u-alice',?,1)`, id, principal, resource, exp, id, revoked)
}

// svcConv 建群并加成员(成员 role=member)。
func svcConv(t *testing.T, db *store.DB, convID string, members ...string) {
	t.Helper()
	svcExec(t, db, `INSERT INTO conversations(id,type,seq,name,created_by,created_at)
		VALUES(?,'grp',0,'', 'u-alice',1)`, convID)
	for _, m := range members {
		svcExec(t, db, `INSERT INTO conversation_members(conv_id,user_id,role,last_read_seq,joined_at)
			VALUES(?,?,'member',0,1)`, convID, m)
	}
}

// svcShare 插一条共享目录行(node 侧;bindConv 空=NULL)。
func svcShare(t *testing.T, db *store.DB, id, nodeID, name, bindConv string) {
	t.Helper()
	var bind any
	if bindConv != "" {
		bind = bindConv
	}
	svcExec(t, db, `INSERT INTO shares(id,node_id,name,path,mode,bind_conv,created_at)
		VALUES(?,?,?,'/srv/x','dir',?,1)`, id, nodeID, name, bind)
}

type svcListResp struct {
	Services []serviceItem `json:"services"`
}

// svcGet 以 token 调 GET /v1/services,断言 200 并解出列表。
func svcGet(t *testing.T, h *Handler, tok string) svcListResp {
	t.Helper()
	rec := cpDo(h, http.MethodGet, "/v1/services", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/services 应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out svcListResp
	cpJSON(t, rec, &out)
	return out
}

// TestServicesListOwner ①:属主看到自己的服务(source=owner,via 空;活表给在线位与 LAN)。
func TestServicesListOwner(t *testing.T) {
	reg := services.NewRegistry()
	svcReg(t, reg, "n-1", "user:u-alice", "node:webdav", "webdav", "http", "192.168.1.5:8080", true)
	h, db, authSvc := svcHandler(t, reg)
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "", "u-alice")
	tok := cpToken(t, authSvc, "u-alice", "dev-a").AccessToken

	got := svcGet(t, h, tok)
	if len(got.Services) != 1 {
		t.Fatalf("属主应看到 1 条服务,得到 %d: %+v", len(got.Services), got.Services)
	}
	it := got.Services[0]
	if it.ServiceID != "node:webdav" || it.NodeID != "n-1" || it.Name != "webdav" || it.Proto != "http" {
		t.Fatalf("身份字段不符: %+v", it)
	}
	if it.Source != "owner" || it.Via != "" {
		t.Fatalf("source 应为 owner 且 via 空: %+v", it)
	}
	if !it.NodeOnline || it.DirectHint != "lan" || it.LAN != "192.168.1.5:8080" {
		t.Fatalf("在线位/LAN 提示不符: %+v", it)
	}
}

// TestServicesListOtherUserEmpty ②:无任何授权的普通用户看不到,且空列表是 [] 不是 null。
func TestServicesListOtherUserEmpty(t *testing.T) {
	reg := services.NewRegistry()
	svcReg(t, reg, "n-1", "user:u-alice", "node:webdav", "webdav", "http", "192.168.1.5:8080", true)
	h, db, authSvc := svcHandler(t, reg)
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "", "u-alice")
	tok := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken

	rec := cpDo(h, http.MethodGet, "/v1/services", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"services":[]`) {
		t.Fatalf("空清单须为 [] 而非 null: %s", rec.Body.String())
	}
	if got := svcGet(t, h, tok); len(got.Services) != 0 {
		t.Fatalf("无授权用户不应看到任何服务: %+v", got.Services)
	}
}

// TestServicesListGrant ③:有效 grant(perm=svc:connect,exp 未来)可见,via=grant id。
func TestServicesListGrant(t *testing.T) {
	reg := services.NewRegistry()
	svcReg(t, reg, "n-1", "user:u-alice", "node:webdav", "webdav", "http", "", false)
	h, db, authSvc := svcHandler(t, reg)
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "", "u-alice")
	svcGrant(t, db, "g-live", "user:u-bob", "svc:node:webdav", time.Now().Unix()+3600, 0)
	tok := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken

	got := svcGet(t, h, tok)
	if len(got.Services) != 1 {
		t.Fatalf("被授权者应看到 1 条,得到 %d: %+v", len(got.Services), got.Services)
	}
	if it := got.Services[0]; it.Source != "grant" || it.Via != "g-live" {
		t.Fatalf("source=grant,via=g-live 期望: %+v", it)
	}
	// 活表在线位=false 且无 LAN 候选 → relay + 空串。
	if it := got.Services[0]; it.NodeOnline || it.DirectHint != "relay" || it.LAN != "" {
		t.Fatalf("无 LAN 候选应为 relay + 空串: %+v", it)
	}
}

// TestServicesListGrantExpiredRevoked ④:过期或已撤销的 grant 不生效。
func TestServicesListGrantExpiredRevoked(t *testing.T) {
	reg := services.NewRegistry()
	svcReg(t, reg, "n-1", "user:u-alice", "node:webdav", "webdav", "http", "", true)
	h, db, authSvc := svcHandler(t, reg)
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "", "u-alice")
	now := time.Now().Unix()
	svcGrant(t, db, "g-expired", "user:u-bob", "svc:node:webdav", now-10, 0)
	svcGrant(t, db, "g-revoked", "user:u-bob", "svc:node:webdav", now+3600, 1)
	tok := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken

	if got := svcGet(t, h, tok); len(got.Services) != 0 {
		t.Fatalf("过期/撤销的授权不应生效: %+v", got.Services)
	}
}

// TestServicesListConvShare ⑤:服务 bind_conv 指向我是成员的会话 → source=conv_share。
func TestServicesListConvShare(t *testing.T) {
	reg := services.NewRegistry() // 无活表条目:纯 DB 路径(node_online 由 tunnel_status 派生)
	h, db, authSvc := svcHandler(t, reg)
	svcConv(t, db, "c-1", "u-alice", "u-bob")
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "c-1", "u-alice")

	bob := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken
	got := svcGet(t, h, bob)
	if len(got.Services) != 1 {
		t.Fatalf("会话成员应看到 1 条,得到 %d: %+v", len(got.Services), got.Services)
	}
	if it := got.Services[0]; it.Source != "conv_share" || it.Via != "c-1" {
		t.Fatalf("source=conv_share,via=c-1 期望: %+v", it)
	}
	if it := got.Services[0]; !it.NodeOnline {
		t.Fatalf("nodes.tunnel_status='up' → node_online 应为 true: %+v", it)
	}
	// 属主(注册表无条目时按 services.registered_by 回退)看到的是 owner,优先级更高。
	alice := cpToken(t, authSvc, "u-alice", "dev-a").AccessToken
	if it := svcGet(t, h, alice).Services; len(it) != 1 || it[0].Source != "owner" {
		t.Fatalf("属主应命中 owner(registered_by 回退): %+v", it)
	}
}

// TestServicesListDedupePriority ⑥:同一服务多源命中只出一行,priority=owner>grant>conv_share。
func TestServicesListDedupePriority(t *testing.T) {
	reg := services.NewRegistry()
	svcReg(t, reg, "n-1", "user:u-alice", "node:webdav", "webdav", "http", "", true)
	h, db, authSvc := svcHandler(t, reg)
	svcConv(t, db, "c-1", "u-alice", "u-bob")
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "c-1", "u-alice")
	svcGrant(t, db, "g-1", "user:u-bob", "svc:node:webdav", time.Now().Unix()+3600, 0)
	bob := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken

	got := svcGet(t, h, bob)
	if len(got.Services) != 1 {
		t.Fatalf("多源命中应去重为 1 行,得到 %d: %+v", len(got.Services), got.Services)
	}
	if it := got.Services[0]; it.Source != "grant" || it.Via != "g-1" {
		t.Fatalf("grant 优先于 conv_share: %+v", it)
	}
	// 撤掉 grant 后回落到 conv_share,仍然只有一行。
	svcExec(t, db, `UPDATE grants SET revoked=1 WHERE id='g-1'`)
	got = svcGet(t, h, bob)
	if len(got.Services) != 1 {
		t.Fatalf("撤回授权后仍应 1 行,得到 %d: %+v", len(got.Services), got.Services)
	}
	if it := got.Services[0]; it.Source != "conv_share" || it.Via != "c-1" {
		t.Fatalf("应回落到 conv_share: %+v", it)
	}
}

// TestServicesListShareACL ⑧(附加):共享目录按 ACL 对我开放 → source=share_acl,via=share id。
func TestServicesListShareACL(t *testing.T) {
	reg := services.NewRegistry()
	h, db, authSvc := svcHandler(t, reg)
	svcSeed(t, db, "n-1", "node:webdav", "webdav", "", "u-alice")
	svcShare(t, db, "share:n-1:webdav", "n-1", "webdav", "")
	bob := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken

	got := svcGet(t, h, bob)
	if len(got.Services) != 1 {
		t.Fatalf("共享 ACL 应对 bob 开放 1 条,得到 %d: %+v", len(got.Services), got.Services)
	}
	it := got.Services[0]
	if it.Source != "share_acl" || it.Via != "share:n-1:webdav" {
		t.Fatalf("source=share_acl,via=share id 期望: %+v", it)
	}
	if it.DirectHint != "relay" || it.LAN != "" {
		t.Fatalf("无 LAN 候选应为 relay + 空串: %+v", it)
	}
	// 未挂载到会话的共享对第三者开放;挂到 c-2(不含 bob)后 bob 不再可见。
	svcConv(t, db, "c-2", "u-alice")
	svcExec(t, db, `UPDATE shares SET bind_conv='c-2' WHERE id='share:n-1:webdav'`)
	if got := svcGet(t, h, bob); len(got.Services) != 0 {
		t.Fatalf("共享绑到非我会话后不应可见: %+v", got.Services)
	}
	// 解绑/解散后 public=0 且无授权时,非属主同样不可见,属主仍可见。
	svcExec(t, db, `UPDATE shares SET bind_conv=NULL, public=0, owner_id='u-alice' WHERE id='share:n-1:webdav'`)
	if got := svcGet(t, h, bob); len(got.Services) != 0 {
		t.Fatalf("解绑(public=0)后无授权非属主不应可见: %+v", got.Services)
	}
	alice := cpToken(t, authSvc, "u-alice", "dev-a").AccessToken
	if got := svcGet(t, h, alice); len(got.Services) != 1 {
		t.Fatalf("解绑(public=0)后属主仍应可见 1 条: %+v", got.Services)
	}
}

// TestServicesListSortAndAuth ⑦+排序:未登录 401、非 GET 405、在线优先 → node_id → service_id。
func TestServicesListSortAndAuth(t *testing.T) {
	reg := services.NewRegistry()
	h, db, authSvc := svcHandler(t, reg)
	svcSeed(t, db, "n-2", "node:beta", "beta", "", "u-alice")
	svcSeed(t, db, "n-1", "node:zeta", "zeta", "", "u-alice")
	svcExec(t, db, `UPDATE nodes SET tunnel_status='down' WHERE id='n-2'`)
	now := time.Now().Unix()
	svcGrant(t, db, "g-a", "user:u-bob", "svc:node:zeta", now+3600, 0)
	svcGrant(t, db, "g-b", "user:u-bob", "svc:node:beta", now+3600, 0)
	tok := cpToken(t, authSvc, "u-bob", "dev-b").AccessToken

	if rec := cpDo(h, http.MethodGet, "/v1/services", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401,得到 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := cpDo(h, http.MethodPost, "/v1/services", "{}", tok); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("非 GET 应 405,得到 %d: %s", rec.Code, rec.Body.String())
	}
	got := svcGet(t, h, tok)
	if len(got.Services) != 2 {
		t.Fatalf("应看到 2 条,得到 %d: %+v", len(got.Services), got.Services)
	}
	// n-1 在线在前;n-2 离线在后(同为 grant 来源,便于隔离排序变量)。
	if got.Services[0].ServiceID != "node:zeta" || got.Services[1].ServiceID != "node:beta" {
		t.Fatalf("排序应为在线优先 → node_id: %+v", got.Services)
	}
}
