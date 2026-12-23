// shares.go:共享目录的 api 侧消费面(挂载发现的数据形态 + ACL=会话判定)。
//
// 设计约束:本包不 import internal/store(doc.go 的依赖方向)。所有取数都通过
// 小接口断言 + adapters.StoreAdapter 实现;未装配(=类型断言失败)时静默
// 降级为「无共享 ACL」,不影响既有的属主/grant 放行路径。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"imtree/internal/frame"
	"imtree/internal/principal"
	"imtree/internal/services"
)

// ShareInfo 共享目录行(ACL 取数面;字段与 store.ShareRow 对齐,适配器负责转换)。
// 只有 ACL 判定需要的字段,挂载发现端点的 JSON 形态在 adminapi 侧(直接消费
// store.ShareRow),避免同一形态两处演化。
type ShareInfo struct {
	ID       string
	NodeID   string
	Name     string
	Path     string
	BindConv string // 空=未挂载(对全体可见);非空=ACL 绑定该会话
	Online   bool
}

// ShareDecl 节点注册里声明的一条共享目录(SVC_REG.shares 元素的 api 形态)。
// 不直接用 frame.SvcShare:写入面适配器需要与 frame 解耦的稳定结构。
type ShareDecl struct {
	Name     string
	Path     string
	BindConv string
}

// shareACL 共享目录 ACL=会话的取数面(由 adapters.StoreAdapter 实现)。
type shareACL interface {
	// ShareByService 按服务条目定位共享行(nodeID 收窄到同节点;serviceID/
	// serviceName 的匹配规则见 store.ShareByService 注释)。
	ShareByService(ctx context.Context, nodeID, serviceID, serviceName string) (ShareInfo, bool, error)
}

// SvcRegDecl 节点注册里声明的一条服务(SVC_REG.services 元素的 api 形态)。
// 与 ShareDecl 同理:不直接用 frame.SvcEntry(适配器需要与 frame 解耦的稳定结构),
// 也不引 store.SvcDecl(本包不 import internal/store,见 doc.go 设计约束),
// 转换在 adapters.StoreAdapter.UpsertNodeServices。
type SvcRegDecl struct {
	ID            string
	Name          string
	Proto         string
	LocalAddr     string // 节点局域网监听地址:port(SVC_REG 未单列,见 persistNodeRegistration)
	BindConv      string // 绑定会话 id(v1.1 可选字段;空=不绑会话)
	RequiredScope string
	Access        string
	DirectHint    string
	Desc          string
}

// nodeRegStore SVC_REG 成功后落 nodes/services/shares 三表的最小写面;会话拆除时置离线。
type nodeRegStore interface {
	UpsertNode(ctx context.Context, id, name, addr string) error
	// UpsertNodeServices 全量覆盖式服务声明落库:逐条 upsert(软摘除的 id 复活),
	// 本节点本次未声明的活跃行置 removed_at(软摘除)。decls 为空=本节点已无服务。
	UpsertNodeServices(ctx context.Context, nodeID, registeredBy string, decls []SvcRegDecl, now int64) error
	UpsertNodeShares(ctx context.Context, nodeID, ownerID string, shares []ShareDecl) error
	SetNodeOffline(ctx context.Context, id string) error
}

// markNodesOffline 会话拆除清理:把本会话注册过的节点置 offline(tunnel_status
// 落 'down',DDL CHECK 白名单所限;对外语义即「隧道不在线」)。
func (srv *Server) markNodesOffline(nodeIDs []string) {
	if srv.store == nil || len(nodeIDs) == 0 {
		return
	}
	st, ok := srv.store.(nodeRegStore)
	if !ok {
		return
	}
	for _, id := range nodeIDs {
		// 节点可能已被新会话重新登记(重连换代):此时活表有存活提供方,
		// 不能把 nodes.tunnel_status 打成 down,否则 /v1/services 与真实
		// 隧道状态长期不一致。
		if srv.services != nil && srv.services.HasAlive(id) {
			continue
		}
		if err := st.SetNodeOffline(context.Background(), id); err != nil {
			log.Printf("api: 节点置离线失败(%s): %v", id, err)
		}
	}
}

// nodeAuditDetail 节点注册审计的精简 detail(Q9:禁 DATA 内容,只记录计数)。
func nodeAuditDetail(services, shares int) string {
	d := struct {
		Services int `json:"services"`
		Shares   int `json:"shares"`
	}{services, shares}
	b, err := json.Marshal(d)
	if err != nil {
		return ""
	}
	return string(b)
}

// grantChecker 显式授权判定面(Store 已实现;独立小接口便于类型断言/桩装配)。
type grantChecker interface {
	CheckGrant(principal, resource, perm, devicePubkey string, now int64) (bool, error)
}

// now 授权判定的时间基准(单点;便于将来注入测试时钟而无需改调用面)。
func (srv *Server) now() time.Time { return time.Now() }

// shareAccess 共享目录 ACL 判定(§4,STREAM_OPEN 第三/四条放行路径):
//  1. 目标服务对应 shares 行且 bind_conv 非空 → 请求者是该会话成员即放行;
//  2. 否则(shares 行有稳定 id)认 share 级显式授权:resource ∈ {id, "share:"+id}
//     × perm ∈ {dav:mount, file:read},未撤销未过期,principal=我或我会话;
//     grant 带 cnf 绑定时仅绑定设备放行(devicePubkey 空=拒,安全方向)。
//
// 未挂载(bind_conv 空)且无授权 = 拒——不能因「未挂载」把目录变成公开入口。
// 任何一步取不到数据都回 false(失败方向=拒,不因存储故障放宽权限)。
func (srv *Server) shareAccess(userID, devicePubkey string, ent *services.Entry) bool {
	if srv.store == nil || ent == nil || userID == "" {
		return false
	}
	sa, ok := srv.store.(shareACL)
	if !ok {
		return false
	}
	sh, found, err := sa.ShareByService(context.Background(), ent.NodeID, ent.ID, ent.Name)
	if err != nil || !found {
		return false
	}
	// ① ACL=会话:绑定非空时只认成员资格(与既有 TestStreamOpenShareACL 同义)。
	if sh.BindConv != "" {
		member, merr := srv.store.IsMember(sh.BindConv, userID)
		if merr == nil && member {
			return true
		}
	}
	// ② 显式 share 级授权:两种资源形态(裸 id / share:<id>)去重后 × 两种权限。
	if sh.ID == "" {
		return false
	}
	gc, ok := srv.store.(grantChecker)
	if !ok {
		return false
	}
	resources := []string{sh.ID}
	if alt := "share:" + sh.ID; alt != sh.ID {
		resources = append(resources, alt)
	}
	now := srv.now().Unix()
	for _, res := range resources {
		for _, perm := range []string{"dav:mount", "file:read"} {
			if granted, gerr := gc.CheckGrant(userID, res, perm, devicePubkey, now); gerr == nil && granted {
				return true
			}
		}
	}
	return false
}

// svcBindConvReader services.bind_conv 取数面(由 adapters.StoreAdapter 实现)。
// 与 shareACL 同构:api 包不 import store,取数面用最小接口断言,未装配则静默
// 降级为「无 conv_share 放行路径」。
type svcBindConvReader interface {
	// ServiceBindConv 返回服务的绑定会话 id;空=未绑会话(行不存在同此)。
	ServiceBindConv(ctx context.Context, serviceID string) (string, error)
}

// svcConvMember 服务绑群判定(§6.1「ACL 随会话」,G-5 的 conv_share 来源):
// 服务 bind_conv 非空且请求者是该会话成员即放行 —— 与「属主」「有效 grant」
// 并列的一条放行规则。
//
// 两条取数各管一件事:bind_conv 来自 services 表(服务声明侧);成员资格每次
// 都用 conversation_members 现查(**不用缓存**),故退群后下一次连接立即失效。
// 任一步取不到数据都回 false —— 失败方向=拒(不因存储故障放宽权限)。
func (srv *Server) svcConvMember(userID string, ent *services.Entry) bool {
	if srv.store == nil || ent == nil || userID == "" || ent.ID == "" {
		return false
	}
	r, ok := srv.store.(svcBindConvReader)
	if !ok {
		return false
	}
	conv, err := r.ServiceBindConv(context.Background(), ent.ID)
	if err != nil || conv == "" {
		return false
	}
	member, err := srv.store.IsMember(conv, userID)
	return err == nil && member
}

// nodeOwnerResolver 节点属主解析面(生产=adapters.StoreAdapter):SVC_REG.owner
// 标识(user id/用户名)→ 活跃账号裸 uid。未装配时仅能走旧会话属主回退。
type nodeOwnerResolver interface {
	ResolveActiveUser(ctx context.Context, ident string) (uid string, found bool, err error)
}

// nodeOwnerStore 节点资源属主落库面(nodes.owner_id;可选,未装配跳过)。
type nodeOwnerStore interface {
	SetNodeOwner(ctx context.Context, nodeID, ownerID string) error
}

// errNodeOwnerDenied 属主声明不合法/缺失(映射 ERR_SCOPE_DENIED,不泄露内部差异)。
var errNodeOwnerDenied = errors.New("节点属主不合法")

// resolveNodeOwner 解析 SVC_REG 的资源属主(资源跟随真实账号,节点不是账号):
//   - p.Owner 非空:解析活跃用户(id 或用户名)→ ownerPrincipal="user:<uid>";
//   - p.Owner 为空:仅兼容旧 password 节点会话(主体为 user:<uid> / 测试裸 uid),
//     回退会话用户;node_cert/agent 主体必须显式声明 owner,否则拒。
func (srv *Server) resolveNodeOwner(sess *Session, p *frame.SvcRegPayload) (ownerPrincipal, ownerUID string, err error) {
	if ident := strings.TrimSpace(p.Owner); ident != "" {
		r, ok := srv.store.(nodeOwnerResolver)
		if !ok {
			return "", "", errors.New("节点属主解析面未装配")
		}
		uid, found, e := r.ResolveActiveUser(context.Background(), ident)
		if e != nil {
			return "", "", fmt.Errorf("解析节点属主 %q: %w", ident, e)
		}
		if !found || uid == "" {
			return "", "", fmt.Errorf("%w: %s 不存在或已停用", errNodeOwnerDenied, ident)
		}
		return "user:" + uid, uid, nil
	}
	pr, e := principal.ParseOrUser(sess.UserID())
	if e != nil || !pr.IsUser() || pr.ID == "" {
		return "", "", fmt.Errorf("%w: 节点注册须在 SVC_REG.owner 声明真实账号", errNodeOwnerDenied)
	}
	return sess.UserID(), pr.ID, nil
}

// persistNodeRegistration SVC_REG 成功后的 nodes/services/shares 落库(观测面,
// 不影响注册结果:落库失败只记日志 —— 服务注册已是内存真相,不回滚)。
//
// 三段的顺序=nodes 先(services/shares 都有 node_id 外键),services 再(全量
// 覆盖式,空列表=本节点已无服务→软摘除),shares 最后。
// ownerPrincipal=解析后的真实属主("user:<uid>",兼容旧会话裸 uid);
// ownerUID=裸 uid(落 services.registered_by / shares.owner_id / nodes.owner_id)。
func (srv *Server) persistNodeRegistration(p *frame.SvcRegPayload, ownerPrincipal, ownerUID string) {
	if srv.store == nil || p == nil || p.NodeID == nil || *p.NodeID == "" {
		return
	}
	st, ok := srv.store.(nodeRegStore)
	if !ok {
		return // 存储面未实现该扩展:静默降级(测试桩/只读装配)
	}
	nodeID := *p.NodeID
	now := time.Now().Unix()
	name, addr := nodeMeta(p)
	if err := st.UpsertNode(context.Background(), nodeID, name, addr); err != nil {
		log.Printf("api: 节点注册落库失败(%s): %v", nodeID, err)
	}
	if os, ok := srv.store.(nodeOwnerStore); ok {
		if err := os.SetNodeOwner(context.Background(), nodeID, ownerUID); err != nil {
			log.Printf("api: 节点属主落库失败(%s): %v", nodeID, err)
		}
	}
	// 服务声明:空列表也要调(节点声明「我现在没有服务」→ 软摘除旧行)。
	// bind_conv 先在 api 侧过一遍存在性/未解散/成员校验(不满足=丢绑定继续,不拒注册)。
	if err := st.UpsertNodeServices(context.Background(), nodeID, ownerPrincipal,
		srv.bindCheckedSvcDecls(svcRegDecls(p), nodeID, ownerUID), now); err != nil {
		log.Printf("api: 服务声明落库失败(%s): %v", nodeID, err)
	}
	if len(p.Shares) == 0 {
		return
	}
	decls := make([]ShareDecl, 0, len(p.Shares))
	for _, s := range p.Shares {
		if s.Name == "" {
			continue // 无名共享不落行(挂载发现无展示名,等于不可用)
		}
		bind := srv.sanitizeSvcBind(nodeID, "share:"+s.Name, ownerUID, s.BindConv)
		decls = append(decls, ShareDecl{Name: s.Name, Path: s.Path, BindConv: bind})
	}
	if len(decls) == 0 {
		return
	}
	if err := st.UpsertNodeShares(context.Background(), nodeID, ownerPrincipal, decls); err != nil {
		log.Printf("api: 共享目录落库失败(%s): %v", nodeID, err)
	}
}

// svcRegDecls 把 SVC_REG 的服务条目映射为落库声明(store 侧 SvcDecl 的 api 形态)。
//
// local_addr:载荷未单列该字段,按条目 Node 子键兜底优先 "lan"(同网直连候选),
// 否则 "addr",都没有则空串(DDL NOT NULL,空串=地址未知;不因单条残缺拒整批)。
// bind_conv:v1.1 可选字段(SvcEntry.BindConv),原样搬运;空=不绑会话,旧节点
// 不发该字段即为空 → 行为与 v1 完全一致。存在性校验在 bindCheckedSvcDecls。
func svcRegDecls(p *frame.SvcRegPayload) []SvcRegDecl {
	if p == nil || len(p.Services) == 0 {
		return nil
	}
	out := make([]SvcRegDecl, 0, len(p.Services))
	for _, e := range p.Services {
		if e.ID == "" {
			continue // 无稳定 id 的行无法 upsert(主键);空 ID 条目不落库
		}
		out = append(out, SvcRegDecl{
			ID:            e.ID,
			Name:          e.Name,
			Proto:         e.Proto,
			LocalAddr:     nodeAddrOf(e.Node),
			BindConv:      strings.TrimSpace(e.BindConv),
			RequiredScope: e.RequiredScope,
			Access:        e.Access,
			DirectHint:    e.DirectHint,
			Desc:          e.Desc,
		})
	}
	return out
}

// sanitizeSvcBind 校验单条服务/共享绑定,返回「可生效」的会话 id:空=不绑;
// 非空须同时满足「会话存在且未解散」以及「注册主体是该会话成员」;否则清空绑定
// 并记日志(失败方向=不绑:不可将服务/目录注入他人或已解散会话)。
func (srv *Server) sanitizeSvcBind(nodeID, serviceID, userID, conv string) string {
	conv = strings.TrimSpace(conv)
	if conv == "" || srv.store == nil {
		return ""
	}
	ok, err := srv.store.ConvExists(conv)
	switch {
	case err != nil:
		log.Printf("api: 服务绑定会话校验失败(%s/%s),本轮忽略绑定: %v", nodeID, serviceID, err)
		return ""
	case !ok:
		log.Printf("api: 服务 %s 声明的 bind_conv=%q 不存在,忽略该绑定(注册继续)",
			serviceID, conv)
		return ""
	}
	if _, dissolved, found, err := srv.store.ConvState(conv); err != nil || !found || dissolved {
		log.Printf("api: 服务 %s 声明的 bind_conv=%q 已解散或不可用,忽略该绑定(err=%v)",
			serviceID, conv, err)
		return ""
	}
	member, err := srv.store.IsMember(conv, userID)
	if err != nil || !member {
		log.Printf("api: 主体 %q 非会话 %q 成员,忽略 %s 的 bind_conv(err=%v)",
			userID, conv, serviceID, err)
		return ""
	}
	return conv
}

// cleanSvcEntries 就地把非法/非成员/已解散会话的 bind_conv 从注册表条目里摘掉,
// 使内存快照(SVC_LIST 的字段来源)与 DB 落库口径一致。
func (srv *Server) cleanSvcEntries(nodeID, userID string, entries []frame.SvcEntry) int {
	if srv.store == nil || len(entries) == 0 {
		return 0
	}
	dropped := 0
	for i := range entries {
		if entries[i].BindConv == "" {
			continue
		}
		clean := srv.sanitizeSvcBind(nodeID, entries[i].ID, userID, entries[i].BindConv)
		if clean == "" {
			dropped++
		}
		entries[i].BindConv = clean
	}
	return dropped
}

// bindCheckedSvcDecls 落库前校验每条声明的 bind_conv。
func (srv *Server) bindCheckedSvcDecls(decls []SvcRegDecl, nodeID, userID string) []SvcRegDecl {
	if len(decls) == 0 {
		return decls
	}
	out := make([]SvcRegDecl, 0, len(decls))
	for _, d := range decls {
		d.BindConv = srv.sanitizeSvcBind(nodeID, d.ID, userID, d.BindConv)
		out = append(out, d)
	}
	return out
}

// nodeAddrOf 条目 node 子键里的局域网地址:lan 优先,其次 addr,都无则空串。
func nodeAddrOf(node map[string]any) string {
	if node == nil {
		return ""
	}
	if v, ok := node["lan"].(string); ok && v != "" {
		return v
	}
	if v, ok := node["addr"].(string); ok {
		return v
	}
	return ""
}

// nodeMeta 从服务条目的 Node 子键取节点展示名/地址(SVC_REG 未单列这两个字段;
// 节点侧按 §6.3 约定把它们放在 node 子键里)。缺省:name=node_id,addr=空。
func nodeMeta(p *frame.SvcRegPayload) (name, addr string) {
	for _, e := range p.Services {
		if e.Node == nil {
			continue
		}
		if name == "" {
			if v, ok := e.Node["name"].(string); ok {
				name = v
			}
		}
		if addr == "" {
			if v, ok := e.Node["addr"].(string); ok && v != "" {
				addr = v
			} else if v, ok := e.Node["lan"].(string); ok {
				addr = v
			}
		}
		if name != "" && addr != "" {
			break
		}
	}
	if name == "" && p.NodeID != nil {
		name = *p.NodeID
	}
	return name, addr
}
