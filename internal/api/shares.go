// shares.go:共享目录的 api 侧消费面(挂载发现的数据形态 + ACL=会话判定)。
//
// 设计约束:本包不 import internal/store(doc.go 的依赖方向)。所有取数都通过
// 小接口断言 + adapters.StoreAdapter 实现;未装配(=类型断言失败)时静默
// 降级为「无共享 ACL」,不影响既有的属主/grant 放行路径。
package api

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"imtree/internal/frame"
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
	BindConv      string // 保留位:v1 SVC_REG 无该字段,恒空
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
	UpsertNodeShares(ctx context.Context, nodeID string, shares []ShareDecl) error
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

// shareMember 共享目录 ACL=会话判定(§4):目标服务对应 shares 行且 bind_conv
// 非空时,请求者是该会话成员即放行。与属主/grant 判定并列(STREAM_OPEN 第三条)。
// 任何一步取不到数据都回 false —— 失败方向=拒(不因存储故障放宽权限)。
func (srv *Server) shareMember(userID string, ent *services.Entry) bool {
	if srv.store == nil || ent == nil || userID == "" {
		return false
	}
	sa, ok := srv.store.(shareACL)
	if !ok {
		return false
	}
	sh, found, err := sa.ShareByService(context.Background(), ent.NodeID, ent.ID, ent.Name)
	if err != nil || !found || sh.BindConv == "" {
		return false
	}
	member, err := srv.store.IsMember(sh.BindConv, userID)
	return err == nil && member
}

// persistNodeRegistration SVC_REG 成功后的 nodes/services/shares 落库(观测面,
// 不影响注册结果:落库失败只记日志 —— 服务注册已是内存真相,不回滚)。
//
// 三段的顺序=nodes 先(services/shares 都有 node_id 外键),services 再(全量
// 覆盖式,空列表=本节点已无服务→软摘除),shares 最后。
// registeredBy=节点会话主体("user:<uid>"/"agent:<uid>");store 侧把 user: 前缀
// 归一为裸 uid,非 user 主体写 NULL。
func (srv *Server) persistNodeRegistration(p *frame.SvcRegPayload, registeredBy string) {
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
	// 服务声明:空列表也要调(节点声明「我现在没有服务」→ 软摘除旧行)。
	if err := st.UpsertNodeServices(context.Background(), nodeID, registeredBy,
		svcRegDecls(p), now); err != nil {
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
		decls = append(decls, ShareDecl{Name: s.Name, Path: s.Path, BindConv: s.BindConv})
	}
	if len(decls) == 0 {
		return
	}
	if err := st.UpsertNodeShares(context.Background(), nodeID, decls); err != nil {
		log.Printf("api: 共享目录落库失败(%s): %v", nodeID, err)
	}
}

// svcRegDecls 把 SVC_REG 的服务条目映射为落库声明(store 侧 SvcDecl 的 api 形态)。
//
// local_addr:载荷未单列该字段,按条目 Node 子键兜底优先 "lan"(同网直连候选),
// 否则 "addr",都没有则空串(DDL NOT NULL,空串=地址未知;不因单条残缺拒整批)。
// bind_conv:v1 载荷无此字段,留空 —— 故 services.bind_conv 暂不写入,G-5 的
// conv_share 来源暂不可达(已知边界,schema 申报区 A13 关联)。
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
			BindConv:      "", // v1 载荷未带(见上)
			RequiredScope: e.RequiredScope,
			Access:        e.Access,
			DirectHint:    e.DirectHint,
			Desc:          e.Desc,
		})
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
