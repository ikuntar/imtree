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

// nodeRegStore SVC_REG 成功后落 nodes/shares 两表的最小写面;会话拆除时置离线。
type nodeRegStore interface {
	UpsertNode(ctx context.Context, id, name, addr string) error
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

// persistNodeRegistration SVC_REG 成功后的 nodes/shares 落库(观测面,不影响
// 注册结果:落库失败只记日志 —— 服务注册已是内存真相,不回滚)。
// shares 为空=节点未声明共享目录,不落行。
func (srv *Server) persistNodeRegistration(p *frame.SvcRegPayload) {
	if srv.store == nil || p == nil || p.NodeID == nil || *p.NodeID == "" {
		return
	}
	st, ok := srv.store.(nodeRegStore)
	if !ok {
		return // 存储面未实现该扩展:静默降级(测试桩/只读装配)
	}
	nodeID := *p.NodeID
	name, addr := nodeMeta(p)
	if err := st.UpsertNode(context.Background(), nodeID, name, addr); err != nil {
		log.Printf("api: 节点注册落库失败(%s): %v", nodeID, err)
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
