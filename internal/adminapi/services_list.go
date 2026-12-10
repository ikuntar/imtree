// services_list.go:GET /v1/services —— 「我当前可用的服务/共享」清单(用户自助面,
// 任意登录用户;前端服务页与 WebDAV 挂载入口的数据面)。
//
//	GET /v1/services → {"services":[{service_id,node_id,node_online,name,proto,
//	                                direct_hint,lan,source,via}]}
//
// 数据源组合(两源合并,各取所长):
//   - 服务注册表活表(services.Registry):service_id/name/proto/node_id/属主/在线位/
//     per-service LAN 候选地址。注册表只能 Lookup/ListFor,故用 ListFor 的全量回调
//     逐条快照 Entry(回调在注册表锁外执行,可安全读 Provider.Alive());
//   - DB(services/nodes/grants/shares):bind_conv(conv_share 判定)、节点隧道在线位
//     (注册表无条目时的回退)、我的生效授权、按会话 ACL 对我开放的共享目录。
//
// 来源优先级(同一 service_id 只出一行):owner > grant > conv_share > share_acl。
package adminapi

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"imtree/internal/principal"
	"imtree/internal/services"
	"imtree/internal/store"
)

// serviceItem 服务清单行(字段名=前端契约,不得改名)。
type serviceItem struct {
	ServiceID  string `json:"service_id"`
	NodeID     string `json:"node_id"`
	NodeOnline bool   `json:"node_online"`
	Name       string `json:"name"`
	Proto      string `json:"proto"`
	DirectHint string `json:"direct_hint"` // lan|relay
	LAN        string `json:"lan"`         // 直连候选地址(无则空串)
	Source     string `json:"source"`      // owner|grant|conv_share|share_acl
	Via        string `json:"via"`         // owner="";其余=grant id/conv id/share id
}

// liveService 注册表活表一行的快照(adminapi 自有形态;不暴露 services.Entry 指针)。
type liveService struct {
	ID     string
	Name   string
	Proto  string
	NodeID string
	Owner  string
	LAN    string // Entry.Node["lan"](服务粒度 LAN 候选)
	Online bool   // Provider.Alive()(节点提供方会话实时位)
}

// ServiceListFunc 活表快照函数(nil=该 Handler 无注册表,只剩 DB 数据源)。
type ServiceListFunc func() []liveService

// WithServiceRegistry 注入服务注册表(活表)作为身份/在线/LAN 的真相源。
// 用 ListFor 的全量回调取条目:回调收到 *services.Entry,可读 Owner 与
// Provider.Alive();注册表锁在回调前已释放(ListFor 语义),故此处安全。
func WithServiceRegistry(reg *services.Registry) Option {
	return func(h *Handler) {
		if reg == nil {
			h.svcList = nil
			return
		}
		h.svcList = func() []liveService {
			var out []liveService
			reg.ListFor(func(e *services.Entry) bool {
				lan, _ := e.Node["lan"].(string)
				online := false
				if e.Provider.Alive != nil {
					online = e.Provider.Alive()
				}
				out = append(out, liveService{
					ID: e.ID, Name: e.Name, Proto: e.Proto, NodeID: e.NodeID,
					Owner: e.Owner, LAN: lan, Online: online,
				})
				return true // 不过滤:可见性由本端点按来源优先级裁决
			})
			return out
		}
	}
}

// ServiceACLStore 服务清单的 DB 只读数据面(生产=*store.DB;测试注入桩)。
type ServiceACLStore interface {
	ListActiveServices(ctx context.Context, userID string) ([]store.ServiceACLRow, error)
	ListUserServiceGrants(ctx context.Context, userID string, now int64) ([]store.GrantRow, error)
	ListShareACLForUser(ctx context.Context, userID string, now int64) ([]store.ShareACLRow, error)
}

// 编译期接线断言:生产库面必须满足上面三个方法(签名漂移在编译期暴露)。
var _ ServiceACLStore = (*store.DB)(nil)

// serviceACLStore 解析 DB 数据面(未装配 → nil,调用方回 ERR_INTERNAL)。
func (h *Handler) serviceACLStore() ServiceACLStore {
	if s, ok := h.users.(ServiceACLStore); ok {
		return s
	}
	return nil
}

// listServices GET /v1/services:我当前可用的服务清单。取数失败一律 500(不半截降级,
// 否则前端会把「查不到」误当「没有服务」)。
func (h *Handler) listServices(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkGET(w, r) {
		return
	}
	st := h.serviceACLStore()
	if st == nil {
		writeErr(w, newErr(ErrInternal, "services 面未装配"))
		return
	}
	now := h.now().Unix()
	rows, err := st.ListActiveServices(r.Context(), uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列服务: %v", err))
		return
	}
	grants, err := st.ListUserServiceGrants(r.Context(), uid, now)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列服务授权: %v", err))
		return
	}
	shares, err := st.ListShareACLForUser(r.Context(), uid, now)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列共享 ACL: %v", err))
		return
	}
	var live []liveService
	if h.svcList != nil {
		live = h.svcList() // 注册表活表:身份/在线/LAN
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"services": buildServiceList(uid, rows, grants, shares, live),
	})
}

// svcCand 合并过程中的候选服务(来源判定原料与待输出字段同处一结构)。
type svcCand struct {
	item         serviceItem
	bindConv     string // services.bind_conv(空=未绑定会话)
	bindConvMine bool   // bind_conv 非空且我是成员
	owner        bool   // 我是属主(活表 Owner 或 DB registered_by)
}

// buildServiceList 合并两源并按来源优先级裁决可见性 + 去重 + 排序。
// 返回空切片(非 nil),保证 JSON 输出 "services": []。
func buildServiceList(uid string, rows []store.ServiceACLRow, grants []store.GrantRow,
	shares []store.ShareACLRow, live []liveService) []serviceItem {
	cands := make(map[string]*svcCand, len(rows)+len(live))
	order := make([]string, 0, len(rows)+len(live)) // 稳定遍历顺序(输出另按契约排序)
	for _, r := range rows {
		if _, ok := cands[r.ID]; ok {
			continue
		}
		c := &svcCand{
			item: serviceItem{ServiceID: r.ID, NodeID: r.NodeID, NodeOnline: r.NodeOnline,
				Name: r.Name, Proto: r.Proto},
			bindConv: r.BindConv, bindConvMine: r.BindConvMine,
			owner: principal.Same(r.RegisteredBy, uid),
		}
		cands[r.ID] = c
		order = append(order, r.ID)
	}
	// 活表覆盖:身份字段/在线位/LAN 以活表为准;活表独有条目(DB 未落库)也补入。
	for _, l := range live {
		c, ok := cands[l.ID]
		if !ok {
			c = &svcCand{item: serviceItem{ServiceID: l.ID}}
			cands[l.ID] = c
			order = append(order, l.ID)
		}
		if l.Name != "" {
			c.item.Name = l.Name
		}
		if l.Proto != "" {
			c.item.Proto = l.Proto
		}
		if l.NodeID != "" {
			c.item.NodeID = l.NodeID
		}
		c.item.NodeOnline = l.Online // 活表会话位更权威(DB tunnel_status 可能滞后)
		c.item.LAN = l.LAN
		if !c.owner {
			c.owner = principal.Same(l.Owner, uid)
		}
	}
	grantBySvc := indexGrantsByService(grants)
	shareBySvc := indexSharesByService(shares, cands, order)

	out := make([]serviceItem, 0, len(cands))
	for _, id := range order {
		c := cands[id]
		it := c.item
		switch {
		case c.owner: // ① 属主(恒可连)
			it.Source, it.Via = "owner", ""
		case grantBySvc[id] != "": // ② 有效 svc:connect 授权
			it.Source, it.Via = "grant", grantBySvc[id]
		case c.bindConvMine && c.bindConv != "": // ③ 服务绑定到我会话
			it.Source, it.Via = "conv_share", c.bindConv
		case shareBySvc[id] != "": // ④ 共享目录按会话 ACL 对我开放
			it.Source, it.Via = "share_acl", shareBySvc[id]
		default:
			continue // 无任何来源 → 不输出(不泄露他人服务清单)
		}
		if it.LAN != "" {
			it.DirectHint = "lan"
		} else {
			it.DirectHint, it.LAN = "relay", "" // 无 LAN 候选地址:relay + 空串
		}
		out = append(out, it)
	}
	sortServiceItems(out)
	return out
}

// indexGrantsByService 资源 'svc:<id>' → grant id(同服务多条取首条:查询已按
// exp DESC 排序,即最晚到期的那条,与「能连」的判断一致)。
func indexGrantsByService(grants []store.GrantRow) map[string]string {
	out := make(map[string]string, len(grants))
	for _, g := range grants {
		if !strings.HasPrefix(g.Resource, "svc:") {
			continue
		}
		id := strings.TrimPrefix(g.Resource, "svc:")
		if id == "" {
			continue
		}
		if _, ok := out[id]; !ok {
			out[id] = g.ID
		}
	}
	return out
}

// indexSharesByService 服务 id → 命中的共享目录 id(同节点 + 候选名匹配,
// 口径与 store.ShareByService 一致:share.id / share.name 命中服务 id、name 或短名)。
func indexSharesByService(shares []store.ShareACLRow, cands map[string]*svcCand,
	order []string) map[string]string {
	out := make(map[string]string, len(shares))
	for _, sh := range shares {
		for _, id := range order {
			c := cands[id]
			if c.item.NodeID != sh.NodeID || !shareHitsService(sh, c.item.ServiceID, c.item.Name) {
				continue
			}
			if _, ok := out[id]; !ok {
				out[id] = sh.ID // 首命中:shares 已按 id 升序,结果确定
			}
		}
	}
	return out
}

// shareHitsService 共享目录是否对应某服务(不比较节点——调用方先按 node_id 收窄)。
func shareHitsService(sh store.ShareACLRow, serviceID, serviceName string) bool {
	if sh.ID == serviceID || sh.Name == serviceID {
		return true
	}
	if serviceName != "" && sh.Name == serviceName {
		return true
	}
	if i := strings.IndexByte(serviceID, ':'); i > 0 && i+1 < len(serviceID) {
		return sh.Name == serviceID[i+1:] // "node:webdav" → "webdav"
	}
	return false
}

// sortServiceItems 契约排序:node_online true 在前 → node_id ASC → service_id ASC。
func sortServiceItems(items []serviceItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].NodeOnline != items[j].NodeOnline {
			return items[i].NodeOnline
		}
		if items[i].NodeID != items[j].NodeID {
			return items[i].NodeID < items[j].NodeID
		}
		return items[i].ServiceID < items[j].ServiceID
	})
}
