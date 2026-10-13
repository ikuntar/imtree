// Package services:流经平面服务注册表(PROTOCOL §6.1/§6.3;DESIGN 流经平面)。
// 服务提供方 = 一条已鉴权 api 会话的发送闭包;本包只存"服务键 → 提供方"映射,
// 绝不触碰 DATA 载荷——网关哑管道是协议级不变量(DESIGN 裁决),载荷语义归两端。
package services

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"

	"imtree/internal/frame"
)

// ErrSvcConflict 服务 id 冲突(§6.1:同 id 已由其他节点持有且 spec 不符;
// 对应 §7 ERR_SVC_CONFLICT,409,不自动重试)。
var ErrSvcConflict = errors.New("services: 服务 id 冲突(§6.1)")

// Provider 提供方句柄。Ref 是不透明端点标识(api 侧放 *api.Session,路由表
// 用它做键;本包只透传不解释——依赖方向 api→services,无环)。
// Send 把帧压入提供方发送队列(哑管道:只搬运,不解析)。
type Provider struct {
	Ref   any
	Send  func(*frame.Frame)
	Alive func() bool
}

// Entry 一条已登记服务(内嵌 §6.3 冻结 SvcEntry + 登记元数据)。
type Entry struct {
	frame.SvcEntry
	NodeID   string
	Owner    string // 登记主体(api 会话 user_id;user:<id>/agent:<id>,§2.3)
	Kind     string // name/id 前缀:node|agent|其他(PARAMS 服务格式 <kind>:<name>)
	Provider Provider
}

// Summary SVC_LIST 摘要行(形态见 PARAMS「agent」节:node 用 id 字符串,
// 区别于 §6.3 完整信封里的 node 对象)。
type Summary struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Node   string `json:"node"`
	Owner  string `json:"owner"`
	Online bool   `json:"online"`
}

// Registry 并发安全服务表(sync.RWMutex;读多写少,发现路径不阻转发路径)。
type Registry struct {
	mu     sync.RWMutex
	byKey  map[string]*Entry // service id 与 name 双键索引(id 稳定 name 可弃,§6.3)
	byNode map[string][]*Entry
}

// NewRegistry 建空注册表。
func NewRegistry() *Registry {
	return &Registry{byKey: map[string]*Entry{}, byNode: map[string][]*Entry{}}
}

// kindOf 从服务名取 kind 前缀("node:share-name"→"node";无前缀→空串)。
func kindOf(s string) string {
	if i := strings.IndexByte(s, ':'); i > 0 {
		return s[:i]
	}
	return ""
}

// Register 节点全量覆盖式登记(§6.1 冻结:每次带完整 services 数组,幂等)。
// 先做冲突检测(同 id 已被**其他**节点持有 → ErrSvcConflict,旧状态不动),
// 再摘除本节点旧条目、装入新集。owner=登记会话主体,prov=提供方句柄。
func (r *Registry) Register(nodeID, owner string, svcs []frame.SvcEntry, prov Provider) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range svcs {
		if old, ok := r.byKey[svcs[i].ID]; ok && old.NodeID != nodeID {
			return ErrSvcConflict
		}
		if svcs[i].Name != "" {
			if old, ok := r.byKey[svcs[i].Name]; ok && old.NodeID != nodeID {
				return ErrSvcConflict
			}
		}
	}
	r.removeNodeLocked(nodeID)
	for i := range svcs {
		e := &Entry{
			SvcEntry: svcs[i], NodeID: nodeID, Owner: owner,
			Kind: kindOf(firstNonEmpty(svcs[i].Name, svcs[i].ID)), Provider: prov,
		}
		r.byNode[nodeID] = append(r.byNode[nodeID], e)
		r.byKey[e.ID] = e
		if e.Name != "" {
			r.byKey[e.Name] = e
		}
	}
	return nil
}

// Unregister 摘除某节点全部服务(节点会话拆除路径;幂等)。
func (r *Registry) Unregister(nodeID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removeNodeLocked(nodeID)
}

// removeNodeLocked 调用方持锁。
func (r *Registry) removeNodeLocked(nodeID string) {
	for _, e := range r.byNode[nodeID] {
		delete(r.byKey, e.ID)
		if e.Name != "" && r.byKey[e.Name] == e {
			delete(r.byKey, e.Name)
		}
	}
	delete(r.byNode, nodeID)
}

// Lookup 按服务键查条目(STREAM_OPEN 的 service_id:先按 id,亦可传 name)。
func (r *Registry) Lookup(key string) (*Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.byKey[key]
	return e, ok
}

// List 返回 SVC_LIST 摘要(§6.3 信封内 services 数组形态,name 升序稳定)。
// online 为提供方会话实时位(§6.1:节点断线条目保留、online=false)。
func (r *Registry) List() []frame.SvcEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]frame.SvcEntry, 0, len(r.byNode))
	for _, list := range r.byNode {
		for _, e := range list {
			cp := e.SvcEntry
			online := false
			if e.Provider.Alive != nil {
				online = e.Provider.Alive()
			}
			node := map[string]any{}
			for k, v := range e.Node {
				node[k] = v // 拷贝防别名
			}
			node["id"] = e.NodeID
			node["online"] = online
			cp.Node = node
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return firstNonEmpty(out[i].Name, out[i].ID) < firstNonEmpty(out[j].Name, out[j].ID)
	})
	return out
}

// Summaries 观测/调试形态:每服务 {name,kind,node,owner,online} JSON(§PARAMS)。
func (r *Registry) Summaries() ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Summary
	for _, list := range r.byNode {
		for _, e := range list {
			online := false
			if e.Provider.Alive != nil {
				online = e.Provider.Alive()
			}
			out = append(out, Summary{
				Name: firstNonEmpty(e.Name, e.ID), Kind: e.Kind,
				Node: e.NodeID, Owner: e.Owner, Online: online,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return json.Marshal(out)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// __APPEND_SERVICES__
