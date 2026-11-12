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
	// 劫持防护①(节点级):该 nodeID 已被注册且属主不同 → 拒绝(否则他人只要
	// 传同一 node_id 即可整体顶替该节点全部服务)。同属主重注册仍允许覆盖。
	if existing := r.byNode[nodeID]; len(existing) > 0 && existing[0].Owner != owner {
		return ErrSvcConflict
	}
	for i := range svcs {
		// 劫持防护②(条目级):同 id/name 已被**其他节点或属主**持有即拒;
		// 仅本节点且属主相同才允许覆盖(收紧:nodeID 与 owner 都须一致)。
		if old, ok := r.byKey[svcs[i].ID]; ok && (old.NodeID != nodeID || old.Owner != owner) {
			return ErrSvcConflict
		}
		if svcs[i].Name != "" {
			if old, ok := r.byKey[svcs[i].Name]; ok && (old.NodeID != nodeID || old.Owner != owner) {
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

// UnregisterProvider 只摘除「由 ref 这个提供方登记」的条目(会话级清理)。
// 与 Unregister 的区别:节点重连时新会话可能已经用同一 nodeID 重新登记,
// 旧会话迟到的清理不能连带删掉新条目(否则 node_online 变 false、STREAM_OPEN
// 直接 ERR_SVC_NOT_FOUND,表现为「隧道已恢复但映射一直不可用,重启引擎才好」)。
func (r *Registry) UnregisterProvider(nodeID string, ref any) {
	if nodeID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.byNode[nodeID]
	if len(list) == 0 {
		return
	}
	kept := list[:0]
	for _, e := range list {
		if e.Provider.Ref == ref {
			if r.byKey[e.ID] == e {
				delete(r.byKey, e.ID)
			}
			if e.Name != "" && r.byKey[e.Name] == e {
				delete(r.byKey, e.Name)
			}
			continue
		}
		kept = append(kept, e)
	}
	if len(kept) == 0 {
		delete(r.byNode, nodeID)
		return
	}
	r.byNode[nodeID] = kept
}

// HasAlive 报告该节点当前是否有存活提供方(重连换代判定;O(节点服务数))。
func (r *Registry) HasAlive(nodeID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.byNode[nodeID] {
		if e.Provider.Alive != nil && e.Provider.Alive() {
			return true
		}
	}
	return false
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

// snapshotLocked 调用方持锁:汇总全部登记条目(仅收集指针,不拷贝载荷)。
func (r *Registry) snapshotLocked() []*Entry {
	out := make([]*Entry, 0, len(r.byNode))
	for _, list := range r.byNode {
		out = append(out, list...)
	}
	return out
}

// toSvcEntry 把登记条目转成 SVC_LIST 摘要行(补 node.id/online;node 拷贝防别名)。
func toSvcEntry(e *Entry) frame.SvcEntry {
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
	return cp
}

// sortSvcEntries 按 name(缺省 id)升序稳定排序(§6.3)。
func sortSvcEntries(out []frame.SvcEntry) {
	sort.Slice(out, func(i, j int) bool {
		return firstNonEmpty(out[i].Name, out[i].ID) < firstNonEmpty(out[j].Name, out[j].ID)
	})
}

// List 返回 SVC_LIST 摘要(§6.3 信封内 services 数组形态,name 升序稳定)。
// online 为提供方会话实时位(§6.1:节点断线条目保留、online=false)。
// 注意:此为**全量**列表(不过滤);鉴权过滤请用 ListFor。
func (r *Registry) List() []frame.SvcEntry {
	r.mu.RLock()
	ents := r.snapshotLocked()
	r.mu.RUnlock()
	out := make([]frame.SvcEntry, 0, len(ents))
	for _, e := range ents {
		out = append(out, toSvcEntry(e))
	}
	sortSvcEntries(out)
	return out
}

// ListFor 返回经 canConnect 过滤后的 SVC_LIST 摘要(服务发现鉴权:只暴露调用
// 者可连接的服务,防全量泄露他人服务名/据点)。canConnect 在注册表锁**外**
// 逐条调用,避免用户判定回调重入本注册表造成死锁;canConnect=nil 等价 List。
func (r *Registry) ListFor(canConnect func(*Entry) bool) []frame.SvcEntry {
	r.mu.RLock()
	ents := r.snapshotLocked()
	r.mu.RUnlock()
	out := make([]frame.SvcEntry, 0, len(ents))
	for _, e := range ents {
		if canConnect != nil && !canConnect(e) {
			continue
		}
		out = append(out, toSvcEntry(e))
	}
	sortSvcEntries(out)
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
