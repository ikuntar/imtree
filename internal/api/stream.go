// stream.go:流经平面控制面(STREAM_OPEN/CLOSE、SVC_REG/SVC_LIST)+DATA 哑管道路由。
//
// 哑管道不变量(DESIGN 裁决/§6.2,协议级):路由层只按 stream_id/服务条目
// 转发字节与控制帧,禁止解析 DATA 载荷、禁止改写;内层协议对网关不可见。
//
// 过渡态申报(v1 无 yamux):§6.2 冻结「DATA 只出现在对应数据流上」,
// 而 v1 帧头无 stream_id 字段——yamux 里程碑前,控制会话上的 DATA 以
// 会话单活跃流归属(bySess 单值,新开流覆盖旧绑定,§9 TV-05 的 8 流并发
// 等 yamux 数据流落地后启用)。路由表形态不依赖该过渡态,yamux 接入时
// 仅替换「DATA 归属判定」一处。
package api

import (
	"context"
	"encoding/json"
	"sync"

	"imtree/internal/bwlimit"
	"imtree/internal/frame"
	"imtree/internal/services"
)

// SetServices 注入服务注册表(装配期;nil=STREAM/SVC 帧回 ERR_INTERNAL)。
func (s *Server) SetServices(r *services.Registry) { s.services = r }

// SetStreams 注入 STREAM 路由表(装配期;newStreamRouter() 构造)。
func (s *Server) SetStreams(r *streamRouter) { s.streams = r }

// SetBWLimit 注入三层字节限速器(Q15;nil=不限)。装配期写、运行期只读。
func (s *Server) SetBWLimit(b *bwlimit.Limiter) { s.bw = b }

// streamBinding 一条服务流两端绑定(client=发起端,provider=提供方)。
type streamBinding struct {
	streamID  string
	serviceID string
	client    *Session
	provider  services.Provider
}

// streamRouter stream_id ↔ 两端绑定表(并发安全)。
type streamRouter struct {
	mu       sync.Mutex
	byStream map[string]*streamBinding
	bySess   map[*Session]string // 过渡态:会话单活跃流(见包注申报)
}

// NewStreamRouter 建空路由表(导出:装配在 cmd 层)。
func NewStreamRouter() *streamRouter {
	return &streamRouter{byStream: map[string]*streamBinding{}, bySess: map[*Session]string{}}
}

func (r *streamRouter) bind(b *streamBinding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byStream[b.streamID] = b
	r.bySess[b.client] = b.streamID
	if ps, ok := b.provider.Ref.(*Session); ok {
		r.bySess[ps] = b.streamID
	}
}

func (r *streamRouter) unbind(streamID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b, ok := r.byStream[streamID]; ok {
		delete(r.bySess, b.client)
		if ps, ok := b.provider.Ref.(*Session); ok {
			delete(r.bySess, ps)
		}
		delete(r.byStream, streamID)
	}
}

// activeOf 会话当前活跃流绑定(过渡态归属判定)。
func (r *streamRouter) activeOf(sess *Session) (*streamBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.bySess[sess]
	if !ok {
		return nil, false
	}
	b, ok := r.byStream[id]
	return b, ok
}

// ---------------------------------------------------------------- 帧构造

// ackFrame 通用 ACK(rid 回填 + rid_ref,§2.3)。
func ackFrame(rid uint32, detail map[string]any) *frame.Frame {
	ref := uint64(rid)
	ok := true
	return frame.MustJSONFrame(frame.TypeAck, rid, frame.AckPayload{
		RIDRef: &ref, OK: &ok, Detail: detail,
	})
}

// ---------------------------------------------------------------- handlers

// handleSvcReg 提供方全量覆盖式注册(§6.1 幂等;冲突→ERR_SVC_CONFLICT)。
func (srv *Server) handleSvcReg(sess *Session, f *frame.Frame) {
	if srv.services == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "服务注册表未装配", f.RID))
		return
	}
	var p frame.SvcRegPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "SVC_REG 载荷非法: "+err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	prov := services.Provider{
		Ref: sess,
		// 哑管道:原帧透传进提供方发送队列,不解析不改写
		Send:  func(fr *frame.Frame) { sess.Enqueue(fr) },
		Alive: sess.IsAuthenticated,
	}
	if err := srv.services.Register(*p.NodeID, sess.UserID(), p.Services, prov); err != nil {
		// 唯一已知失败=冲突(§6.1/§7 ERR_SVC_CONFLICT)
		sess.Enqueue(errFromCode(ErrSvcConflictCode, err.Error(), f.RID))
		return
	}
	sess.Enqueue(ackFrame(f.RID, map[string]any{"registered": len(p.Services)}))
}

// handleSvcList 回服务发现信封(§6.3;svc_schema 独立版本轴)。
func (srv *Server) handleSvcList(sess *Session, f *frame.Frame) {
	if srv.services == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "服务注册表未装配", f.RID))
		return
	}
	schema := 1
	sess.Enqueue(frame.MustJSONFrame(frame.TypeSvcList, f.RID, frame.SvcListPayload{
		SvcSchema: &schema, Services: srv.services.List(),
	}))
}

// handleStreamOpen 开服务流:查提供方→绑定→原帧透传提供方→ACK(§6.2)。
func (srv *Server) handleStreamOpen(sess *Session, f *frame.Frame) {
	if srv.services == nil || srv.streams == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "流经平面未装配", f.RID))
		return
	}
	var p frame.StreamOpenPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "STREAM_OPEN 载荷非法: "+err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	ent, ok := srv.services.Lookup(*p.ServiceID)
	if !ok {
		sess.Enqueue(errFromCode(ErrSvcNotFoundCode, "服务不存在: "+*p.ServiceID, f.RID))
		return
	}
	if !ent.Provider.Alive() {
		sess.Enqueue(errFromCode(ErrNodeOfflineCode, "提供方离线,退避重连(§7)", f.RID))
		return
	}
	srv.streams.bind(&streamBinding{
		streamID: *p.StreamID, serviceID: *p.ServiceID, client: sess, provider: ent.Provider,
	})
	ent.Provider.Send(f) // 哑管道:原帧透传
	sess.Enqueue(ackFrame(f.RID, map[string]any{"service_id": *p.ServiceID, "transport": "relay"}))
}

// handleStreamClose 关流:原帧透传对端+双向解绑+ACK(幂等,未知流也 ACK)。
func (srv *Server) handleStreamClose(sess *Session, f *frame.Frame) {
	if srv.streams == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "流经平面未装配", f.RID))
		return
	}
	var p frame.ClosePayload
	if err := json.Unmarshal(f.Payload, &p); err != nil || p.Validate() != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "CLOSE 载荷非法", f.RID))
		return
	}
	srv.streams.mu.Lock()
	b, ok := srv.streams.byStream[*p.StreamID]
	srv.streams.mu.Unlock()
	if ok {
		// 向对端透传(发起端关→给提供方;提供方关→给发起端)
		if b.client == sess {
			b.provider.Send(f)
		} else {
			b.client.Enqueue(f)
		}
		srv.streams.unbind(*p.StreamID)
	}
	sess.Enqueue(ackFrame(f.RID, nil)) // 幂等:未知流同样确认
}

// handleData DATA 哑管道转发(载荷=裸字节,严禁解析;过渡态归属见包注)。
func (srv *Server) handleData(sess *Session, f *frame.Frame) {
	if srv.streams == nil {
		return // 未装配:容忍丢弃(未知帧型容忍语义,不断连)
	}
	b, ok := srv.streams.activeOf(sess)
	if !ok {
		sess.countUnknown() // 无归属 DATA 当未知帧容忍,不回错
		return
	}
	// Q15 三层限速(流/用户/节点):整形优先;取消或超限=丢弃计数,
	// 哑管道不回控制帧不解析载荷。
	if srv.bw != nil {
		if err := srv.bw.Wait(context.Background(), b.streamID, sess.UserID(), int64(len(f.Payload))); err != nil {
			sess.countUnknown()
			return
		}
	}
	if b.client == sess {
		b.provider.Send(f) // 发起端→提供方
	} else {
		b.client.Enqueue(f) // 提供方→发起端
	}
}
