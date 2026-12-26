// server.go:会话循环与帧分发(§2.2/§3.4/§4)——Server 结构 + ServeConn 协商
// → 读帧 → 鉴权前置闸 → 按帧型分发。registry.go 引用的 frameYield 在末尾定义。
package api

import (
	"errors"
	"io"
	"log"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/audit"
	"imtree/internal/bwlimit"
	"imtree/internal/frame"
	"imtree/internal/ratelimit"
	"imtree/internal/services"
)

// heartbeatSeconds §2.3 已废弃:实际值由 heartbeatInterval() 决定并实时下发。
// 保留常量仅为兼容旧引用(装配/测试注入用 heartbeatInterval),新代码不要读它。
// PARAMS 未钉死 → 用文档示意 25,主会话接线时可改。
const (
	heartbeatSeconds = 15
	negotiateTimeout = 10 * time.Second
	authTimeout      = 15 * time.Second
)

// msgACK §11 MSG_ACK 载荷(§2.3 冻结字段:client_msg_id/seq/conv_id/status/msg_ts)。
type msgACK struct {
	ClientMsgID string `json:"client_msg_id"`
	Seq         uint64 `json:"seq"`
	ConvID      string `json:"conv_id"`
	Status      string `json:"status"` // ok|duplicate
	MsgTs       int64  `json:"msg_ts"` // unix ms,服务端时刻
}

// Server 帧会话层的装配根:注册表 + 存储面 + 鉴权面,全部小接口注入(doc.go),
// 与 internal/store、internal/auth 的接线是薄适配器,本包不 import 它们。
type Server struct {
	registry *Registry
	store    Store
	auth     Authenticator
	authSeq  atomic.Uint64 // AUTH_OK.session_id 兜底生成(§2.3 必填)
	// 横切接线(nil=不启用):SetLimiter/SetAudit 注入,启动装配期写、运行期只读。
	limiter *ratelimit.Limiter
	auditor *audit.Logger
	// 流经平面接线(同 SetLimiter 注入式,向后兼容,不改 NewServer):
	// services=服务注册表,streams=STREAM 路由表。任一为 nil → STREAM/SVC 帧
	// 回 ERR_INTERNAL(未配置),未知帧型容忍语义不受影响。
	services *services.Registry
	streams  *streamRouter
	bw       *bwlimit.Limiter // Q15 三层字节限速(nil=不限,SetBWLimit 注入)
	// lanTickets LAN 转发票据表(§6.4):零值可用(惰性建 map,见 lanrelay.go),
	// 兼容 &Server{} 字面量与测试;不落库、不打印 ticket 明文。
	lanTickets lanTicketStore
	// attachmentsMax MSG head.attachments 条数上限(M-5;0=回落到协议缺省 8)。
	// 启动装配期经 SetAttachmentsMax(config.Messages.AttachmentsMax) 注入,
	// 运行期只读。
	attachmentsMax int
	// temp 临时转发授权缓存（SetTempShares 注入；nil=不启用）
	temp *TempForwardAuthorizer
	// retractWindow 作者撤回窗口(秒;G-14 拍板:作者 120 秒,管理员不受限)。
	// 0=用 RetractWindowDefaultSecs;启动装配期 SetRetractWindow 注入,运行期只读。
	retractWindow int64
	// requireNodeMTLS 生产安全红线三:开启后 SVC_REG 必须经带客户端证书的 mTLS
	// 节点口接入,且证书 CN 必须等于 node_id。默认 false 保持单测桩兼容。
	requireNodeMTLS bool
	// pushNotifier 可选离线唤醒推送器(零成本 wake-only,永不含消息正文)。
	pushNotifier PushNotifier
	// 离线唤醒扇出队列(C-06):消息热路径只做非阻塞入队,成员查询/在线判定/
	// 订阅过滤全部在单个后台 worker 内完成,不阻塞发送方连接。
	pushOnce sync.Once
	pushCh   chan pushNotifyTask
}

// pushNotifyTask 一次离线唤醒扇出任务(mentions 在入队前解析完,避免跨调用共享 head map)。
type pushNotifyTask struct {
	conv      string
	sender    string
	mentioned map[string]bool
}

// PushNotifier 离线唤醒推送抽象(*push.Dispatcher 天然满足)。
type PushNotifier interface {
	NotifyWake(userID, convID string, unread int, mention bool)
}

// SetPushNotifier 注入离线唤醒推送器(nil=禁用)。
func (s *Server) SetPushNotifier(n PushNotifier) { s.pushNotifier = n }

// SetRequireNodeMTLS 开启/关闭 SVC_REG 的 mTLS 强制校验(仅启动装配期调用)。
func (s *Server) SetRequireNodeMTLS(v bool) { s.requireNodeMTLS = v }

// RetractWindowDefaultSecs 作者撤回窗口缺省值(G-14:120 秒)。
const RetractWindowDefaultSecs int64 = 120

// SetRetractWindow 注入作者撤回窗口(秒;≤0 保持缺省)。启动装配期调用。
func (s *Server) SetRetractWindow(secs int64) {
	if secs > 0 {
		s.retractWindow = secs
	}
}

// retractWindowSecs 当前生效撤回窗口(秒)。
func (srv *Server) retractWindowSecs() int64 {
	if srv.retractWindow > 0 {
		return srv.retractWindow
	}
	return RetractWindowDefaultSecs
}

// NewServer 建会话服务器。store/auth 允许为 nil(只测协商/心跳路径);
// 走到 MSG/PULL/NOTE 时缺依赖一律回 ERR_INTERNAL,不断连。
func NewServer(st Store, a Authenticator) *Server {
	return &Server{registry: NewRegistry(), store: st, auth: a, attachmentsMax: DefaultAttachmentsMax}
}

// SetAttachmentsMax 注入 MSG 附件条数上限(M-5;config.Messages.AttachmentsMax)。
// ≤0 视为未配置,保持协议缺省 8。启动装配期调用,运行期只读。
func (s *Server) SetAttachmentsMax(n int) {
	if n > 0 {
		s.attachmentsMax = n
	}
}

// Registry 暴露注册表(观测/接线用;投递路径不依赖此方法)。
func (s *Server) Registry() *Registry { return s.registry }

// ServeConn 把一条已建立的字节连接跑成会话循环(阻塞直至对端断开或本端关闭)。
// 序:transport ID 协商(§2.1,双向 0x49)→ newSession + writer goroutine →
// 读循环分发。任何返回路径都先 Close(摘注册表、唤醒/停 writer),不留孤儿。
func (srv *Server) ServeConn(conn Conn) *Session {
	sess := newSession(srv, conn)
	defer sess.Close() // LIFO:先停 writer/摘表,再关底层连接

	if err := negotiateTransport(conn); err != nil {
		log.Printf("api: transport 协商失败: %v", err)
		return sess
	}
	go sess.writeLoop()

	authDeadline := time.Now().Add(authTimeout)
	for {
		// 关闭流程已开始(closeAfter/closeAfterFlush/Close):不再读后续帧,
		// 等 writer 把已入队的 ERR 等帧写完后退出。缺此检查时,流水线上紧跟
		// 触发帧的请求仍会被读入并分发(审计 M-4)。
		if sess.IsClosing() {
			sess.waitWriterDone()
			return sess
		}
		authed := sess.IsAuthenticated()
		if !authed && time.Now().After(authDeadline) {
			return sess
		}
		if authed && sess.IsExpired(time.Now()) {
			sess.closeAfterFlush(errFromCode(ErrTokenExpired, "会话凭证已过期,请重新认证(§3.1)", 0))
			return sess
		}
		// 每帧前设读 deadline(3×heartbeat_interval,slowloris/半开防护);未鉴权时
		// 额外受 authDeadline(15s)封顶;已鉴权时额外受凭证到期时间封顶。
		if dc, ok := conn.(deadlineConn); ok {
			dl := time.Now().Add(readTimeout())
			if !authed && authDeadline.Before(dl) {
				dl = authDeadline
			}
			if authed {
				if exp := sess.ExpiresAt(); !exp.IsZero() && exp.Before(dl) {
					dl = exp
				}
			}
			_ = dc.SetReadDeadline(dl)
		}
		var (
			f   *frame.Frame
			err error
		)
		if authed {
			f, err = frame.ReadFrame(conn)
		} else {
			f, err = frame.ReadFrameLimit(conn, frame.PreAuthMaxFrameBytes)
		}
		if err != nil {
			if authed && sess.IsExpired(time.Now()) {
				sess.closeAfterFlush(errFromCode(ErrTokenExpired, "会话凭证已过期,请重新认证(§3.1)", 0))
				return sess
			}
			if err != io.EOF {
				// §7:坏帧/超限 → 回 ERR 后断连;帧头版本不符 → 只断连不回 ERR
				// (2026-10-16 勘误,见 failFrame 注释)。
				srv.failFrame(sess, f, err)
			}
			return sess // 帧边界干净 EOF=正常关闭
		}
		sess.noteInbound() // 入站活动打点(心跳失联判定,见 heartbeat.go)
		// 单帧分发隔离(三层修复之 c):任一 handler panic 不得杀进程,
		// 返回 false=该帧触发 panic(panic 分支已调度 ERR_INTERNAL+断开)。
		if !srv.dispatchSafe(sess, f) {
			sess.waitWriterDone()
			return sess
		}
		// 本帧 handler 调了 closeAfter/closeAfterFlush(如坏帧/顶号):立即
		// 停止读循环,不再读同一 TCP 段里已排队的后续帧。
		if sess.IsClosing() {
			sess.waitWriterDone()
			return sess
		}
	}
}

// negotiateTransport 首字节协商(§2.1):收 0x49、回 0x49。裸 TCP 下直接读写;
// 不等时回帧边界必然失同步,唯一安全动作=断连。WS 绑定的"首条二进制消息"由
// cmd 层包装成同样的字节流后复用本函数(字节级同构,§1)。
func negotiateTransport(conn Conn) error {
	dc, hasDL := conn.(deadlineConn)
	if hasDL {
		_ = dc.SetReadDeadline(time.Now().Add(negotiateTimeout))
	}
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return err
	}
	if b[0] != frame.TransportID {
		return frame.ErrTransportMismatch
	}
	if hasDL {
		_ = dc.SetWriteDeadline(time.Now().Add(negotiateTimeout))
	}
	if _, err := conn.Write(b[:]); err != nil {
		return err
	}
	if hasDL {
		_ = dc.SetReadDeadline(time.Time{})
		_ = dc.SetWriteDeadline(time.Time{})
	}
	return nil
}

// failFrame 读帧错误的 §7 映射:错误串已含断连语义,回完 ERR 即返回断连。
//
// 例外(2026-10-16 协议勘误·主版本协商失败):帧头 ver≠Version 时**不发 ERR**,
// 只记日志后直接断连——对端发来的正是本端不支持的 ver,它大概率也无法解析
// 本端组帧,回帧只是把无意义字节塞给一个即将失同步的连接。策略与 transport
// 首字节协商失败一致(server.go negotiateTransport:只 log 后返回=连接关闭)。
// ERR_VERSION_MISMATCH 帧的适用范围收窄为 AUTH.proto_version 超窗(握手层
// 协商失败,对端已是能解析本端帧的合法版本,见 errors.go authErrToCode)。
func (srv *Server) failFrame(sess *Session, f *frame.Frame, err error) {
	if errors.Is(err, frame.ErrVersionMismatch) {
		log.Printf("api: 帧头主版本不支持,按勘误直接断连(不发 ERR): %v", err)
		return
	}
	code := ErrBadFrameCode
	if errors.Is(err, frame.ErrFrameTooLarge) {
		code = ErrFrameTooLargeCode
	}
	rid := uint32(0)
	if f != nil {
		rid = f.RID
	}
	// 必须先尽力写出 ERR 再断连(§2.1/§7):ServeConn 在 failFrame 返回后立刻
	// 走 defer Close,若只 Enqueue 会 drain 掉刚排入的 ERR(审计 M-4 违例 ③)。
	sess.closeAfterFlush(errFromCode(code, err.Error(), rid))
}

// dispatch 分发中枢。顺序钉死:①鉴权前置闸(§3.2/§7:AUTH 前的任何非 AUTH
// 帧回 ERR_NOT_AUTHENTICATED,只回 ERR、不动帧边界、不断连——客户端重发
// AUTH 即可);②按型分发。未知帧型忽略并计数(§版本化:不断连、不回 ERR),
// 含二期预留 JSON 段与未启用二进制段——前向兼容优先于严格性。
func (srv *Server) dispatch(sess *Session, f *frame.Frame) {
	if f.Type == frame.TypeAuth {
		srv.handleAuth(sess, f)
		return
	}
	if !sess.IsAuthenticated() {
		sess.Enqueue(errFromCode(ErrNotAuthenticated,
			"§3.2:AUTH 成功前禁止发送其他帧", f.RID))
		return
	}
	if sess.IsExpired(time.Now()) {
		sess.closeAfterFlush(errFromCode(ErrTokenExpired, "会话凭证已过期,请重新认证(§3.1)", f.RID))
		return
	}
	if sess.IsAgent() {
		switch f.Type {
		case frame.TypeMsg, frame.TypePull, frame.TypeNote:
			if !sess.HasScope("msg:send") {
				sess.Enqueue(errFromCode(ErrScopeDenied, "agent 缺少 msg:send 作用域", f.RID))
				return
			}
		case frame.TypeStreamOpen, frame.TypeClose, frame.TypeSvcList, frame.TypeData:
			if !sess.HasScope("svc:connect") {
				sess.Enqueue(errFromCode(ErrScopeDenied, "agent 缺少 svc:connect 作用域", f.RID))
				return
			}
		case frame.TypeGrpAdd, frame.TypeGrpKick, frame.TypeGrpLeave, frame.TypeSvcReg, frame.TypeLanAuthReq:
			sess.Enqueue(errFromCode(ErrScopeDenied, "agent 无权执行群管理、节点注册或 LAN 转发核验", f.RID))
			return
		}
	}
	if sess.IsNodeCertAuth() {
		switch f.Type {
		case frame.TypeSvcReg, frame.TypeLanAuthReq, frame.TypeData, frame.TypeClose,
			frame.TypeAck, frame.TypeErr, frame.TypePing, frame.TypePong:
		default:
			sess.Enqueue(errFromCode(ErrScopeDenied, "节点会话仅允许节点与流控制帧", f.RID))
			return
		}
	}
	switch f.Type {
	case frame.TypeMsg:
		// 限速闸(接线①):分发前 Allow(KindMsg, sess.UserID());拒绝→
		// ERR_RATE_LIMITED 帧(rid 对齐请求帧,after_ms 带退避提示)。
		if srv.limiter != nil {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindMsg, sess.UserID()); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"消息发送超配额,按 after_ms 退避重试(§7)", f.RID, afterMs))
				return
			}
		}
		srv.handleMsg(sess, f)
	case frame.TypePull:
		if srv.limiter != nil {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindCtrl, sess.UserID()); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"控制请求超配额,按 after_ms 退避重试(§7)", f.RID, afterMs))
				return
			}
		}
		srv.handlePull(sess, f)
	case frame.TypeNote:
		if srv.limiter != nil {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindCtrl, sess.UserID()); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"控制请求超配额,按 after_ms 退避重试(§7)", f.RID, afterMs))
				return
			}
		}
		srv.handleNote(sess, f)
	case frame.TypeGrpAdd:
		srv.handleGrpAdd(sess, f)
	case frame.TypeGrpKick:
		srv.handleGrpKick(sess, f)
	case frame.TypeGrpLeave:
		srv.handleGrpLeave(sess, f)
	case frame.TypePing:
		srv.handlePing(sess, f)
	case frame.TypeStreamOpen:
		if srv.limiter != nil {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindCtrl, sess.UserID()); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"开流请求超配额,按 after_ms 退避重试(§7)", f.RID, afterMs))
				return
			}
		}
		srv.handleStreamOpen(sess, f)
	case frame.TypeClose:
		srv.handleStreamClose(sess, f)
	case frame.TypeSvcReg:
		if srv.limiter != nil {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindSvcReg, sess.UserID()); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"服务注册超配额,按 after_ms 退避重试(§7)", f.RID, afterMs))
				return
			}
		}
		srv.handleSvcReg(sess, f)
	case frame.TypeSvcList:
		if srv.limiter != nil {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindCtrl, sess.UserID()); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"服务列表请求超配额,按 after_ms 退避重试(§7)", f.RID, afterMs))
				return
			}
		}
		srv.handleSvcList(sess, f)
	case frame.TypeLanAuthReq:
		if srv.limiter != nil {
			if ok, _ := srv.limiter.Allow(ratelimit.KindCtrl, sess.UserID()); !ok {
				okFalse := false
				sess.Enqueue(frame.MustJSONFrame(frame.TypeLanAuthResp, f.RID, frame.LanAuthRespPayload{
					OK: &okFalse, Code: ErrRateLimitedCode, Message: "请求过于频繁",
				}))
				return
			}
		}
		srv.handleLanAuthReq(sess, f)
	case frame.TypeLanAuthResp:
		// S→node 帧:节点不会发给服务端;按未知帧容忍(计数、不断连、不回错)。
		sess.countUnknown()
	case frame.TypeData:
		// 哑管道路由:DATA(0x80)载荷=裸字节,路由层禁止解析内层协议
		// (DESIGN 裁决/§6.2 协议级不变量)——只按 stream_id 查表转发。
		// stream_id 在 DATA 帧头无字段(v1 帧头仅 rid)→按 §6.2 冻结,
		// DATA 只出现在已绑定的流上;路由表用会话+rid 无法定位流,故
		// v1 会话帧形态的 DATA 以「载荷前不含任何网关可解释结构」处理:
		// 归属由 handleStreamOpen 记入 sess.curDataKey(见 stream.go 申报)。
		srv.handleData(sess, f)
	case frame.TypeAck, frame.TypeErr:
		// 提供方会话回的 ACK/ERR:命中「网关内部拨号」(HTTP 七层代理)的开流
		// 等待者则交给拨号方(见 stream.go routeProviderAck / httpproxy.go);
		// 其余(客户端发起流的应答等,v1 无回投递路径)沿用未知帧容忍语义。
		if !srv.routeProviderAck(sess, f) {
			sess.countUnknown()
		}
	default:
		sess.countUnknown()
	}
}

// dispatchSafe 单帧分发隔离(三层修复之 c):网络输入不可信,任一 handler 内
// 的 panic 都不许杀进程。defer+recover 包在单帧 dispatch 之外:记日志(stderr)
// → 以 ERR_INTERNAL 应答 → 断开该会话(会话状态已不可信,§7 帧边界语义)。
// 返回 false 让 ServeConn 退出读循环,保证 panic 后一定断连而不会续读。
func (srv *Server) dispatchSafe(sess *Session, f *frame.Frame) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("api: 帧 0x%02X(rid=%d)处理 panic,已应答 ERR_INTERNAL 并断开会话: %v\n%s",
				f.Type, f.RID, r, debug.Stack())
			sess.closeAfter(errFromCode(ErrInternalCode,
				"服务端处理该帧时内部错误,连接关闭(§7)", f.RID))
			ok = false
		}
	}()
	srv.dispatch(sess, f)
	return true
}

// ---------------------------------------------------------------- AUTH(0x01)

// handleAuth 委托 Authenticator(doc.go:凭证/设备绑定校验在 internal/auth);
// 本函数只管连接生命周期语义:
//  1. 重复 AUTH(已鉴权再来一次)→ ERR_PROTOCOL_STATE(§7 拆码),不重签会话;
//  2. proto_version/必填缺失 → frame.Validate 的哨兵经 authErrToCode 归码
//     (ErrVersionMismatch 串含 "proto_version" → ERR_VERSION_MISMATCH);
//  3. 成功 → markAuthed + Registry.Add + attachDevice 顶号(§3.4:旧会话收
//     ERR_SESSION_SUPERSEDED 后关闭)→ 回 AUTH_OK(rid 回填)。
func (srv *Server) handleAuth(sess *Session, f *frame.Frame) {
	if sess.IsAuthenticated() {
		sess.Enqueue(errFromCode(ErrProtocolStateCode, "连接已鉴权,禁止重复 AUTH", f.RID))
		return
	}
	var p frame.AuthPayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return // JSON 语法错=帧非法,但边界完好;断不断连由下轮读帧决定(v1:续读)
	}
	if err := p.Validate(); err != nil {
		code, msg := authErrToCode(err)
		sess.Enqueue(errFromCode(code, msg, f.RID))
		return
	}
	// 节点口(:8445,带 mTLS 证书 CN)只允许 node_cert 鉴权:堵住用 password/
	// access_token 登录节点口绕过节点证书记录校验(§3.3)。
	if sess.NodeCN() != "" && *p.Method != "node_cert" {
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		sess.Enqueue(errFromCode(ErrScopeDenied, "节点口(:8445)仅允许 node_cert 鉴权", f.RID))
		return
	}
	// 节点证书鉴权(§3.3):mTLS 通道已证明节点身份,不走口令鉴权面/限速桶。
	if *p.Method == "node_cert" {
		srv.handleNodeCertAuth(sess, &p, f.RID)
		return
	}
	if srv.auth == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "服务端未配置鉴权面", f.RID))
		return
	}
	// 限速闸(接线① + M-2 修复):AUTH 前按双键(IP 主 + device_id 辅)Allow;
	// 任一键超额即回 ERR_RATE_LIMITED(after_ms 取命中键的退避值)。攻击者换
	// device_id 无法绕过 IP 桶;NAT 下多设备用户则受各自 device 桶约束。
	authKeys := loginKeys(sess, &p, f.RID)
	if srv.limiter != nil {
		for _, key := range authKeys {
			if ok, afterMs := srv.limiter.Allow(ratelimit.KindLogin, key); !ok {
				sess.Enqueue(errFromCodeAfter(ErrRateLimitedCode,
					"登录尝试超配额,退避后重试(§7)", f.RID, afterMs))
				return
			}
		}
	}
	res, err := srv.auth.Authenticate(*p.Method, &p)
	if err != nil {
		code, msg := authErrToCode(err) // auth 错误串 "ERR_XXX: …" 前缀解析(§7)
		sess.Enqueue(errFromCode(code, msg, f.RID))
		if srv.limiter != nil {
			// 凭证失败计 strikes(达阈值进冷却);凭证有效但归 auth 侧的错才计,
			// 帧非法/未配置类(ERR_INTERNAL 且 auth 未调用)已在上面 return。
			for _, key := range authKeys {
				srv.limiter.ReportFailure(ratelimit.KindLogin, key)
			}
		}
		// 未认证:actor=ip:<addr>(拿不到远端地址时 ip:unknown)。
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		return
	}
	if srv.limiter != nil {
		for _, key := range authKeys {
			srv.limiter.ReportSuccess(ratelimit.KindLogin, key)
		}
	}
	srv.finishAuth(sess, &p, res, f.RID)
}

// handleNodeCertAuth 节点证书鉴权(PROTOCOL §3.3):只接受经 mTLS 节点口
// (:8445)校验过客户端证书的连接;证书 CN 即节点 ID,主体 node:<CN>,
// 不依赖 users 账号/口令;device_id 固定 node:<CN>。
func (srv *Server) handleNodeCertAuth(sess *Session, p *frame.AuthPayload, rid uint32) {
	cn := sess.NodeCN()
	if cn == "" {
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		sess.Enqueue(errFromCode(ErrNotAuthenticated,
			"node_cert 仅允许经 mTLS 节点口(:8445)接入", rid))
		return
	}
	if strings.TrimSpace(cn) != cn || strings.ContainsAny(cn, " 	\r\n\x00") {
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		sess.Enqueue(errFromCode(ErrNotAuthenticated, "节点证书 CN 非法", rid))
		return
	}
	wantDev := "node:" + cn
	if p.DeviceID == nil || *p.DeviceID != wantDev {
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		sess.Enqueue(errFromCode(ErrScopeDenied,
			"node_cert 的 device_id 必须为 "+wantDev, rid))
		return
	}
	// 自助注册节点强制校验(store 登记 status):已吊销/属主停用/证书序列号
	// 与当前会话证书不一致 → 拒绝且不 markNodeCertAuth。legacy/静态节点
	// (Found=false 或 Source!="self")保持原行为。
	if st, err := srv.nodeEnrollment(cn); err != nil {
		log.Printf("api: 节点注册状态查询失败(%s): %v", cn, err)
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		sess.Enqueue(errFromCode(ErrNotAuthenticated, "节点注册状态查询失败", rid))
		return
	} else if selfEnrollCertDenied(st, sess.NodeCertSerial()) {
		srv.auditLogin(audit.IPActor(sess.RemoteIP()), audit.ActionLoginFail)
		sess.Enqueue(errFromCode(ErrNotAuthenticated, "节点证书已吊销或不是当前证书", rid))
		return
	}
	sess.markNodeCertAuth()
	// AUTH_OK.expires_at 必填;节点会话生命周期=隧道连接本身(不作过期驱逐)。
	exp := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	res := &AuthenticateResult{
		AuthResult: AuthResult{UserID: "node:" + cn, ExpiresAt: exp},
		OK:         &frame.AuthOKPayload{ExpiresAt: &exp},
	}
	srv.finishAuth(sess, p, res, rid)
}

// finishAuth 鉴权成功公共收尾:审计 → 设 agent scope → markAuthed →
// 注册表登记/顶号 → 回 AUTH_OK。
func (srv *Server) finishAuth(sess *Session, p *frame.AuthPayload, res *AuthenticateResult, rid uint32) {
	if strings.HasPrefix(res.UserID, "node:") {
		srv.auditLoginTarget(audit.NodeActor(sess.NodeCN()), ActionLoginOk, "node")
	} else {
		// 已认证:actor=user:<uid>(schema 语义,Q9)。
		srv.auditLogin(audit.UserActor(res.UserID), ActionLoginOk)
	}
	devID := *p.DeviceID
	if res.DeviceID != "" {
		devID = res.DeviceID
	}
	sess.setAgentScopes(res.IsAgent, res.Scopes)
	sess.setExpiresAt(res.ExpiresAt)
	sess.markAuthed(res.UserID, devID, res.DevicePubkey)
	if rlc, ok := sess.conn.(readLimitConn); ok {
		rlc.SetReadLimit(int64(frame.MaxFrameBytes) + 64)
	}
	srv.registry.Add(sess)
	if old := srv.registry.attachDevice(devID, sess); old != nil {
		// 顶号:旧连接收 ERR_SESSION_SUPERSEDED 后被服务端关闭(§3.4;
		// closeAfter = 先入队帧再调度关闭,保证帧写在线上)。
		old.closeAfter(errFromCode(ErrSessionSuperseded, "同 device_id 新会话接管(§3.4)", 0))
	}
	sess.Enqueue(frame.MustJSONFrame(frame.TypeAuthOK, rid, authOKPayload(srv, sess, res)))
}

// authOKPayload 组装 AUTH_OK:优先用 auth 实现自填的 OK;缺失的必填字段
// (session_id/server_time/max_frame_bytes/heartbeat)由会话层兜底补齐——
// §2.3 这些字段带 *,帧层序列化前必须非 nil。
func authOKPayload(srv *Server, sess *Session, res *AuthenticateResult) *frame.AuthOKPayload {
	p := frame.AuthOKPayload{}
	if res.OK != nil {
		p = *res.OK
	}
	str := func(s string) *string { return &s }
	i64 := func(v int64) *int64 { return &v }
	p.SessionID = firstStr(p.SessionID, str(sess.sessionID()))
	p.UserID = firstStr(p.UserID, str(res.UserID))
	p.ExpiresAt = firstStr(p.ExpiresAt, str(res.ExpiresAt))
	p.ServerTime = firstInt64(p.ServerTime, i64(time.Now().UnixMilli()))
	p.MaxFrameBytes = firstInt64(p.MaxFrameBytes, i64(int64(frame.MaxFrameBytes)))
	if p.HeartbeatInterval == nil {
		// 下发**真实生效**的间隔(2026-10-23 修:此前硬编码 heartbeatSeconds=25,
		// 与实际 PING 间隔 15s 自相矛盾;文档一直写的是"以 AUTH_OK 下发值为准")。
		hb := int(heartbeatInterval() / time.Second)
		if hb <= 0 {
			hb = 1
		}
		p.HeartbeatInterval = &hb
	}
	return &p
}

func firstStr(cur *string, fb *string) *string {
	if cur != nil && *cur != "" {
		return cur
	}
	return fb
}

func firstInt64(cur *int64, fb *int64) *int64 {
	if cur != nil {
		return cur
	}
	return fb
}

// sessionID auth 未填时的兜底:连接指针 + 全局序号,足够日志关联唯一。
func (s *Session) sessionID() string {
	n := s.srv.authSeq.Add(1)
	return "sess-" + strconv.FormatUint(uint64(n), 10)
}

// __APPEND_SERVER_2__
