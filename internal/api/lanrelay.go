// lanrelay.go:云端 LAN 转发票据与 LAN_AUTH_REQ 核验(§6.4)。
//
// 不变量:
//   - 票据只是云端内存里的一次性随机串(crypto/rand 32B base64url),TTL 15s,
//     绑定 uid/设备公钥/节点/服务;不落库、不打印/不写日志(审计 detail 只记阶段)。
//   - ticket 表挂在 Server 上且零值可用:零值 Server / &Server{} 字面量直接惰性
//     建 map,不要求调用 NewServer(兼容既有测试桩)。
//   - 消费原子:一次性且校验 nodeID 精确相等才删除;nodeID 不匹配不得消耗他人
//     票据(防恶意节点抢先消费),过期票据可顺手删除。
//   - LAN_AUTH_REQ 仅节点证书会话可发;核验时重新 Lookup 服务、校验归属/协议/
//     存活并重新 canConnect,失败一律 ok=false + 通用码,不泄露内部细节。
package api

import (
	"crypto/rand"
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"imtree/internal/audit"
	"imtree/internal/frame"
	"imtree/internal/services"
)

const (
	// lanTicketTTL 一次性票据有效期:客户端拿到 ACK 后需在 15s 内直连节点并
	// 由节点经控制隧道完成 LAN_AUTH_REQ 核验(§6.4)。
	lanTicketTTL = 15 * time.Second
	// maxLanTickets 内存票据总量上限:超限前先清过期,仍满则拒发(ok=false,
	// STREAM_OPEN 落回原有云端 relay 逻辑/错误路径,防 OOM)。
	maxLanTickets = 4096
	// maxLanTicketsPerUser 单用户活跃票据上限:防止单个用户占满全局票据池。
	maxLanTicketsPerUser = 32
	// lanTicketTokenBytes 随机票据原始字节数(32B → base64.RawURLEncoding 43 字符 ≤64)。
	lanTicketTokenBytes = 32
)

// lanTicket 一条一次性 LAN 转运票据(绑定主体/设备/节点/服务,不落库)。
type lanTicket struct {
	uid          string // 会话 UserID 主体(user:<id> / 裸 uid;canConnect 重查用)
	devicePubkey string // 会话设备公钥(cnf 绑定重查用;可空)
	nodeID       string // 绑定节点(必须与 LAN_AUTH_REQ 会话证书 CN 精确相等)
	serviceID    string // 目标服务 id
	expiresAt    int64  // 过期时刻(unix 毫秒;now >= expiresAt 即过期)
}

// lanTicketStore 票据内存表(零值可用:byToken 惰性创建)。
type lanTicketStore struct {
	mu      sync.Mutex
	byToken map[string]*lanTicket
}

// newLanTicketToken 生成 32 字节 crypto/rand 随机票据串(base64url 无填充,43 字符)。
func newLanTicketToken() (string, bool) {
	var buf [lanTicketTokenBytes]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), true
}

// pruneLocked 惰性清理过期票据(调用方须持 st.mu)。
func (st *lanTicketStore) pruneLocked(nowMs int64) {
	for token, t := range st.byToken {
		if nowMs >= t.expiresAt {
			delete(st.byToken, token)
		}
	}
}

// revokeNode 删除某节点的全部未过期 LAN 票据(节点吊销/踢线收尾;幂等)。
func (st *lanTicketStore) revokeNode(nodeID string) {
	if nodeID == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for token, t := range st.byToken {
		if t.nodeID == nodeID {
			delete(st.byToken, token)
		}
	}
}

// issueLanTicket 为一次 STREAM_OPEN(lan_relay=true)签发一次性票据。
// 从会话取 uid/devicePubkey、从服务条目取 nodeID/serviceID;TTL 15s。
// 返回的 token 禁止打印/写日志;失败(无随机源/超总量上限)返回 ok=false,
// 调用方回落到原有云端 relay 路径(不产生票据、不改变旧行为)。
func (srv *Server) issueLanTicket(sess *Session, ent *services.Entry) (token string, expiresAt int64, ok bool) {
	if sess == nil || ent == nil || ent.ID == "" || ent.NodeID == "" {
		return "", 0, false
	}
	uid := sess.UserID()
	if uid == "" {
		return "", 0, false
	}
	devKey := sess.DevicePubkey()
	token, tokOK := newLanTicketToken()
	if !tokOK {
		return "", 0, false
	}
	now := time.Now()
	expiresAt = now.Add(lanTicketTTL).UnixMilli()
	nowMs := now.UnixMilli()

	st := &srv.lanTickets
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.byToken == nil {
		st.byToken = make(map[string]*lanTicket)
	}
	// 先清过期再判总量上限与单用户上限:稳定负载下不会因历史过期条目误拒发。
	st.pruneLocked(nowMs)
	if len(st.byToken) >= maxLanTickets {
		return "", 0, false
	}
	userCount := 0
	for _, t := range st.byToken {
		if t.uid == uid {
			userCount++
		}
	}
	if userCount >= maxLanTicketsPerUser {
		return "", 0, false
	}
	if _, dup := st.byToken[token]; dup { // 32B 随机碰撞几乎不可能;保守拒发
		return "", 0, false
	}
	st.byToken[token] = &lanTicket{
		uid:          uid,
		devicePubkey: devKey,
		nodeID:       ent.NodeID,
		serviceID:    ent.ID,
		expiresAt:    expiresAt,
	}
	return token, expiresAt, true
}

// consumeLanTicket 原子消费票据:存在、未过期且 nodeID 精确相等才删除并返回;
// nodeID 不匹配时**保留**票据(防恶意节点借错误请求消耗他人票据);过期票据
// 顺手删除。token 值不进入日志/错误串。
func (srv *Server) consumeLanTicket(token, nodeID string, now time.Time) (*lanTicket, bool) {
	if token == "" || nodeID == "" {
		return nil, false
	}
	st := &srv.lanTickets
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.byToken == nil {
		return nil, false
	}
	t, ok := st.byToken[token]
	if !ok {
		return nil, false
	}
	nowMs := now.UnixMilli()
	if nowMs >= t.expiresAt {
		delete(st.byToken, token)
		return nil, false
	}
	if t.nodeID != nodeID {
		return nil, false // 错节点:不删除,避免抢先吃掉正确节点的票据
	}
	delete(st.byToken, token)
	return t, true
}

// lanRelayAddr 从注册表服务条目取节点 LAN 转发入口:node.relay 必须是命中的
// 非空 host:port(无空白/控制字符、端口 1..65535)。无入口/形状非法返回 false,
// 调用方按原云端 relay 逻辑继续。
func lanRelayAddr(ent *services.Entry) (string, bool) {
	if ent == nil || ent.Node == nil {
		return "", false
	}
	raw, ok := ent.Node["relay"].(string)
	if !ok || raw == "" {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", false
		}
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || host == "" || port == "" {
		return "", false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", false
	}
	return raw, true
}

// handleLanAuthReq 处理 node→S LAN_AUTH_REQ(0x92):节点收到客户端 ticket 后
// 经已有 mTLS 控制隧道请云端核验(§6.4)。仅节点证书会话(CN 非空且作为
// nodeID=CN)可发;消费票据后重新查服务、确认归属/非 UDP/提供方存活并重新
// canConnect。成功回 LAN_AUTH_RESP(ok=true, service_id)并记安全审计;失败回
// ok=false + §7 通用码(不泄露服务内部细节,消息/日志不含 ticket 值)。
func (srv *Server) handleLanAuthReq(sess *Session, f *frame.Frame) {
	fail := func(code, message string) {
		ok := false
		sess.Enqueue(frame.MustJSONFrame(frame.TypeLanAuthResp, f.RID, frame.LanAuthRespPayload{
			OK: &ok, Code: code, Message: message,
		}))
	}

	var p frame.LanAuthReqPayload
	if err := f.DecodeJSON(&p); err != nil {
		fail(ErrBadFrameCode, "LAN_AUTH_REQ 载荷非法")
		return
	}
	if err := p.Validate(); err != nil {
		fail(ErrBadFrameCode, "LAN_AUTH_REQ ticket 缺失或超长")
		return
	}

	// 仅节点证书会话可核验:nodeID=证书 CN(mTLS 通道已验证),且必须是经
	// node_cert 鉴权成功的会话(堵住 mTLS 节点口用 password 登录绕过);不满足
	// 直接拒,不消费任何票据。
	cn := sess.NodeCN()
	if cn == "" || strings.TrimSpace(cn) != cn || strings.ContainsAny(cn, " 	\r\n\x00") {
		fail(ErrScopeDenied, "仅节点证书会话可核验 LAN 票据")
		return
	}
	if !sess.IsNodeCertAuth() {
		fail(ErrScopeDenied, "仅节点证书会话可核验 LAN 票据")
		return
	}

	// 原子消费一次性票据;nodeID 不匹配不删除正确票据。
	t, ok := srv.consumeLanTicket(*p.Ticket, cn, time.Now())
	if !ok {
		fail(ErrScopeDenied, "票据无效或已过期")
		return
	}

	// 自助注册节点:核验前再查登记状态(吊销/属主停用/证书序列号不符 → 拒)。
	if st, err := srv.nodeEnrollment(t.nodeID); err != nil {
		fail(ErrScopeDenied, "节点状态校验失败")
		return
	} else if st.Found && st.Source == "self" &&
		(st.Revoked || st.OwnerDisabled || st.CertSerial == "" || !strings.EqualFold(st.CertSerial, sess.NodeCertSerial())) {
		fail(ErrScopeDenied, "节点证书已吊销或不是当前证书")
		return
	}

	if srv.services == nil {
		fail(ErrInternalCode, "服务注册表未装配")
		return
	}
	ent, found := srv.services.Lookup(t.serviceID)
	if !found || ent == nil {
		fail(ErrSvcNotFoundCode, "服务不存在")
		return
	}
	// 重新校验:服务仍归该节点、非 UDP、提供方仍存活、主体/设备仍可连接。
	if ent.NodeID != t.nodeID || ent.Proto == "udp" {
		fail(ErrSvcNotFoundCode, "服务不可经 LAN 转发")
		return
	}
	if ent.Provider.Alive == nil || !ent.Provider.Alive() {
		fail(ErrNodeOfflineCode, "提供方离线")
		return
	}
	if !srv.canConnect(t.uid, t.devicePubkey, ent) {
		fail(ErrScopeDenied, "服务连接授权未通过")
		return
	}

	okTrue := true
	sess.Enqueue(frame.MustJSONFrame(frame.TypeLanAuthResp, f.RID, frame.LanAuthRespPayload{
		OK: &okTrue, ServiceID: ent.ID,
	}))
	srv.auditEvent(sess.UserID(), audit.ActionLanRelay, ent.ID, "auth_ok", true)
}
