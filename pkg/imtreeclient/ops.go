// ops.go:小客户端会话操作层——帧收发封装、L1 登录、服务发现、本地口映射转发。
// 多流并发(云端按 DATA 帧头 RID 做流标签路由):客户端为每条本地连接取一个唯一
// 流标签 r(= STREAM_OPEN 帧头 RID,该流双向 DATA 帧头 RID 恒为 r),以 r 在
// sinks 表登记下行落点;读者循环按 f.RID 精确投递,多路互不串流。网关内部另有
// provider 腿重映射,客户端无需感知。
package imtreeclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"imtree/internal/auth"
	"imtree/internal/frame"
)

// newClientStreamID 生成随机唯一客户端 stream_id(cli-<32hex>),防确定性编号碰撞。
func newClientStreamID(r uint32) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "cli-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("cli-%d-%d", time.Now().UnixNano(), r)
}

// sess 一条云端帧会话的薄封装(写互斥 + rid 计数)。
type sess struct {
	conn     net.Conn
	deviceID string
	userID   string // AUTH_OK 回填(§2.3;直传降级日志的 user 维度)

	wmu sync.Mutex
	rid uint32
}

// nextRID 递增请求 id(并发安全)。
func (s *sess) nextRID() uint32 {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.rid++
	return s.rid
}

// send 写一帧。
func (s *sess) send(f *frame.Frame) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return frame.WriteFrame(s.conn, f)
}

// recv 读一帧(单读者:reader 循环独占)。
func (s *sess) recv() (*frame.Frame, error) { return frame.ReadFrame(s.conn) }

// handshake transport ID 协商(§2.1)。
func (s *sess) handshake() error {
	if _, err := s.conn.Write([]byte{frame.TransportID}); err != nil {
		return fmt.Errorf("clid: 写 transport ID: %w", err)
	}
	var b [1]byte
	if _, err := io.ReadFull(s.conn, b[:]); err != nil {
		return fmt.Errorf("clid: 读 transport ID 应答: %w", err)
	}
	if b[0] != frame.TransportID {
		return fmt.Errorf("clid: transport 应答不匹配 0x%02X", b[0])
	}
	return nil
}

// pending 响应等待表(rid → 一次 chan;reader 循环投递 ACK/ERR)。
type pending struct {
	mu sync.Mutex
	m  map[uint32]chan *frame.Frame
}

func newPending() *pending { return &pending{m: map[uint32]chan *frame.Frame{}} }

func (p *pending) wait(rid uint32) chan *frame.Frame {
	ch := make(chan *frame.Frame, 1)
	p.mu.Lock()
	p.m[rid] = ch
	p.mu.Unlock()
	return ch
}

// deliver 按 rid 投递一帧给等待者;有等待者并投出返回 true,否则 false。
func (p *pending) deliver(rid uint32, f *frame.Frame) bool {
	p.mu.Lock()
	ch, ok := p.m[rid]
	if ok {
		delete(p.m, rid)
	}
	p.mu.Unlock()
	if ok {
		ch <- f
	}
	return ok
}

// forget 丢弃某 rid 的等待者(开流发送失败/超时放弃时清理,防 pending map 泄漏)。
// 已由 deliver 投递的条目已删除,重复 forget 是幂等空操作。
func (p *pending) forget(rid uint32) {
	p.mu.Lock()
	delete(p.m, rid)
	p.mu.Unlock()
}

// ackRIDRef 从 ACK/ERR 载荷取回填的 rid_ref。多流并发下,若应答帧头 RID 未回填,
// 用它兜底精确匹配到 STREAM_OPEN 的 r,避免各连接互相串 ACK。取不到返回 false。
func ackRIDRef(f *frame.Frame) (uint32, bool) {
	var v struct {
		RIDRef *uint64 `json:"rid_ref"`
	}
	if err := json.Unmarshal(f.Payload, &v); err != nil || v.RIDRef == nil {
		return 0, false
	}
	return uint32(*v.RIDRef), true
}

// ---------------------------------------------------------------- 登录/发现

// accessTokenUsable 判断内存中缓存的短时 access_token 是否未临期(>30s 剩余)。
func (c *Client) accessTokenUsable() bool {
	if c.accessToken == "" || c.accessExpiresAt == "" {
		return false
	}
	exp, err := time.Parse(time.RFC3339, c.accessExpiresAt)
	if err != nil {
		return false
	}
	return time.Until(exp) > 30*time.Second
}

// auth L1 一次性码登录(首用 Proof.Pubkey 绑 kid;重连用 refresh 续期)。
// AgentToken 非空时只走 agent_token 分支（临时转发 App 凭证，不落盘不续期）。
func (c *Client) auth(s *sess) error {
	if c.AgentToken != "" {
		return c.authAgent(s)
	}
	if err := c.ensureKeys(); err != nil {
		return err
	}
	method, token := "l1_token", c.L1Code
	usedAccess := false
	if c.accessTokenUsable() {
		method, token = "access_token", c.accessToken
		usedAccess = true
	} else if c.refresh != "" {
		method, token = "access_token", c.refresh // 断线重连:refresh 换新对(§3.1)
	}
	v := 1
	d := s.deviceID
	rid := s.nextRID()
	proof := &frame.AuthProof{Pubkey: c.pubB64} // kid=指纹首用绑定(TV-12)
	if method == "l1_token" {
		// 私钥持有证明(审计修复):签 "imtree-proof-v1|<码哈希>|<device_id>",
		// 服务端 VerifyProof 验签后才绑定该公钥,防抢绑他人 L1 码。
		msg := "imtree-proof-v1|" + auth.HashCode(c.L1Code) + "|" + d
		proof.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.priv, []byte(msg)))
	}
	caps := map[string]any{"device_name": c.deviceName()}
	if err := s.send(frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &v,
		Method:       &method,
		DeviceID:     &d,
		Token:        token,
		Proof:        proof,
		ClientCaps:   caps,
	})); err != nil {
		return err
	}
	f, err := s.recv()
	if err != nil {
		return err
	}
	if f.Type == frame.TypeErr {
		if usedAccess && c.refresh != "" {
			c.accessToken = ""
			c.accessExpiresAt = ""
		}
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(f.Payload, &e)
		// 事件:state=auth_failed,Reason=服务端错误码(空则退错误文本)。
		reason := e.Code
		if reason == "" {
			reason = e.Message
		}
		c.noteState(StateAuthFailed)
		c.emit(Event{Kind: KindState, State: StateAuthFailed, Reason: reason})
		return fmt.Errorf("clid: 登录被拒: %s %s", e.Code, e.Message)
	}
	if f.Type != frame.TypeAuthOK {
		err := fmt.Errorf("clid: 登录应答帧型异常 0x%02X", f.Type)
		c.noteState(StateAuthFailed)
		c.emit(Event{Kind: KindState, State: StateAuthFailed, Reason: err.Error()})
		return err
	}
	var ok struct {
		UserID       string `json:"user_id"`
		AccessToken  string `json:"access_token"`
		ExpiresAt    string `json:"expires_at"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(f.Payload, &ok); err != nil {
		return fmt.Errorf("clid: AUTH_OK 载荷非法: %w", err)
	}
	if ok.AccessToken != "" {
		c.accessToken = ok.AccessToken
		c.accessExpiresAt = ok.ExpiresAt
	}
	if ok.RefreshToken != "" {
		// refresh 轮换「先落盘、后使用」(硬性):Save 未成功返回就终止本次会话,
		// 否则崩溃窗口里旧 refresh 被重用 → 服务端判重放 → 全端吊销。
		if err := c.persistRefresh(ok.RefreshToken); err != nil {
			// 事件:error(不可恢复的持久化失败,会话就此终止)。
			c.emit(Event{Kind: KindError, Reason: err.Error()})
			return err
		}
		c.refresh = ok.RefreshToken // 保续期凭证(§3.1)
	} else if ok.AccessToken != "" && c.Store != nil {
		if err := c.saveMerged(c.snapshot(c.deviceID(), c.refresh)); err != nil {
			c.logger().Warn("clid: 持久化 access_token 失败", "err", err)
		}
	}
	if ok.UserID != "" {
		s.userID = ok.UserID // 直传降级日志的 user 维度(§2.3 AUTH_OK.user_id)
	}
	// 事件:state=online(AUTH_OK)。user/到期属人读细节,只走兼容打印分支。
	c.noteState(StateOnline)
	c.emit(Event{Kind: KindState, State: StateOnline,
		detail: fmt.Sprintf("user=%s 到期=%s", ok.UserID, ok.ExpiresAt)})
	return nil
}

// authAgent 临时转发 App 的 agent_token 登录：无设备密钥/refresh/access 持久化；
// 服务端拒绝即标记 authRejected，Run 直接结束而不是无限退避。
func (c *Client) authAgent(s *sess) error {
	c.authRejected = false
	v := 1
	method := "agent_token"
	d := s.deviceID
	rid := s.nextRID()
	if err := s.send(frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &v,
		Method:       &method,
		DeviceID:     &d,
		Token:        c.AgentToken,
		ClientCaps:   map[string]any{"device_name": c.deviceName()},
	})); err != nil {
		return err
	}
	f, err := s.recv()
	if err != nil {
		return err
	}
	if f.Type == frame.TypeErr {
		c.authRejected = true
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(f.Payload, &e)
		reason := e.Code
		if reason == "" {
			reason = e.Message
		}
		c.noteState(StateAuthFailed)
		c.emit(Event{Kind: KindState, State: StateAuthFailed, Reason: reason})
		return fmt.Errorf("clid: 临时凭证被拒: %s %s", e.Code, e.Message)
	}
	if f.Type != frame.TypeAuthOK {
		c.authRejected = true
		err := fmt.Errorf("clid: 临时登录应答帧型异常 0x%02X", f.Type)
		c.noteState(StateAuthFailed)
		c.emit(Event{Kind: KindState, State: StateAuthFailed, Reason: err.Error()})
		return err
	}
	var ok struct {
		UserID    string `json:"user_id"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(f.Payload, &ok); err != nil {
		return fmt.Errorf("clid: AUTH_OK 载荷非法: %w", err)
	}
	if ok.UserID != "" {
		s.userID = ok.UserID
	}
	c.noteState(StateOnline)
	c.emit(Event{Kind: KindState, State: StateOnline,
		detail: fmt.Sprintf("agent=%s 到期=%s", ok.UserID, ok.ExpiresAt)})
	return nil
}

// svcList 拉服务发现信封并打印服务表(§6.3)。
func (c *Client) svcList(s *sess) error {
	rid := s.nextRID()
	if err := s.send(frame.MustJSONFrame(frame.TypeSvcList, rid, frame.SvcListPayload{})); err != nil {
		return err
	}
	{
		f, err := s.recv() // 内联收:reader 循环尚未启动(在 serveMappings 里)
		if err != nil {
			return err
		}
		if f.Type == frame.TypeErr {
			var e struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(f.Payload, &e)
			return fmt.Errorf("clid: 服务发现失败: %s", e.Code)
		}
		var list frame.SvcListPayload
		if err := json.Unmarshal(f.Payload, &list); err != nil {
			return fmt.Errorf("clid: SVC_LIST 载荷非法: %w", err)
		}
		ids := make([]string, 0, len(list.Services))
		var detail strings.Builder
		direct := map[string]string{}
		for _, svc := range list.Services {
			lan, lanAddr := "-", ""
			if svc.Node != nil {
				if v, ok := svc.Node["lan"].(string); ok {
					lan, lanAddr = v, v
				}
			}
			// 直传候选登记(§6.2):默认关闭无认证明文 LAN 直连,仅在客户端显式
			// opt-in(AllowPlaintextDirect=true)且非临时分享会话(AgentToken=="")时入表。
			if c.AllowPlaintextDirect && c.AgentToken == "" && svc.DirectHint == "lan" && lanAddr != "" {
				direct[svc.ID] = lanAddr
			}
			ids = append(ids, svc.ID)
			fmt.Fprintf(&detail, "  %-24s proto=%-5s lan=%-22s direct=%s\n",
				svc.ID, svc.Proto, lan, svc.DirectHint)
		}
		c.directLANSet(direct)
		// 事件:services(SVC_LIST 整表)。明细行只走兼容打印,不在事件契约内。
		// 先记快照再发事件:宿主在回调里立刻 Map 也能通过「服务可用」判定。
		c.noteServices(ids)
		c.emit(Event{Kind: KindServices, ServiceIDs: ids, detail: detail.String()})
		return nil
	}
}

// ---------------------------------------------- 直传短路(§6.2 按服务 opt-in)

// directProbeTimeout 直传探测拨号超时(实测探测;失败立即回落 relay)。
const directProbeTimeout = 2 * time.Second

// directLANSet 整表刷新直传候选表(每会话 SVC_LIST 后调用;未列出/空地址=永远 relay)。
func (c *Client) directLANSet(m map[string]string) {
	c.directMu.Lock()
	c.directLAN = m
	c.directMu.Unlock()
}

// directLANGet 查询服务的直传候选地址;命中才走直传短路。
func (c *Client) directLANGet(svcID string) (string, bool) {
	c.directMu.Lock()
	defer c.directMu.Unlock()
	addr, ok := c.directLAN[svcID]
	return addr, ok
}

// directLANFail 直传失败降级:本会话内该服务摘出候选表并记录原因,后续连接一律走
// relay(§6.2 失败即走云端;云端转发永久可用)。
func (c *Client) directLANFail(svcID, reason string) {
	c.directMu.Lock()
	delete(c.directLAN, svcID)
	if c.directFails == nil {
		c.directFails = map[string]string{}
	}
	c.directFails[svcID] = reason
	c.directMu.Unlock()
}

// DirectFailure 查询某服务最近一次直传降级原因(可观测面;无记录返回 false)。
// 不改变连接行为,供运维/测试断言 ERR_DIRECT_FAILED 路径确实被走过。
func (c *Client) DirectFailure(svcID string) (string, bool) {
	c.directMu.Lock()
	defer c.directMu.Unlock()
	r, ok := c.directFails[svcID]
	return r, ok
}

// directFallback 直传降级统一出口(§7 ERR_DIRECT_FAILED=502):
//
//	① 结构化 warn 日志(service/user/code/reason——云中转接已接管,连接不中断);
//	② 提示回给本地调用方:映射口是裸 TCP,无法加 HTTP 头/JSON 字段,最小侵入=
//	   带码的人读输出行(调用方可展示/grep),与日志同码;
//	③ 本会话摘出候选表并记下原因(后续该服务直连 relay,不再重复探测)。
func (c *Client) directFallback(svcID, userID string, cause error) {
	reason := "unknown"
	if cause != nil {
		reason = cause.Error()
	}
	c.directLANFail(svcID, reason)
	c.logger().Warn("clid: 直传失败,已自动降级云端中继",
		"code", frame.ErrDirectFailed, "service", svcID, "user", userID, "reason", reason)
	// 事件:direct 降级(Reason=降级原因,宿主自行展示/上报)。
	c.emit(Event{Kind: KindDirect, ServiceID: svcID, Reason: reason})
}

// tryDirect 直传探测 + 本地↔lan 双向对拷(io 双向 Copy)。used=false:探测未建立
// 连接(err=失败原因,调用方回落 relay);used=true:对拷已结束(err=对拷结果,
// nil=本地正常收尾)。直传全程不占流标签、不写云端 sink(直传字节不进云)。
func (c *Client) tryDirect(ctx context.Context, svcID, lanAddr string, local net.Conn) (bool, error) {
	// 拨号前先验地址:只允许私网 IP 字面量(拒绝公网/链路本地/未指定/多播/
	// 生产回环与主机名)。云端 SVC_LIST 的 lan 提示不可信,防止把本地流量
	// 引到任意主机(如云元数据地址)。
	if err := validateLANAddr(lanAddr, c.testAllowLoopbackDirect); err != nil {
		return false, err
	}
	d := &net.Dialer{Timeout: directProbeTimeout}
	up, err := d.DialContext(ctx, "tcp", lanAddr)
	if err != nil {
		return false, fmt.Errorf("探测 %s: %w", lanAddr, err)
	}
	// 事件:direct 命中(LocalAddr=实际直连对端地址)。
	c.emit(Event{Kind: KindDirect, ServiceID: svcID, LocalAddr: lanAddr})
	// 双向对拷:任一方向结束/出错即收尾(先掐 up 解除另一方向阻塞读);
	// ctx 取消 → 掐断两侧,防对拷阻塞泄 goroutine(会话级看门狗)。
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = local.Close()
			_ = up.Close()
		case <-stop:
		}
	}()
	errCh := make(chan error, 2)
	go func() { _, cerr := io.Copy(up, local); errCh <- cerr }()
	go func() { _, cerr := io.Copy(local, up); errCh <- cerr }()
	cerr := <-errCh
	_ = up.Close()
	return true, cerr
}

// ---------------------------------------------------------------- 本地映射

// serveMappings 会话侧装配:建上游句柄(帧连接+等待表+下行落点)→ 启读者循环 →
// 首次 online 后自动建立启动期配置映射(Client.Mappings)→ 阻塞到 context 取消或
// 本会话断开。本地监听已与会话解耦(见 runtime.go):这里不再持有/关闭映射,
// 只负责会话生命周期;断开时交回 Run 退避重连(映射照旧在线)。
func (c *Client) serveMappings(ctx context.Context, s *sess, p *pending) error {
	u := newUpstream(ctx, s, p)
	c.setUpstream(u) // 会话换代:旧上游的活跃连接/直传对拷立即收尾,映射监听不动

	// 读者循环:DATA → 按流标签投递对应本地连接;ACK/ERR → 等待者。
	readerDone := make(chan struct{})
	go u.readLoop(readerDone)

	// 启动期配置映射:首次进入 online 后自动 Map;重连再跑一遍只是幂等补漏。
	if err := c.autoMap(); err != nil {
		c.dropUpstream(u)
		u.shutdown()
		_ = s.conn.Close()
		<-readerDone
		return err
	}

	select {
	case <-ctx.Done():
	case <-readerDone:
		if ctx.Err() == nil {
			// 会话断开(非取消):关本会话活跃连接,映射监听留给宿主,交回 Run 重连。
			c.dropUpstream(u)
			u.shutdown()
			_ = s.conn.Close()
			return errors.New("clid: 会话已断开")
		}
	}
	// ctx 取消 = 引擎停止:关宿主监听(accept 循环随之退出)+ 收尾本会话。
	c.closeAllMappings()
	c.dropUpstream(u)
	u.shutdown()
	_ = s.conn.Close()
	<-readerDone
	return ctx.Err()
}

// openStream 发起一次 STREAM_OPEN 并等待其 ACK。lanRelay=true 时携带可选字段
// lan_relay=true 试探节点 LAN 转发;成功返回该流标签/stream_id 与 ACK detail
// (旧服务端/普通 relay 可为空)。失败沿用原错误事件文案与超时,并清理等待表
// 条目(防 pending map 泄漏)。
func (c *Client) openStream(s *sess, p *pending, svcID string, lanRelay bool) (r uint32, sid string, detail map[string]any, ok bool) {
	r = s.nextRID()
	sid = newClientStreamID(r)
	ch := p.wait(r)
	svc := svcID
	payload := frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}
	if lanRelay {
		payload.LanRelay = true
	}
	if err := s.send(frame.MustJSONFrame(frame.TypeStreamOpen, r, payload)); err != nil {
		p.forget(r)
		return 0, "", nil, false
	}
	select {
	case f := <-ch:
		if f.Type == frame.TypeErr {
			var e struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(f.Payload, &e)
			// 事件:error(开流被云端拒;单连接失败,映射继续)。
			c.emit(Event{Kind: KindError, ServiceID: svcID,
				Reason: fmt.Sprintf("开流失败 %s: %s %s", svcID, e.Code, e.Message)})
			return 0, "", nil, false
		}
		return r, sid, ackDetail(f), true
	case <-time.After(streamOpenTimeout):
		p.forget(r)
		c.emit(Event{Kind: KindError, ServiceID: svcID, Reason: "开流超时 " + svcID})
		return 0, "", nil, false
	}
}

// handleLocal 单路本地连接:有直传候选先短路(探测→对拷/失败回落),否则
// 开流→双向泵→关流。流标签 r 全局唯一,多路并发互不串流;流结束只注销自己的
// sink。直传不进云、不占流标签。上游句柄由 accept 循环按连接快照传入。
func (c *Client) handleLocal(u *upstream, svcID string, local net.Conn) {
	ctx, s, p := u.ctx, u.s, u.p
	// 直传短路(§6.2 按服务 opt-in):先探测(dial lan,超时 2s);
	// 成功即本地↔lan 直接 TCP 对拷;探测失败立即回落 relay(同连接续走旧路径),
	// 对拷中错 → 关连接,该服务本会话摘出候选表(后续连接开云端流,旧行为)。
	if c.AllowPlaintextDirect && c.AgentToken == "" {
		if lanAddr, ok := c.directLANGet(svcID); ok {
			used, derr := c.tryDirect(ctx, svcID, lanAddr, local)
			if used {
				_ = local.Close()
				if derr == nil {
					return // 直传对拷正常收尾
				}
				// 对拷中错:ERR_DIRECT_FAILED 可观测(告警日志+本地提示)+ 摘候选表。
				c.directFallback(svcID, s.userID, derr)
				return
			}
			// 探测未建立:同上,立即降级 relay,同连接续走云端流(永久兜底)。
			c.directFallback(svcID, s.userID, derr)
		}
	}
	defer local.Close()

	// 先以 lan_relay=true 试探节点 LAN 转发:云端有 LAN 入口且授权通过会回
	// ACK transport=lan_relay 详情(不占云端流槽/不绑定流);无入口、UDP 或旧
	// 服务端忽略该字段时走普通云端 relay,ACK detail 为 transport=relay/空,
	// 直接沿用本次 STREAM_OPEN 的流标签,不重复开流。
	r, sid, detail, opened := c.openStream(s, p, svcID, true)
	if !opened {
		return
	}
	if detailString(detail, "transport") == "lan_relay" {
		nodeConn, relayAddr, lerr := c.tryLanRelay(ctx, detail, svcID)
		if lerr == nil {
			// LAN 节点转发成功:不注册云端 sink、不发 DATA/CLOSE(不占云端流)。
			c.emit(Event{Kind: KindLanRelay, ServiceID: svcID, LocalAddr: relayAddr})
			pumpLanRelay(ctx, local, nodeConn)
			return
		}
		// 尚未从本地连接读取任何业务字节:回落到普通云端 relay,重新发一个全新
		// 的 STREAM_OPEN(新 rid/新 stream_id、LanRelay=false),不复用已发起的
		// lan_relay 流标签,也不向其发送 DATA/CLOSE。
		reason := lerr.Error()
		c.logger().Warn("clid: LAN 节点转发失败,回落云端 relay",
			"service", svcID, "reason", reason)
		c.emit(Event{Kind: KindLanRelay, ServiceID: svcID, Reason: reason})
		r, sid, _, opened = c.openStream(s, p, svcID, false)
		if !opened {
			return
		}
	}

	// 登记本条流的下行落点(DATA 头 RID=r 精确投递到此连接;流结束只删自己的)。
	// 上游若已收尾(会话在开流期间断开),不登记,直接收尾本连接。
	if !u.addStreamSink(r, sid, local) {
		return
	}
	defer u.delSink(r)

	// 上行泵:本地字节 → DATA 帧(32KiB 一帧,哑管道原样;帧头 RID 恒为流标签 r)
	buf := make([]byte, bridgeChunk)
	for {
		n, err := local.Read(buf)
		if n > 0 {
			b := make([]byte, n)
			copy(b, buf[:n])
			d := &frame.Frame{
				Header:  frame.Header{Ver: 1, Type: frame.TypeData, RID: r},
				Payload: b,
			}
			if serr := s.send(d); serr != nil {
				return
			}
		}
		if err != nil {
			break // 本地断 → CLOSE
		}
	}
	// CLOSE → ACK(短超时,尽力而为;另取请求 rid,携带本流 stream_id)
	crid := s.nextRID()
	ch := p.wait(crid)
	if err := s.send(frame.MustJSONFrame(frame.TypeClose, crid, frame.ClosePayload{StreamID: &sid})); err != nil {
		p.forget(crid)
		return
	}
	select {
	case <-ch:
	case <-time.After(closeAckTimeout):
		p.forget(crid)
	}
}
