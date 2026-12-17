// runtime.go:运行期映射 API —— Map / Unmap / Status。
//
// 设计要点:本地回环监听属于**宿主**,不属于某一次云端会话。Map 一次即建立
// 127.0.0.1 监听并长期存在;会话断开/重连只更换上游(upstream:一条会话的帧连接
// + 应答等待表 + 下行 sinks),accept 循环对每条新连接取「当前上游」快照,会话
// 未就绪就关掉该连接(宿主可稍后重试)。因此:增删映射不必重连,重连也不丢映射。
package imtreeclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"imtree/internal/frame"
)

// streamSink 下行队列参数:慢本地端只在自身队列积压,读循环不受牵连。
const (
	streamSinkMaxBytes     = 4 << 20          // 单流下行积压上限(超限即关本流)
	streamSinkWriteTimeout = 30 * time.Second // 单次写本地连接超时
)

// streamSink 一条流的下行落点:读循环只 enqueue(拷贝 + 有界排队),独立写
// goroutine 串行写本地连接。读循环绝不因慢本地端阻塞 —— 慢消费者只堵自己这条
// 流的写循环,队列超上限只关本流,不牵连其它流与会话读循环。
type streamSink struct {
	conn      net.Conn
	mu        sync.Mutex
	in        []byte        // 待写字节(有界;写循环取走后清空)
	closed    bool          // 关闭后不再接收/写出
	wake      chan struct{} // 写循环唤醒(容量 1,非阻塞投递)
	closeOnce sync.Once
}

// newStreamSink 包一条本地连接并启动写循环;调用方随流结束 Close。
func newStreamSink(cn net.Conn) *streamSink {
	s := &streamSink{conn: cn, wake: make(chan struct{}, 1)}
	go s.writeLoop()
	return s
}

// writeLoop 串行把 in 写到本地连接;关闭即退出(Close 唤醒,goroutine 不泄漏)。
func (s *streamSink) writeLoop() {
	for {
		s.mu.Lock()
		for len(s.in) == 0 && !s.closed {
			s.mu.Unlock()
			<-s.wake
			s.mu.Lock()
		}
		if s.closed {
			s.mu.Unlock()
			return
		}
		b := s.in
		s.in = nil
		s.mu.Unlock()
		_ = s.conn.SetWriteDeadline(time.Now().Add(streamSinkWriteTimeout))
		if _, err := s.conn.Write(b); err != nil {
			s.Close() // 写失败=该连接终结(与旧行为一致:关本地连接)
			return
		}
	}
}

// enqueue 把一帧下行字节拷进队列;已关闭或超上限返回 false(并关闭本流)。
// 读循环调用,绝不阻塞。
func (s *streamSink) enqueue(p []byte) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	if len(s.in)+len(p) > streamSinkMaxBytes {
		s.mu.Unlock()
		s.Close() // 溢出只关这一条流
		return false
	}
	s.in = append(s.in, p...) // 拷贝:帧载荷缓冲区会复用,不能持引用
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return true
}

// Close 幂等收尾:置关闭位 → 唤醒写循环(阻塞在 wake 的 goroutine 才能退出)
// → 关底层连接(解除写阻塞)。
func (s *streamSink) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		select {
		case s.wake <- struct{}{}:
		default:
		}
		_ = s.conn.Close()
	})
}

// MappingStatus 一条运行期映射的可观测状态。
type MappingStatus struct {
	ServiceID string
	LocalAddr string // 127.0.0.1:<port>(内核分配的真实端口)
}

// Status 引擎运行期快照。
type Status struct {
	State    string   // connecting|online|offline|auth_failed(与 Event.State 同词表)
	DeviceID string   // 本会话设备号(未发起会话时回落配置值)
	Services []string // 最近一次 SVC_LIST 的服务 id
	Mappings []MappingStatus
}

// mapping 一条本地监听(宿主所有,跨会话存活)。
type mapping struct {
	serviceID string
	ln        net.Listener
	addr      string // 实际监听地址(host:真实端口)
	bind      string // 监听绑定:127.0.0.1(默认)或 0.0.0.0(显式局域网)
}

// upstream 一次云端会话的上游句柄:帧收发 + 应答等待表 + 下行落点表。
// 与 mapping 解耦:会话换代只换 upstream,监听不动。
type upstream struct {
	ctx    context.Context // 本会话生命周期(断开/换代即取消:掐断直传对拷与泵)
	cancel context.CancelFunc
	s      *sess
	p      *pending

	sinkMu    sync.Mutex
	sinks     map[uint32]*streamSink
	byStream  map[string]uint32
	ridStream map[uint32]string
	closed    bool // 关闭后不再收新 sink(防关闭后的连接被登记成泄漏)
}

// newUpstream 建一条会话句柄;ctx 为 Run 的会话 ctx,断开/换代时取消。
func newUpstream(ctx context.Context, s *sess, p *pending) *upstream {
	uctx, cancel := context.WithCancel(ctx)
	return &upstream{
		ctx: uctx, cancel: cancel, s: s, p: p,
		sinks:     map[uint32]*streamSink{},
		byStream:  map[string]uint32{},
		ridStream: map[uint32]string{},
	}
}

// addSink 登记某流标签的下行落点;上游已关闭返回 false(调用方放弃该连接)。
func (u *upstream) addSink(r uint32, cn net.Conn) bool {
	return u.addStreamSink(r, "", cn)
}

// addStreamSink 登记某流标签及 stream_id 的下行落点,使服务端/对端下发 TypeClose 时可按 stream_id 精确拆流。
func (u *upstream) addStreamSink(r uint32, streamID string, cn net.Conn) bool {
	u.sinkMu.Lock()
	defer u.sinkMu.Unlock()
	if u.closed {
		return false
	}
	u.sinks[r] = newStreamSink(cn)
	if streamID != "" {
		u.byStream[streamID] = r
		u.ridStream[r] = streamID
	}
	return true
}

// delSink 注销本流落点(只删自己,多流互不影响);写循环随 sink 关闭退出。
func (u *upstream) delSink(r uint32) {
	u.sinkMu.Lock()
	sink := u.sinks[r]
	delete(u.sinks, r)
	if sid, ok := u.ridStream[r]; ok {
		delete(u.ridStream, r)
		if u.byStream[sid] == r {
			delete(u.byStream, sid)
		}
	}
	u.sinkMu.Unlock()
	if sink != nil {
		sink.Close()
	}
}

// delStreamByID 按 stream_id 关闭对应下行落点(收到 TypeClose 时调用)。
func (u *upstream) delStreamByID(streamID string, fallbackRID uint32) {
	u.sinkMu.Lock()
	r := fallbackRID
	if streamID != "" {
		if mapped, ok := u.byStream[streamID]; ok {
			r = mapped
		}
	}
	u.sinkMu.Unlock()
	if r != 0 {
		u.delSink(r)
	}
}

// isClosed 上游是否已收尾(accept 循环据此把新连接当「会话未就绪」处理)。
func (u *upstream) isClosed() bool {
	u.sinkMu.Lock()
	defer u.sinkMu.Unlock()
	return u.closed
}

// closeSinks 关闭全部活跃本地连接并置关闭位(解除下行泵阻塞,防登记泄漏)。
// 收集后锁外关闭:Close 可能阻塞在 conn.Close,不能占着 sinkMu。
func (u *upstream) closeSinks() {
	u.sinkMu.Lock()
	u.closed = true
	ss := make([]*streamSink, 0, len(u.sinks))
	for r, sink := range u.sinks {
		ss = append(ss, sink)
		delete(u.sinks, r)
	}
	u.byStream = map[string]uint32{}
	u.ridStream = map[uint32]string{}
	u.sinkMu.Unlock()
	for _, sink := range ss {
		sink.Close()
	}
}

// shutdown 收尾本会话:关活跃连接 + 取消会话 ctx(直传对拷/泵随之退出)。
func (u *upstream) shutdown() {
	u.closeSinks()
	u.cancel()
}

// readLoop 读者循环(原 serveMappings 内联逻辑抽出,行为等价):DATA → 按流标签
// 精确投递对应本地连接(只认 f.RID,无匹配即丢弃 —— 不做任何「猜流」回退,
// 多流并发下才不可能串流);ACK/ERR → 等待者(帧头 RID 精确匹配,载荷 rid_ref 兜底)。
// 投递只入队(streamSink.enqueue),慢本地端不会阻塞读循环。
func (u *upstream) readLoop(done chan struct{}) {
	defer close(done)
	for {
		f, err := u.s.recv()
		if err != nil {
			return
		}
		switch f.Type {
		case frame.TypeData:
			u.sinkMu.Lock()
			sink := u.sinks[f.RID]
			u.sinkMu.Unlock()
			if sink == nil {
				continue // 无该流标签的落点:丢弃(不猜流,防串流)
			}
			sink.enqueue(f.Payload) // 有界入队(拷贝);锁外投递,不阻塞读循环
		case frame.TypePing:
			// 服务端心跳(§2.3):必须回 PONG(rid/nonce 回填)。此前落到
			// default 分支被忽略 —— 云端 3×15s 收不到入站帧即按失联拆会话,
			// 表现为「引擎约 45s 无流量就 state 掉线重连」,期间在飞请求全失败。
			var p frame.PingPayload
			if err := f.DecodeJSON(&p); err != nil {
				p.Nonce = ""
			}
			if err := u.s.send(frame.MustJSONFrame(frame.TypePong, f.RID, frame.PongPayload{Nonce: p.Nonce})); err != nil {
				return
			}
		case frame.TypeClose:
			var cp frame.ClosePayload
			if err := f.DecodeJSON(&cp); err == nil && cp.StreamID != nil {
				u.delStreamByID(*cp.StreamID, f.RID)
			} else if f.RID != 0 {
				u.delSink(f.RID)
			}
		case frame.TypePong:
			// 对端对本地心跳的应答:读循环本身已是活动证据,无需额外处理。
		case frame.TypeAck, frame.TypeErr:
			// 先按帧头 RID 精确匹配;头 RID 未回填时再用载荷 rid_ref 兜底,
			// 保证多流并发下各连接只等到自己的 ACK,不互相串。
			if !u.p.deliver(f.RID, f) {
				if ref, ok := ackRIDRef(f); ok {
					u.p.deliver(ref, f)
				}
			}
		default:
			// 其余帧型容忍(向前兼容,§版本化)
		}
	}
}

// ------------------------------------------------------------ 上游句柄管理

// setUpstream 会话换代:换上新上游,旧上游的活跃连接与直传对拷立即收尾。
func (c *Client) setUpstream(u *upstream) {
	c.upMu.Lock()
	old := c.up
	c.up = u
	c.upMu.Unlock()
	if old != nil {
		old.shutdown()
	}
}

// dropUpstream 摘掉指定上游(只摘自己,避免误清后一代会话)。
func (c *Client) dropUpstream(u *upstream) {
	c.upMu.Lock()
	if c.up == u {
		c.up = nil
	}
	c.upMu.Unlock()
}

// upstream 当前会话快照;无会话或已收尾返回 nil(accept 循环据此关新连接)。
func (c *Client) upstream() *upstream {
	c.upMu.RLock()
	u := c.up
	c.upMu.RUnlock()
	if u == nil || u.isClosed() {
		return nil
	}
	return u
}

// ------------------------------------------------------------------- 映射 API

// 映射监听绑定地址。默认只有本机可用;0.0.0.0 是显式的局域网共享,
// 调用方必须先向用户取得确认(Android 界面里是「允许局域网访问」开关)。
const (
	BindLoopback = "127.0.0.1"
	BindLAN      = "0.0.0.0"
)

// Map 为 serviceID 起一条本地回环监听并立即返回真实地址(127.0.0.1:<端口>)。
//
//   - 服务须在最近一次 SVC_LIST 里,否则返回含「服务不可用」的错误;
//   - port=0 自动分配(与原行为一致),1-65535 指定端口(冲突时返回监听错误,不动已有映射);
//   - 幂等:同一服务 + 同一端口 + 同一绑定重复 Map 返回既有地址,不新建监听、不重复发事件;
//   - 监听属于宿主:会话断开/重连不影响它,只是暂无上游(新连接会被关)。
func (c *Client) Map(serviceID string, port int) (string, error) {
	return c.MapBind(serviceID, port, BindLoopback)
}

// MapBind 与 Map 相同,但可指定监听绑定:BindLoopback(默认,仅本机)或
// BindLAN(0.0.0.0,同网段设备可访问)。局域网是显式 opt-in,服务自身的鉴权
// 仍由上游负责;宿主必须在 UI 上给出风险提示。
func (c *Client) MapBind(serviceID string, port int, host string) (string, error) {
	if c.OnlyService != "" && serviceID != c.OnlyService {
		return "", fmt.Errorf("clid: 临时转发只允许服务 %s,拒绝 %s", c.OnlyService, serviceID)
	}
	if host != BindLoopback && host != BindLAN {
		return "", fmt.Errorf("监听地址只支持 %s 或 %s,收到 %q", BindLoopback, BindLAN, host)
	}
	if port < 0 || port > 65535 {
		return "", fmt.Errorf("本地端口非法: %d(0=自动分配,1-65535=指定)", port)
	}
	c.mpMu.Lock()
	old := c.maps[serviceID]
	c.mpMu.Unlock()
	if old != nil {
		// 幂等:同一服务重复 Map 返回既有地址;换端口或换绑定必须显式 Unmap,
		// 否则宿主会以为新设置生效而实际仍是旧监听。
		if old.bind != host {
			return "", fmt.Errorf("%s 已映射到 %s(绑定 %s),与请求绑定 %s 不同;先 Unmap 再 Map", serviceID, old.addr, old.bind, host)
		}
		if port != 0 && !strings.HasSuffix(old.addr, ":"+strconv.Itoa(port)) {
			return "", fmt.Errorf("%s 已映射到 %s,与请求端口 %d 不同;先 Unmap 再 Map", serviceID, old.addr, port)
		}
		return old.addr, nil
	}
	if !c.serviceAvailable(serviceID) {
		return "", fmt.Errorf("服务不可用: %s 不在最近一次 SVC_LIST 内", serviceID)
	}
	return c.startMapping(serviceID, strconv.Itoa(port), host)
}

// Unmap 关闭该服务的本地监听并从映射表摘除;端口 0 由内核分配的地址随即释放,
// 后续拨号直接失败。现存连接不强制杀(自然收尾),accept 循环随监听关闭退出。
func (c *Client) Unmap(serviceID string) error {
	c.mpMu.Lock()
	m, ok := c.maps[serviceID]
	if ok {
		delete(c.maps, serviceID)
	}
	c.mpMu.Unlock()
	if !ok {
		return fmt.Errorf("未映射: %s", serviceID)
	}
	err := m.ln.Close()
	// 事件:mapping。Unmap 没有可回显的监听地址,LocalAddr 取空串;
	// Reason="unmapped" 让宿主区分「就绪」与「解除」(有 LocalAddr=就绪)。
	c.emit(Event{Kind: KindMapping, ServiceID: serviceID, Reason: "unmapped"})
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("clid: 关闭 %s 监听: %w", serviceID, err)
	}
	return nil
}

// Status 取运行期快照(会话态 + 服务表 + 映射表)。返回副本,宿主可随意持有。
func (c *Client) Status() Status {
	c.stMu.Lock()
	st := Status{
		State:    c.state,
		DeviceID: c.curDevice,
		Services: append([]string(nil), c.services...),
	}
	c.stMu.Unlock()
	if st.State == "" {
		st.State = StateConnecting // 尚未发起会话:按词表归到 connecting
	}
	if st.DeviceID == "" {
		st.DeviceID = c.DeviceID // 未发起会话时回落配置值
	}
	c.mpMu.Lock()
	st.Mappings = make([]MappingStatus, 0, len(c.maps))
	for k, m := range c.maps {
		st.Mappings = append(st.Mappings, MappingStatus{ServiceID: k, LocalAddr: m.addr})
	}
	c.mpMu.Unlock()
	sort.Slice(st.Mappings, func(i, j int) bool {
		return st.Mappings[i].ServiceID < st.Mappings[j].ServiceID
	})
	return st
}

// startMapping 建监听并登记(port="0"=内核分配)。已映射则直接回既有地址:
// 启动期配置与运行期 Map 共走此路径,重连重放不会重复监听/重复事件。
// 监听在锁内完成,并发 Map 同一服务只会成功一次。
func (c *Client) startMapping(serviceID, port, host string) (string, error) {
	if c.OnlyService != "" && serviceID != c.OnlyService {
		return "", fmt.Errorf("clid: 临时转发只允许服务 %s,拒绝 %s", c.OnlyService, serviceID)
	}
	addr := host + ":" + port
	c.mpMu.Lock()
	if m, ok := c.maps[serviceID]; ok {
		c.mpMu.Unlock()
		return m.addr, nil
	}
	network := "tcp"
	if host == BindLAN {
		network = "tcp4" // 局域网共享固定 IPv4 通配,地址回显稳定为 0.0.0.0:<port>
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		c.mpMu.Unlock()
		return "", fmt.Errorf("clid: 监听 %s 失败: %w", addr, err)
	}
	m := &mapping{serviceID: serviceID, ln: ln, addr: ln.Addr().String(), bind: host}
	if c.maps == nil {
		c.maps = map[string]*mapping{}
	}
	c.maps[serviceID] = m
	c.mpMu.Unlock()
	go c.acceptLoop(m)
	// 事件:mapping(监听就绪)。LocalAddr 取监听器真实地址:配 0 端口时给出内核
	// 分配的实际端口,宿主直接可用。
	c.emit(Event{Kind: KindMapping, ServiceID: serviceID, LocalAddr: m.addr})
	return m.addr, nil
}

// autoMap 启动期配置映射(Client.Mappings):首次进入 online 后自动建立一次。
// 之后的重连不再重放——否则宿主运行期 Unmap 掉的配置映射会在断线重连后「复活」。
// 建立失败则保持未标记,下次会话重试(与旧行为一致:监听失败=本会话失败)。
func (c *Client) autoMap() error {
	c.mpMu.Lock()
	if c.autoMapped {
		c.mpMu.Unlock()
		return nil
	}
	c.mpMu.Unlock()

	keys := make([]string, 0, len(c.Mappings))
	for k := range c.Mappings {
		keys = append(keys, k)
	}
	sort.Strings(keys) // 端口分配顺序稳定(便于排查/断言)
	for _, k := range keys {
		if _, err := c.startMapping(k, c.Mappings[k], BindLoopback); err != nil {
			return err
		}
	}
	c.mpMu.Lock()
	c.autoMapped = true
	c.mpMu.Unlock()
	return nil
}

// closeAllMappings 关闭全部宿主监听并清表(引擎停止时调用,accept 循环随之退出)。
// 不发事件:停止是宿主主动行为,事件面只描述运行期增删。同时复位 autoMapped:
// 引擎再启动(Run 再调)时启动期配置映射重新建立,与首次启动一致。
func (c *Client) closeAllMappings() {
	c.mpMu.Lock()
	ms := make([]*mapping, 0, len(c.maps))
	for k, m := range c.maps {
		ms = append(ms, m)
		delete(c.maps, k)
	}
	c.autoMapped = false
	c.mpMu.Unlock()
	for _, m := range ms {
		_ = m.ln.Close()
	}
}

// acceptLoop 一条映射的 accept 循环:每条连接取当前上游快照再交给 handleLocal。
// 上游未就绪(断线退避中)直接关连接——映射口依然存在,宿主稍后重试即可。
// 监听关闭(Unmap/停止)→ Accept 报错 → 本 goroutine 退出,无额外回收框架。
func (c *Client) acceptLoop(m *mapping) {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return // 监听关闭=退出
		}
		go func(local net.Conn) {
			u := c.upstream()
			if u == nil {
				_ = local.Close() // 会话未就绪:不给假连接,直接关
				return
			}
			c.handleLocal(u, m.serviceID, local)
		}(conn)
	}
}

// ------------------------------------------------------- Status 快照字段维护

// mappingAddr 查已映射地址(供 Map 幂等短路)。
func (c *Client) mappingAddr(serviceID string) (string, bool) {
	c.mpMu.Lock()
	defer c.mpMu.Unlock()
	m, ok := c.maps[serviceID]
	if !ok {
		return "", false
	}
	return m.addr, true
}

// serviceAvailable 该服务是否在最近一次 SVC_LIST 整表内。
func (c *Client) serviceAvailable(serviceID string) bool {
	c.stMu.Lock()
	defer c.stMu.Unlock()
	for _, id := range c.services {
		if id == serviceID {
			return true
		}
	}
	return false
}

// noteState 记录状态迁移(与 state 事件同源,供 Status 读)。
func (c *Client) noteState(state string) {
	c.stMu.Lock()
	c.state = state
	c.stMu.Unlock()
}

// noteServices 记录最近一次 SVC_LIST 整表(副本)。
func (c *Client) noteServices(ids []string) {
	c.stMu.Lock()
	c.services = append([]string(nil), ids...)
	c.stMu.Unlock()
}

// noteDevice 记录本会话实际使用的设备号。
func (c *Client) noteDevice(id string) {
	c.stMu.Lock()
	c.curDevice = id
	c.stMu.Unlock()
}
