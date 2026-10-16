// 连接注册表:在线会话集(§4.5 投递/§3.4 顶号的唯一真相)。
// 索引二轴:
//   - user → sessions:广播按 store.MemberIDs(conv) 逐成员取在线连接集;
//     多设备(不同 device_id)同收投递(§3.4 裁决);
//   - device → session:同 device_id 重复 AUTH 顶号,旧会话收
//     ERR_SESSION_SUPERSEDED 后被服务端关闭(§3.4)。
//
// 投递为 enqueue(非阻塞):每会话自带 writer goroutine 消费队列,
// 广播方永不被慢连接卡死(v1 队列不设上限——丢消息=协议事故,背压
// 交 TCP;断连时 flush 残留直接丢弃)。
package api

import (
	"sync"

	"imtree/internal/frame"
)

// Registry 并发安全的在线会话表。
type Registry struct {
	mu      sync.RWMutex
	users   map[string]map[*Session]bool
	devices map[string]*Session
}

// NewRegistry 建空注册表。
func NewRegistry() *Registry {
	return &Registry{users: map[string]map[*Session]bool{}, devices: map[string]*Session{}}
}

// Add 登记已鉴权会话(user 轴;device 轴由 attachDevice 在 AUTH 成功路径调用)。
func (r *Registry) Add(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.users[s.UserID()]
	if set == nil {
		set = map[*Session]bool{}
		r.users[s.UserID()] = set
	}
	set[s] = true
}

// Remove 摘除会话(连接退出路径;幂等)。
func (r *Registry) Remove(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if set := r.users[s.UserID()]; set != nil {
		delete(set, s)
		if len(set) == 0 {
			delete(r.users, s.UserID())
		}
	}
	if cur, ok := r.devices[s.DeviceID()]; ok && cur == s {
		delete(r.devices, s.DeviceID())
	}
}

// SessionsOf 某用户的在线连接集(快照副本,调用方遍历无锁竞争)。
func (r *Registry) SessionsOf(userID string) []*Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	set := r.users[userID]
	if len(set) == 0 {
		return nil
	}
	out := make([]*Session, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	return out
}

// attachDevice device 轴登记,返回被顶号的原会话(§3.4;无则 nil)。
func (r *Registry) attachDevice(deviceID string, s *Session) *Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.devices[deviceID]
	if old != nil && old != s {
		delete(r.users[old.UserID()], old)
	}
	r.devices[deviceID] = s
	return old
}

// ------------------------------------------------------------------ Session

// Session 一条已建立的帧连接:读循环(本包 Serve) + 独立 writer goroutine。
// 写侧绝不与读循环同栈帧阻塞——net.Pipe/真实 TCP 下同步回写自己都会死锁。
type Session struct {
	srv  *Server
	conn Conn

	// 鉴权前 id 为空串;AUTH 成功后固化(一连接一次鉴权,§3.4)。
	mu       sync.RWMutex
	userID   string
	deviceID string
	authed   bool

	// 向前兼容计数(§版本化:未知帧型忽略并计数,不断连不回 ERR)。
	unknownFrames int

	// 发送队列:pending + wake 自信号;writer goroutine 独占 conn.Write。
	wmu     sync.Mutex
	pending []*frame.Frame
	wake    chan struct{}

	closeOnce sync.Once
	closed    chan struct{}
}

func newSession(srv *Server, conn Conn) *Session {
	return &Session{srv: srv, conn: conn, wake: make(chan struct{}, 1), closed: make(chan struct{})}
}

// UserID / DeviceID / IsAuthenticated 只读快照(供测试与注册表)。
func (s *Session) UserID() string   { s.mu.RLock(); defer s.mu.RUnlock(); return s.userID }
func (s *Session) DeviceID() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.deviceID }
func (s *Session) IsAuthenticated() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authed
}

// UnknownFrameCount 被忽略的未知帧型计数(观测/测试断言)。
func (s *Session) UnknownFrameCount() int { s.mu.RLock(); defer s.mu.RUnlock(); return s.unknownFrames }

func (s *Session) markAuthed(userID, deviceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.userID, s.deviceID, s.authed = userID, deviceID, true
}

func (s *Session) countUnknown() {
	s.mu.Lock()
	s.unknownFrames++
	s.mu.Unlock()
}

// closeMarker 入队关闭哨兵:writer 把它之前的帧全部写出(Write 同步返回)后
// 才 Close——修复"队列排空≠写完成"竞态(Write 阻塞中被 Close 会截掉末帧)。
var closeMarker = &frame.Frame{}

// Enqueue 把帧压入会话发送队列(非阻塞;会话已关闭则静默丢弃)。
// 广播/ACK/ERR 全部走此入口,保证帧边界由 writer goroutine 单点序列化。
func (s *Session) Enqueue(f *frame.Frame) {
	select {
	case <-s.closed:
		return
	default:
	}
	s.wmu.Lock()
	s.pending = append(s.pending, f)
	s.wmu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// writeLoop 消费队列写线上;写失败=对端已断,关会话。
func (s *Session) writeLoop() {
	for {
		select {
		case <-s.closed:
			s.drain() // 关闭后残留帧不再有意义,直接丢弃
			return
		case <-s.wake:
		}
		for {
			s.wmu.Lock()
			var f *frame.Frame
			if len(s.pending) > 0 {
				f, s.pending = s.pending[0], s.pending[1:]
			}
			s.wmu.Unlock()
			if f == nil {
				break
			}
			if f == closeMarker {
				s.Close() // 前序帧(含顶号 ERR)已全部写出
				return
			}
			select {
			case <-s.closed:
				s.drain()
				return
			default:
			}
			if err := frame.WriteFrame(s.conn, f); err != nil {
				s.Close()
				return
			}
		}
	}
}

// drain 清空待发队列(关闭路径)。
func (s *Session) drain() {
	s.wmu.Lock()
	s.pending = nil
	s.wmu.Unlock()
}

// Close 幂等关闭:摘注册表 → 关 conn → 唤醒读循环。ERR_SESSION_SUPERSEDED
// 等"先回帧后断连"路径靠 Enqueue+Close 组合(队列帧先写出,见 closeAfter)。
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		// 流经平面清理必须在摘注册表之前:解绑该会话参与的全部流、注销其登记的
		// 服务、向对端回报 CLOSE(见 stream.go cleanupSession;不持 registry 锁)。
		s.srv.cleanupSession(s)
		s.srv.registry.Remove(s)
		_ = s.conn.Close()
		s.wakeUp()
	})
}

// closeAfter 先把帧(如顶号 ERR)入队,再排入关闭哨兵:writer 依序写完
// 帧→哨兵→Close,保证"先回帧后断连"(§3.4/§7)在任何调度下成立。
func (s *Session) closeAfter(f *frame.Frame) {
	s.Enqueue(f)
	s.Enqueue(closeMarker)
}

func (s *Session) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// __APPEND_REGISTRY__
