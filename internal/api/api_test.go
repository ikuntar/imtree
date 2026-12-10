// api 包测试:鉴权前置闸/MSG 幂等/PULL 分批+墓碑/未知帧型容忍/顶号(§3.4)。
// 假连接用 io.Pipe 交叉对接(阻塞语义同 net.Pipe,两端可分持);帧泵 goroutine
// 把服务端输出投进 channel,断言走超时选取。
package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
)

// ---------------------------------------------------------------- 假连接/帧泵

type memConn struct {
	pr *io.PipeReader
	pw *io.PipeWriter
}

func (c *memConn) Read(p []byte) (int, error)  { return c.pr.Read(p) }
func (c *memConn) Write(p []byte) (int, error) { return c.pw.Write(p) }
func (c *memConn) Close() error {
	_ = c.pr.Close()
	return c.pw.Close()
}

func newConnPair() (client, server *memConn) {
	aR, aW := io.Pipe()
	bR, bW := io.Pipe()
	return &memConn{pr: bR, pw: aW}, &memConn{pr: aR, pw: bW}
}

// side 测试端:握手 + 帧收发通道(帧与错误同通道保序,防 select 乱序误判 EOF)。
type fr struct {
	f   *frame.Frame
	err error
}

type side struct {
	c    *memConn
	outc chan fr
}

// start 建连接、起服务端会话、完成 transport 握手(0x49 双向,§2.1)、
// 起帧泵。
func start(t *testing.T, srv *Server) *side {
	t.Helper()
	client, server := newConnPair()
	return startOn(t, srv, client, server)
}

// ipConn 给假连接补 RemoteAddr(测 AUTH 限速的 IP 键/审计 ip:<addr> actor)。
// 内嵌 *memConn 仍满足 Conn;net.TCPAddr 只用于取得 String() 形态。
type ipConn struct {
	*memConn
	ip string
}

func (c *ipConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 443} }

// startOn 用给定连接跑握手+帧泵:client=测试端(*memConn),
// server=交给 ServeConn 的连接(可用 ipConn 包装注入远端地址)。
func startOn(t *testing.T, srv *Server, client *memConn, server Conn) *side {
	t.Helper()
	go srv.ServeConn(server) // 同步读循环放 goroutine
	if _, err := client.Write([]byte{frame.TransportID}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(client, b[:]); err != nil {
		t.Fatalf("握手应答: %v", err)
	}
	if b[0] != frame.TransportID {
		t.Fatalf("握手应答应 0x49,实际 0x%02X", b[0])
	}
	s := &side{c: client, outc: make(chan fr, 16)}
	go func() {
		for {
			f, err := frame.ReadFrame(client)
			if err != nil {
				s.outc <- fr{err: err}
				return
			}
			s.outc <- fr{f: f}
		}
	}()
	t.Cleanup(func() { _ = client.Close() })
	return s
}

// send 写一帧。
func (s *side) send(t *testing.T, f *frame.Frame) {
	t.Helper()
	if err := frame.WriteFrame(s.c, f); err != nil {
		t.Fatal(err)
	}
}

// next 读下一帧(2s 超时;EOF 在仍有未消费帧时不生效)。
func (s *side) next(t *testing.T) *frame.Frame {
	t.Helper()
	select {
	case r := <-s.outc:
		if r.err != nil {
			t.Fatalf("读帧: %v", r.err)
		}
		return r.f
	case <-time.After(2 * time.Second):
		t.Fatal("等待帧超时")
	}
	return nil
}

// nextErrJSON 解出 ERR 帧载荷(不是 ERR 帧即失败)。
func (s *side) nextErr(t *testing.T) (code string, rid uint32) {
	t.Helper()
	f := s.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("期望 ERR 帧,实际 type=0x%02X", f.Type)
	}
	var p frame.ErrPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatal(err)
	}
	return *p.Code, f.RID
}

// expectNone 断言窗口内无帧到达(防多余投递)。
func (s *side) expectNone(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case r := <-s.outc:
		if r.err != nil {
			return // 对端关闭也算"无投递"
		}
		t.Fatalf("不应有帧,收到 type=0x%02X", r.f.Type)
	case <-time.After(d):
	}
}

// ---------------------------------------------------------------- 内存 stub

type stubAuth struct{}

func (a *stubAuth) Authenticate(method string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	ok := &frame.AuthOKPayload{}
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: "u1", SessionID: "sess-" + *p.DeviceID,
			ExpiresAt:    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			DevicePubkey: "devpub-" + *p.DeviceID}, // 桩:cnf 绑定测试用确定性设备公钥
		OK: ok,
	}, nil
}

type stubStore struct {
	mu      sync.Mutex
	members map[string][]string
	seq     map[string]uint64
	byCmid  map[string]uint64
	rows    []MsgRow // PullMessages 可配数据

	// 编辑/已读水位桩(§4.3/§2.3 新接口):edits 按 seq 预置目标消息,
	// readSeq 记 last_read_seq(key=convID+"/"+userID)。
	edits    map[uint64]*editRec
	readSeq  map[string]uint64
	grants   map[string]bool   // 授权桩:principal|resource|perm → 放行(不限设备)
	grantCnf map[string]string // cnf 绑定桩:同键 → 绑定设备公钥(仅该设备放行)
	// convGrants conv 型分享桩:resource|perm → convID(成员资格按 members 动态判定;
	// 测试里改 members 即可模拟入群/退群)。
	convGrants map[string]string

	// 群成员管理/附件桩(缺口补齐):types=conv 类型(p2p|grp),roles=角色
	// (key=convID+"/"+userID),files=附件与状态(file_id→{owner,status})。
	types map[string]string
	roles map[string]string

	// 撤回授权桩(G-14):metaMissing=目标不存在;metaAuthor/metaAt 覆写作者与创建时间;
	// userRoles 按用户 id(可带 user: 前缀)给角色(缺省按 member)。
	metaMissing bool
	metaAuthor  string
	metaAt      int64
	userRoles   map[string]string
	files       map[string]*stubFile

	// convState 会话治理桩(冻结/解散):convID → [frozen, dissolved];缺省=存在且正常。
	convState map[string][2]bool

	// nodes/shares 桩(挂载发现与 ACL=会话):nodes=节点 id→状态(up|down);
	// shares=服务键(nodeID+"/"+服务名或短名)→ 共享行。
	nodes      map[string]string
	shares     map[string]ShareInfo
	nodeShares map[string][]ShareDecl
}

// stubFile 文件桩(附件挂接:属主 + 状态)。
type stubFile struct {
	owner  string
	status string // uploading|ready|linked
}

// editRec 编辑目标消息桩:原作者与内容(测试预置)。
type editRec struct {
	sender     string
	body, head string
	editCount  int64
}

func newStubStore() *stubStore {
	return &stubStore{members: map[string][]string{"c1": {"u1", "u2"}},
		seq: map[string]uint64{}, byCmid: map[string]uint64{},
		edits: map[uint64]*editRec{}, readSeq: map[string]uint64{},
		grants: map[string]bool{}, grantCnf: map[string]string{}, convGrants: map[string]string{},
		types: map[string]string{}, roles: map[string]string{},
		convState: map[string][2]bool{},
		files:     map[string]*stubFile{},
		nodes:     map[string]string{}, shares: map[string]ShareInfo{},
		nodeShares: map[string][]ShareDecl{}}
}

// ------------------------------------------------- nodes/shares 桩

// UpsertNode 节点注册桩(nodes 表消费)。
func (s *stubStore) UpsertNode(_ context.Context, id, name, addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes[id] = "up"
	return nil
}

// UpsertNodeShares 共享目录批量落桩(ownerID 仅生产存储消费,桩不校验)。
func (s *stubStore) UpsertNodeShares(_ context.Context, nodeID, _ string, shares []ShareDecl) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodeShares[nodeID] = append([]ShareDecl(nil), shares...)
	return nil
}

// SetNodeOffline 会话拆除置离线桩。
func (s *stubStore) SetNodeOffline(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes[id] = "down"
	return nil
}

// ShareByService 服务→共享行桩:候选 = 服务 id / 服务 name / 去前缀短名,
// 键形如 "<nodeID>/<候选>"(与生产 store.ShareByService 的匹配规则同构)。
func (s *stubStore) ShareByService(_ context.Context, nodeID, serviceID, serviceName string) (ShareInfo, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range shareCandidates(serviceID, serviceName) {
		if c == "" {
			continue
		}
		if sh, ok := s.shares[nodeID+"/"+c]; ok {
			return sh, true, nil
		}
	}
	return ShareInfo{}, false, nil
}

// shareCandidates 测试侧候选生成(与 store.shareMatchCandidates 同规则)。
func shareCandidates(serviceID, serviceName string) []string {
	short := ""
	if i := strings.IndexByte(serviceID, ':'); i > 0 && i+1 < len(serviceID) {
		short = serviceID[i+1:]
	}
	return []string{serviceID, serviceName, short}
}

func (s *stubStore) InsertMessage(convID, senderID, clientMsgID, kind, body, attachments, head string, createdAt int64) (uint64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq, ok := s.byCmid[clientMsgID]; ok {
		return seq, true, nil // 幂等命中(§4.2)
	}
	s.seq[convID]++
	seq := s.seq[convID]
	s.byCmid[clientMsgID] = seq
	return seq, false, nil
}

func (s *stubStore) RevokeTarget(convID string, targetSeq uint64, now int64) (uint64, error) {
	return targetSeq, nil
}

// MessageMeta 撤回授权桩:默认「存在、作者=u1、刚创建」,用例可按需覆写。
func (s *stubStore) MessageMeta(convID string, targetSeq uint64) (string, int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.metaMissing {
		return "", 0, false, nil
	}
	if s.metaAuthor != "" || s.metaAt != 0 {
		return s.metaAuthor, s.metaAt, true, nil
	}
	// 缺省:作者 u1、刚创建(撤回窗口内)—— 既有用例(pre-G-14)依赖「成员可撤」,
	// 默认给窗口内时间才能保持原语义;要测超窗由用例设 metaAt。
	return "u1", time.Now().Unix(), true, nil
}

// UserRole 角色桩(默认 member;用例可设 userRoles["user:u-admin"]="admin")。
// ConvState 会话治理状态:默认会话存在且未冻结/未解散;个别用例可覆写。
func (s *stubStore) ConvState(convID string) (frozen, dissolved, found bool, err error) {
	if st, ok := s.convState[convID]; ok {
		return st[0], st[1], true, nil
	}
	return false, false, true, nil
}

func (s *stubStore) UserRole(userID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.userRoles[userID]; ok {
		return r, nil
	}
	return "member", nil
}

// EditMessage 编辑桩(§4.3 语义:found/author 区分,原地改 editRec)。
func (s *stubStore) EditMessage(convID, senderID string, targetSeq uint64, body, head string, editedAt int64) (bool, bool, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.edits[targetSeq]
	if !ok {
		return false, false, 0, nil
	}
	if r.sender != senderID {
		return true, false, 0, nil
	}
	r.body, r.head = body, head
	r.editCount++
	return true, true, r.editCount, nil
}

// AdvanceReadSeq 水位推进桩(单调不回退,§2.3)。
func (s *stubStore) AdvanceReadSeq(convID, userID string, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := convID + "/" + userID
	if seq > s.readSeq[k] {
		s.readSeq[k] = seq
	}
	return nil
}

// LastReadSeq 水位读取桩(无成员行/无记录返回 0)。
func (s *stubStore) LastReadSeq(convID, userID string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readSeq[convID+"/"+userID], nil
}

// CheckGrant 授权桩:grants map 预置(user+resource+perm)→任何设备放行;
// grantCnf 同键→仅绑定设备放行(cnf 空=不绑定;devicePubkey 空不匹配,与生产同语义)。
// convGrants 命中时按 members 动态判定成员(与生产 CheckGrant 的 conv 分支同义:
// 改 members 即模拟入群/退群,授权行不变)。
func (s *stubStore) CheckGrant(principal, resource, perm, devicePubkey string, now int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := principal + "|" + resource + "|" + perm
	if cnf, ok := s.grantCnf[k]; ok {
		return cnf != "" && devicePubkey != "" && cnf == devicePubkey, nil
	}
	if s.grants[k] {
		return true, nil
	}
	if convID, ok := s.convGrants[resource+"|"+perm]; ok {
		uid := strings.TrimPrefix(principal, "user:")
		for _, u := range s.members[convID] {
			if u == uid {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s *stubStore) ConvExists(convID string) (bool, error) {
	_, ok := s.members[convID]
	return ok, nil
}

func (s *stubStore) IsMember(convID, userID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uid := strings.TrimPrefix(userID, "user:")
	for _, u := range s.members[convID] {
		if u == uid {
			return true, nil
		}
	}
	return false, nil
}

func (s *stubStore) MemberIDs(convID string) ([]string, error) { return s.members[convID], nil }

func (s *stubStore) PullMessages(convID string, sinceSeq uint64, limit int) ([]MsgRow, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []MsgRow
	for _, r := range s.rows {
		if r.Seq > sinceSeq && len(out) < limit {
			out = append(out, r)
		}
	}
	var maxSeq uint64
	for _, r := range s.rows {
		if r.Seq > maxSeq {
			maxSeq = r.Seq
		}
	}
	return out, maxSeq, nil
}

func (s *stubStore) MaxSeq(convID string) (uint64, error) { return s.seq[convID], nil }

// ---------------------------------------------------------------- 帧构造

func authFrame(rid uint32, device string) *frame.Frame {
	v, m := 1, "password"
	return frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &v, Method: &m, DeviceID: &device, Username: "u1",
	})
}

func msgFrame(rid uint32, cmid, body string) *frame.Frame {
	cv, k := "c1", "text"
	return frame.MustJSONFrame(frame.TypeMsg, rid, frame.MsgPayload{
		ConvID: &cv, ClientMsgID: &cmid, Kind: &k, Body: body,
	})
}

// login 走完握手后的 AUTH 并断言 AUTH_OK。
func login(t *testing.T, srv *Server, rid uint32, device string) *side {
	t.Helper()
	s := start(t, srv)
	s.send(t, authFrame(rid, device))
	f := s.next(t)
	if f.Type != frame.TypeAuthOK {
		t.Fatalf("期望 AUTH_OK,实际 0x%02X", f.Type)
	}
	return s
}

// ---------------------------------------------------------------- 用例

// ① 鉴权前置闸:未 AUTH 发 MSG→ERR_NOT_AUTHENTICATED 且连接不断(随后 AUTH 成功)。
func TestAuthGate(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := start(t, srv)
	s.send(t, msgFrame(1, "cmid-1", "hi"))
	code, rid := s.nextErr(t)
	if code != ErrNotAuthenticated || rid != 1 {
		t.Fatalf("期望 ERR_NOT_AUTHENTICATED(rid=1),实际 %s(rid=%d)", code, rid)
	}
	// 连接仍在:随后 AUTH 成功
	s.send(t, authFrame(2, "d1"))
	if f := s.next(t); f.Type != frame.TypeAuthOK {
		t.Fatalf("闸后 AUTH 应成功,实际 0x%02X", f.Type)
	}
}

// ② MSG 幂等:同 client_msg_id 两发→同 seq、第二回 duplicate、只广播一次。
func TestMsgIdempotent(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")
	s2 := login(t, srv, 1, "d2")

	s1.send(t, msgFrame(10, "cmid-x", "第一条"))
	a1 := s1.next(t)
	if a1.Type != frame.TypeMsgAck {
		t.Fatalf("期望 MSG_ACK,实际 0x%02X", a1.Type)
	}
	s1.send(t, msgFrame(11, "cmid-x", "第一条"))
	a2 := s1.next(t)
	var p1, p2 frame.MsgAckPayload
	_ = a1.DecodeJSON(&p1)
	_ = a2.DecodeJSON(&p2)
	if *p1.Seq != *p2.Seq {
		t.Fatalf("幂等应同 seq:%d vs %d", *p1.Seq, *p2.Seq)
	}
	if *p2.Status != "duplicate" || *p1.Status != "ok" {
		t.Fatalf("status 应 ok/duplicate,实际 %s/%s", *p1.Status, *p2.Status)
	}
	// 广播恰一次(发给成员 u2 的连接 s2);重复发送不再投递
	if f := s2.next(t); f.Type != frame.TypeMsg {
		t.Fatalf("期望投递 MSG,实际 0x%02X", f.Type)
	}
	s2.expectNone(t, 300*time.Millisecond)
}

// ③ PULL 分批:10 条 limit=5 → has_more 先 true 后 false,seq 升序含墓碑形态。
func TestPullBatchTombstone(t *testing.T) {
	st := newStubStore()
	for i := 1; i <= 10; i++ {
		r := MsgRow{Seq: uint64(i), Kind: "text", Body: fmt.Sprintf("m%d", i)}
		if i == 4 {
			r.Kind, r.Tombstone = "revoke", true // 墓碑形态(§4.3)
		}
		st.rows = append(st.rows, r)
	}
	srv := NewServer(st, &stubAuth{})
	s := login(t, srv, 1, "d1")

	pull := func(rid uint32, since uint64) frame.PullRespPayload {
		cv := "c1"
		s.send(t, frame.MustJSONFrame(frame.TypePull, rid, frame.PullPayload{
			ConvID: &cv, SinceSeq: &since, Limit: 5,
		}))
		f := s.next(t)
		if f.Type != frame.TypePullResp {
			t.Fatalf("期望 PULL_RESP,实际 0x%02X", f.Type)
		}
		var p frame.PullRespPayload
		_ = f.DecodeJSON(&p)
		return p
	}
	p := pull(20, 0)
	if len(p.Messages) != 5 || !*p.HasMore {
		t.Fatalf("首批应 5 条 has_more=true,实际 %d 条 %v", len(p.Messages), *p.HasMore)
	}
	for i := 1; i < len(p.Messages); i++ {
		if *p.Messages[i].Seq <= *p.Messages[i-1].Seq {
			t.Fatal("PULL_RESP 应 seq 升序")
		}
	}
	if !p.Messages[3].Tombstone || *p.Messages[3].Kind != "revoke" {
		t.Fatalf("seq=4 应墓碑形态 {kind:revoke,tombstone:true},实际 %+v", p.Messages[3])
	}
	p2 := pull(21, 5)
	if len(p2.Messages) != 5 || *p2.HasMore {
		t.Fatalf("末批应 5 条 has_more=false,实际 %d 条 %v", len(p2.Messages), *p2.HasMore)
	}
}

// ④ 未知帧型容忍:忽略+计数+连接存活(随后 PING 仍回 PONG,§版本化)。
func TestUnknownFrameIgnored(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{})
	s := login(t, srv, 1, "d1")
	s.send(t, frame.MustJSONFrame(0x77, 30, frame.PingPayload{})) // 未知型
	s.send(t, frame.MustJSONFrame(frame.TypePing, 31, frame.PingPayload{Nonce: "n"}))
	f := s.next(t) // 若未知帧回了 ERR,这里会先读到 ERR → 失败
	if f.Type != frame.TypePong || f.RID != 31 {
		t.Fatalf("期望 PONG(rid=31),实际 type=0x%02X rid=%d", f.Type, f.RID)
	}
}

// ⑤ 顶号:同 device_id 二次 AUTH→旧会话收 ERR_SESSION_SUPERSEDED(§3.4)。
func TestSupersedeSameDevice(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s1 := login(t, srv, 1, "same-dev")
	s2 := start(t, srv) // 顶号者
	s2.send(t, authFrame(2, "same-dev"))
	if f := s2.next(t); f.Type != frame.TypeAuthOK {
		t.Fatalf("新会话应 AUTH_OK,实际 0x%02X", f.Type)
	}
	code, _ := s1.nextErr(t) // 旧会话被踢
	if code != ErrSessionSuperseded {
		t.Fatalf("旧会话应 ERR_SESSION_SUPERSEDED,实际 %s", code)
	}
}
