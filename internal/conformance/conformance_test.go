// conformance_test.go:协议一致性向量(§TV-01/02/03/04/08/10,docs/PROTOCOL.md
// 冻结版 303-362 行)。全部走真组件:真 sqlite(store.Open)、真 auth/pki、
// 真 api 会话(net.Pipe 帧层),不经 mock——即「实现对向量」而非「桩对桩」。
//
// TV-05 等 yamux 多流升级(单活跃流过渡态申报);
// TV-06/07/09/11/12 由各包既有测试覆盖,映射见同目录 README.md。
package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"testing"
	"time"

	"imtree/internal/adapters"
	"imtree/internal/api"
	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/frame"
	"imtree/internal/pki"
	"imtree/internal/services"
	"imtree/internal/store"
)

// ---------------------------------------------------------------- 装配

// harness 真组件栈:store+auth+pki+api 服务与帧客户端。
type harness struct {
	t      *testing.T
	db     *store.DB
	srv    *api.Server
	devSeq int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx := context.Background()
	cfg := config.Default()
	cfg.SchemaDir = "../../db" // 仓库 db/(测试运行目录=本包)
	cfg.DataDir = t.TempDir()
	db, err := store.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ring := pki.NewKeyRing(time.Hour)
	if err := ring.Rotate("k1"); err != nil {
		t.Fatal(err)
	}
	svc := auth.NewService(db, cfg, ring.Sign, ring.Verify)
	if err := svc.Init(ctx); err != nil {
		t.Fatalf("auth.Init: %v", err)
	}
	srv := api.NewServer(adapters.NewStoreAdapter(db), adapters.NewAuthAdapter(svc, db))
	srv.SetServices(services.NewRegistry()) // 流经平面装配(TV-10 用)
	srv.SetStreams(api.NewStreamRouter())
	return &harness{t: t, db: db, srv: srv}
}

// seedUser 种子用户(pass_hash=sha256hex,占位 KDF 口径,同 adapters 校验)。
func (h *harness) seedUser(id, name, pw string) {
	h.t.Helper()
	sum := sha256.Sum256([]byte(pw))
	_, err := h.db.ExecRaw(context.Background(),
		`INSERT INTO users (id,name,pass_hash,role,quota_bytes,created_at) VALUES (?,?,?,'member',NULL,?)`,
		id, name, hex.EncodeToString(sum[:]), time.Now().Unix())
	if err != nil {
		h.t.Fatalf("种子用户: %v", err)
	}
}

// seedConv 种子会话(成员含给定用户)。
func (h *harness) seedConv(convID string, members ...string) {
	h.t.Helper()
	if err := h.db.CreateConv(context.Background(), convID, "grp", members[0], members, time.Now().Unix()); err != nil {
		h.t.Fatalf("种子会话: %v", err)
	}
}

// fcli 帧客户端(握手 0x49 + JSON 帧收发)。
type fcli struct {
	t    *testing.T
	conn net.Conn
	rid  uint32
	dev  string // 唯一设备号(同 device_id 会触发 §3.4 顶号,并发会话必须各一)
}

// dial 建连并起服务端会话(帧层真协议)。
func (h *harness) dial() *fcli {
	h.t.Helper()
	c, s := net.Pipe()
	go h.srv.ServeConn(s) // api.Conn=io.ReadWriteCloser,net.Pipe 半端即足
	if _, err := c.Write([]byte{frame.TransportID}); err != nil {
		h.t.Fatal(err)
	}
	var b [1]byte
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		h.t.Fatal(err)
	}
	if _, err := c.Read(b[:]); err != nil || b[0] != frame.TransportID {
		h.t.Fatalf("握手 %x err=%v", b, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	h.devSeq++
	return &fcli{t: h.t, conn: c, dev: "tv-dev-" + string(rune('a'+h.devSeq))}
}

func (c *fcli) send(typ byte, payload any) {
	c.t.Helper()
	c.rid++
	f := frame.MustJSONFrame(typ, c.rid, payload)
	if err := frame.WriteFrame(c.conn, f); err != nil {
		c.t.Fatalf("写帧: %v", err)
	}
}

func (c *fcli) recv() (byte, map[string]any) {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := frame.ReadFrame(c.conn)
	if err != nil {
		c.t.Fatalf("读帧: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(f.Payload, &m)
	return f.Type, m
}

// auth 登录(password 法)。
func (c *fcli) auth(user, pw string) {
	c.t.Helper()
	v, m := 1, "password"
	d := c.dev
	c.send(frame.TypeAuth, frame.AuthPayload{
		ProtoVersion: &v, Method: &m, DeviceID: &d,
		Username: user, Password: pw,
	})
	typ, _ := c.recv()
	if typ != frame.TypeAuthOK {
		c.t.Fatalf("AUTH 应 AUTH_OK,得 0x%02X", typ)
	}
}

// msg 发一条 MSG 并回 ACK 载荷。
func (c *fcli) msg(conv, cmid, body string) map[string]any {
	c.t.Helper()
	c.send(frame.TypeMsg, frame.MsgPayload{ConvID: &conv, ClientMsgID: &cmid,
		Kind: ptrStr("text"), Body: body})
	typ, m := c.recv()
	if typ != frame.TypeMsgAck {
		c.t.Fatalf("应 MSG_ACK,得 0x%02X %v", typ, m)
	}
	return m
}

// pull 补拉并回 PULL_RESP 载荷。
func (c *fcli) pull(conv string, since uint64, limit int) map[string]any {
	c.t.Helper()
	c.send(frame.TypePull, frame.PullPayload{ConvID: &conv, SinceSeq: &since, Limit: limit})
	typ, m := c.recv()
	if typ != frame.TypePullResp {
		c.t.Fatalf("应 PULL_RESP,得 0x%02X %v", typ, m)
	}
	return m
}

func ptrStr(s string) *string { return &s }
func ptrU64(v uint64) *uint64 { return &v }

// msgSeqs 从 PULL_RESP 消息数组取 seq 列表(JSON 泛型,避免载荷结构漂移误伤)。
func msgSeqs(t *testing.T, resp map[string]any) []int64 {
	t.Helper()
	list, _ := resp["messages"].([]any)
	out := make([]int64, 0, len(list))
	for _, it := range list {
		m, _ := it.(map[string]any)
		switch v := m["seq"].(type) {
		case float64:
			out = append(out, int64(v))
		}
	}
	return out
}

// ---------------------------------------------------------------- TV-01

// TestTV01_幂等:同 client_msg_id 三发(含重连),三 ACK 同 seq,2/3=duplicate,表恰一行。
func TestTV01_幂等(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedConv("c1", "ua")

	c := h.dial()
	c.auth("alice", "pw")
	a1 := c.msg("c1", "U1", "hello")
	a2 := c.msg("c1", "U1", "hello")
	// 断线重发(新连接同 client_msg_id)
	c.conn.Close()
	c3 := h.dial()
	c3.auth("alice", "pw")
	a3 := c3.msg("c1", "U1", "hello")

	if a1["seq"] != a2["seq"] || a2["seq"] != a3["seq"] {
		t.Fatalf("三 ACK seq 不等: %v %v %v", a1["seq"], a2["seq"], a3["seq"])
	}
	if a2["status"] != "duplicate" || a3["status"] != "duplicate" {
		t.Fatalf("2/3 应 duplicate: %v %v", a2["status"], a3["status"])
	}
	var n int
	row := h.db.RawDB().QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1' AND client_msg_id='U1'`)
	if err := row.Scan(&n); err != nil || n != 1 {
		t.Fatalf("表应恰一行(err=%v n=%d)", err, n)
	}
}

// ---------------------------------------------------------------- TV-02

// TestTV02_补拉恰好:101-110 分批(limit=5)恰 10 条、升序、has_more 先真后假。
func TestTV02_补拉恰好(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedConv("c1", "ua")
	c := h.dial()
	c.auth("alice", "pw")
	for i := 0; i < 10; i++ {
		c.msg("c1", "m-"+string(rune('a'+i)), "body")
	}

	r1 := h.dial()
	r1.auth("alice", "pw")
	p1 := r1.pull("c1", 0, 5)
	s1 := msgSeqs(t, p1)
	if len(s1) != 5 || p1["has_more"] != true {
		t.Fatalf("首批应 5 条 has_more=true: %v %v", s1, p1["has_more"])
	}
	next := uint64(s1[len(s1)-1])
	p2 := r1.pull("c1", next, 5)
	s2 := msgSeqs(t, p2)
	all := append(s1, s2...)
	if len(all) != 10 || p2["has_more"] != false {
		t.Fatalf("合计应恰 10 条 has_more=false: %v", all)
	}
	for i := 1; i < len(all); i++ {
		if all[i] != all[i-1]+1 {
			t.Fatalf("升序无洞破坏: %v", all)
		}
	}
}

// ---------------------------------------------------------------- TV-03

// TestTV03_空洞不跳:注入删 105 后补拉显跳变,游标不得越洞。
func TestTV03_空洞不跳(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedConv("c1", "ua")
	c := h.dial()
	c.auth("alice", "pw")
	var last int64
	for i := 0; i < 6; i++ {
		ack := c.msg("c1", "g-"+string(rune('a'+i)), "body")
		last = int64(ack["seq"].(float64))
	}
	// 注入工具:物理删 seq=last-1(造洞)
	if _, err := h.db.ExecRaw(context.Background(),
		`DELETE FROM messages WHERE conv_id='c1' AND seq=?`, last-1); err != nil {
		t.Fatal(err)
	}
	r1 := h.dial()
	r1.auth("alice", "pw")
	p := r1.pull("c1", 0, 100)
	seqs := msgSeqs(t, p)
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			// 跳变检出即为通过(服务端不静默补行、客户端游标应停在 seqs[i-1])
			if seqs[i] != seqs[i-1]+2 || seqs[i-1] != last-2 {
				t.Fatalf("意外跳变形态: %v", seqs)
			}
			return // 判定:跳变可检出,游标停在洞前
		}
	}
	t.Fatalf("应检出 seq 跳变: %v", seqs)
}

// ---------------------------------------------------------------- TV-04

// TestTV04_并发seq唯一:双用户并发各 50 条,seq 无重无洞。
func TestTV04_并发seq唯一(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedUser("ub", "bob", "pw")
	h.seedConv("c1", "ua", "ub")

	ca := h.dial()
	ca.auth("alice", "pw")
	cb := h.dial()
	cb.auth("bob", "pw")

	seqCh := make(chan int64, 100)
	errCh := make(chan string, 2)
	for ui, c := range []*fcli{ca, cb} {
		go func(c *fcli, ui int) {
			for i := 0; i < 50; i++ {
				// worker 内不 t.Fatalf(非测试协程违规);错误经 errCh 上报
				c.rid++
				conv, cmid := "c1", "x-"+string(rune('a'+ui))+"-"+string(rune('0'+i%10))+string(rune('A'+i/10))
				f := frame.MustJSONFrame(frame.TypeMsg, c.rid, frame.MsgPayload{
					ConvID: &conv, ClientMsgID: &cmid, Kind: ptrStr("text"), Body: "b"})
				if err := frame.WriteFrame(c.conn, f); err != nil {
					errCh <- "写帧: " + err.Error()
					return
				}
				// 收到 ACK 前可能穿插他人消息的投递广播帧(§4),跳过等 ACK
				var m map[string]any
				for {
					_ = c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
					rf, err := frame.ReadFrame(c.conn)
					if err != nil {
						errCh <- "读帧: " + err.Error()
						return
					}
					if rf.Type == frame.TypeMsgAck {
						_ = json.Unmarshal(rf.Payload, &m)
						break
					}
					if rf.Type == frame.TypeErr {
						errCh <- "ERR: " + string(rf.Payload)
						return
					}
					// TypeMsg 投递广播:并发同伴的消息,合法穿插
				}
				seqCh <- int64(m["seq"].(float64))
			}
		}(c, ui)
	}
	seen := map[int64]bool{}
	for i := 0; i < 100; i++ {
		select {
		case s := <-seqCh:
			if seen[s] {
				t.Fatalf("seq 重复: %d", s)
			}
			seen[s] = true
		case e := <-errCh:
			t.Fatal(e)
		case <-time.After(30 * time.Second):
			t.Fatalf("并发发信超时(%d/100)", len(seen))
		}
	}
	var lo, hi int64 = 1 << 60, 0
	for s := range seen {
		if s < lo {
			lo = s
		}
		if s > hi {
			hi = s
		}
	}
	if hi-lo != 99 {
		t.Fatalf("seq 应连缤区间: lo=%d hi=%d", lo, hi)
	}
	var n int
	if err := h.db.RawDB().QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1'`).Scan(&n); err != nil || n != 100 {
		t.Fatalf("表应 100 行(err=%v n=%d)", err, n)
	}
}

// recvRaw 读原始帧(类型+裸载荷),供字节级断言。
func (c *fcli) recvRaw() (byte, []byte) {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := frame.ReadFrame(c.conn)
	if err != nil {
		c.t.Fatalf("读帧: %v", err)
	}
	return f.Type, f.Payload
}

// recvAck 供提供方会话用:跳过哑管道透传帧(STREAM_OPEN/CLOSE/DATA)等 ACK。
func (c *fcli) recvAck(t *testing.T, what string) map[string]any {
	t.Helper()
	for i := 0; i < 16; i++ {
		typ, m := c.recv()
		if typ == frame.TypeAck {
			return m
		}
	}
	t.Fatalf("%s 未收到 ACK", what)
	return nil
}

// ---------------------------------------------------------------- TV-10

// TestTV10_兼容窗:未知字段/未知 proto 容忍透传不报错;id 稳定改名不失配。
func TestTV10_兼容窗(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedUser("un", "nodeuser", "pw")
	h.seedConv("c1", "ua", "un")

	prov := h.dial() // 提供方会话(注册节点)
	prov.auth("nodeuser", "pw")
	cli := h.dial()
	cli.auth("nodeuser", "pw") // 授权模型:服务属主连自己的服务(审计修复后非属主被拒)

	// SVC_REG:正常 tcp 条目 + 含未知字段与未知 proto(quic)的条目(手拼 JSON)
	reg := map[string]any{
		"node_id": "n1",
		"services": []any{
			map[string]any{"id": "node:x", "name": "旧名", "proto": "tcp"},
			map[string]any{"id": "node:future", "name": "f", "proto": "quic",
				"future_field": "x"}, // 未知字段:双向透传/忽略,不报错
		},
	}
	prov.send(frame.TypeSvcReg, reg)
	prov.recvAck(t, "SVC_REG")

	// SVC_LIST:svc_schema=1 信封,未知条目照列(proto=quic 对客户端=不可用缺省)
	cli.send(frame.TypeSvcList, map[string]any{})
	typ, m := cli.recv()
	if typ != frame.TypeSvcList {
		t.Fatalf("应 SVC_LIST,得 0x%02X", typ)
	}
	if m["svc_schema"] != float64(1) {
		t.Fatalf("svc_schema 应=1: %v", m["svc_schema"])
	}
	// 正常条目可开流
	cli.send(frame.TypeStreamOpen, frame.StreamOpenPayload{
		StreamID: ptrStr("s1"), ServiceID: ptrStr("node:x"),
	})
	typ, _ = cli.recv()
	if typ != frame.TypeAck {
		t.Fatalf("STREAM_OPEN(node:x) 应 ACK,得 0x%02X", typ)
	}
	cli.send(frame.TypeClose, frame.ClosePayload{StreamID: ptrStr("s1")})
	typ, _ = cli.recv()
	if typ != frame.TypeAck {
		t.Fatalf("CLOSE 应 ACK,得 0x%02X", typ)
	}

	// 改 name 重注册(同 id)→ 仍可开(id 稳定 name 可弃,§6.3)
	reg2 := map[string]any{
		"node_id":  "n1",
		"services": []any{map[string]any{"id": "node:x", "name": "新名", "proto": "tcp"}},
	}
	prov.send(frame.TypeSvcReg, reg2)
	prov.recvAck(t, "重注册")
	cli.send(frame.TypeStreamOpen, frame.StreamOpenPayload{
		StreamID: ptrStr("s2"), ServiceID: ptrStr("node:x"),
	})
	typ, _ = cli.recv()
	if typ != frame.TypeAck {
		t.Fatalf("改名后同 id 应仍可开,得 0x%02X", typ)
	}
}

// TestDumbPipe_字节原样:哑管道不变量——DATA 载荷含协议样字节(伪帧头/
// JSON/控制字符)必须逐字节原样透传,网关不得解析/改写/断连(§6.2 红线)。
func TestDumbPipe_字节原样(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedUser("un", "nodeuser", "pw")
	h.seedConv("c1", "ua", "un")

	prov := h.dial()
	prov.auth("nodeuser", "pw")
	cli := h.dial()
	cli.auth("nodeuser", "pw") // 授权模型:服务属主连自己的服务(审计修复后非属主被拒)
	prov.send(frame.TypeSvcReg, map[string]any{
		"node_id":  "n1",
		"services": []any{map[string]any{"id": "node:pipe", "proto": "tcp"}},
	})
	prov.recvAck(t, "SVC_REG")

	cli.send(frame.TypeStreamOpen, frame.StreamOpenPayload{
		StreamID: ptrStr("p1"), ServiceID: ptrStr("node:pipe"),
	})
	openRID := cli.rid
	if typ, _ := cli.recv(); typ != frame.TypeAck {
		t.Fatalf("STREAM_OPEN 应 ACK,得 0x%02X", typ)
	}
	// 提供方收透传 STREAM_OPEN,跳到 DATA
	// 恶意样载荷:伪帧头(长度前缀+0x01 AUTH)、JSON、NUL、UTF-8 边界字节
	evil := []byte{
		0x00, 0x00, 0x00, 0x15, 0x01, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A,
		'{', '"', 'c', 'o', 'd', 'e', '"', ':', '"', 'E', 'R', 'R', '"', '}',
		0x00, 0xFF, 0xFE, 0x7F,
	}
	df := &frame.Frame{Header: frame.Header{Ver: 1, Type: frame.TypeData, RID: openRID}, Payload: evil}
	if err := frame.WriteFrame(cli.conn, df); err != nil { // TypeData 裸字节
		t.Fatal(err)
	}
	// 提供方读透传帧(跳 STREAM_OPEN)
	for i := 0; i < 8; i++ {
		typ, pl := prov.recvRaw()
		if typ == frame.TypeData {
			if !bytes.Equal(pl, evil) {
				t.Fatalf("DATA 被改写:\n原 %v\n收 %v", evil, pl)
			}
			return // 判定:逐字节原样,网关零解析
		}
	}
	t.Fatal("未收到透传 DATA")
}

// ---------------------------------------------------------------- TV-08

// TestTV08_墓碑不破补拉:撤回 103 后仍 5 条连缤,墓碑形态,二次拉幂等。
func TestTV08_墓碑不破补拉(t *testing.T) {
	h := newHarness(t)
	h.seedUser("ua", "alice", "pw")
	h.seedConv("c1", "ua")
	c := h.dial()
	c.auth("alice", "pw")
	var seqs []int64
	for i := 0; i < 5; i++ {
		ack := c.msg("c1", "t-"+string(rune('a'+i)), "body")
		seqs = append(seqs, int64(ack["seq"].(float64)))
	}
	target := seqs[2] // 撤回中间条
	// 撤回:kind=revoke + head.reply 指向目标(§4.3)
	hc := "revoke"
	c.send(frame.TypeMsg, frame.MsgPayload{ConvID: ptrStr("c1"), ClientMsgID: ptrStr("rv-1"),
		Kind: &hc, Head: map[string]any{"reply": target}})
	typ, _ := c.recv()
	if typ != frame.TypeMsgAck {
		t.Fatalf("撤回应 MSG_ACK,得 0x%02X", typ)
	}

	r1 := h.dial()
	r1.auth("alice", "pw")
	p := r1.pull("c1", 0, 100)
	got := msgSeqs(t, p)
	if len(got) != 5 {
		t.Fatalf("应恰 5 条(撤回不占新 seq): %v", got)
	}
	for i := 1; i < len(got); i++ {
		if got[i] != got[i-1]+1 {
			t.Fatalf("seq 应连缤: %v", got)
		}
	}
	// 墓碑形态:目标条 kind=revoke 且 body 清空
	list, _ := p["messages"].([]any)
	for _, it := range list {
		m := it.(map[string]any)
		if int64(m["seq"].(float64)) == target {
			if m["kind"] != "revoke" {
				t.Fatalf("目标条应 kind=revoke: %v", m)
			}
			if s, _ := m["body"].(string); s != "" {
				t.Fatalf("墓碑 body 应清空: %q", s)
			}
		}
	}
	// 二次全量拉幂等(逐 seq 一致)
	p2 := r1.pull("c1", 0, 100)
	got2 := msgSeqs(t, p2)
	for i := range got {
		if got[i] != got2[i] {
			t.Fatalf("二次拉不幂等: %v vs %v", got, got2)
		}
	}
	// 会话 max_seq 不变(撤回不消耗 seq)
	var maxSeq int64
	if err := h.db.RawDB().QueryRow(`SELECT seq FROM conversations WHERE id='c1'`).Scan(&maxSeq); err != nil || maxSeq != seqs[4] {
		t.Fatalf("max_seq 应仍=%d(实际 %d err=%v)", seqs[4], maxSeq, err)
	}
}
