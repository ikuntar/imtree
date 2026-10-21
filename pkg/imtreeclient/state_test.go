// state_test.go:引擎状态持久化(StateStore/设备号/refresh 先落盘/CA 字节)包内测试。
// 全部走内存 fake store 与内存 pipe,不依赖网络与文件系统(FileStore 用例用 t.TempDir)。
package imtreeclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
)

// engIDRe 设备号形状:eng- + 16 位小写十六进制。
var engIDRe = regexp.MustCompile(`^eng-[0-9a-f]{16}$`)

// memStore 内存 StateStore:记录 Save 次数,可注入 Save/Load 故障。
type memStore struct {
	mu      sync.Mutex
	st      *State
	saves   int
	saveErr error
	loadErr error
}

func (m *memStore) Load() (*State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	if m.st == nil {
		return nil, nil
	}
	cp := *m.st
	return &cp, nil
}

func (m *memStore) Save(st State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saveErr != nil {
		return m.saveErr
	}
	m.saves++
	cp := st
	m.st = &cp
	return nil
}

func (m *memStore) saveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saves
}

func (m *memStore) state() *State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st == nil {
		return nil
	}
	cp := *m.st
	return &cp
}

// TestEnsureKeysPersistsInitialState 首次启动:一次 Save 写全设备号/私钥/公钥。
func TestEnsureKeysPersistsInitialState(t *testing.T) {
	ms := &memStore{}
	c := &Client{Store: ms}
	if err := c.ensureKeys(); err != nil {
		t.Fatal(err)
	}
	if n := ms.saveCount(); n != 1 {
		t.Fatalf("首次 ensureKeys 应只落盘一次,得到 %d", n)
	}
	st := ms.state()
	if st == nil {
		t.Fatal("首次 ensureKeys 后 store 中应有状态")
	}
	if !engIDRe.MatchString(st.DeviceID) {
		t.Fatalf("设备号形状应为 eng-[0-9a-f]{16},得到 %q", st.DeviceID)
	}
	if st.PrivKeyB64 == "" || st.PubKeyB64 == "" {
		t.Fatalf("落盘私钥/公钥不应为空: %+v", *st)
	}
	if want := base64.RawURLEncoding.EncodeToString(c.priv.Seed()); st.PrivKeyB64 != want {
		t.Fatalf("落盘私钥应为内存私钥 seed 编码\n得到 %q\n期望 %q", st.PrivKeyB64, want)
	}
	if st.PubKeyB64 != c.pubB64 {
		t.Fatalf("落盘公钥应与 c.pubB64 一致: %q vs %q", st.PubKeyB64, c.pubB64)
	}
	priv, err := decodePrivKey(st.PrivKeyB64)
	if err != nil || !priv.Equal(c.priv) {
		t.Fatalf("落盘私钥应可解回同一 key: %v", err)
	}
	if got := c.deviceID(); got != st.DeviceID {
		t.Fatalf("deviceID 应复用已落盘设备号: %q vs %q", got, st.DeviceID)
	}
}

// TestEnsureKeysRestoresDeviceAndKey 同一 store 的第二个 Client:同一设备号与同一公钥,
// 且不重新生成(不产生新 Save)。
func TestEnsureKeysRestoresDeviceAndKey(t *testing.T) {
	ms := &memStore{}
	c1 := &Client{Store: ms}
	if err := c1.ensureKeys(); err != nil {
		t.Fatal(err)
	}
	c2 := &Client{Store: ms}
	if err := c2.ensureKeys(); err != nil {
		t.Fatal(err)
	}
	if c2.pubB64 != c1.pubB64 {
		t.Fatalf("重启后应恢复同一公钥(kid 稳定): %q vs %q", c2.pubB64, c1.pubB64)
	}
	if !c2.priv.Equal(c1.priv) {
		t.Fatal("重启后应恢复同一私钥(否则签名对不上已绑定的 kid)")
	}
	if c2.deviceID() != c1.deviceID() {
		t.Fatalf("重启后设备号应恒定: %q vs %q", c2.deviceID(), c1.deviceID())
	}
	if n := ms.saveCount(); n != 1 {
		t.Fatalf("恢复路径不应再落盘,Save 次数 %d", n)
	}
}

// serveAuthOnce 手写最小云端:回 transport ID、记录 AUTH 载荷、回不带 refresh 的
// AUTH_OK(AUTH_OK 无轮换 → 不触发持久化,专测「重启后直接用 refresh 续期」)。
func serveAuthOnce(srv net.Conn) <-chan map[string]any {
	seen := make(chan map[string]any, 1)
	go func() {
		defer srv.Close()
		var b [1]byte
		if _, err := io.ReadFull(srv, b[:]); err != nil {
			return
		}
		if _, err := srv.Write([]byte{frame.TransportID}); err != nil {
			return
		}
		f, err := frame.ReadFrame(srv)
		if err != nil {
			return
		}
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		seen <- p
		_ = frame.WriteFrame(srv, frame.MustJSONFrame(frame.TypeAuthOK, f.RID,
			map[string]any{"user_id": "user:t", "expires_at": "2030-01-01T00:00:00Z"}))
	}()
	return seen
}

// TestEnsureKeysRestoresRefresh 重启后 refresh 从 store 恢复:重连直接走
// access_token,不再需要新 L1(本任务验收目标的最小证明)。
func TestEnsureKeysRestoresRefresh(t *testing.T) {
	ms := &memStore{st: &State{DeviceID: "eng-aaaaaaaaaaaaaaaa", Refresh: "rt-9"}}
	c := &Client{Store: ms, stdout: io.Discard}
	if err := c.ensureKeys(); err != nil {
		t.Fatal(err)
	}
	if c.refresh != "rt-9" {
		t.Fatalf("应恢复 refresh,得到 %q", c.refresh)
	}
	srv, cli := net.Pipe()
	defer cli.Close()
	seen := serveAuthOnce(srv)
	s := &sess{conn: cli, deviceID: c.deviceID()}
	if err := s.handshake(); err != nil {
		t.Fatal(err)
	}
	if err := c.auth(s); err != nil {
		t.Fatalf("恢复 refresh 后应能直接续期: %v", err)
	}
	select {
	case p := <-seen:
		if p["method"] != "access_token" {
			t.Fatalf("有 refresh 时应走 access_token,实际 method=%v", p["method"])
		}
		if p["token"] != "rt-9" {
			t.Fatalf("AUTH 应携带恢复的 refresh,实际 token=%v", p["token"])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("假云端未收到 AUTH")
	}
}

// TestRefreshPersistFailureAbortsAuth refresh 先落盘:Save 失败必须返回错误终止会话,
// 且 c.refresh 保持为空(不得带着未持久化的 refresh 继续跑,E-5)。
func TestRefreshPersistFailureAbortsAuth(t *testing.T) {
	ms := &memStore{saveErr: errors.New("磁盘只读")}
	c := &Client{L1Code: "L1-TEST", DeviceID: "eng-0123456789abcdef", Store: ms, stdout: io.Discard}
	fc := &fakeCloud{} // 复用假云端的 AUTH_OK(带 refresh_token=refresh-1)
	srv, cli := net.Pipe()
	defer cli.Close()
	go fc.serve(srv)

	s := &sess{conn: cli, deviceID: c.DeviceID}
	if err := s.handshake(); err != nil {
		t.Fatal(err)
	}
	err := c.auth(s)
	if err == nil {
		t.Fatal("Save 失败时 AUTH_OK 处理必须返回错误(refresh 不得启用)")
	}
	if !strings.Contains(err.Error(), "引擎状态持久化失败") {
		t.Fatalf("错误应指明状态持久化失败,实际 %v", err)
	}
	if c.refresh != "" {
		t.Fatalf("Save 失败后 c.refresh 必须仍为空,得到 %q", c.refresh)
	}
	if st := ms.state(); st != nil {
		t.Fatalf("Save 失败不应留下状态: %+v", *st)
	}
}

// TestCAPEMBytesPreferred CAPEM 字节优先于 CAPath;组出的 tls.Config 仍是 TLS1.3
// 且不跳过校验(RootSPKIPin/EKU 断言逻辑不变)。
func TestCAPEMBytesPreferred(t *testing.T) {
	srv := mkLeaf(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Raw})
	c := &Client{CAPath: filepath.Join(t.TempDir(), "absent.pem"), CAPEM: pemBytes}

	got, err := c.loadCAPEM()
	if err != nil {
		t.Fatalf("有 CAPEM 时不应读文件: %v", err)
	}
	if !bytes.Equal(got, pemBytes) {
		t.Fatal("应原样返回 CAPEM 字节")
	}
	cfg, err := c.tlsConfig(got)
	if err != nil {
		t.Fatalf("CAPEM 应能组出 tls.Config: %v", err)
	}
	if cfg.RootCAs == nil {
		t.Fatal("RootCAs 应非空(仅信自家 CA)")
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("严禁 InsecureSkipVerify(协议红线)")
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion 应为 TLS1.3,得到 %x", cfg.MinVersion)
	}

	// 无 CAPEM 时回退文件路径:路径不存在应报错,不静默跳过校验
	if _, err := (&Client{CAPath: c.CAPath}).loadCAPEM(); err == nil {
		t.Fatal("无 CAPEM 且文件不存在时应报错")
	}
	// CAPEM 非 PEM:直接失败,不回退文件
	bad := &Client{CAPath: c.CAPath, CAPEM: []byte("not-a-pem")}
	badPEM, err := bad.loadCAPEM()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.tlsConfig(badPEM); err == nil {
		t.Fatal("非法 CAPEM 应解析失败")
	}
}

// TestDeviceIDFallback 三级回退:显式字段 → store 旧值 → 生成 eng-<hex16> 并落盘。
func TestDeviceIDFallback(t *testing.T) {
	// ① 显式配置优先,且不写 store
	ms := &memStore{st: &State{DeviceID: "eng-1111111111111111"}}
	c := &Client{DeviceID: "cli-explicit", Store: ms}
	if got := c.deviceID(); got != "cli-explicit" {
		t.Fatalf("显式设备号应优先,得到 %q", got)
	}
	if n := ms.saveCount(); n != 0 {
		t.Fatalf("显式设备号不应落盘,Save 次数 %d", n)
	}
	// ② store 中值次之
	if got := (&Client{Store: ms}).deviceID(); got != "eng-1111111111111111" {
		t.Fatalf("应使用 store 中设备号,得到 %q", got)
	}
	// ③ 都没有:生成并落盘,且跨 Client 稳定
	ms2 := &memStore{}
	c3 := &Client{Store: ms2}
	id := c3.deviceID()
	if !engIDRe.MatchString(id) {
		t.Fatalf("生成设备号形状应为 eng-[0-9a-f]{16},得到 %q", id)
	}
	if n := ms2.saveCount(); n != 1 {
		t.Fatalf("生成设备号应立即落盘一次,得到 %d", n)
	}
	if st := ms2.state(); st == nil || st.DeviceID != id {
		t.Fatalf("落盘设备号应与返回值一致: %+v", st)
	}
	if again := (&Client{Store: ms2}).deviceID(); again != id {
		t.Fatalf("第二个 Client 应复用落盘设备号: %q vs %q", again, id)
	}
	// 无 store:同样形状,不落盘
	if id4 := (&Client{}).deviceID(); !engIDRe.MatchString(id4) {
		t.Fatalf("无 store 时也应生成 eng-[0-9a-f]{16},得到 %q", id4)
	}
}

// TestDecodePrivKeyCompat 私钥落盘编码兼容:32B seed 与 64B 完整私钥都解回同一 key,
// 带填充的 base64url 也收;非法输入明确报错(不允许静默生成新密钥顶掉旧 kid)。
func TestDecodePrivKeyCompat(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []string{
		base64.RawURLEncoding.EncodeToString(priv.Seed()), // 本包写入口径:32B seed
		base64.RawURLEncoding.EncodeToString(priv),        // 64B 完整私钥
		base64.URLEncoding.EncodeToString(priv.Seed()),    // 带填充
	}
	for i, enc := range cases {
		got, err := decodePrivKey(enc)
		if err != nil {
			t.Fatalf("编码 case %d 解码失败: %v", i, err)
		}
		if !got.Equal(priv) {
			t.Fatalf("编码 case %d 解出的私钥不一致", i)
		}
	}
	if _, err := decodePrivKey(base64.RawURLEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("非法长度应报错")
	}
	if _, err := decodePrivKey("!!!not-base64!!!"); err == nil {
		t.Fatal("非法 base64 应报错")
	}
}

// TestFileStoreRoundTrip FileStore:首读 (nil,nil)、0600 落盘、snake_case 字段、
// 覆盖写生效(临时文件 + rename 原子替换)。
func TestFileStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "state.json")
	fs := FileStore{Path: path}

	st, err := fs.Load()
	if err != nil || st != nil {
		t.Fatalf("首次 Load 应返回 (nil,nil),得到 %+v / %v", st, err)
	}
	want := State{DeviceID: "eng-bbbbbbbbbbbbbbbb", PrivKeyB64: "cHJpdg", PubKeyB64: "cHVi", Refresh: "rt-z"}
	if err := fs.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := fs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || *got != want {
		t.Fatalf("往返不一致: %+v", got)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("状态文件权限应为 0600,得到 %o", perm)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{`"device_id"`, `"priv_key_b64"`, `"pub_key_b64"`, `"refresh_token"`} {
		if !strings.Contains(string(raw), k) {
			t.Fatalf("JSON 应含 snake_case 字段 %s: %s", k, raw)
		}
	}
	want.Refresh = "rt-z2"
	if err := fs.Save(want); err != nil {
		t.Fatal(err)
	}
	got2, err := fs.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got2 == nil || got2.Refresh != "rt-z2" {
		t.Fatalf("覆盖写未生效: %+v", got2)
	}
	if err := (FileStore{}).Save(want); err == nil {
		t.Fatal("空 Path 应报错(不静默丢状态)")
	}
}
