// wgprofile_test:轮廓生成、地址分配、配置互指与状态存取的回归测试。
// 只做纯本地断言:不触碰 /etc/wireguard,不起 wg,不改网络。
package wgprofile

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// mustHub 构造 endpoint 固定的 hub;subnet 为空则用默认。
func mustHub(t *testing.T, subnet string) *Hub {
	t.Helper()
	h, err := NewHub("1.2.3.4:51820")
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	if subnet != "" {
		h.Subnet = subnet
	}
	return h
}

// TestGenerateKeyPair 校验:base64 长度、clamp 位、公钥可由私钥重推一致。
func TestGenerateKeyPair(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	kb, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(kb) != 32 {
		t.Fatalf("私钥不是 32 字节 base64: len=%d err=%v", len(kb), err)
	}
	if kb[0]&0xf8 != kb[0] {
		t.Errorf("clamp 低 3 位未清零: k[0]=%#x", kb[0])
	}
	if kb[31]&0x80 != 0 || kb[31]&0x40 == 0 {
		t.Errorf("clamp 高位错误: k[31]=%#x(需 &127 后置 bit6)", kb[31])
	}
	// 规范重推:X25519(私钥, Basepoint)
	want, err := curve25519.X25519(kb, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	if got := base64.StdEncoding.EncodeToString(want); got != pub {
		t.Errorf("公钥不可重推: got %s want %s", pub, got)
	}
	got2, err := DerivePublic(priv)
	if err != nil || got2 != pub {
		t.Errorf("DerivePublic: got %s want %s err=%v", got2, pub, err)
	}
	priv2, pub2, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 第二次: %v", err)
	}
	if priv2 == priv || pub2 == pub {
		t.Error("两次生成出现相同密钥,随机源可疑")
	}
}

// TestGeneratePSK 校验 PSK 为 32 字节 base64 且不重复。
func TestGeneratePSK(t *testing.T) {
	a, err := GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	b, err := GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(a)
	if err != nil || len(raw) != 32 {
		t.Fatalf("PSK 不是 32 字节 base64: len=%d err=%v", len(raw), err)
	}
	if subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 {
		t.Error("两次 PSK 相同")
	}
}

// TestAddPeerAllocation 校验从 .2 起连续分配 /32,且 hub 占 .1。
func TestAddPeerAllocation(t *testing.T) {
	h := mustHub(t, "")
	wants := []string{"10.77.0.2/32", "10.77.0.3/32", "10.77.0.4/32"}
	for i, name := range []string{"phone-a", "laptop-b", "node-host"} {
		conf, err := h.AddPeer(name)
		if err != nil {
			t.Fatalf("AddPeer(%s): %v", name, err)
		}
		want := wants[i]
		if got := h.Peers[i].AllowedIP; got != want {
			t.Fatalf("第 %d 个 peer 地址: got %s want %s", i, got, want)
		}
		if !strings.Contains(conf, "Address = "+want) {
			t.Errorf("%s 客户端配置缺少 Address = %s", name, want)
		}
	}
	if len(h.Peers) != 3 {
		t.Fatalf("peer 数: got %d want 3", len(h.Peers))
	}
}

// confSection 一段 wg-quick 配置([Interface] / [Peer] 等)。
type confSection struct {
	name string
	kv   map[string]string
}

// parseSections 解析 wg-quick 配置为按出现顺序的段落(忽略注释与空行)。
func parseSections(text string) []confSection {
	var out []confSection
	cur := confSection{name: "", kv: map[string]string{}}
	flush := func() {
		if cur.name != "" || len(cur.kv) > 0 {
			out = append(out, cur)
		}
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			cur = confSection{name: strings.Trim(line, "[]"), kv: map[string]string{}}
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			cur.kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	flush()
	return out
}

// TestAddPeerRejectsBadNames 校验空名与重名报错,且失败不改变状态。
func TestAddPeerRejectsBadNames(t *testing.T) {
	h := mustHub(t, "")
	if _, err := h.AddPeer("   "); err == nil {
		t.Error("空名应报错")
	}
	if _, err := h.AddPeer("phone-a"); err != nil {
		t.Fatalf("首次 AddPeer: %v", err)
	}
	if _, err := h.AddPeer("phone-a"); err == nil {
		t.Error("重名应报错")
	}
	if len(h.Peers) != 1 {
		t.Errorf("失败的新增不应改状态: peer 数 %d", len(h.Peers))
	}
}

// TestAddPeerExhaustion 用 /30 触发耗尽:.1=hub、.2 可用、.3 为广播地址。
func TestAddPeerExhaustion(t *testing.T) {
	h := mustHub(t, "10.77.0.0/30")
	if _, err := h.AddPeer("a"); err != nil {
		t.Fatalf("/30 首个 peer 应成功: %v", err)
	}
	if got := h.Peers[0].AllowedIP; got != "10.77.0.2/32" {
		t.Errorf("首个 peer 地址: got %s want 10.77.0.2/32", got)
	}
	if _, err := h.AddPeer("b"); err == nil {
		t.Error("/30 地址已耗尽,应报错")
	}
	if len(h.Peers) != 1 {
		t.Errorf("耗尽后不应新增 peer: %d", len(h.Peers))
	}
}

// TestConfigsCrossReference 校验客户端/服务端配置互指正确:
// 客户端 Peer.PublicKey == hub 公钥;服务端 peer 公钥 == 客户端私钥推导值。
func TestConfigsCrossReference(t *testing.T) {
	h := mustHub(t, "")
	client, err := h.AddPeer("phone-a")
	if err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	peer := h.Peers[0]
	cs := parseSections(client)
	if len(cs) != 2 || cs[0].name != "Interface" || cs[1].name != "Peer" {
		t.Fatalf("客户端配置段落异常: %+v", cs)
	}
	ci, cp := cs[0].kv, cs[1].kv
	if ci["Address"] != peer.AllowedIP {
		t.Errorf("客户端 Address: got %s want %s", ci["Address"], peer.AllowedIP)
	}
	if _, ok := ci["DNS"]; ok {
		t.Error("DNS 应为留空(注释形式),不应出现实值")
	}
	if ci["PrivateKey"] == "" {
		t.Error("客户端缺 PrivateKey")
	}
	if cp["PublicKey"] != h.PublicKey {
		t.Errorf("客户端 Peer.PublicKey: got %s want hub 公钥 %s", cp["PublicKey"], h.PublicKey)
	}
	if cp["PresharedKey"] != peer.PSK {
		t.Error("客户端 PresharedKey 与状态内 PSK 不一致")
	}
	if cp["Endpoint"] != h.Endpoint {
		t.Errorf("客户端 Endpoint: got %s want %s", cp["Endpoint"], h.Endpoint)
	}
	if cp["AllowedIPs"] != h.Subnet {
		t.Errorf("客户端 AllowedIPs: got %s want %s(只放通子网,不做全隧道)", cp["AllowedIPs"], h.Subnet)
	}
	if cp["PersistentKeepalive"] != "25" {
		t.Errorf("客户端 PersistentKeepalive: got %s want 25", cp["PersistentKeepalive"])
	}
	derived, err := DerivePublic(ci["PrivateKey"])
	if err != nil {
		t.Fatalf("客户端私钥不可推导: %v", err)
	}
	if derived != peer.PublicKey {
		t.Errorf("客户端公钥与状态不一致: 推导 %s vs 登记 %s", derived, peer.PublicKey)
	}
	ss := parseSections(h.ServerConf())
	if len(ss) != 2 || ss[0].name != "Interface" || ss[1].name != "Peer" {
		t.Fatalf("服务端配置段落异常: %+v", ss)
	}
	si, sp := ss[0].kv, ss[1].kv
	if si["PrivateKey"] != h.PrivateKey {
		t.Error("服务端 PrivateKey 与状态不一致")
	}
	if si["Address"] != "10.77.0.1/24" {
		t.Errorf("服务端 Address: got %s want 10.77.0.1/24", si["Address"])
	}
	if si["ListenPort"] != "51820" {
		t.Errorf("服务端 ListenPort: got %s want 51820", si["ListenPort"])
	}
	if sp["PublicKey"] != derived {
		t.Errorf("服务端 peer 公钥未与客户端对应: got %s want %s", sp["PublicKey"], derived)
	}
	if sp["PresharedKey"] != peer.PSK {
		t.Error("服务端 PresharedKey 与客户端不一致")
	}
	if sp["AllowedIPs"] != peer.AllowedIP {
		t.Errorf("服务端 peer AllowedIPs: got %s want %s", sp["AllowedIPs"], peer.AllowedIP)
	}
}

// TestSaveLoadRoundTrip 校验状态往返一致、文件权限 0600、载入后可继续分配。
func TestSaveLoadRoundTrip(t *testing.T) {
	h := mustHub(t, "")
	for _, n := range []string{"phone-a", "laptop-b"} {
		if _, err := h.AddPeer(n); err != nil {
			t.Fatalf("AddPeer(%s): %v", n, err)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "hub.json")
	if err := h.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("状态文件权限: got %#o want 0600(含 hub 私钥与各 peer PSK)", perm)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !json.Valid(raw) {
		t.Errorf("状态文件不是合法 JSON: %s", string(raw))
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(h, loaded) {
		t.Errorf("往返不一致:\n原: %+v\n载: %+v", h, loaded)
	}
	if got := loaded.Peers[1].AllowedIP; got != "10.77.0.3/32" {
		t.Errorf("载入后地址漂移: got %s want 10.77.0.3/32", got)
	}
	conf, err := loaded.AddPeer("node-host") // 载入后必须能接着分配
	if err != nil {
		t.Fatalf("载入后 AddPeer: %v", err)
	}
	if !strings.Contains(conf, "Address = 10.77.0.4/32") {
		t.Errorf("载入后未续接地址: %s", conf)
	}
	// 文件缺失 / 私钥缺失必须报错,不允许静默起新 hub
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("状态文件缺失应报错")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"endpoint":"1.2.3.4:51820"}`), 0o600); err != nil {
		t.Fatalf("写坏状态: %v", err)
	}
	if _, err := Load(bad); err == nil {
		t.Error("缺 hub 私钥的状态应报错")
	}
}

// TestSaveTightensExistingPerm 校验已存在的宽权限文件被修正为 0600。
func TestSaveTightensExistingPerm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatalf("预置宽权限文件: %v", err)
	}
	h := mustHub(t, "")
	if err := h.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("覆盖后权限: got %#o want 0600", perm)
	}
}
