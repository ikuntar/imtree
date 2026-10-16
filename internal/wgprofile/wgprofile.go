// wgprofile:imtree 的「整机/手机形态」WireGuard 轮廓生成器(opt-in 补充,非默认)。
//
// 定位:imtree 默认走统一应用协议(clid + L1/L2 鉴权 + mTLS);WG 仅用于需要
// 「整机出网互通」的设备(手机/笔记本/节点宿主)。中心(云端 ECS,公网端点)
// 星型组网:hub 占子网 .1,每个 peer 分配子网内一个 /32。
// 本包只生成配置文本与存取状态,不调用 wg/wg-quick,也不改内核。
// 安全:私钥/PSK 全部落盘 0600;生成的配置文本含私钥,勿入库勿外传。
package wgprofile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const (
	// DefaultSubnet 默认内网子网(仅 WG 内网,与统一协议端口无关)。
	DefaultSubnet = "10.77.0.0/24"
	// DefaultListenPort hub 默认 UDP 监听端口(需在云安全组放行)。
	DefaultListenPort = 51820
	// StatePerm 含私钥的状态/配置文件权限。
	StatePerm = 0o600
	// keepalive 客户端保活秒数(手机/NAT 后可被回连)。
	keepalive = 25
)

// Peer 单个接入设备。PublicKey/PSK 随状态文件落盘,不得外传。
type Peer struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	PSK       string `json:"psk"`
	AllowedIP string `json:"allowed_ip"` // 子网内 /32
}

// Hub 中心节点轮廓(云端 ECS)。
type Hub struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	Endpoint   string `json:"endpoint"` // 公网 host:port
	Subnet     string `json:"subnet"`
	ListenPort int    `json:"listen_port"`
	Peers      []Peer `json:"peers"`
}

// GenerateKeyPair 生成 WireGuard 密钥对(标准 base64)。
// 私钥为 32 字节随机后按规范 clamp:k[0]&=248;k[31]=(k[31]&127)|64;
// 公钥 = X25519(priv, Basepoint)。
func GenerateKeyPair() (priv, pub string, err error) {
	var k [32]byte
	if _, err = rand.Read(k[:]); err != nil {
		return "", "", fmt.Errorf("读取随机数: %w", err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("推导公钥: %w", err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p), nil
}

// GeneratePSK 生成 32 字节预共享密钥(base64)。
func GeneratePSK() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", fmt.Errorf("读取随机数: %w", err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// NewHub 构造 hub:生成中心密钥对,并填默认子网/端口。endpoint 为公网 host:port。
func NewHub(endpoint string) (*Hub, error) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	h := &Hub{PrivateKey: priv, PublicKey: pub, Endpoint: endpoint}
	h.ensureDefaults()
	return h, nil
}

// ensureDefaults 补齐零值字段(默认子网/端口),并规范化 Peers 非 nil。
func (h *Hub) ensureDefaults() {
	if strings.TrimSpace(h.Subnet) == "" {
		h.Subnet = DefaultSubnet
	}
	if h.ListenPort == 0 {
		h.ListenPort = DefaultListenPort
	}
	if h.Peers == nil {
		h.Peers = []Peer{}
	}
}

// netInfo 解析 Subnet,返回网段与 hub 使用的地址(网络地址 +1)。要求 IPv4。
func (h *Hub) netInfo() (*net.IPNet, net.IP, error) {
	_, n, err := net.ParseCIDR(strings.TrimSpace(h.Subnet))
	if err != nil {
		return nil, nil, fmt.Errorf("子网 %q 非法: %w", h.Subnet, err)
	}
	base := n.IP.To4()
	if base == nil {
		return nil, nil, fmt.Errorf("子网 %q 不是 IPv4", h.Subnet)
	}
	hub := make(net.IP, 4)
	copy(hub, base)
	hub[3]++
	return n, hub, nil
}

// allocated 返回已占用地址集合(hub 自身 + 各 peer 的 /32)。
func (h *Hub) allocated() map[string]bool {
	set := map[string]bool{}
	if _, hub, err := h.netInfo(); err == nil {
		set[hub.String()] = true
	}
	for _, p := range h.Peers {
		if ip := strings.TrimSpace(strings.SplitN(p.AllowedIP, "/", 2)[0]); ip != "" {
			set[ip] = true
		}
	}
	return set
}

// nextFree 返回下一个空闲地址(字符串 IPv4);子网耗尽返回错误。
// 约定:.1 归 hub,peer 从 .2 起,网络地址与广播地址不可用。
// 子网须为 /16../30(过小无 peer 空间,过大不适用于本场景)。
func (h *Hub) nextFree() (string, error) {
	n, _, err := h.netInfo()
	if err != nil {
		return "", err
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones < 16 || ones > 30 {
		return "", fmt.Errorf("子网 %q 掩码非法(须为 /16../30)", h.Subnet)
	}
	base := n.IP.To4()
	start := uint64(base[0])<<24 | uint64(base[1])<<16 | uint64(base[2])<<8 | uint64(base[3])
	total := uint64(1) << uint(32-ones)
	used := h.allocated()
	for off := uint64(2); off < total-1; off++ { // 跳过网络地址(.0)、hub(.1)与广播地址
		v := start + off
		ip := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
		if !used[ip] {
			return ip, nil
		}
	}
	return "", fmt.Errorf("子网 %s 已无空闲地址(%d 个 peer 已达上限)", h.Subnet, len(h.Peers))
}

// AddPeer 为设备 name 分配地址、生成密钥对与 PSK,登记入 hub,
// 并返回该 peer 的 wg-quick 客户端配置(含私钥,勿入库勿外传)。
// 名字重复、名称为空、子网耗尽、随机数失败均返回错误。
func (h *Hub) AddPeer(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("peer 名称不能为空")
	}
	h.ensureDefaults()
	for _, p := range h.Peers {
		if p.Name == name {
			return "", fmt.Errorf("peer 名称 %q 已存在", name)
		}
	}
	ip, err := h.nextFree()
	if err != nil {
		return "", err
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return "", err
	}
	psk, err := GeneratePSK()
	if err != nil {
		return "", err
	}
	p := Peer{Name: name, PublicKey: pub, PSK: psk, AllowedIP: ip + "/32"}
	h.Peers = append(h.Peers, p)
	return h.clientConf(p, priv), nil
}

// clientConf 渲染 peer 的 wg-quick 客户端配置(星型:只把 hub 当唯一对端,
// AllowedIPs 限本子网,避免整机全隧道)。
func (h *Hub) clientConf(p Peer, priv string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n# 名称: %s(imtree WG 轮廓,含私钥,勿外传)\n", p.Name)
	fmt.Fprintf(&b, "PrivateKey = %s\n", priv)
	fmt.Fprintf(&b, "Address = %s\n", p.AllowedIP)
	b.WriteString("# DNS = 留空(需要内网名解析时按需填写,留空=用系统 DNS)\n\n")
	b.WriteString("[Peer]\n# imtree 中心(hub)\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", h.PublicKey)
	fmt.Fprintf(&b, "PresharedKey = %s\n", p.PSK)
	fmt.Fprintf(&b, "Endpoint = %s\n", h.Endpoint)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", h.Subnet)
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepalive)
	return b.String()
}

// hubCIDR 返回 hub 在子网内的接口地址(如 10.77.0.1/24)。
func (h *Hub) hubCIDR() (string, error) {
	n, hub, err := h.netInfo()
	if err != nil {
		return "", err
	}
	ones, _ := n.Mask.Size()
	return fmt.Sprintf("%s/%d", hub.String(), ones), nil
}

// ServerConf 渲染 hub 的 wg-quick 服务端配置(在云端 ECS 上 wg-quick up)。
// 每个 peer 一个 [Peer] 段,AllowedIPs 为其 /32(星型,禁止 peer 间直连)。
func (h *Hub) ServerConf() string {
	h.ensureDefaults()
	addr, err := h.hubCIDR()
	if err != nil {
		addr = "10.77.0.1/24" // 子网非法时给出可辨识的占位,调用方应先校验
	}
	var b strings.Builder
	b.WriteString("# imtree WG 中心(hub)服务端配置:含私钥,勿入库勿外传\n")
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", h.PrivateKey)
	fmt.Fprintf(&b, "Address = %s\n", addr)
	fmt.Fprintf(&b, "ListenPort = %d\n", h.ListenPort)
	for _, p := range h.Peers {
		fmt.Fprintf(&b, "\n[Peer]\n# %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n",
			p.Name, p.PublicKey, p.PSK, p.AllowedIP)
	}
	return b.String()
}

// Save 把 hub 状态写成 JSON(含 hub 私钥与各 peer PSK),权限 0600。
// 无论文件是否已存在都 chmod 到 0600,避免覆盖旧宽权限文件。
func (h *Hub) Save(path string) error {
	h.ensureDefaults()
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化状态: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, StatePerm); err != nil {
		return fmt.Errorf("写状态 %s: %w", path, err)
	}
	if err := os.Chmod(path, StatePerm); err != nil {
		return fmt.Errorf("设置状态权限 %s: %w", path, err)
	}
	return nil
}

// Load 读取 JSON 状态恢复 hub。私钥缺失即报错;公钥缺失时由私钥推导补全。
func Load(path string) (*Hub, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读状态 %s: %w", path, err)
	}
	h := &Hub{}
	if err := json.Unmarshal(data, h); err != nil {
		return nil, fmt.Errorf("解析状态 %s: %w", path, err)
	}
	if strings.TrimSpace(h.PrivateKey) == "" {
		return nil, fmt.Errorf("状态 %s 缺少 hub 私钥", path)
	}
	if strings.TrimSpace(h.PublicKey) == "" {
		pub, err := DerivePublic(h.PrivateKey)
		if err != nil {
			return nil, err
		}
		h.PublicKey = pub
	}
	h.ensureDefaults()
	return h, nil
}

// DerivePublic 由 base64 私钥推导公钥(用于校验状态、复算对端指纹)。
func DerivePublic(privB64 string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return "", fmt.Errorf("私钥 base64 非法: %w", err)
	}
	if len(k) != 32 {
		return "", fmt.Errorf("私钥长度 %d 非法(须 32 字节)", len(k))
	}
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("推导公钥: %w", err)
	}
	return base64.StdEncoding.EncodeToString(p), nil
}
