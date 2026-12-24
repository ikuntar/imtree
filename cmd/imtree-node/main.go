// imtree-node:局域网资源节点守护进程入口(PROTOCOL §6)。
// 配置 = flag > 环境变量 > config 文件(-config / IMTREE_NODE_CONFIG);组装 NodeCore 后跑 Run,SIGINT/SIGTERM 优雅退出。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"imtree/internal/frame"
	"imtree/internal/noded"
	"imtree/internal/nodeid"
	"imtree/internal/sharewebdav"
)

func main() {
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("imtree-node 退出", "err", err)
		os.Exit(1)
	}
}

// envOr 环境变量兜底:flag 留空时取 IMTREE_*,再留空取 def。
func envOr(flagVal, envKey, def string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return def
}

// fileConfig 节点配置文件(JSON)。优先级:命令行 flag > 环境变量 > 文件 > 内置默认。
// 存在意义:节点比 imtreed 更常被当服务部署,靠一长串环境变量易错(2026-11-12 补齐)。
// owner=资源属主真实账号(id 或用户名),服务/共享归属它;节点本身走 mTLS 证书鉴权。
type fileConfig struct {
	CloudAddr string            `json:"cloud_addr"`
	CA        string            `json:"ca"`
	NodeID    string            `json:"node_id"`
	Owner     string            `json:"owner"`
	SvcMap    string            `json:"svc_map"`
	SvcLanMap string            `json:"svc_lan_map"`
	Cert      string            `json:"cert"`
	Key       string            `json:"key"`
	SvcBinds  map[string]string `json:"svc_binds"`
	Shares    []frame.SvcShare  `json:"shares"`
	WebDAV    *webdavConfig     `json:"webdav"`
	// LanRelay 节点 LAN 转发入口配置(opt-in,§6.4);字段可被同名环境变量
	// IMTREE_NODE_LAN_RELAY_* 或 flag 覆盖/提供。
	LanRelay *lanRelayConfig `json:"lan_relay,omitempty"`
}

type lanRelayConfig struct {
	Enabled   bool   `json:"enabled"`
	Listen    string `json:"listen"`
	Advertise string `json:"advertise,omitempty"`
	Cert      string `json:"cert,omitempty"`
	Key       string `json:"key,omitempty"`
}

// 节点 LAN 转发入口环境变量名。
const (
	envNodeLanRelayListen    = "IMTREE_NODE_LAN_RELAY_LISTEN"
	envNodeLanRelayAdvertise = "IMTREE_NODE_LAN_RELAY_ADVERTISE"
	envNodeLanRelayCert      = "IMTREE_NODE_LAN_RELAY_CERT"
	envNodeLanRelayKey       = "IMTREE_NODE_LAN_RELAY_KEY"
)

type resolvedLanRelay struct {
	Enabled   bool
	Listen    string
	Advertise string
	Cert      string
	Key       string
}

// resolveLanRelay 合并 flag > env > 文件 的 LAN 转发入口字段。文件 enabled=true
// 或任一 flag/env 字段非空即启用(env 本身可完整提供配置)。
func resolveLanRelay(fc *lanRelayConfig, flagListen, flagAdvertise, flagCert, flagKey string) resolvedLanRelay {
	var fileEnabled bool
	var fileListen, fileAdvertise, fileCert, fileKey string
	if fc != nil {
		fileEnabled = fc.Enabled
		fileListen, fileAdvertise, fileCert, fileKey = fc.Listen, fc.Advertise, fc.Cert, fc.Key
	}
	envListen := strings.TrimSpace(os.Getenv(envNodeLanRelayListen))
	envAdvertise := strings.TrimSpace(os.Getenv(envNodeLanRelayAdvertise))
	envCert := strings.TrimSpace(os.Getenv(envNodeLanRelayCert))
	envKey := strings.TrimSpace(os.Getenv(envNodeLanRelayKey))
	flagProvided := strings.TrimSpace(flagListen) != "" || strings.TrimSpace(flagAdvertise) != "" ||
		strings.TrimSpace(flagCert) != "" || strings.TrimSpace(flagKey) != ""
	envProvided := envListen != "" || envAdvertise != "" || envCert != "" || envKey != ""
	enabled := fileEnabled || envProvided || flagProvided
	if !enabled {
		return resolvedLanRelay{}
	}
	return resolvedLanRelay{
		Enabled:   true,
		Listen:    strings.TrimSpace(pick(flagListen, envNodeLanRelayListen, fileListen, "")),
		Advertise: strings.TrimSpace(pick(flagAdvertise, envNodeLanRelayAdvertise, fileAdvertise, "")),
		Cert:      strings.TrimSpace(pick(flagCert, envNodeLanRelayCert, fileCert, "")),
		Key:       strings.TrimSpace(pick(flagKey, envNodeLanRelayKey, fileKey, "")),
	}
}

type webdavConfig struct {
	Root             string `json:"root"`
	Addr             string `json:"addr"`
	ReadOnly         bool   `json:"read_only"`
	AllowNonLoopback bool   `json:"allow_nonloopback"`
}

// loadFileConfig 读 -config 指定文件;未指定时看 IMTREE_NODE_CONFIG,再看
// $XDG_CONFIG_HOME/imtree/node.json(默认位置,不存在即跳过)。
// 指定了却读不到/解析失败 → 报错(半残配置不得静默降级)。
func loadFileConfig(explicit string) (fileConfig, string, error) {
	var out fileConfig
	path := strings.TrimSpace(explicit)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("IMTREE_NODE_CONFIG"))
	}
	if path == "" {
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			if home, err := os.UserHomeDir(); err == nil {
				base = filepath.Join(home, ".config")
			}
		}
		if base != "" {
			cand := filepath.Join(base, "imtree", "node.json")
			if _, err := os.Stat(cand); err == nil {
				path = cand
			}
		}
	}
	if path == "" {
		return out, "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, path, fmt.Errorf("读配置文件 %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, path, fmt.Errorf("解析配置文件 %s: %w", path, err)
	}
	return out, path, nil
}

// pick 取值优先级:flag > env > 文件 > 默认。
func pick(flagVal, envKey, fileVal, def string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	if fileVal != "" {
		return fileVal
	}
	return def
}

// resolveShares 解析共享目录声明(SVC_REG.shares,协议只增字段)。
// 优先级:IMTREE_NODE_SHARES(非空 JSON 数组)整体覆盖 config 文件的 shares;
// 皆空=不声明(返回 nil → 帧里 omitempty 省字段 → 云端不落 shares 行)。
// 非法 JSON / name 空白一律报错(指明第几项),不静默降级。
func resolveShares(fileShares []frame.SvcShare, envRaw string) ([]frame.SvcShare, error) {
	in, src := fileShares, "config 文件 shares"
	if raw := strings.TrimSpace(envRaw); raw != "" {
		if !strings.HasPrefix(raw, "[") {
			return nil, errors.New(`解析 IMTREE_NODE_SHARES 失败(需 JSON 数组,如 [{"name":"docs","path":"/srv/docs"}])`)
		}
		var parsed []frame.SvcShare
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			return nil, fmt.Errorf("解析 IMTREE_NODE_SHARES 失败: %w", err)
		}
		in, src = parsed, "IMTREE_NODE_SHARES"
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]frame.SvcShare, 0, len(in))
	for i, s := range in {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			return nil, fmt.Errorf("%s 第 %d 项:name 为空(挂载发现展示名必填)", src, i+1)
		}
		out = append(out, frame.SvcShare{
			Name:     name,
			Path:     strings.TrimSpace(s.Path),
			BindConv: strings.TrimSpace(s.BindConv),
		})
	}
	return out, nil
}

func run() error {
	fs := flag.NewFlagSet("imtree-node", flag.ExitOnError)
	cfgPath := fs.String("config", "", "配置文件路径 JSON(或 IMTREE_NODE_CONFIG;默认 $XDG_CONFIG_HOME/imtree/node.json)")
	cloudAddr := fs.String("cloud", "", "云端隧道地址 host:port(或 IMTREE_CLOUD_ADDR)")
	caPath := fs.String("ca", "", "根 CA PEM 路径(或 IMTREE_CA)")
	nodeID := fs.String("node-id", "", "节点 ID(或 IMTREE_NODE_ID)")
	owner := fs.String("owner", "", "资源属主真实账号:user id 或用户名(或 IMTREE_NODE_OWNER)")
	svcMap := fs.String("svc", "", `服务映射,逗号分隔,如 "node:webdav=127.0.0.1:8081,node:ssh=127.0.0.1:22"(或 IMTREE_SVC_MAP)`)
	certPath := fs.String("cert", "", "mTLS 客户端证书 PEM 路径(安全红线三;或 IMTREE_NODE_CERT)")
	keyPath := fs.String("key", "", "mTLS 客户端私钥 PKCS8 PEM 路径(安全红线三;或 IMTREE_NODE_KEY)")
	lanListenFlag := fs.String("lan-relay-listen", "", "LAN 转发入口监听 host:port(opt-in;或 IMTREE_NODE_LAN_RELAY_LISTEN)")
	lanAdvFlag := fs.String("lan-relay-advertise", "", "LAN 转发入口通告 host:port(或 IMTREE_NODE_LAN_RELAY_ADVERTISE)")
	lanCertFlag := fs.String("lan-relay-cert", "", "LAN 转发入口 TLS 服务端证书 PEM(或 IMTREE_NODE_LAN_RELAY_CERT)")
	lanKeyFlag := fs.String("lan-relay-key", "", "LAN 转发入口 TLS 服务端私钥 PEM(或 IMTREE_NODE_LAN_RELAY_KEY)")
	_ = fs.Parse(os.Args[1:])

	fc, usedPath, err := loadFileConfig(*cfgPath)
	if err != nil {
		return err
	}
	if usedPath != "" {
		slog.Info("已加载节点配置文件", "path", usedPath)
	}
	n := &noded.NodeCore{
		CloudAddr:      pick(*cloudAddr, "IMTREE_CLOUD_ADDR", fc.CloudAddr, ""),
		CAPath:         pick(*caPath, "IMTREE_CA", fc.CA, ""),
		NodeID:         pick(*nodeID, "IMTREE_NODE_ID", fc.NodeID, ""),
		Owner:          pick(*owner, "IMTREE_NODE_OWNER", fc.Owner, ""),
		ClientCertPath: pick(*certPath, "IMTREE_NODE_CERT", fc.Cert, ""),
		ClientKeyPath:  pick(*keyPath, "IMTREE_NODE_KEY", fc.Key, ""),
		Logger:         slog.Default(),
	}
	if len(fc.SvcBinds) > 0 {
		n.SvcBinds = fc.SvcBinds // 服务绑群:文件优先于 IMTREE_SVC_BINDS(后者在 svcBinds() 里兜底)
	}
	// 共享目录声明(SVC_REG.shares):IMTREE_NODE_SHARES 非空整体覆盖文件值;
	// 非法 JSON 或 name 空白直接拒启(半残声明不得静默降级)。
	shares, err := resolveShares(fc.Shares, os.Getenv("IMTREE_NODE_SHARES"))
	if err != nil {
		return err
	}
	n.SvcShares = shares
	raw := pick(*svcMap, "IMTREE_SVC_MAP", fc.SvcMap, "")
	svcs, err := parseSvcMap(raw)
	if err != nil {
		return fmt.Errorf("解析服务映射失败: %w", err)
	}
	n.LANAddr = envOr("", "IMTREE_NODE_LAN", "") // [兼容保留]不再进通告
	n.LanRelayListen = ""
	lanRelay := resolveLanRelay(fc.LanRelay, *lanListenFlag, *lanAdvFlag, *lanCertFlag, *lanKeyFlag)
	if lanRelay.Enabled {
		if err := validateLanRelayFields(lanRelay.Listen, lanRelay.Advertise, lanRelay.Cert, lanRelay.Key); err != nil {
			return err
		}
		n.LanRelayListen = lanRelay.Listen
		n.LanRelayAdvertise = lanRelay.Advertise
		n.LanRelayCertPath = lanRelay.Cert
		n.LanRelayKeyPath = lanRelay.Key
	}
	// 直传短路 opt-in(按服务,§6.2):IMTREE_SVC_LAN_MAP=node:webdav=192.168.1.50:8081,
	// 逗号分隔;仅列明的服务通告 DirectHint=lan(其余恒 relay)。
	// 安全边界:直传=LAN 信任取舍,见 docs/SECURITY-REVIEW.md。
	lanMap, err := parseSvcMap(pick("", "IMTREE_SVC_LAN_MAP", fc.SvcLanMap, ""))
	if err != nil {
		return fmt.Errorf("解析 IMTREE_SVC_LAN_MAP 失败: %w", err)
	}
	n.SVCLan = lanMap
	n.Services = svcs

	// SIGINT/SIGTERM → cancel → Run 收敛退出(桥与会话在 defer 链里关闭)。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		slog.Info("收到退出信号", "signal", sig.String())
		cancel()
	}()

	// 共享目录(内置 WebDAV,DESIGN「共享目录=内置功能」):root 设置即
	// 本地起 WebDAV 并自动注册 node:webdav;安全边界在流平面,本地绑回环。
	davRoot, davAddrFile, davRO, davAllowNonLoop := "", "", false, false
	if fc.WebDAV != nil {
		davRoot, davAddrFile = fc.WebDAV.Root, fc.WebDAV.Addr
		davRO, davAllowNonLoop = fc.WebDAV.ReadOnly, fc.WebDAV.AllowNonLoopback
	}
	if root := pick("", "IMTREE_WEBDAV_ROOT", davRoot, ""); root != "" {
		davAddr := pick("", "IMTREE_WEBDAV_ADDR", davAddrFile, "127.0.0.1:0")
		dav := sharewebdav.New(root, davAddr)
		ro := os.Getenv("IMTREE_WEBDAV_READONLY") == "1" || davRO
		dav.SetReadOnly(ro)
		// 非回环绑定默认拒绝(服务零鉴权=C3-08);须显式 opt-in 才放行。
		if os.Getenv("IMTREE_WEBDAV_ALLOW_NONLOOPBACK") == "1" || (davAllowNonLoop && os.Getenv("IMTREE_WEBDAV_ALLOW_NONLOOPBACK") != "0") {
			dav.SetAllowNonLoopback(true)
			slog.Warn("WebDAV 允许非回环绑定(IMTREE_WEBDAV_ALLOW_NONLOOPBACK=1),安全边界依赖上层",
				"addr", davAddr)
		}
		go func() {
			if err := dav.Run(ctx); err != nil {
				slog.Warn("WebDAV 服务退出", "err", err)
			}
		}()
		deadline := time.Now().Add(3 * time.Second)
		bound := ""
		for time.Now().Before(deadline) {
			if bound = dav.BoundAddr(); bound != "" {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if bound == "" {
			return fmt.Errorf("WebDAV 监听未就绪(root=%s)", root)
		}
		svcs["node:webdav"] = bound
		slog.Info("共享目录就绪", "root", root, "addr", bound, "readOnly", ro)
	}
	// 必填校验放共享目录注册之后(空 svc 映射+webdav=合法形态)
	if err := validate(n); err != nil {
		return err
	}
	slog.Info("imtree-node 启动", "cloud", n.CloudAddr, "node", n.NodeID,
		"owner", n.Owner, "services", len(n.Services), "shares", len(n.SvcShares),
		"lan_relay", n.LanRelayAdvertise)
	err = n.Run(ctx)
	if errors.Is(err, context.Canceled) {
		slog.Info("imtree-node 已优雅退出")
		return nil
	}
	return err
}

// parseSvcMap "node:webdav=127.0.0.1:8081,node:ssh=127.0.0.1:22" → map。
// 服务 ID 约定形如 "node:<名字>"(§6.1;不强制校验前缀,原键透传)。
func parseSvcMap(s string) (map[string]string, error) {
	out := map[string]string{}
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("非法映射项 %q(期望 id=host:port)", pair)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

// validate 必填项检查:缺任何一项直接拒绝启动,避免半残隧道。
func validate(n *noded.NodeCore) error {
	var missing []string
	if n.CloudAddr == "" {
		missing = append(missing, "cloud/IMTREE_CLOUD_ADDR")
	}
	if n.CAPath == "" {
		missing = append(missing, "ca/IMTREE_CA")
	}
	if n.NodeID == "" {
		missing = append(missing, "node-id/IMTREE_NODE_ID")
	}
	if n.Owner == "" {
		missing = append(missing, "owner/IMTREE_NODE_OWNER")
	}
	if n.ClientCertPath == "" || n.ClientKeyPath == "" {
		missing = append(missing, "cert+key/IMTREE_NODE_CERT+IMTREE_NODE_KEY")
	}
	if len(n.Services) == 0 {
		missing = append(missing, "svc/IMTREE_SVC_MAP")
	}
	if len(missing) > 0 {
		return fmt.Errorf("缺少必填配置: %s", strings.Join(missing, ", "))
	}
	if n.Owner = strings.TrimSpace(n.Owner); n.Owner == "" {
		return errors.New("缺少必填配置: owner/IMTREE_NODE_OWNER")
	}
	if n.NodeID != "" && !nodeid.Valid(strings.TrimSpace(n.NodeID)) {
		return fmt.Errorf("非法 node-id %q(须 1..59 位小写字母/数字/连字符,首字符非连字符)", n.NodeID)
	}
	if n.LanRelayListen != "" || n.LanRelayAdvertise != "" || n.LanRelayCertPath != "" || n.LanRelayKeyPath != "" {
		if err := validateLanRelayFields(n.LanRelayListen, n.LanRelayAdvertise, n.LanRelayCertPath, n.LanRelayKeyPath); err != nil {
			return err
		}
	}
	return nil
}

// validateLanRelayFields 校验 LAN 转发入口四字段(启用时四项必填,listen/advertise
// 须 host:port;advertise 不得为空/通配地址;证书可读性由 Run 加载时校验)。
func validateLanRelayFields(listen, advertise, cert, key string) error {
	var missing []string
	if strings.TrimSpace(listen) == "" {
		missing = append(missing, "lan_relay.listen/IMTREE_NODE_LAN_RELAY_LISTEN")
	}
	if strings.TrimSpace(advertise) == "" {
		missing = append(missing, "lan_relay.advertise/IMTREE_NODE_LAN_RELAY_ADVERTISE")
	}
	if strings.TrimSpace(cert) == "" {
		missing = append(missing, "lan_relay.cert/IMTREE_NODE_LAN_RELAY_CERT")
	}
	if strings.TrimSpace(key) == "" {
		missing = append(missing, "lan_relay.key/IMTREE_NODE_LAN_RELAY_KEY")
	}
	if len(missing) > 0 {
		return fmt.Errorf("缺少必填配置: %s", strings.Join(missing, ", "))
	}
	if err := validateLanRelayHostPort("lan_relay.listen", listen, true); err != nil {
		return err
	}
	return validateLanRelayHostPort("lan_relay.advertise", advertise, false)
}

func validateLanRelayHostPort(field, addr string, allowWildcardHost bool) error {
	if addr == "" {
		return fmt.Errorf("config: %s 为空(须 host:port)", field)
	}
	for _, r := range addr {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("config: %s %q 非法(禁止空白/控制字符)", field, addr)
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: %s %q 非法(须 host:port): %w", field, addr, err)
	}
	if !allowWildcardHost {
		h := strings.TrimSpace(host)
		if h == "" {
			return fmt.Errorf("config: %s %q 主机不能为空", field, addr)
		}
		if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsUnspecified() {
			return fmt.Errorf("config: %s %q 主机不能为通配地址", field, addr)
		}
	}
	if !nodePortNumeric(port) {
		return fmt.Errorf("config: %s %q 端口非法(须数字 0..65535)", field, addr)
	}
	if !allowWildcardHost && nodePortZero(port) {
		return fmt.Errorf("config: %s %q 端口不能为 0(advertise 须可拨达 1..65535)", field, addr)
	}
	return nil
}

func nodePortZero(port string) bool {
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n == 0
}

func nodePortNumeric(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n <= 65535
}
