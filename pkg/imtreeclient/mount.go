// mount.go:Windows 挂载体验(Q1 拍板)小客户端侧。
//
// 形态:imtree-cli mount 生成真实可达的 WebDAV 根端点,优先走 Windows 内置
// 重定向器(net use 盘符 URL;非 443 端口回退 UNC 形式
// \\host@SSL@port\DavWWWRoot),失败再退 WebClient 注册表包(.reg)+ 手动导入,
// 最后打印挂载状态与卸载命令。非 Windows 只给 rclone / 任意 WebDAV 客户端
// 的等价指引,不改系统状态。
//
// 端点选源(Q1 调研约束):WebClient 已弃用故内置映射为主;WebDAV 重定向器
// 不会携带 Bearer 凭证,所以网关 /proxy/<svc>/ 只在没有本地/局域网通路时作为
// 保底候选(需服务端另有基本认证),默认优先回环映射口。
package imtreeclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
)

// 挂载默认值与注册表键(Windows)。
const (
	// DefaultServiceID 节点内置共享目录的稳定服务 id。
	DefaultServiceID = "node:webdav"
	// DefaultDrive 默认挂载盘符。
	DefaultDrive = "W:"
	// DefaultSizeLimit WebClient 上传上限默认 50MB(dword 可表示,出厂值同)。
	DefaultSizeLimit = int64(50 << 20)
	// MaxSizeLimit FileSizeLimitInBytes 硬顶(dword 全 1,≈4GiB-1)。
	MaxSizeLimit = int64(0xFFFFFFFF)
	// webClientKey WebClient 服务键(启动类型 Start)。
	webClientKey = `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient`
	// webClientParamsKey WebClient 参数键(上传上限/基本认证/凭据转发白名单)。
	webClientParamsKey = webClientKey + `\Parameters`
	// regFileName 生成的注册表包文件名(落系统临时目录)。
	regFileName = "imtree-webdav.reg"
)

// runExec 执行外部命令(带超时);测试可替换以免真改系统状态。
var runExec = func(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

// MountOptions imtree-cli mount 的输入(--svc/--gateway/--local/--lan/--drive/--limit)。
type MountOptions struct {
	ServiceID string // 服务 id,默认 node:webdav
	Gateway   string // 网关地址 host[:port] 或 https://host[:port](拼 /proxy/<svc>/)
	LocalAddr string // 已由 imtree-cli --map 映射到的回环地址,如 127.0.0.1:18080
	LANAddr   string // 服务表 node.lan 提示(节点 WebDAV 直连地址)
	Drive     string // 本地盘符,默认 W:
	SizeLimit int64  // .reg 的 FileSizeLimitInBytes,默认 50MB,硬顶 4GiB-1
}

// Endpoint 一个已定型的挂载端点(URL + WebClient 需要的 UNC 形式)。
type Endpoint struct {
	ServiceID string // 服务 id
	Drive     string // 规范化盘符,如 "W:"
	Mode      string // relay(回环映射)|lan(节点直连)|gateway(网关 /proxy/)
	URL       string // WebDAV 根 URL,以 / 结尾
	UNC       string // \\host@SSL@port\DavWWWRoot[\path]
	Host      string // URL 主机名(AuthForwardServerList 条目)
}

// NormalizeDrive 规范化盘符:大小写/尾冒号/尾反斜杠都容忍,空取默认 W:。
// A:/B:(软驱位)与 C:(系统盘)一律拒,避免误挂覆盖系统卷。
func NormalizeDrive(s string) (string, error) {
	d := strings.ToUpper(strings.TrimSpace(s))
	d = strings.TrimSuffix(d, `\`)
	d = strings.TrimSuffix(d, ":")
	d = strings.TrimSpace(d)
	if d == "" {
		return DefaultDrive, nil
	}
	if len(d) != 1 || d[0] < 'A' || d[0] > 'Z' {
		return "", fmt.Errorf("非法盘符 %q(期望单字母,如 W:)", s)
	}
	switch d[0] {
	case 'A', 'B', 'C':
		return "", fmt.Errorf("盘符 %s: 为系统保留,拒绝挂载", d)
	}
	return d + ":", nil
}

// ValidateServiceID 校验服务 id:非空、≤128 字节、只含 [A-Za-z0-9._:-]、
// 不含 ".."、不以 '.'/':' 开头或结尾。URL 与 .reg 拼接前必须先过这关,
// 否则换行/路径穿越会污染网关 URL 或注册表注释。
func ValidateServiceID(s string) error {
	if s == "" {
		return errors.New("服务 id 不能为空")
	}
	if len(s) > 128 {
		return fmt.Errorf("服务 id 过长(%d 字节,上限 128)", len(s))
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '.', c == '_', c == ':', c == '-':
		default:
			return fmt.Errorf("服务 id 含非法字符 %q(只允许 A-Za-z0-9._:-)", string(c))
		}
	}
	if strings.Contains(s, "..") {
		return fmt.Errorf("服务 id 不能含 %q: %q", "..", s)
	}
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, ":") ||
		strings.HasSuffix(s, ".") || strings.HasSuffix(s, ":") {
		return fmt.Errorf("服务 id 不能以 '.' 或 ':' 开头/结尾: %q", s)
	}
	return nil
}

// JoinWebDAVURL 把基准地址拼成 WebDAV 根 URL:补默认 scheme(网关 https、
// 直连 http)、去尾斜杠、强制尾斜杠;gateway=true 时追加 /proxy/<service_id>。
func JoinWebDAVURL(base, serviceID string, gateway bool) (string, error) {
	b := strings.TrimSpace(base)
	if b == "" {
		return "", errors.New("空 WebDAV 基准地址")
	}
	if !strings.Contains(b, "://") {
		if gateway {
			b = "https://" + b
		} else {
			b = "http://" + b
		}
	}
	u, err := url.Parse(b)
	if err != nil {
		return "", fmt.Errorf("解析 WebDAV 地址 %q: %w", base, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("WebDAV 只支持 http/https: %q", base)
	}
	if u.Host == "" {
		return "", fmt.Errorf("WebDAV 地址缺主机: %q", base)
	}
	p := strings.TrimSuffix(u.Path, "/")
	if gateway && serviceID != "" {
		if err := ValidateServiceID(serviceID); err != nil {
			return "", err
		}
		p += "/proxy/" + serviceID
	}
	if p == "" {
		p = "/"
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	u.Path = p
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// UNCFromWebDAV 转 WebClient 认的 UNC 形式。WebDAV 重定向器对非 443 端口
// 只认 \\host@SSL@port\DavWWWRoot 这种写法(https 走 @SSL 标记,http 只写端口),
// net use 直接吃 URL 在某些 Windows 版本/端口上会失败,故两条路都试。
func UNCFromWebDAV(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("非法 WebDAV URL %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("非法 WebDAV URL(缺主机): %q", raw)
	}
	port := u.Port()
	var b strings.Builder
	b.WriteString(`\\` + host)
	switch u.Scheme {
	case "https":
		if port == "" {
			port = "443"
		}
		b.WriteString("@SSL@" + port)
	case "http":
		if port == "" {
			port = "80"
		}
		b.WriteString("@" + port)
	default:
		return "", fmt.Errorf("UNC 只支持 http/https: %q", raw)
	}
	b.WriteString(`\DavWWWRoot`)
	if p := strings.Trim(u.Path, "/"); p != "" {
		b.WriteString(`\` + strings.ReplaceAll(p, "/", `\`))
	}
	return b.String(), nil
}

// BuildEndpoint 按 回环映射 > 局域网直连 > 网关代理 的优先级选真实可达端点。
func BuildEndpoint(o MountOptions) (Endpoint, error) {
	drive, err := NormalizeDrive(o.Drive)
	if err != nil {
		return Endpoint{}, err
	}
	svc := strings.TrimSpace(o.ServiceID)
	if svc == "" {
		svc = DefaultServiceID
	}
	if err := ValidateServiceID(svc); err != nil {
		return Endpoint{}, err
	}
	ep := Endpoint{ServiceID: svc, Drive: drive}
	var raw string
	switch {
	case strings.TrimSpace(o.LocalAddr) != "":
		ep.Mode = "relay"
		raw, err = JoinWebDAVURL(o.LocalAddr, "", false)
	case strings.TrimSpace(o.LANAddr) != "":
		ep.Mode = "lan"
		raw, err = JoinWebDAVURL(o.LANAddr, "", false)
	case strings.TrimSpace(o.Gateway) != "":
		ep.Mode = "gateway"
		raw, err = JoinWebDAVURL(o.Gateway, svc, true)
	default:
		return Endpoint{}, errors.New(
			"缺 WebDAV 来源:给 --local(推荐,先用 imtree-cli --map " + svc +
				"=<端口> 起映射)或 --lan(节点直连地址)或 --gateway(网关 /proxy/ 入口)")
	}
	if err != nil {
		return Endpoint{}, err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Endpoint{}, fmt.Errorf("解析 WebDAV URL: %w", err)
	}
	ep.URL, ep.Host = raw, u.Hostname()
	unc, err := UNCFromWebDAV(raw)
	if err != nil {
		return Endpoint{}, err
	}
	ep.UNC = unc
	return ep, nil
}

// RegOptions .reg 包生成输入(纯数据,便于单测)。
type RegOptions struct {
	Endpoint  Endpoint
	SizeLimit int64
}

// ClampSizeLimit 上限归一到 [1B, 4GiB-1],<=0 取默认 50MB。
func ClampSizeLimit(v int64) int64 {
	if v <= 0 {
		return DefaultSizeLimit
	}
	if v > MaxSizeLimit {
		return MaxSizeLimit
	}
	return v
}

// regMultiSZ 把字符串列表编码成 .reg 的 hex(7) 多字符串:每个 UTF-16LE 串以
// 00 00 结尾,整表再补一个 00 00;字节按 25 个一行折行(行尾反斜杠续行)。
func regMultiSZ(vals []string) string {
	var raw []byte
	for _, s := range vals {
		for _, u := range utf16.Encode([]rune(s)) {
			raw = append(raw, byte(u), byte(u>>8))
		}
		raw = append(raw, 0, 0)
	}
	raw = append(raw, 0, 0)
	var b strings.Builder
	b.WriteString("hex(7):")
	for i, c := range raw {
		if i > 0 {
			b.WriteString(",")
			if i%25 == 0 {
				b.WriteString("\\\r\n  ")
			}
		}
		fmt.Fprintf(&b, "%02x", c)
	}
	return b.String()
}

// sanitizeRegText 删除控制字符(\r、\n、所有 <0x20 与 0x7f)。
// .reg 是逐行文本,端点字段里混入换行就能注入任意注册表行,写出前先净化。
func sanitizeRegText(s string) string {
	for _, r := range s {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			var b strings.Builder
			b.Grow(len(s))
			for _, r := range s {
				if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
					continue
				}
				b.WriteRune(r)
			}
			return b.String()
		}
	}
	return s
}

// RegFileText 生成完整 .reg 文本(Windows Registry Editor 5.00),纯函数:
// ① WebClient 启动类型=2(自动,避免每次手动 sc start);
// ② FileSizeLimitInBytes 放大(clamp 到 4GiB-1);
// ③ BasicAuthLevel=2(允许 http/https 基本认证,回环映射口需要);
// ④ AuthForwardServerList 只列本端点主机(不用通配,断线重连凭据可转发)。
func RegFileText(o RegOptions) string {
	size := ClampSizeLimit(o.SizeLimit)
	ep := o.Endpoint
	host := sanitizeRegText(ep.Host)
	if host == "" {
		host = "localhost"
	}
	drive := sanitizeRegText(ep.Drive)
	if drive == "" {
		drive = DefaultDrive
	}
	svc := sanitizeRegText(ep.ServiceID)
	mode := sanitizeRegText(ep.Mode)
	rawURL := sanitizeRegText(ep.URL)
	unc := sanitizeRegText(ep.UNC)
	var b strings.Builder
	b.WriteString("Windows Registry Editor Version 5.00\r\n\r\n")
	b.WriteString("; imtree WebDAV fallback(davclass=1,generated by imtree-cli mount)\r\n")
	fmt.Fprintf(&b, "; service=%s drive=%s mode=%s\r\n", svc, drive, mode)
	fmt.Fprintf(&b, "; url=%s\r\n", rawURL)
	fmt.Fprintf(&b, "; unc=%s\r\n\r\n", unc)

	fmt.Fprintf(&b, "[%s]\r\n", webClientKey)
	// 2=自动启动;3=手动(出厂)。WebClient 弃用后仍需服务在跑才映射 WebDAV。
	b.WriteString("\"Start\"=dword:00000002\r\n\r\n")

	fmt.Fprintf(&b, "[%s]\r\n", webClientParamsKey)
	fmt.Fprintf(&b, "\"FileSizeLimitInBytes\"=dword:%08x\r\n", size)
	b.WriteString("\"BasicAuthLevel\"=dword:00000002\r\n")
	fmt.Fprintf(&b, "\"AuthForwardServerList\"=%s\r\n", regMultiSZ([]string{host}))
	return b.String()
}

// WriteRegFile 把 .reg 包写到系统临时目录,返回路径(已存在则覆盖)。
func WriteRegFile(ep Endpoint, sizeLimit int64) (string, error) {
	path := filepath.Join(os.TempDir(), regFileName)
	text := RegFileText(RegOptions{Endpoint: ep, SizeLimit: sizeLimit})
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return "", fmt.Errorf("写注册表包失败: %w", err)
	}
	return path, nil
}

// printUnmount 打印挂载状态查看与卸载命令。
func printUnmount(out io.Writer, drive string) {
	fmt.Fprintf(out, "查看挂载: net use %s\n", drive)
	fmt.Fprintf(out, "卸载:     net use %s /delete /y\n", drive)
}

// RunMount 执行挂载:非 Windows 只给等价指引;Windows 先内置映射,
// 失败退 .reg 包 + UNC 形式手动步骤。
func RunMount(o MountOptions, out io.Writer) error {
	ep, err := BuildEndpoint(o)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "服务: %s  模式: %s\nWebDAV URL: %s\nWebClient UNC: %s\n盘符: %s\n",
		ep.ServiceID, ep.Mode, ep.URL, ep.UNC, ep.Drive)
	if ep.Mode == "gateway" {
		fmt.Fprintln(out, "注意: 网关 /proxy/ 入口要 L2 Bearer 凭证,WebDAV 重定向器不会带该头;"+
			"能起本地映射时请改用 --local(imtree-cli --map "+ep.ServiceID+"=<端口>)。")
	}

	if runtime.GOOS != "windows" {
		return fmt.Errorf("mount 只在 Windows 上执行(当前 %s);等价做法:\n"+
			"  rclone mount imtree-%s: ~/imtree --webdav-url=%s --webdav-vendor=other\n"+
			"  或任意 WebDAV 客户端直接打开 %s",
			runtime.GOOS, strings.ReplaceAll(ep.ServiceID, ":", "-"), ep.URL, ep.URL)
	}

	// ① 内置映射:URL 直喂(net use 会经 WebClient 解析)。
	if txt, err := runExec(20*time.Second, "net", "use", ep.Drive, ep.URL, "/persistent:no"); err == nil {
		fmt.Fprintf(out, "挂载成功(URL 形式):\n%s", txt)
		printUnmount(out, ep.Drive)
		return nil
	} else {
		fmt.Fprintf(out, "内置映射(URL)失败: %v\n", err)
	}
	// ② 内置映射:UNC 形式(非标准端口/旧版本只认这个)。
	if txt, err := runExec(20*time.Second, "net", "use", ep.Drive, ep.UNC, "/persistent:no"); err == nil {
		fmt.Fprintf(out, "挂载成功(UNC 形式):\n%s", txt)
		printUnmount(out, ep.Drive)
		return nil
	} else {
		fmt.Fprintf(out, "内置映射(UNC)失败: %v\n", err)
	}

	// ③ fallback:.reg 包 + 手动导入指引(WebClient 未起/端口未放行时走这里)。
	path, werr := WriteRegFile(ep, o.SizeLimit)
	if werr != nil {
		return werr
	}
	fmt.Fprintf(out, "\n已生成 WebClient 注册表包: %s\n", path)
	fmt.Fprintln(out, "以管理员身份依次执行:")
	fmt.Fprintf(out, "  reg import %q\n", path)
	fmt.Fprintln(out, "  sc start webclient")
	fmt.Fprintf(out, "  net use %s %s /persistent:no\n", ep.Drive, ep.UNC)
	fmt.Fprintln(out, "\n仍失败排查: WebClient 服务是否在跑(sc query webclient)、443 端口是否被占用"+
		"(WebClient 依赖 http.sys,443 被 IIS/其他服务占用时退 UNC 的 @SSL@<port> 形式)、"+
		"根 CA 是否已 imtree-cli trust-ca 装入当前用户根。")
	printUnmount(out, ep.Drive)
	return nil
}
