// imtree-cli:小客户端入口(P3 消费件)。
// 口令委托流程:管理员 /v1/auth/l1 签发一次性 L1 码 → 本客户端换 L2 会话
// (Proof.Pubkey 首用绑设备,TV-12)→ 云端服务映射到本地回环端口。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"imtree/pkg/imtreeclient"
)

func main() {
	if err := dispatch(); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("imtree-cli 退出", "err", err)
		os.Exit(1)
	}
}

// dispatch 子命令路由:mount / trust-ca 走 Windows 挂载体验(Q1),
// daemon 是常驻控制面(E-7),其余(含全部旧 flag 形态)保持原会话映射入口不变。
func dispatch() error {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "mount":
			err = runMount(os.Args[2:])
		case "trust-ca":
			err = runTrustCA(os.Args[2:])
		case "daemon":
			err = runDaemon(os.Args[2:])
		default:
			return run()
		}
		if errors.Is(err, flag.ErrHelp) {
			return nil // -h:FlagSet 已打印用法,不算故障
		}
		return err
	}
	return run()
}

// runMount:imtree-cli mount --local 127.0.0.1:18080 --drive W:
func runMount(args []string) error {
	fs := flag.NewFlagSet("mount", flag.ContinueOnError)
	svc := fs.String("svc", "", "服务 id(默认 node:webdav)")
	gateway := fs.String("gateway", "", "网关地址 host[:port] 或 https://host[:port](走 /proxy/<svc>/)")
	local := fs.String("local", "", "已映射的回环地址 host:port(如 127.0.0.1:18080,推荐)")
	lan := fs.String("lan", "", "节点 WebDAV 直连地址 host:port(服务表 node.lan)")
	drive := fs.String("drive", "", "本地盘符(默认 W:)")
	limit := fs.Int64("limit", 0, "WebClient 上传上限字节数(默认 50MB,硬顶 4GiB-1)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return imtreeclient.RunMount(imtreeclient.MountOptions{
		ServiceID: *svc,
		Gateway:   *gateway,
		LocalAddr: *local,
		LANAddr:   *lan,
		Drive:     *drive,
		SizeLimit: *limit,
	}, os.Stdout)
}

// runTrustCA:imtree-cli trust-ca --ca /path/root_ca.crt
func runTrustCA(args []string) error {
	fs := flag.NewFlagSet("trust-ca", flag.ContinueOnError)
	ca := fs.String("ca", "", "根 CA PEM 路径(或 IMTREE_CA)")
	printOnly := fs.Bool("print", false, "只打印导入指引,不修改系统")
	fp := fs.String("fingerprint", "", "根 CA SHA-256 指纹(TOFU 校验;不一致即中止)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := envOr(*ca, "IMTREE_CA", "")
	if path == "" {
		return errors.New("缺必填:ca/IMTREE_CA(根 CA PEM 路径)")
	}
	return imtreeclient.RunTrustCA(imtreeclient.TrustOptions{
		CAPath:      path,
		PrintOnly:   *printOnly,
		Fingerprint: *fp,
		In:          os.Stdin,
	}, os.Stdout)
}

// runDaemon:imtree-cli daemon —— 常驻引擎 + 本机 socket 控制面(E-7)。
//
// 脚本/桌面壳按行收发 JSON 管进程:status / services / map / unmap / stop。
// 进程不背 Go 依赖,只认 socket 路径(默认 $XDG_RUNTIME_DIR/imtree-engine.sock)。
func runDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	cloud := fs.String("cloud", "", "云端帧地址 host:port(或 IMTREE_CLOUD_ADDR)")
	ca := fs.String("ca", "", "根 CA PEM 路径(或 IMTREE_CA)")
	state := fs.String("state", "", "引擎状态文件(或 IMTREE_STATE;留空=仅内存)")
	sock := fs.String("sock", "", "控制面:unix socket 路径或 tcp:127.0.0.1:0(或 IMTREE_SOCK)")
	l1 := fs.String("l1", "", "一次性 L1 码(或 IMTREE_L1;--state 已有 refresh 时可省)")
	device := fs.String("device", "", "稳定设备号(或 IMTREE_DEVICE_ID)")
	parentPID := fs.Int("parent-pid", 0, "父进程看门(0=关;或 IMTREE_PARENT_PID):父进程消失后引擎自行退出")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := imtreeclient.Config{
		CloudAddr: envOr(*cloud, "IMTREE_CLOUD_ADDR", ""),
		CAPath:    envOr(*ca, "IMTREE_CA", ""),
		Store:     stateStore(envOr(*state, "IMTREE_STATE", "")),
		L1Code:    envOr(*l1, "IMTREE_L1", ""),
		DeviceID:  envOr(*device, "IMTREE_DEVICE_ID", ""),
		Logger:    slog.Default(),
		// 引擎事件转 slog(留痕在日志):不给 OnEvent 时引擎会往 stdout 打人读文本,
		// 会污染「地址 + PID」那一行——守护模式下 stdout 只留给地址,便于脚本抓。
		ParentPID: envInt(*parentPID, "IMTREE_PARENT_PID"),
		OnEvent: func(ev imtreeclient.Event) {
			slog.Info("引擎事件", "kind", ev.Kind, "state", ev.State, "service", ev.ServiceID,
				"local_addr", ev.LocalAddr, "reason", ev.Reason)
		},
	}
	if cfg.CloudAddr == "" || cfg.CAPath == "" {
		return errors.New("缺必填:cloud/IMTREE_CLOUD_ADDR 与 ca/IMTREE_CA")
	}
	// 与主命令同一口径:有 --state 且已存 refresh 就不强制 L1(首启仍需一次)。
	if cfg.L1Code == "" && !storeHasRefresh(cfg.Store) {
		return errors.New("缺必填:l1/IMTREE_L1(首次登录用;已有 --state 里的 refresh 可省略)")
	}

	d, err := imtreeclient.NewDaemon(cfg, envOr(*sock, "IMTREE_SOCK", defaultSockPath()))
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		sig := <-sigCh
		slog.Info("收到退出信号", "signal", sig.String())
		cancel()
	}()

	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	// 地址必须等 Run 绑定完才有(sock 用 tcp:...:0 时端口由内核分配);打一行
	// 「地址 + PID」给脚本抓。Run 提前失败(bind 失败/路径被占)则把错误原样上抛。
	addr, runErr, ready := awaitAddr(d, done, 3*time.Second)
	if runErr != nil {
		return runErr
	}
	if ready {
		fmt.Printf("imtree-engine 监听 %s (pid %d)\n", addr, os.Getpid())
	}
	return <-done
}

// awaitAddr 等控制面绑定完成(10ms 轮询,最多 timeout)。
// Run 先退出时返回其错误;超时返回 ready=false(极端慢机器:不打印地址,继续等)。
func awaitAddr(d *imtreeclient.Daemon, done <-chan error, timeout time.Duration) (addr string, err error, ready bool) {
	deadline := time.After(timeout)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if a := d.Addr(); a != "" {
			return a, nil, true
		}
		select {
		case err := <-done:
			return "", err, false
		case <-tick.C:
		case <-deadline:
			return "", nil, false
		}
	}
}

// defaultSockPath 控制面默认位置:$XDG_RUNTIME_DIR(用户私有 0700 目录)优先,
// 无则 /tmp/imtree-engine-<uid>.sock(权限靠 daemon 建 socket 后 chmod 0600)。
func defaultSockPath() string {
	if runtime.GOOS == "windows" {
		// Windows 默认走命名管道(go-winio,ACL 只给当前用户);用用户名做后缀,
		// 同一用户重复启动会撞名 → 明确报「已有实例占用」,不会静默开第二份。
		who := os.Getenv("USERNAME")
		if who == "" {
			who = "default"
		}
		return `\\.\pipe\imtree-engine-` + who
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "imtree-engine.sock")
	}
	uid := os.Getuid()
	if uid < 0 { // 无 uid 语义的其他平台:用 pid 区分
		uid = os.Getpid()
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("imtree-engine-%d.sock", uid))
}

// storeHasRefresh 判断状态文件里是否已有可续期的 refresh(有则本次无需 L1)。
// 读失败按「无」处理:宁可要求重贴 L1,也不带着坏状态去撞服务端。
func storeHasRefresh(st imtreeclient.StateStore) bool {
	if st == nil {
		return false
	}
	s, err := st.Load()
	if err != nil || s == nil {
		return false
	}
	return s.Refresh != ""
}

// envInt 整数环境变量兜底:flag>0 直接用,否则读 IMTREE_*,解析失败按 0(关闭)。
func envInt(flagVal int, envKey string) int {
	if flagVal > 0 {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// envOr 环境变量兜底:flag 留空取 IMTREE_*,再留空取 def。
func envOr(flagVal, envKey, def string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return def
}

func run() error {
	cloudAddr := flag.String("cloud", "", "云端帧地址 host:port(或 IMTREE_CLOUD_ADDR)")
	caPath := flag.String("ca", "", "根 CA PEM 路径(或 IMTREE_CA)")
	l1 := flag.String("l1", "", "一次性 L1 码(或 IMTREE_L1)")
	deviceID := flag.String("device", "", "稳定设备号(或 IMTREE_DEVICE_ID;留空则从 --state 恢复,再空则生成 eng-<hex16>)")
	statePath := flag.String("state", "", "引擎状态文件(或 IMTREE_STATE;给定时持久化设备号/私钥/refresh,留空=仅内存)")
	cliMap := flag.String("map", "", "端口映射,逗号分隔,如 node:webdav=18080,node:ssh=2222(或 IMTREE_CLI_MAP)")
	listOnly := flag.Bool("list", false, "只列服务表,不起映射")
	flag.Parse()

	mappings, err := parseMap(envOr(*cliMap, "IMTREE_CLI_MAP", ""))
	if err != nil {
		return fmt.Errorf("解析映射失败: %w", err)
	}

	c := &imtreeclient.Client{
		CloudAddr: envOr(*cloudAddr, "IMTREE_CLOUD_ADDR", ""),
		CAPath:    envOr(*caPath, "IMTREE_CA", ""),
		Store:     stateStore(envOr(*statePath, "IMTREE_STATE", "")),
		L1Code:    envOr(*l1, "IMTREE_L1", ""),
		DeviceID:  envOr(*deviceID, "IMTREE_DEVICE_ID", ""),
		Mappings:  mappings,
		ListOnly:  *listOnly,
		Logger:    slog.Default(),
	}
	if c.CloudAddr == "" || c.CAPath == "" {
		return errors.New("缺必填:cloud/IMTREE_CLOUD_ADDR 与 ca/IMTREE_CA")
	}
	if c.L1Code == "" && !storeHasRefresh(c.Store) {
		return errors.New("缺必填:l1/IMTREE_L1(首次登录用;已有 --state 里的 refresh 可省略)")
	}
	if !*listOnly && len(mappings) == 0 {
		return errors.New("缺映射:map/IMTREE_CLI_MAP(或用 --list 只列服务)")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		slog.Info("收到退出信号", "signal", sig.String())
		cancel()
	}()

	err = c.Run(ctx)
	if errors.Is(err, context.Canceled) {
		slog.Info("imtree-cli 已优雅退出")
		return nil
	}
	return err
}

// stateStore 状态持久面:路径非空给 FileStore,否则 nil(仅内存,重启丢 refresh)。
func stateStore(path string) imtreeclient.StateStore {
	if path == "" {
		return nil
	}
	return imtreeclient.FileStore{Path: path}
}

// parseMap "node:webdav=18080,node:ssh=2222" → map。
func parseMap(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("非法映射项 %q(期望 service_id=本地端口)", pair)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}
