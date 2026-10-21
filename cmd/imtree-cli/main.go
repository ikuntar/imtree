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
	"strings"
	"syscall"

	"imtree/pkg/imtreeclient"
)

func main() {
	if err := dispatch(); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("imtree-cli 退出", "err", err)
		os.Exit(1)
	}
}

// dispatch 子命令路由:mount / trust-ca 走 Windows 挂载体验(Q1),
// 其余(含全部旧 flag 形态)保持原会话映射入口不变。
func dispatch() error {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "mount":
			err = runMount(os.Args[2:])
		case "trust-ca":
			err = runTrustCA(os.Args[2:])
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
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := envOr(*ca, "IMTREE_CA", "")
	if path == "" {
		return errors.New("缺必填:ca/IMTREE_CA(根 CA PEM 路径)")
	}
	return imtreeclient.RunTrustCA(imtreeclient.TrustOptions{CAPath: path, PrintOnly: *printOnly}, os.Stdout)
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
