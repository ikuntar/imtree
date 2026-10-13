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

	"imtree/internal/clid"
)

func main() {
	if err := run(); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("imtree-cli 退出", "err", err)
		os.Exit(1)
	}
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
	deviceID := flag.String("device", "", "稳定设备号(或 IMTREE_DEVICE_ID,默认 clid)")
	cliMap := flag.String("map", "", "端口映射,逗号分隔,如 node:webdav=18080,node:ssh=2222(或 IMTREE_CLI_MAP)")
	listOnly := flag.Bool("list", false, "只列服务表,不起映射")
	flag.Parse()

	mappings, err := parseMap(envOr(*cliMap, "IMTREE_CLI_MAP", ""))
	if err != nil {
		return fmt.Errorf("解析映射失败: %w", err)
	}

	c := &clid.Client{
		CloudAddr: envOr(*cloudAddr, "IMTREE_CLOUD_ADDR", ""),
		CAPath:    envOr(*caPath, "IMTREE_CA", ""),
		L1Code:    envOr(*l1, "IMTREE_L1", ""),
		DeviceID:  envOr(*deviceID, "IMTREE_DEVICE_ID", ""),
		Mappings:  mappings,
		ListOnly:  *listOnly,
		Logger:    slog.Default(),
	}
	if c.CloudAddr == "" || c.CAPath == "" {
		return errors.New("缺必填:cloud/IMTREE_CLOUD_ADDR 与 ca/IMTREE_CA")
	}
	if c.L1Code == "" {
		return errors.New("缺必填:l1/IMTREE_L1(管理员经 /v1/auth/l1 签发)")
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
