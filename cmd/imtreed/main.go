// imtreed:imtree 单云节点守护进程入口。
// 生命周期:加载配置 → 打开 store → 初始化 PKI → 起 HTTP/WS 监听(占位)→ 优雅退出。
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"imtree/internal/config"
	"imtree/internal/pki"
	"imtree/internal/store"
)

func main() {
	if err := run(); err != nil {
		slog.Error("imtreed 退出", "err", err)
		os.Exit(1)
	}
}

func run() error {
	// ---- 0. 命令行与日志 ----
	configPath := flag.String("config", "", "配置文件路径(留空则用数据目录下 config.toml 或默认值)")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	// ---- 1. 加载配置(PARAMS.md:水位/配额/TTL 等取值) ----
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	logger.Info("配置加载完成",
		"listen", cfg.ListenAddr,
		"dataDir", cfg.DataDir,
		"quota", cfg.Files.UserQuotaBytes)

	// SchemaDir 兜底:默认相对 "db"(部署约定=二进制旁);CWD 找不到时退到
	// 可执行文件同目录 db/(systemd/任意 cwd 下可跑)。
	if _, err := os.Stat(filepath.Join(cfg.SchemaDir, "schema.sql")); err != nil {
		if exe, e := os.Executable(); e == nil {
			alt := filepath.Join(filepath.Dir(exe), "db")
			if _, err := os.Stat(filepath.Join(alt, "schema.sql")); err == nil {
				cfg.SchemaDir = alt
			}
		}
	}

	// ctx 在收到退出信号后取消,驱动写队列与后台任务收敛
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ---- 2. 打开 SQLite store(WAL + 单写队列;PRAGMA 见 PARAMS Q8) ----
	db, err := store.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	// ---- 3. 初始化 PKI(根 CA 离线加载,叶证书 397 天,见 PARAMS PKI 节) ----
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		return err
	}
	logger.Info("PKI 就绪", "rootFingerprint", ca.RootFingerprint())

	// ---- 4. HTTP/WS 监听(占位路由;协议帧见 PROTOCOL §4.2,后续里程碑接入) ----
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	// TODO(P2): POST /v1/ws WebSocket 升级,接入 PROTOCOL.md 帧编解码
	// TODO(P2): REST 占位 /v1/auth /v1/conv /v1/files(文件状态机见 PARAMS)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("HTTP 监听启动", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	// ---- 5. 优雅退出:SIGINT/SIGTERM → 关 HTTP → 取消 ctx → 关 store ----
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		logger.Info("收到退出信号", "signal", sig.String())
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		logger.Warn("HTTP 优雅关闭超时", "err", err)
	}
	cancel() // 停写队列与后台任务
	logger.Info("imtreed 已退出")
	return nil
}
