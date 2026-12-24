// Package nodecore 提供可嵌入的 imtree 资源节点封装(App/客户端进程内启动节点)。
// 公开 API 仅使用原生类型;NodeCore/共享目录生命周期由 Run/Stop 统一管理。
//
// 本包只导出原生类型,不泄露 internal/* 类型;内部装配 internal/noded.NodeCore
// 与 internal/sharewebdav。配置在 New 时复制并冻结,之后运行期只读。
package nodecore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"imtree/internal/frame"
	"imtree/internal/noded"
	"imtree/internal/sharewebdav"
)

const (
	defaultShareListenAddr = "127.0.0.1:0"
	shareReadyTimeout      = 3 * time.Second
	shareShutdownTimeout   = 6 * time.Second
)

// Service 显式声明的本地服务(纯原生类型)。
type Service struct {
	ID            string
	Name          string
	Proto         string
	LocalAddr     string
	BindConv      string
	RequiredScope string
	Access        string
	DirectHint    string
	Desc          string
	LanAddr       string
}

// Share 本地共享目录声明。Path 必须为已存在的绝对目录路径。
type Share struct {
	Name     string
	Path     string
	BindConv string
	ReadOnly bool
}

// LanRelay 节点 LAN 转发入口配置(opt-in)。证书优先使用内存 PEM(成对)。
type LanRelay struct {
	Listen    string
	Advertise string
	CertPEM   []byte
	KeyPEM    []byte
	CertPath  string
	KeyPath   string
}

// Config 节点装配配置。New 会复制其中的切片/字符串并冻结为内部只读配置;
// 调用方在 New 后修改 Config 不会影响已创建的 Node。
type Config struct {
	CloudAddr string
	CAPEM     []byte
	CAPath    string
	NodeID    string
	Owner     string

	ClientCertPEM  []byte
	ClientKeyPEM   []byte
	ClientCertPath string
	ClientKeyPath  string

	Services []Service
	Shares   []Share
	LanRelay *LanRelay
	OnState  func(State)
}

// State 节点隧道连接状态快照(与 internal/noded.State 同构,不泄露 internal 类型)。
type State struct {
	Connected bool
	LastErr   string
}

// Node 一个已装配的节点实例。New 时启动并绑定所有共享目录 WebDAV;
// Run/Start 启动与云端的隧道;Stop 取消运行并关闭全部共享目录(并发安全、幂等)。
type Node struct {
	core *noded.NodeCore

	shareCtx    context.Context
	shareCancel context.CancelFunc
	shares      []*shareRuntime
	stopOnce    sync.Once

	mu        sync.Mutex
	stopped   bool
	running   bool
	runCancel context.CancelFunc
	runDone   chan struct{}
}

// shareRuntime 一条共享目录 WebDAV 运行实例(New 启动,Stop 关闭)。
type shareRuntime struct {
	srv   *sharewebdav.Server
	done  chan struct{}
	errCh chan error
}

// New 校验配置、启动并绑定所有共享目录 WebDAV,装配 NodeCore。
// 返回时共享目录已就绪并可被本节点隧道桥接;隧道连接由 Run/Start 建立。
func New(cfg Config) (*Node, error) {
	cloudAddr := strings.TrimSpace(cfg.CloudAddr)
	if cloudAddr == "" {
		return nil, errors.New("nodecore: CloudAddr 不能为空")
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if !validNodeID(nodeID) {
		return nil, fmt.Errorf("nodecore: NodeID %q 非法(须 1..59 位小写字母/数字/连字符)", cfg.NodeID)
	}
	owner := strings.TrimSpace(cfg.Owner)
	if owner == "" {
		return nil, errors.New("nodecore: Owner 不能为空(须为真实账号)")
	}
	if len(cfg.CAPEM) == 0 && strings.TrimSpace(cfg.CAPath) == "" {
		return nil, errors.New("nodecore: 根 CA 未配置(CAPEM 与 CAPath 均为空)")
	}

	// 客户端证书:PEM 成对优先;否则路径成对;必须成对提供。
	pemCertSet := len(cfg.ClientCertPEM) > 0 || len(cfg.ClientKeyPEM) > 0
	certPath := strings.TrimSpace(cfg.ClientCertPath)
	keyPath := strings.TrimSpace(cfg.ClientKeyPath)
	pathCertSet := certPath != "" || keyPath != ""
	switch {
	case pemCertSet:
		if len(cfg.ClientCertPEM) == 0 || len(cfg.ClientKeyPEM) == 0 {
			return nil, errors.New("nodecore: ClientCertPEM 与 ClientKeyPEM 必须成对提供")
		}
	case pathCertSet:
		if certPath == "" || keyPath == "" {
			return nil, errors.New("nodecore: ClientCertPath 与 ClientKeyPath 必须成对提供")
		}
	default:
		return nil, errors.New("nodecore: 客户端证书未配置(须 ClientCertPEM+ClientKeyPEM 或 ClientCertPath+ClientKeyPath 成对提供)")
	}

	services := make(map[string]string, len(cfg.Services)+len(cfg.Shares))
	svcProto := make(map[string]string)
	svcLan := make(map[string]string)
	svcBinds := make(map[string]string)
	svcMeta := make(map[string]noded.SvcMeta)

	for i, s := range cfg.Services {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			return nil, fmt.Errorf("nodecore: services 第 %d 项 ID 不能为空", i+1)
		}
		if _, dup := services[id]; dup {
			return nil, fmt.Errorf("nodecore: services 第 %d 项 ID %q 重复", i+1, id)
		}
		services[id] = strings.TrimSpace(s.LocalAddr)
		if proto := strings.TrimSpace(s.Proto); proto != "" {
			svcProto[id] = proto
		}
		if lan := strings.TrimSpace(s.LanAddr); lan != "" {
			svcLan[id] = lan
		}
		if bind := strings.TrimSpace(s.BindConv); bind != "" {
			svcBinds[id] = bind
		}
		meta := noded.SvcMeta{
			Name:          strings.TrimSpace(s.Name),
			RequiredScope: strings.TrimSpace(s.RequiredScope),
			Access:        strings.TrimSpace(s.Access),
			DirectHint:    strings.TrimSpace(s.DirectHint),
			Desc:          strings.TrimSpace(s.Desc),
		}
		if meta != (noded.SvcMeta{}) {
			svcMeta[id] = meta
		}
	}

	// 共享目录:先完成全部校验再启动任何 WebDAV 服务(避免半启动泄漏)。
	type shareSpec struct {
		name, path, bindConv string
		readOnly             bool
	}
	shareSpecs := make([]shareSpec, 0, len(cfg.Shares))
	seenShare := make(map[string]bool, len(cfg.Shares))
	for i, sh := range cfg.Shares {
		name := strings.TrimSpace(sh.Name)
		if name == "" {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项 Name 不能为空", i+1)
		}
		if seenShare[name] {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项 Name %q 重复", i+1, name)
		}
		seenShare[name] = true
		path := strings.TrimSpace(sh.Path)
		if path == "" {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项 Path 不能为空", i+1)
		}
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项 Path 必须为绝对路径: %q", i+1, path)
		}
		fi, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项 Path %q 不可用: %w", i+1, path, err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项 Path %q 不是目录", i+1, path)
		}
		shareID := "share:" + nodeID + ":" + name
		if _, dup := services[shareID]; dup {
			return nil, fmt.Errorf("nodecore: shares 第 %d 项服务 ID %q 与已有服务冲突", i+1, shareID)
		}
		shareSpecs = append(shareSpecs, shareSpec{
			name: name, path: path, bindConv: strings.TrimSpace(sh.BindConv), readOnly: sh.ReadOnly,
		})
	}
	if len(services) == 0 && len(shareSpecs) == 0 {
		return nil, errors.New("nodecore: 未配置可注册的服务或共享目录")
	}

	shareCtx, shareCancel := context.WithCancel(context.Background())
	n := &Node{shareCtx: shareCtx, shareCancel: shareCancel}

	sharesDecl := make([]frame.SvcShare, 0, len(shareSpecs))
	for _, sp := range shareSpecs {
		bound, err := n.startShare(sp.path, sp.readOnly)
		if err != nil {
			n.abortNew()
			return nil, fmt.Errorf("nodecore: 共享目录 %q 启动失败: %w", sp.name, err)
		}
		shareID := "share:" + nodeID + ":" + sp.name
		services[shareID] = bound
		svcProto[shareID] = "tcp"
		if sp.bindConv != "" {
			svcBinds[shareID] = sp.bindConv
		}
		svcMeta[shareID] = noded.SvcMeta{Name: sp.name}
		sharesDecl = append(sharesDecl, frame.SvcShare{
			Name: sp.name, Path: sp.path, BindConv: sp.bindConv,
		})
	}

	core := &noded.NodeCore{
		CloudAddr:      cloudAddr,
		CAPEM:          cloneBytes(cfg.CAPEM),
		CAPath:         strings.TrimSpace(cfg.CAPath),
		NodeID:         nodeID,
		Owner:          owner,
		Services:       services,
		SvcProto:       svcProto,
		SVCLan:         svcLan,
		SvcBinds:       svcBinds,
		SvcShares:      sharesDecl,
		SvcMeta:        svcMeta,
		ClientCertPEM:  cloneBytes(cfg.ClientCertPEM),
		ClientKeyPEM:   cloneBytes(cfg.ClientKeyPEM),
		ClientCertPath: certPath,
		ClientKeyPath:  keyPath,
	}
	if cfg.LanRelay != nil {
		lr := cfg.LanRelay
		core.LanRelayListen = strings.TrimSpace(lr.Listen)
		core.LanRelayAdvertise = strings.TrimSpace(lr.Advertise)
		core.LanRelayCertPEM = cloneBytes(lr.CertPEM)
		core.LanRelayKeyPEM = cloneBytes(lr.KeyPEM)
		core.LanRelayCertPath = strings.TrimSpace(lr.CertPath)
		core.LanRelayKeyPath = strings.TrimSpace(lr.KeyPath)
	}
	if cfg.OnState != nil {
		cb := cfg.OnState
		core.SetOnStateChange(func(s noded.State) {
			cb(State{Connected: s.Connected, LastErr: s.LastErr})
		})
	}
	n.core = core
	return n, nil
}

// Run 阻塞运行节点隧道,直到 ctx 取消或遇到不可重试错误。
// 调用方自己 cancel ctx 时返回 ctx.Err();Stop 触发的优雅停止返回 nil。
// 退出时自动取消并关闭全部共享目录 WebDAV,不遗留后台 goroutine。
func (n *Node) Run(ctx context.Context) error {
	runCtx, cancel, unlink, done, err := n.beginRun(ctx)
	if err != nil {
		return err
	}
	return n.runCore(ctx, runCtx, cancel, unlink, done)
}

// Start 便捷启动:后台运行 Run 并立即返回;用 Stop 停止。
func (n *Node) Start(ctx context.Context) error {
	runCtx, cancel, unlink, done, err := n.beginRun(ctx)
	if err != nil {
		return err
	}
	go func() {
		_ = n.runCore(ctx, runCtx, cancel, unlink, done)
	}()
	return nil
}

// Stop 取消节点运行并关闭所有共享目录 WebDAV(并发安全、可多次调用)。
// 若后台 Run 尚未退出则等待其结束;ctx 超时返回 ctx.Err()。
// Stop 后的 Node 不可再次 Run/Start(需重新 New)。
func (n *Node) Stop(ctx context.Context) error {
	if n == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	n.mu.Lock()
	n.stopped = true
	cancel := n.runCancel
	done := n.runDone
	n.mu.Unlock()

	if n.shareCancel != nil {
		n.shareCancel()
	}
	if cancel != nil {
		cancel()
	}
	if done != nil {
		// 已完成则直接幂等返回 nil,不受已取消 ctx 影响。
		select {
		case <-done:
		default:
			select {
			case <-done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return n.closeShares(ctx)
}

// State 返回当前隧道连接状态快照(并发安全)。
func (n *Node) State() State {
	if n == nil || n.core == nil {
		return State{}
	}
	s := n.core.State()
	return State{Connected: s.Connected, LastErr: s.LastErr}
}

// beginRun 单次运行进入栅栏:拒绝重入与已停止节点。
func (n *Node) beginRun(ctx context.Context) (context.Context, context.CancelFunc, func() bool, chan struct{}, error) {
	if n == nil || n.core == nil {
		return nil, nil, nil, nil, errors.New("nodecore: Node 未初始化")
	}
	if ctx == nil {
		return nil, nil, nil, nil, errors.New("nodecore: ctx 不能为空")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped || n.shareCtx == nil || n.shareCtx.Err() != nil {
		return nil, nil, nil, nil, errors.New("nodecore: 节点已停止,禁止再次运行")
	}
	if n.running {
		return nil, nil, nil, nil, errors.New("nodecore: Node 已在运行,禁止重入")
	}
	runCtx, cancel := context.WithCancel(ctx)
	// Stop/共享目录 ctx 取消时联动取消隧道运行 ctx。
	unlink := context.AfterFunc(n.shareCtx, cancel)
	done := make(chan struct{})
	n.running = true
	n.runCancel = cancel
	n.runDone = done
	return runCtx, cancel, unlink, done, nil
}

// runCore 执行 NodeCore.Run,并在退出时清理所有共享目录与运行状态。
func (n *Node) runCore(callerCtx, runCtx context.Context, cancel context.CancelFunc, unlink func() bool, done chan struct{}) error {
	defer func() {
		cancel()
		if unlink != nil {
			unlink()
		}
		if n.shareCancel != nil {
			n.shareCancel()
		}
		shCtx, shCancel := context.WithTimeout(context.Background(), shareShutdownTimeout)
		_ = n.closeShares(shCtx)
		shCancel()
		n.mu.Lock()
		n.running = false
		n.runCancel = nil
		n.mu.Unlock()
		close(done)
	}()

	err := n.core.Run(runCtx)
	if callerCtx.Err() != nil {
		return callerCtx.Err()
	}
	if n.shareCtx.Err() != nil && (err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return nil
	}
	return err
}

// startShare 在 127.0.0.1:0 启动一条共享目录 WebDAV 并等待监听就绪。
func (n *Node) startShare(path string, readOnly bool) (string, error) {
	srv := sharewebdav.New(path, defaultShareListenAddr)
	srv.SetReadOnly(readOnly)
	rt := &shareRuntime{
		srv:   &srv,
		done:  make(chan struct{}),
		errCh: make(chan error, 1),
	}
	n.shares = append(n.shares, rt)
	ctx := n.shareCtx
	go func() {
		defer close(rt.done)
		if err := srv.Run(ctx); err != nil {
			select {
			case rt.errCh <- err:
			default:
			}
		}
	}()
	return waitShareReady(ctx, rt)
}

// waitShareReady 轮询 BoundAddr 最多 3s;失败/提前退出立即返回。
func waitShareReady(ctx context.Context, rt *shareRuntime) (string, error) {
	deadline := time.NewTimer(shareReadyTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if bound := rt.srv.BoundAddr(); bound != "" {
			return bound, nil
		}
		select {
		case err := <-rt.errCh:
			if err != nil {
				return "", err
			}
		case <-rt.done:
			select {
			case err := <-rt.errCh:
				if err != nil {
					return "", err
				}
			default:
			}
			return "", errors.New("WebDAV 服务提前退出")
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", errors.New("WebDAV 监听未就绪(3s)")
		case <-tick.C:
		}
	}
}

// closeShares 幂等关闭全部共享目录 WebDAV 并等待其 Run 退出;ctx 超时返回 ctx.Err()。
func (n *Node) closeShares(ctx context.Context) error {
	if n == nil || len(n.shares) == 0 {
		return nil
	}
	n.stopOnce.Do(func() {
		for _, rt := range n.shares {
			if rt.srv != nil {
				_ = rt.srv.Shutdown()
			}
		}
	})
	for _, rt := range n.shares {
		select {
		case <-rt.done:
			continue
		default:
		}
		select {
		case <-rt.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// abortNew New 失败路径清理已启动的共享目录。
func (n *Node) abortNew() {
	if n.shareCancel != nil {
		n.shareCancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), shareShutdownTimeout)
	defer cancel()
	_ = n.closeShares(ctx)
}

// validNodeID 本地校验节点 ID:1..59 字节,仅小写字母/数字/连字符。
func validNodeID(id string) bool {
	if len(id) == 0 || len(id) > 59 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// cloneBytes 复制字节切片(空/ nil 统一返回 nil),隔离调用方后续修改。
func cloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
