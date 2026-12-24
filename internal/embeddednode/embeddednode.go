// Package embeddednode:imtreed 同进程内置资源节点的装配层(DESIGN §8「内置资源节点」)。
//
// 复用既有模块,不新造服务注册/暴露通路:
//   - internal/noded.NodeCore:隧道接入、AUTH、SVC_REG 全量注册、TCP/UDP 本地桥接、
//     心跳与断线退避;
//   - internal/sharewebdav:共享目录 WebDAV 服务(由配置 webdav.root 触发);
//   - 云端 internal/services + store 注册表:照常经本机 node_addr(:8445)走 mTLS
//     标准协议注册,不直写内存注册表/DB(保留 nodes.tunnel_status、心跳离线、
//     节点级限速、属主归属与审计语义)。
//
// 同局域网转发口径:
//   - 每个服务默认 direct_hint=relay(云端中继);内嵌节点与云同机时中继只多走
//     一段本机回环,不绕公网;
//   - svc_lan_map 显式声明某服务的局域网可达地址才通告 direct_hint=lan;本地服务
//     必须真的监听该非回环地址(WebDAV 默认仅回环,须 allow_nonloopback=true),
//     否则客户端直传失败会按协议回落 relay(ERR_DIRECT_FAILED)。
package embeddednode

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"imtree/internal/config"
	"imtree/internal/frame"
	"imtree/internal/noded"
	"imtree/internal/sharewebdav"
)

const (
	// DefaultWebDAVAddr 内置共享目录默认监听(仅回环、随机端口)。
	DefaultWebDAVAddr = "127.0.0.1:0"
	// webdavReadyTimeout WebDAV 监听就绪等待上限(与 imtree-node 启动轮询一致)。
	webdavReadyTimeout = 3 * time.Second
)

// Options 启动内置节点所需依赖(由 imtreed 装配:证书路径、本机拨号地址、属主)。
// 节点身份=mTLS 客户端证书(CN=id),不再携带用户名/口令。
type Options struct {
	Node             config.EmbeddedNode // Node.Owner=解析后的真实属主 uid(启动前由 imtreed 填)
	CloudAddr        string              // 本机节点隧道拨号地址(如 127.0.0.1:8445)
	CAPath           string              // 根 CA PEM(节点 pin 根)
	CertFile         string              // 节点客户端叶 PEM(ClientAuth)
	KeyFile          string              // 节点客户端叶私钥 PEM(0600)
	LanRelayCertFile string              // LAN 转发入口 TLS 服务端证书 PEM(ServerAuth-only,CN/DNS=id)
	LanRelayKeyFile  string              // LAN 转发入口 TLS 服务端私钥 PEM(0600)
	Logger           *slog.Logger
}

// Node 一个已启动的内置节点实例;Stop 取消并等待隧道/WebDAV 收敛(幂等)。
type Node struct {
	log    *slog.Logger
	nodeID string
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
}

// Start 按配置启动内置节点:
//  1. webdav.root 非空 → 先起内置 WebDAV 并拿到实际监听地址,自动登记为 node:webdav;
//  2. 组装 NodeCore(Services/SVCLan/SvcBinds/SvcShares)→ 后台 Run。
//
// 返回时已确认 WebDAV 就绪;隧道注册在后台完成(NodeCore 自带退避重连)。
func Start(parent context.Context, opts Options) (*Node, error) {
	if strings.TrimSpace(opts.CloudAddr) == "" {
		return nil, errors.New("embeddednode: CloudAddr 不能为空")
	}
	if strings.TrimSpace(opts.CAPath) == "" {
		return nil, errors.New("embeddednode: CAPath 不能为空")
	}
	id := strings.TrimSpace(opts.Node.ID)
	if id == "" {
		id = "embedded"
	}
	owner := strings.TrimSpace(opts.Node.Owner)
	if owner == "" {
		return nil, errors.New("embeddednode: 节点资源属主 Owner 不能为空(须为真实账号 id)")
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}

	// LAN 转发入口(opt-in):启用时映射到 NodeCore;缺关键路径直接启动失败。
	var lanListen, lanAdvertise, lanCert, lanKey string
	if lr := opts.Node.LanRelay; lr != nil && lr.Enabled {
		lanListen = strings.TrimSpace(lr.Listen)
		lanAdvertise = strings.TrimSpace(lr.Advertise)
		lanCert = strings.TrimSpace(opts.LanRelayCertFile)
		lanKey = strings.TrimSpace(opts.LanRelayKeyFile)
		if lanListen == "" {
			return nil, errors.New("embeddednode: node.lan_relay.listen 不能为空")
		}
		if lanAdvertise == "" {
			lanAdvertise = deriveEmbeddedLanAdvertise(lanListen)
			if lanAdvertise == "" {
				return nil, errors.New("embeddednode: node.lan_relay.advertise 不能为空(listen 主机为空/通配,无法推导)")
			}
		}
		if lanCert == "" || lanKey == "" {
			return nil, errors.New("embeddednode: LAN 转发入口已启用但缺少服务端证书/私钥路径")
		}
	}

	ctx, cancel := context.WithCancel(parent)
	n := &Node{log: log, nodeID: id, cancel: cancel}

	// 服务映射副本:启动内置 WebDAV 后再补 node:webdav,不改调用方配置。
	services := make(map[string]string, len(opts.Node.Services)+1)
	for rawID, rawAddr := range opts.Node.Services {
		svcID, addr := strings.TrimSpace(rawID), strings.TrimSpace(rawAddr)
		if svcID == "" || addr == "" {
			cancel()
			return nil, fmt.Errorf("embeddednode: 非法服务映射 %q=%q", rawID, rawAddr)
		}
		services[svcID] = addr
	}

	if w := opts.Node.WebDAV; w != nil && strings.TrimSpace(w.Root) != "" {
		root := strings.TrimSpace(w.Root)
		addr := strings.TrimSpace(w.Addr)
		if addr == "" {
			addr = DefaultWebDAVAddr
		}
		d := sharewebdav.New(root, addr)
		d.SetReadOnly(w.ReadOnly)
		if w.AllowNonLoopback {
			d.SetAllowNonLoopback(true)
			log.Warn("内置节点 WebDAV 允许非回环绑定(服务零鉴权,安全边界依赖上层流平面)", "addr", addr)
		}
		errCh := make(chan error, 1)
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			if err := d.Run(ctx); err != nil && ctx.Err() == nil {
				log.Warn("内置节点 WebDAV 退出", "err", err)
				select {
				case errCh <- err:
				default:
				}
			}
		}()
		bound, err := waitWebDAV(ctx, &d, errCh)
		if err != nil {
			cancel()
			n.wg.Wait()
			return nil, err
		}
		services["node:webdav"] = bound
		log.Info("内置节点共享目录就绪", "root", root, "addr", bound, "readOnly", w.ReadOnly)
		if lan := strings.TrimSpace(opts.Node.SVCLan["node:webdav"]); lan != "" && !w.AllowNonLoopback {
			log.Warn("node.svc_lan_map 宣告了 node:webdav 直传地址,但本地 WebDAV 仅绑回环(allow_nonloopback=false);同局域网客户端直传将失败并回落 relay",
				"lan", lan, "addr", bound)
		}
	}

	shares := make([]frame.SvcShare, 0, len(opts.Node.Shares))
	for i, s := range opts.Node.Shares {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			cancel()
			n.wg.Wait()
			return nil, fmt.Errorf("embeddednode: shares 第 %d 项 name 为空", i+1)
		}
		shares = append(shares, frame.SvcShare{
			Name:     name,
			Path:     strings.TrimSpace(s.Path),
			BindConv: strings.TrimSpace(s.BindConv),
		})
	}
	if len(services) == 0 && len(shares) == 0 {
		cancel()
		n.wg.Wait()
		return nil, errors.New("embeddednode: 未配置可注册的服务或共享目录")
	}

	core := &noded.NodeCore{
		CloudAddr:         opts.CloudAddr,
		CAPath:            opts.CAPath,
		NodeID:            id,
		Owner:             owner,
		ClientCertPath:    opts.CertFile,
		ClientKeyPath:     opts.KeyFile,
		LanRelayListen:    lanListen,
		LanRelayAdvertise: lanAdvertise,
		LanRelayCertPath:  lanCert,
		LanRelayKeyPath:   lanKey,
		Services:          services,
		SVCLan:            cloneStrings(opts.Node.SVCLan),
		SvcBinds:          cloneStrings(opts.Node.SvcBinds),
		SvcShares:         shares,
		Logger:            log,
	}
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		if err := core.Run(ctx); err != nil && ctx.Err() == nil {
			log.Warn("内置节点隧道退出", "node_id", id, "err", err)
		}
	}()
	return n, nil
}

// Stop 取消内置节点并等待隧道/WebDAV 退出(幂等;应在关闭 store 之前调用)。
func (n *Node) Stop() {
	if n == nil {
		return
	}
	n.once.Do(n.cancel)
	n.wg.Wait()
}

// waitWebDAV 轮询实际监听地址直到就绪;启动期监听失败立即返回 stderr 错误。
func waitWebDAV(ctx context.Context, s *sharewebdav.Server, errCh <-chan error) (string, error) {
	deadline := time.NewTimer(webdavReadyTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if bound := s.BoundAddr(); bound != "" {
			return bound, nil
		}
		select {
		case err := <-errCh:
			return "", fmt.Errorf("embeddednode: 内置 WebDAV 启动失败: %w", err)
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", errors.New("embeddednode: 内置 WebDAV 监听未就绪(3s)")
		case <-tick.C:
		}
	}
}

func cloneStrings(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// deriveEmbeddedLanAdvertise 由 listen 推导 advertise:listen 主机为空/未指定
// 通配地址时不可推导(返回空);其余原样作为 advertise。
func deriveEmbeddedLanAdvertise(listen string) string {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsUnspecified() {
		return ""
	}
	return listen
}
