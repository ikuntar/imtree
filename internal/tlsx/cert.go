// Package tlsx:浏览器 HTTPS 口的外部证书加载与热加载。
//
// 背景(前端第三批 #10):ECS 不买域名,改用 Let's Encrypt 的 IP 地址证书
// (shortlived 档,约 6 天有效,须每 2–3 天换一次)。外部证书**只作用于浏览器
// 访问的 HTTPS 口**:帧口(8444)与节点口(8445)继续用 pki 自产 CA 签的叶证书
// ——原生端 pin 根 CA 的 SPKI、节点口还有 mTLS,换成公共证书会直接断链。
//
// 热加载策略:每次握手 stat 两个文件(mtime+size 组成的指纹),指纹变了才读盘
// 重载;重载失败保留上一份可用证书,只记日志,不中断服务——已在飞的连接不受
// 影响,新连接继续用旧证书,等文件下次变化再试。
package tlsx

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	reloadBackoffBase = time.Second
	reloadBackoffMax  = 30 * time.Second
)

// Reloader 持有当前可用的外部证书,并在证书文件变化时原子替换。
// 零值不可用,须经 NewReloader 构造。
type Reloader struct {
	certFile string
	keyFile  string
	nowFn    func() time.Time

	// cur 指向不可变的 certificateState;握手热路径只做一次原子读,
	// 永不读到「半份证书」(证书与指纹同属一个快照,整体替换)。
	cur atomic.Pointer[certificateState]
	// reloadMu 串行化重载(并发握手同时发现文件变化时只读一次盘、只记一次日志)。
	reloadMu sync.Mutex
}

// certificateState 一份「证书 + 产生它的文件指纹」快照,整体原子替换。
type certificateState struct {
	cert      *tls.Certificate // 当前服务的证书(加载后不再修改,可安全并发共享)
	fileFP    string           // 证书/私钥文件指纹(mtime+size),判断是否需要重载
	certFP    string           // 叶证书 DER 的 SHA-256 hex(日志/healthz 用)
	lastErr   error            // 最近一次重载失败原因(nil=上次重载成功)
	failCount int              // 连续失败次数(退避重试用)
	retryAt   time.Time        // 下次允许退避重试时刻
}

// NewReloader 构造外部证书加载器并**立即加载一次**:文件缺失、PEM 非法、
// 证书与私钥不匹配都在此返回错误(fail fast,不静默回落到自签叶——配错了
// 必须让运维在启动时就看见,而不是上线后浏览器告警)。
func NewReloader(certFile, keyFile string) (*Reloader, error) {
	certFile, keyFile = strings.TrimSpace(certFile), strings.TrimSpace(keyFile)
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("tlsx: 外部证书须同时配置证书与私钥(cert=%q, key=%q)", certFile, keyFile)
	}
	r := &Reloader{certFile: certFile, keyFile: keyFile, nowFn: time.Now}
	fp, err := fileFingerprint(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cert, certFP, err := loadPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cur.Store(&certificateState{cert: cert, fileFP: fp, certFP: certFP})
	return r, nil
}

// GetCertificate 实现 tls.Config.GetCertificate:每次握手校验文件指纹,
// 变了才重载;任何重载失败都不影响服务(继续返回上一份可用证书)。
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	st := r.cur.Load()
	if st == nil {
		// 理论不可达:NewReloader 成功即已装入首份证书。
		return nil, fmt.Errorf("tlsx: reloader 未初始化")
	}
	// stat 失败(文件被删/无权限)按「继续用旧证书」处理,不刷日志:
	// 文件恢复后指纹必然不同,下一次握手自然会重试。
	now := r.now()
	if fp, err := fileFingerprint(r.certFile, r.keyFile); err == nil {
		if fp != st.fileFP || (st.lastErr != nil && !now.Before(st.retryAt)) {
			st = r.reload(fp)
		}
	}
	if st.cert == nil {
		return nil, fmt.Errorf("tlsx: 无可用外部证书")
	}
	return st.cert, nil
}

func (r *Reloader) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

// reload 读盘重载并在成功后原子替换;失败保留旧证书并记日志。
// 失败时记录退避时间 retryAt = now + min(1s << (failCount-1), 30s),
// 指纹不变也能在退避窗口过后自动重试(例如 certbot 分两步写盘、或权限瞬时抖动)。
func (r *Reloader) reload(fp string) *certificateState {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	now := r.now()
	st := r.cur.Load()
	if st == nil {
		return &certificateState{fileFP: fp}
	}
	if st.fileFP == fp && (st.lastErr == nil || now.Before(st.retryAt)) {
		return st // 另一 goroutine 已完成本次重载,或尚在失败退避期内
	}
	cert, certFP, err := loadPair(r.certFile, r.keyFile)
	if err != nil {
		fails := st.failCount + 1
		backoff := reloadBackoffBase << min(fails-1, 10)
		if backoff > reloadBackoffMax {
			backoff = reloadBackoffMax
		}
		kept := &certificateState{
			cert: st.cert, fileFP: fp, certFP: st.certFP,
			lastErr: err, failCount: fails, retryAt: now.Add(backoff),
		}
		r.cur.Store(kept)
		slog.Warn("外部证书重载失败,继续使用上一份可用证书",
			"cert", r.certFile, "key", r.keyFile, "fingerprint", st.certFP,
			"retry_in", backoff, "err", err)
		return kept
	}
	next := &certificateState{cert: cert, fileFP: fp, certFP: certFP}
	r.cur.Store(next)
	slog.Info("外部证书已热加载", "cert", r.certFile, "key", r.keyFile, "fingerprint", certFP)
	return next
}

// Fingerprint 返回当前正在服务的叶证书 DER 的 SHA-256 十六进制(日志/healthz 用)。
func (r *Reloader) Fingerprint() string {
	if st := r.cur.Load(); st != nil {
		return st.certFP
	}
	return ""
}

// LastError 返回最近一次重载失败原因(nil=正常),供健康检查/排障观察。
func (r *Reloader) LastError() error {
	if st := r.cur.Load(); st != nil {
		return st.lastErr
	}
	return nil
}

// fileFingerprint 用两文件的 size+mtime(ns) 组成轻量指纹:仅 stat,不读内容,
// 单次握手开销可忽略。任一路径不可 stat 即返回错误(调用方按「暂不重载」处理)。
func fileFingerprint(certFile, keyFile string) (string, error) {
	ci, err := os.Stat(certFile)
	if err != nil {
		return "", fmt.Errorf("tlsx: stat 证书文件 %s: %w", certFile, err)
	}
	ki, err := os.Stat(keyFile)
	if err != nil {
		return "", fmt.Errorf("tlsx: stat 私钥文件 %s: %w", keyFile, err)
	}
	return fmt.Sprintf("%d:%d|%d:%d",
		ci.Size(), ci.ModTime().UnixNano(),
		ki.Size(), ki.ModTime().UnixNano()), nil
}

// loadPair 读盘并组装 tls.Certificate(附带叶证书解析结果与 DER 指纹)。
func loadPair(certFile, keyFile string) (*tls.Certificate, string, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, "", fmt.Errorf("tlsx: 读证书文件 %s: %w", certFile, err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, "", fmt.Errorf("tlsx: 读私钥文件 %s: %w", keyFile, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", fmt.Errorf("tlsx: 证书/私钥非法或不匹配(%s / %s): %w", certFile, keyFile, err)
	}
	if cert.Leaf == nil { // 老版本 Go 下 X509KeyPair 不填 Leaf,统一补上
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, "", fmt.Errorf("tlsx: 解析叶证书 %s: %w", certFile, err)
		}
		cert.Leaf = leaf
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return &cert, hex.EncodeToString(sum[:]), nil
}
