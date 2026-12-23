// crosscut.go:ratelimit/audit 横切面接线(api 包侧)。
// 依赖方向:api → frame/ratelimit/audit,不 import store/auth(解耦精神同 doc.go)。
//
// 封禁策略(与限速的分工,本包不新造 IP 黑名单):
//   - 应用层只做「限速 + 冷却」:AUTH 连续失败 5 次冷却 15 分钟(KindLogin)、
//     建连档(KindConn)与 HTTP 请求档(KindHTTP)令牌桶退避——效果是临时限制
//     某个 key(凭证/设备/IP 由调用方决定 key),窗口到期自动恢复;
//   - 真正的 IP 级封禁(跨进程、跨重启、内核丢包)由部署层 fail2ban/nftables
//     读日志兜底。应用层再造一份黑名单既无法跨重启持久化,也会与部署规则冲突,
//     且让封禁事实散落在两处不可观测。
package api

import (
	"log"
	"net"
	"strconv"

	"imtree/internal/audit"
	"imtree/internal/frame"
	"imtree/internal/ratelimit"
)

// ActionLoginOk:audit 冻结词表(internal/audit/audit.go)只导出
// ActionLoginFail,无 login_ok 常量。按 schema 注释「词表应用层枚举」
// 在本包补同名常量;若 audit 后续导出 ActionLoginOk,主会话改引用即可。
const ActionLoginOk = "login_ok"

// SetLimiter 注入分项限速器(nil=不启用)。仅启动装配期调用,运行期只读。
func (s *Server) SetLimiter(l *ratelimit.Limiter) { s.limiter = l }

// SetAudit 注入审计日志器(nil=不启用)。仅启动装配期调用,运行期只读。
func (s *Server) SetAudit(a *audit.Logger) { s.auditor = a }

// peerIP 取连接远端 IP(可选能力:net.Conn/TLS/transport 的 WS 包装都实现
// RemoteAddr;测试假连接不实现 → 空串,限速退化为纯 device_id 键)。
// Conn 抽象仍是 io.ReadWriteCloser(§2.1 传输无关),这里只做能力探测,
// 不强制所有实现带地址。
func peerIP(conn Conn) string {
	if ra, ok := conn.(interface{ RemoteAddr() net.Addr }); ok {
		return hostOnly(ra.RemoteAddr())
	}
	return ""
}

// hostOnly 取 net.Addr 的 IP/host 部分(容错裸 IPv6);nil→空串。
func hostOnly(a net.Addr) string {
	if a == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}

// loginKeys AUTH 限速双键(Q10 修复):IP(主,不可由客户端伪造)+ device_id(辅)。
// 二者任一命中即拒——只按 device_id 计时攻击者换 id 即可绕过;只按 IP 会误伤
// 同 NAT 下多设备用户,故双键都计、任一超额即拦。key 带类型前缀,避免
// 「IP 字面量与 device_id 相同」时串桶。
func loginKeys(sess *Session, p *frame.AuthPayload, rid uint32) []string {
	keys := make([]string, 0, 2)
	if ip := sess.RemoteIP(); ip != "" {
		keys = append(keys, "ip:"+ip)
	}
	if p != nil && p.DeviceID != nil && *p.DeviceID != "" {
		keys = append(keys, "dev:"+*p.DeviceID)
	} else {
		// 无设备密钥场景的凭证维度兜底:依次取 identifier / username / email。
		userKey := ""
		if p != nil {
			for _, v := range []string{p.Identifier, p.Username, p.Email} {
				if v != "" {
					userKey = v
					break
				}
			}
		}
		if userKey != "" {
			keys = append(keys, "user:"+userKey)
		} else {
			keys = append(keys, "rid:"+strconv.FormatUint(uint64(rid), 10))
		}
	}
	return keys
}

// auditLogin 落登录审计:成功=user:<uid>(已认证),失败=ip:<addr>(未认证)。
// 审计失败只记日志不断会话(观测面,不反噬数据面)。
func (srv *Server) auditLogin(actor, action string) {
	srv.auditLoginTarget(actor, action, "user")
}

// auditLoginTarget 同 auditLogin,可指定 target(node_cert 登录记 target=node)。
func (srv *Server) auditLoginTarget(actor, action, target string) {
	if srv.auditor == nil {
		return
	}
	if err := srv.auditor.Log(audit.NormalizeActor(actor), action, target, true); err != nil {
		log.Printf("api: 登录审计写入失败: %v", err)
	}
}

// auditEvent 落一条业务审计(node_register / stream_open 等,Q9:who/what/when)。
// actor 经 NormalizeActor 归一:裸 uid→user:<uid>,已带 user:/agent: 的原样保留;
// 缺失归 ip:unknown(匿名)。审计失败只记日志不断会话/不失败业务(观测面)。
func (srv *Server) auditEvent(actor, action, target, detail string, security bool) {
	if srv.auditor == nil {
		return
	}
	if err := srv.auditor.LogDetail(audit.NormalizeActor(actor), action, target, detail, security); err != nil {
		log.Printf("api: 审计写入失败(%s/%s): %v", action, target, err)
	}
}
