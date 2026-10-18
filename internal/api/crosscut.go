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

// loginKey 提取 AUTH 的来源标识(限速 key):device_id > username > 帧 rid。
// Conn 抽象是 io.ReadWriteCloser、无 RemoteAddr(§2.1 传输无关,来源 IP 属
// transport 层职责),v1 以凭证维度代替 IP 维度——待主会话裁决:transport
// 包装 Conn 携带远端地址后改传 IP(KindLogin 规则本按 IP 设计)。
func loginKey(p *frame.AuthPayload, rid uint32) string {
	if p != nil && p.DeviceID != nil && *p.DeviceID != "" {
		return *p.DeviceID
	}
	if p != nil && p.Username != "" {
		return p.Username
	}
	return "rid:" + strconv.FormatUint(uint64(rid), 10)
}

// auditLogin 落登录审计(actor=device_id 或 username,target=user)。
// 审计失败只记日志不断会话(观测面,不反噬数据面)。
func (srv *Server) auditLogin(actor, action string) {
	if srv.auditor == nil {
		return
	}
	if actor == "" {
		actor = "anonymous"
	}
	if err := srv.auditor.Log(actor, action, "user", true); err != nil {
		log.Printf("api: 登录审计写入失败: %v", err)
	}
}

// auditActor 从 AUTH 载荷取审计主体(与 loginKey 同优先级,不含 rid 兜底)。
func auditActor(p *frame.AuthPayload) string {
	if p == nil {
		return ""
	}
	if p.DeviceID != nil && *p.DeviceID != "" {
		return *p.DeviceID
	}
	return p.Username
}

// auditEvent 落一条业务审计(node_register / stream_open 等,Q9:who/what/when)。
// actor 为空时归 "anonymous";审计失败只记日志不断会话/不失败业务(观测面)。
func (srv *Server) auditEvent(actor, action, target, detail string, security bool) {
	if srv.auditor == nil {
		return
	}
	if actor == "" {
		actor = "anonymous"
	}
	if err := srv.auditor.LogDetail(actor, action, target, detail, security); err != nil {
		log.Printf("api: 审计写入失败(%s/%s): %v", action, target, err)
	}
}
