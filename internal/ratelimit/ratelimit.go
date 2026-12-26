// Package ratelimit 提供纯内存分项限速器(令牌桶 + 失败冷却窗口)。
// 对应 PARAMS/Q15 精神:按 kind 维度配置配额,key 维度由调用方决定
// (login/conn 传 IP,msg/upload 传 user;agent 按 agent_id 计,PROTOCOL §7)。
// 限流命中返回 after_ms 退避建议,语义对齐 §7 ERR_RATE_LIMITED(retryable)。
// 纯内存、零外部依赖;满桶/冷却拒绝,内部 map+互斥+惰性回收防无界增长。
package ratelimit

import (
	"errors"
	"time"
)

// kind 词表:调用方 Allow/ReportFailure 只应使用下列取值(维度约定见注释)。
const (
	KindLogin  = "login"  // IP 主键 + device_id 辅键:10/小时,连续失败 5 次冷却 15 分钟(Q10)
	KindMsg    = "msg"    // user 维度:30/分钟
	KindUpload = "upload" // user 维度:10/分钟(上传会话建立=initiate;分片走 KindHTTP,M-7)
	KindConn   = "conn"   // IP 维度:5/分钟
	// KindHTTP:HTTP 对外端点请求档(操作者维度:240/分钟)。KindConn 的语义是
	// 「建连」(量级 5/min,按远端 IP),直接套到逐请求的 HTTP 端点会误伤正常
	// 页面/客户端轮询(一次网页加载就是几十个请求),故 HTTP 面(adminapi /v1/*、
	// files、/proxy/)统一用本档按操作者防刷;帧面 MSG 仍用 KindMsg。
	KindHTTP = "http"
	// KindInvite 邀请码核销档:按来源 IP 计,预算小(注册不是日常操作)。
	// 黑盒红队发现:原来寄在 KindHTTP(240/min)下,12 次错码一次都没触发限速,
	// 邀请码可被高速穷举。
	KindInvite = "invite"
	// 邮箱验证码档:按邮箱/用户与来源 IP 分档防穷举(5/小时、15/小时)。
	KindEmailCode   = "email_code"
	KindEmailCodeIP = "email_code_ip"
	// 帧控制面与节点注册限速档(防控制面泛洪与审计写放大)。
	KindCtrl   = "ctrl"    // user/node 维度:120/分钟(STREAM_OPEN/PULL/NOTE/SVC_LIST/LAN_AUTH_REQ)
	KindSvcReg = "svc_reg" // node 维度:30/分钟(SVC_REG)
	// 扫码临时登录公开端点分档(按来源 IP;匿名可达,防读放大/写放大)。
	KindQRStart  = "qr_start"  // 10/分钟
	KindQRRedeem = "qr_redeem" // 30/分钟
	KindQRStatus = "qr_status" // 180/分钟(客户端约 1s 轮询)
	KindPushTest = "push_test" // 10/分钟/用户(/v1/push/test 专用档)
)

// ErrUnknownKind 供上层做严格校验(保留;本包 Allow 对未知 kind 默认放行)。
var ErrUnknownKind = errors.New("ratelimit: unknown kind")

// defaultIdleTTL:空桶闲置超过该时长即被 Recycle 惰性回收。
const defaultIdleTTL = time.Hour

// Rule 定义某一 kind 的配额规则(配额可配:调用方可增删 kind/改参数)。
type Rule struct {
	Cap      float64       // 桶容量 = 突发上限
	Per      float64       // 每 Period 补充 Per 个令牌
	Period   time.Duration // 补充周期
	MaxFails int           // 连续失败阈值(<=0 表示不启用冷却)
	CoolDown time.Duration // 达阈值后的冷却时长
	IdleTTL  time.Duration // 空桶回收时限(<=0 用默认 1h)
}

// ratePerSec 返回每秒令牌补充速率(速率<=0 视为 0)。
func (r Rule) ratePerSec() float64 {
	if r.Period <= 0 || r.Per <= 0 {
		return 0
	}
	return r.Per / r.Period.Seconds()
}

// idleTTL 返回生效的空桶回收时限。
func (r Rule) idleTTL() time.Duration {
	if r.IdleTTL > 0 {
		return r.IdleTTL
	}
	return defaultIdleTTL
}

// DefaultRules 返回 PARAMS(Q10 登录三件套 + §7 分项)约定的默认配额表。
func DefaultRules() map[string]Rule {
	return map[string]Rule{
		KindLogin: {
			Cap: 10, Per: 10, Period: time.Hour,
			MaxFails: 5, CoolDown: 15 * time.Minute,
		},
		KindMsg:    {Cap: 30, Per: 30, Period: time.Minute},
		KindUpload: {Cap: 10, Per: 10, Period: time.Minute},
		KindConn:   {Cap: 5, Per: 5, Period: time.Minute},
		// HTTP 端点防刷档(操作者维度):240/分钟,突发=240。量级按「正常网页
		// 加载数十请求 + 相册/目录批量缩略图 + 短时重试」留余量,异常刷取仍被
		// 令牌桶+退避挡住;运维可用 IMTREE_LIMIT_HTTP 覆盖。
		KindHTTP:        {Cap: 240, Per: 240, Period: time.Minute},
		KindInvite:      {Cap: 10, Per: 10, Period: time.Minute},
		KindEmailCode:   {Cap: 5, Per: 5, Period: time.Hour},
		KindEmailCodeIP: {Cap: 15, Per: 15, Period: time.Hour},
		KindCtrl:        {Cap: 120, Per: 120, Period: time.Minute},
		KindSvcReg:      {Cap: 30, Per: 30, Period: time.Minute},
		KindQRStart:     {Cap: 10, Per: 10, Period: time.Minute},
		KindQRRedeem:    {Cap: 30, Per: 30, Period: time.Minute},
		KindQRStatus:    {Cap: 180, Per: 180, Period: time.Minute},
		KindPushTest:    {Cap: 10, Per: 10, Period: time.Minute},
	}
}
