// Package audit 提供审计日志写入与哈希链校验(Q9/PARAMS:tamper-evident)。
// 表结构对齐 db/schema.sql 的 audit_log(seq 单调递增、prev_hash/entry_hash
// SHA-256 链、is_security_event 分级、deleted 软删位)。
// 分级:security 事件必录;非 security 事件可按开关关闭。
// 轮转:应用自管——DeleteOldestNonSecurity 删最旧非安全事件(schema 硬约束
// 保证安全事件不可删),删除动作本身入审计;归档目录为占位参数。
// 依赖注入:Store 接口(生产用 sqlStore 包 *sql.DB,测试用内存 fake)。
package audit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Action 词表(schema 注释约定,应用层枚举;轮转/删除动作本身入审计)。
const (
	ActionLoginFail   = "login_fail"
	ActionGrantIssue  = "grant_issue"
	ActionGrantRevoke = "grant_revoke"
	// ActionGrantRevokeBulk:因会话解散等系统动作批量撤销(一条汇总,detail 带条数)。
	ActionGrantRevokeBulk = "grant_revoke_bulk"
	// ActionShareBind/Unbind:共享目录挂到会话/解除挂载(2026-11-15 P1-4)。
	ActionShareBind    = "share_bind"
	ActionShareUnbind  = "share_unbind"
	ActionInviteRedeem = "invite_redeem"
	ActionInviteDenied = "invite_denied" // 邀请码核销失败(错码/过期/重放;审计来源 IP)
	ActionAdminOp      = "admin_op"
	// 控制面动作(2026-10-21 前端契约批新增):会话自助创建、登出、L1 签发。
	// L1 签发不再复用 admin_op —— 非 admin 也能自助签发,按 admin_op 记会让审计
	// 读者把用户动作误判为管理员动作。
	ActionConvCreate   = "conv_create"
	ActionConvRename   = "conv_rename"
	ActionLogout       = "logout"
	ActionL1Issue      = "l1_issue"
	ActionNodeRegister = "node_register"
	ActionNodeRemove   = "node_remove"
	// 自助节点(2026-12-24):注册/续期/吊销均 security=true。
	ActionNodeEnroll = "node_enroll"
	ActionNodeRenew  = "node_renew"
	ActionNodeRevoke = "node_revoke"
	ActionStreamOpen = "stream_open"
	// ActionLanRelay LAN 转发入口票据签发/核验(§6.4 安全事件;detail 只放阶段,绝不放 ticket 明文)。
	ActionLanRelay = "lan_relay"
	ActionRotate   = "rotate" // 轮转(本包自动记录)
	ActionDelete   = "delete" // 删除(本包自动记录)
	// 管理端治理动作(docs/ADMIN-DESIGN.md §4):全部 security=true,
	// detail 只放计数/原因,绝不放明文口令或 token。
	ActionUserDisable  = "user_disable"
	ActionUserEnable   = "user_enable"
	ActionUserPassword = "user_password_reset"
	// 邮箱/口令自助变更与验证码发送(安全事件必录)。
	ActionPasswordChange    = "user_password_change"
	ActionPasswordResetSelf = "user_password_reset_self"
	ActionEmailChange       = "user_email_change"
	ActionEmailCodeSend    = "email_code_send"
	ActionMailConfigUpdate = "mail_config_update"
	ActionMailTest         = "mail_test"
	ActionUserRoleChange   = "user_role_change"
	ActionUserKick         = "user_kick"
	ActionUserQuota        = "user_quota_set"
	ActionConvFreeze       = "conv_freeze"
	ActionConvUnfreeze     = "conv_unfreeze"
	ActionConvDissolve     = "conv_dissolve"
	ActionConvRoleChange   = "conv_role_change"
	ActionConvTransfer     = "conv_transfer"
	ActionQRLoginStart     = "qr_login_start"
	ActionQRLoginApprove   = "qr_login_approve"
	ActionQRLoginRedeem    = "qr_login_redeem"
	ActionQRLoginDenied    = "qr_login_denied"
	// 临时服务转发（独立于 grants；访客不写 grants）：签发/打开/拒绝/撤销。
	ActionTempForwardIssue  = "temp_forward_issue"
	ActionTempForwardOpen   = "temp_forward_open"
	ActionTempForwardDenied = "temp_forward_denied"
	ActionTempForwardRevoke = "temp_forward_revoke"
)

// ErrNotSecurity 拒绝删除安全事件(Q9:绝不静默删安全事件)。
var ErrNotSecurity = errors.New("audit: 安全事件不可删除")

// actor 统一 schema 语义(Q9):user:<uid>(已认证用户)/ node:<node_id>(mTLS
// 节点证书主体,机器身份非用户账号)/ ip:<addr>(匿名、未认证)/ agent:<id>
// (委托主体)/ system(内部定时任务、轮转)。调用点一律经
// UserActor/IPActor/NodeActor/NormalizeActor 归一,禁止再写裸 uid 或
// "anonymous"(裸 uid 无法区分主体类型,审计查询/统计会被混入)。
const (
	ActorSystem = "system"
)

// NodeActor 节点证书主体(mTLS CN=node_id,非 users 账号)。空值退回 ip:unknown。
func NodeActor(nodeID string) string {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return IPActor("")
	}
	return "node:" + nodeID
}

// UserActor 已认证用户主体。uid 为空时退回匿名 ip:unknown(不应发生,防御)。
func UserActor(uid string) string {
	if strings.TrimSpace(uid) == "" {
		return IPActor("")
	}
	if strings.HasPrefix(uid, "user:") {
		return uid // 已是 schema 形态(如 principal),幂等
	}
	return "user:" + uid
}

// IPActor 匿名/未认证主体。addr 允许空(测试假连接、上游未提供)→ ip:unknown,
// 保持「ip:」前缀可解析,不用 anonymous 这类无类型串。
func IPActor(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, "ip:") {
		return addr
	}
	if addr == "" {
		addr = "unknown"
	}
	return "ip:" + addr
}

// NormalizeActor 把历史调用点的 actor 归一到 schema 形态:
// 已带 user:/node:/ip:/agent: 前缀或等于 system 的原样返回;空 → ip:unknown;
// 其余视为裸 uid → user:<uid>(兼容旧调用点,滚动改造期不产生混合格式)。
func NormalizeActor(actor string) string {
	switch {
	case actor == "":
		return IPActor("")
	case actor == ActorSystem,
		strings.HasPrefix(actor, "user:"),
		strings.HasPrefix(actor, "node:"),
		strings.HasPrefix(actor, "ip:"),
		strings.HasPrefix(actor, "agent:"):
		return actor
	default:
		return UserActor(actor)
	}
}

// Row 对应 audit_log 一行。
type Row struct {
	ID         string // 应用生成 id(uuid 形态)
	Seq        int64
	Ts         int64 // unix 秒
	Actor      string
	Action     string
	Target     string // 可空
	Detail     string // JSON,精简;禁 DATA 内容(哑管道)
	IsSecurity bool
	PrevHash   string // 上一条 entry_hash;首条为空串
	EntryHash  string // SHA-256(prev_hash || 规范化本行)
	Deleted    bool   // 软删位(轮转后清列)
}

// Store 是最小存储接口:*sql.DB 即满足(sqlStore 适配,见 sqlstore.go),
// 测试注入内存 fake。Chain 按 seq 升序返回全链行(含软删墓碑)。
type Store interface {
	Append(ctx context.Context, r Row) error
	Latest(ctx context.Context) (Row, bool, error) // seq 最大行
	Chain(ctx context.Context) ([]ChainRow, error)
	// MarkDeleted 将指定非安全事件置软删位(schema CHECK 兜底拒绝安全事件)。
	MarkDeleted(ctx context.Context, seq int64, isSecurity bool) error
}

// Logger 是审计日志器(并发安全:单写者互斥保证链序)。
type Logger struct {
	mu sync.Mutex
	st Store
	// 配置
	recordNonSecurity bool
	retentionDays     int    // 热层保留天数(Q9:180),轮转钩子用
	archiveDir        string // 归档目录占位(本期只建目录/记录,不实现 gzip JSONL)
	now               func() time.Time
	seqBase           int64 // 启动时 Latest 的 seq,内存递增保证连续
}

// Option 配置项。
type Option func(*Logger)

// WithNonSecurityDisabled 关闭非 security 事件记录(分级开关)。
func WithNonSecurityDisabled() Option {
	return func(l *Logger) { l.recordNonSecurity = false }
}

// WithRetentionDays 设置热层保留天数(轮转占位参,默认 180)。
func WithRetentionDays(d int) Option {
	return func(l *Logger) { l.retentionDays = d }
}

// WithArchiveDir 指定归档目录(占位;Q9 二期按月 gzip JSONL)。
func WithArchiveDir(dir string) Option {
	return func(l *Logger) { l.archiveDir = dir }
}

// WithClock 注入时钟(测试可断言 ts)。
func WithClock(f func() time.Time) Option {
	return func(l *Logger) { l.now = f }
}

// New 构造审计日志器;store 为 nil 时报错(依赖注入,无隐藏全局)。
func New(store Store, opts ...Option) (*Logger, error) {
	if store == nil {
		return nil, errors.New("audit: store 未注入")
	}
	l := &Logger{
		st:                store,
		recordNonSecurity: true, // 默认全记
		retentionDays:     180,  // Q9 热层
		now:               time.Now,
	}
	for _, o := range opts {
		o(l)
	}
	last, ok, err := store.Latest(context.Background())
	if err != nil {
		return nil, fmt.Errorf("audit: 读取链尾: %w", err)
	}
	if ok {
		l.seqBase = last.Seq
	}
	return l, nil
}

// Log 追加一条审计事件。security=true 必录;security=false 受开关控制
// (关闭时返回 nil 且不留痕)。哈希链:entry_hash = SHA-256(prev_hash||规范行)。
func (l *Logger) Log(actor, action, target string, security bool) error {
	return l.LogDetail(actor, action, target, "", security)
}

// LogDetail 带精简 detail(JSON;禁 DATA 内容,Q9 哑管道)。
func (l *Logger) LogDetail(actor, action, target, detail string, security bool) error {
	if !security && !l.recordNonSecurity {
		return nil // 分级:非安全事件开关关闭
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	latest, hasPrev, err := l.st.Latest(context.Background())
	if err != nil {
		return fmt.Errorf("audit: 取链尾: %w", err)
	}
	var prev string
	seq := l.seqBase + 1
	if hasPrev {
		prev = latest.EntryHash
		if latest.Seq >= seq { // 外部并发写入:以库内 seq 为准对齐
			seq = latest.Seq + 1
		}
	}
	r := Row{
		ID:         newID(),
		Seq:        seq,
		Ts:         l.now().Unix(),
		Actor:      actor,
		Action:     action,
		Target:     target,
		Detail:     detail,
		IsSecurity: security,
		PrevHash:   prev,
	}
	r.EntryHash = ComputeEntryHash(r)
	if err := l.st.Append(context.Background(), r); err != nil {
		return fmt.Errorf("audit: 写入: %w", err)
	}
	l.seqBase = seq
	return nil
}

// ComputeEntryHash 计算 entry_hash = SHA-256(prev_hash 原始字节 || 规范化行)。
// 规范化行 = "audit1|seq|ts|len:actor|len:action|len:target|len:detail|sec",
// 长度前缀防字段拼接歧义(注入面:target 含 | 不会混淆分列)。
func ComputeEntryHash(r Row) string {
	var b strings.Builder
	b.WriteString("audit1|")
	b.WriteString(strconv.FormatInt(r.Seq, 10))
	b.WriteByte('|')
	b.WriteString(strconv.FormatInt(r.Ts, 10))
	b.WriteByte('|')
	writeField(&b, r.Actor)
	writeField(&b, r.Action)
	writeField(&b, r.Target)
	writeField(&b, r.Detail)
	if r.IsSecurity {
		b.WriteString("1")
	} else {
		b.WriteString("0")
	}
	h := sha256.New()
	if prev, err := hex.DecodeString(r.PrevHash); err == nil && r.PrevHash != "" {
		h.Write(prev)
	}
	h.Write([]byte(b.String()))
	return hex.EncodeToString(h.Sum(nil))
}

func writeField(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
	b.WriteByte('|')
}

// newID 生成 16 字节 hex id(uuid v4 形态,无第三方依赖)。
func newID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "00000000000000000000000000000000" // 极端退化:链完整性不依赖 id
	}
	return hex.EncodeToString(buf[:])
}
