// Package mail:零三方依赖的邮件发送抽象(SMTP 与开发日志模式)。
package mail

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"imtree/internal/config"
)

// Message 为一封纯文本邮件。
type Message struct {
	To      string
	Subject string
	Text    string
}

// Sender 是发信通道抽象:验证码等业务只依赖此接口。
type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// LogSender 仅本地开发用:不发真实邮件,校验头注入后把内容写入服务端日志。
type LogSender struct{}

// Send 校验头注入后以固定标记输出日志(便于开发态从日志取验证码)。
func (s *LogSender) Send(_ context.Context, msg Message) error {
	if err := rejectCRLF("to", msg.To); err != nil {
		return err
	}
	if err := rejectCRLF("subject", msg.Subject); err != nil {
		return err
	}
	slog.Info("[DEV-MAIL] 邮件(开发日志模式)", "to", msg.To, "subject", msg.Subject, "text", msg.Text)
	return nil
}

// NewFromConfig 按配置构造发送器:
//   - provider="" 且 host="":未启用,返回 (nil, nil);
//   - provider="log"(或大小写/空白变体):返回开发日志发送器;
//   - provider="smtp",或 provider="" 且 host!="":校验后构造 *SMTPSender;
//   - 其他 provider:报错。
func NewFromConfig(cfg config.Mail) (Sender, error) {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	host := strings.TrimSpace(cfg.Host)
	if provider == "" && host == "" {
		return nil, nil
	}
	if provider == "" {
		provider = "smtp"
	}
	switch provider {
	case "log":
		return &LogSender{}, nil
	case "smtp":
		cfg.Provider = "smtp"
		return newSMTPSender(cfg)
	default:
		return nil, fmt.Errorf("mail: 未知 provider %q(仅支持 \"\"/\"smtp\"/\"log\")", cfg.Provider)
	}
}

type codeTemplate struct {
	subject string
	action  string
}

// codeTemplates 覆盖 7 种验证码用途;change_email_old 与 change_email_new
// 的标题/正文必须明确区分「当前邮箱」与「新邮箱地址」,避免用户误操作。
var codeTemplates = map[string]codeTemplate{
	"login":            {"【imtree】登录验证码", "您正在登录 imtree 账号"},
	"register":         {"【imtree】注册验证码", "您正在注册 imtree 账号"},
	"change_password":  {"【imtree】修改密码验证码", "您正在修改 imtree 账号密码"},
	"change_email_old": {"【imtree】验证当前邮箱", "您正在更换 imtree 账号邮箱，请验证当前邮箱"},
	"change_email_new": {"【imtree】验证新邮箱地址", "您正在更换 imtree 账号邮箱，请验证新邮箱地址"},
	"bind_email":       {"【imtree】绑定邮箱验证码", "您正在绑定 imtree 账号邮箱"},
	"reset_password":   {"【imtree】重置密码验证码", "您正在重置 imtree 账号密码"},
}

// BuildTestMessage 生成管理员发起的邮件服务连通性测试邮件。
func BuildTestMessage(to string, now time.Time) Message {
	text := fmt.Sprintf("您好：\n\n这是管理员发起的邮件服务连通性测试邮件，收到即表明 SMTP 配置正常。\n\n发送时间（UTC）：%s\n",
		now.UTC().Format(time.RFC3339))
	return Message{
		To:      to,
		Subject: "【imtree】邮件服务测试邮件",
		Text:    text,
	}
}

// BuildCodeMessage 按用途生成验证码邮件;有效期分钟数至少显示 1 分钟。
func BuildCodeMessage(to, purpose, code string, ttl time.Duration) Message {
	tpl, ok := codeTemplates[purpose]
	if !ok {
		tpl = codeTemplate{
			subject: "【imtree】邮箱验证码",
			action:  "您正在进行邮箱验证",
		}
	}
	mins := int(ttl / time.Minute)
	if mins < 1 {
		mins = 1
	}
	text := fmt.Sprintf("您好：\n\n%s。\n\n验证码：%s\n\n该验证码 %d 分钟内有效。非本人操作请忽略此邮件。\n",
		tpl.action, code, mins)
	return Message{To: to, Subject: tpl.subject, Text: text}
}

// rejectCRLF 拒绝邮件头字段中的 CR/LF/NUL(防头注入)。
func rejectCRLF(name, s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("mail: %s 含非法控制字符(禁止 CR/LF/NUL)", name)
	}
	return nil
}
