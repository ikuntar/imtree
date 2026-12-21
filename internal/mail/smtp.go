package mail

import (
	"context"
	"crypto/tls"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"imtree/internal/config"
)

const (
	defaultSMTPTimeout = 10 * time.Second
	minTLSVersion      = tls.VersionTLS12
)

// SMTPSender 经标准库 net/smtp 发信(零三方依赖)。
// TLS 策略:implicit(465 隐式 TLS)/ starttls(587 必须升级,不支持即报错不降级)/
// none(仅回环开发用明文);AUTH 仅在配置 Username 时执行,且在 TLS 升级之后。
type SMTPSender struct {
	cfg config.Mail
}

// newSMTPSender 校验并规范化 SMTP 配置后构造发送器。
func newSMTPSender(cfg config.Mail) (*SMTPSender, error) {
	if err := rejectCRLF("host", cfg.Host); err != nil {
		return nil, err
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, fmt.Errorf("mail: smtp 模式 host 必填")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("mail: smtp 模式 port=%d 非法(须 1..65535;implicit 常用 465、starttls 常用 587)", cfg.Port)
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	switch mode {
	case "":
		if cfg.Port == 465 {
			mode = "implicit"
		} else {
			mode = "starttls"
		}
	case "implicit", "starttls", "none":
	default:
		return nil, fmt.Errorf("mail: tls_mode %q 非法(仅支持 \"\"/\"implicit\"/\"starttls\"/\"none\")", cfg.TLSMode)
	}
	if mode == "none" && !isLoopbackHost(host) {
		return nil, fmt.Errorf("mail: tls_mode=none 仅允许回环主机(127.0.0.1/localhost/::1),实际 %q", host)
	}
	if err := rejectCRLF("from", cfg.From); err != nil {
		return nil, err
	}
	from := strings.TrimSpace(cfg.From)
	if from == "" {
		return nil, fmt.Errorf("mail: smtp 模式 from 必填")
	}
	if err := rejectCRLF("from_name", cfg.FromName); err != nil {
		return nil, err
	}
	cfg.Provider = "smtp"
	cfg.Host = host
	cfg.TLSMode = mode
	cfg.From = from
	return &SMTPSender{cfg: cfg}, nil
}

// timeout 返回有效发信超时(≤0 回落默认 10s)。
func (s *SMTPSender) timeout() time.Duration {
	if s.cfg.Timeout.Duration <= 0 {
		return defaultSMTPTimeout
	}
	return s.cfg.Timeout.Duration
}

// resolveTLSMode 返回有效 TLS 模式(空串按端口推断:465→implicit,其余→starttls)。
func (s *SMTPSender) resolveTLSMode() string {
	mode := strings.ToLower(strings.TrimSpace(s.cfg.TLSMode))
	if mode != "" {
		return mode
	}
	if s.cfg.Port == 465 {
		return "implicit"
	}
	return "starttls"
}

// Send 校验头注入、按 TLS 策略建连、必要时 AUTH,再以 MIME 纯文本发信。
func (s *SMTPSender) Send(ctx context.Context, msg Message) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(msg.To) == "" {
		return fmt.Errorf("mail: 收件人 msg.To 不能为空")
	}
	if err := rejectCRLF("to", msg.To); err != nil {
		return err
	}
	if err := rejectCRLF("from", s.cfg.From); err != nil {
		return err
	}
	if err := rejectCRLF("from_name", s.cfg.FromName); err != nil {
		return err
	}
	if err := rejectCRLF("subject", msg.Subject); err != nil {
		return err
	}
	to := strings.TrimSpace(msg.To)
	from := strings.TrimSpace(s.cfg.From)
	if from == "" {
		return fmt.Errorf("mail: 发件人 from 不能为空")
	}
	if err := rejectCRLF("host", s.cfg.Host); err != nil {
		return err
	}
	host := strings.TrimSpace(s.cfg.Host)
	if host == "" {
		return fmt.Errorf("mail: smtp host 不能为空")
	}
	if s.cfg.Port < 1 || s.cfg.Port > 65535 {
		return fmt.Errorf("mail: smtp port=%d 非法(须 1..65535)", s.cfg.Port)
	}
	mode := s.resolveTLSMode()
	switch mode {
	case "implicit", "starttls", "none":
	default:
		return fmt.Errorf("mail: tls_mode %q 非法(仅支持 \"\"/\"implicit\"/\"starttls\"/\"none\")", mode)
	}
	if mode == "none" && !isLoopbackHost(host) {
		return fmt.Errorf("mail: tls_mode=none 仅允许回环主机(127.0.0.1/localhost/::1),实际 %q", host)
	}

	timeout := s.timeout()
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	dialCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(s.cfg.Port))
	var (
		conn net.Conn
		err  error
	)
	switch mode {
	case "implicit":
		d := &tls.Dialer{
			NetDialer: &net.Dialer{},
			Config: &tls.Config{
				MinVersion: minTLSVersion,
				ServerName: host,
			},
		}
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	case "starttls", "none":
		var d net.Dialer
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("mail: 连接 SMTP %s 失败(%s): %w", addr, mode, err)
	}
	if conn == nil {
		return fmt.Errorf("mail: 连接 SMTP %s 失败: 未建立连接", addr)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("mail: 设置 SMTP 超时失败: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("mail: SMTP 握手失败(%s): %w", addr, err)
	}
	if mode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("mail: SMTP 服务器 %s 不支持 STARTTLS，拒绝降级为明文发送", addr)
		}
		tlsCfg := &tls.Config{
			MinVersion: minTLSVersion,
			ServerName: host,
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("mail: STARTTLS 握手失败(%s): %w", addr, err)
		}
	}
	if s.cfg.Username != "" {
		auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mail: SMTP AUTH 失败(%s): %w", addr, err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("mail: MAIL FROM 被拒: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("mail: RCPT TO 被拒: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("mail: DATA 被拒: %w", err)
	}
	if _, err := w.Write(buildMIMEMessage(from, s.cfg.FromName, to, msg.Subject, msg.Text)); err != nil {
		_ = w.Close()
		return fmt.Errorf("mail: 写入邮件数据失败: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mail: 提交邮件数据失败: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("mail: SMTP QUIT 失败: %w", err)
	}
	return nil
}

// maxClassifyErrorMsgBytes 是 ClassifyError 返回错误文本的最大字节数。
const maxClassifyErrorMsgBytes = 300

// ClassifyError 根据 SMTPSender.Send 返回的错误文本归类诊断阶段,并返回
// 去掉首尾空白(最长 300 字节)的安全错误文本。nil 返回 ("","")。
func ClassifyError(err error) (stage, msg string) {
	if err == nil {
		return "", ""
	}
	msg = strings.TrimSpace(err.Error())
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(msg, "配置") ||
		strings.Contains(msg, "不能为空") ||
		strings.Contains(msg, "非法") ||
		strings.Contains(msg, "未知 provider") ||
		strings.Contains(lower, "unknown provider"):
		stage = "config"
	case strings.Contains(msg, "连接 SMTP") ||
		strings.Contains(lower, "连接 smtp") ||
		strings.Contains(msg, "未建立连接") ||
		strings.Contains(msg, "SMTP 握手失败") ||
		strings.Contains(lower, "smtp 握手失败"):
		stage = "connect"
	case strings.Contains(lower, "starttls") ||
		strings.Contains(lower, "tls") ||
		strings.Contains(lower, "certificate") ||
		strings.Contains(lower, "x509"):
		stage = "tls"
	case strings.Contains(lower, "smtp auth"):
		stage = "auth"
	case strings.Contains(lower, "mail from"):
		stage = "mail_from"
	case strings.Contains(lower, "rcpt to"):
		stage = "rcpt_to"
	case strings.Contains(msg, "DATA 被拒") ||
		strings.Contains(msg, "写入邮件数据") ||
		strings.Contains(msg, "提交邮件数据"):
		stage = "data"
	case strings.Contains(lower, "smtp quit"):
		stage = "quit"
	default:
		stage = "unknown"
	}
	if len(msg) > maxClassifyErrorMsgBytes {
		cut := maxClassifyErrorMsgBytes
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut]
	}
	return stage, msg
}

// buildMIMEMessage 生成规范纯文本 MIME 邮件(头字段 + 空行 + 正文)。
func buildMIMEMessage(from, fromName, to, subject, text string) []byte {
	name := strings.TrimSpace(fromName)
	if name == "" {
		name = "imtree"
	}
	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(mime.QEncoding.Encode("utf-8", name))
	b.WriteString(" <")
	b.WriteString(from)
	b.WriteString(">\r\n")
	b.WriteString("To: ")
	b.WriteString(mime.QEncoding.Encode("utf-8", to))
	b.WriteString("\r\n")
	b.WriteString("Subject: ")
	b.WriteString(mime.QEncoding.Encode("utf-8", subject))
	b.WriteString("\r\n")
	b.WriteString("Date: ")
	b.WriteString(time.Now().Format(time.RFC1123Z))
	b.WriteString("\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(text)
	return []byte(b.String())
}

// isLoopbackHost 判定主机是否仅回环(域名 localhost 或回环 IP)。
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
