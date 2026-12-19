package mail

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	netmail "net/mail"
	"strings"
	"testing"
	"time"

	"imtree/internal/config"
)

func TestRejectCRLF(t *testing.T) {
	for _, ok := range []string{"", "plain", "用户 <user@example.com>"} {
		if err := rejectCRLF("field", ok); err != nil {
			t.Errorf("rejectCRLF(%q) = %v,期望 nil", ok, err)
		}
	}
	for name, bad := range map[string]string{
		"CR":   "a\rb",
		"LF":   "a\nb",
		"CRLF": "a\r\nb",
		"NUL":  "a\x00b",
	} {
		if err := rejectCRLF("field", bad); err == nil {
			t.Errorf("%s: rejectCRLF(%q) 应报错", name, bad)
		}
	}
}

func TestLogSenderSend(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	sender := &LogSender{}
	msg := Message{To: "user@example.com", Subject: "登录验证码", Text: "验证码：123456"}
	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("LogSender.Send: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"[DEV-MAIL]", "user@example.com", "登录验证码", "验证码：123456"} {
		if !strings.Contains(out, want) {
			t.Errorf("开发日志缺少 %q: %s", want, out)
		}
	}

	// 头注入必须拦截,且不写日志。
	buf.Reset()
	for name, bad := range map[string]Message{
		"to CRLF":      {To: "user@example.com\r\nBcc: evil@example.com", Subject: "s"},
		"to LF":        {To: "user@example.com\nBcc: evil@example.com", Subject: "s"},
		"to NUL":       {To: "user@example.com\x00", Subject: "s"},
		"subject CRLF": {To: "user@example.com", Subject: "hi\r\nBcc: evil@example.com"},
		"subject CR":   {To: "user@example.com", Subject: "hi\r"},
		"subject LF":   {To: "user@example.com", Subject: "hi\nBcc: evil@example.com"},
		"subject NUL":  {To: "user@example.com", Subject: "hi\x00"},
	} {
		if err := sender.Send(context.Background(), bad); err == nil {
			t.Errorf("%s: LogSender.Send 应拒绝头注入", name)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("拦截头注入后不应输出日志: %q", buf.String())
	}
}

func TestBuildCodeMessage(t *testing.T) {
	purposes := []string{
		"login", "register", "change_password",
		"change_email_old", "change_email_new", "bind_email",
	}
	seenSubjects := map[string]string{}
	for _, purpose := range purposes {
		msg := BuildCodeMessage("user@example.com", purpose, "654321", 10*time.Minute)
		if msg.To != "user@example.com" {
			t.Errorf("%s: To = %q", purpose, msg.To)
		}
		if msg.Subject == "" || msg.Text == "" {
			t.Fatalf("%s: 标题/正文不能为空", purpose)
		}
		if prev, dup := seenSubjects[msg.Subject]; dup {
			t.Errorf("%s 与 %s 标题重复: %q", purpose, prev, msg.Subject)
		}
		seenSubjects[msg.Subject] = purpose
		if !strings.Contains(msg.Text, "654321") {
			t.Errorf("%s: 正文缺验证码", purpose)
		}
		if !strings.Contains(msg.Text, "10 分钟") {
			t.Errorf("%s: 正文缺有效期分钟数: %s", purpose, msg.Text)
		}
		if !strings.Contains(msg.Text, "非本人操作请忽略") {
			t.Errorf("%s: 正文缺「非本人操作请忽略」", purpose)
		}
	}

	// 当前邮箱 vs 新邮箱:标题与正文语义必须明确区分、不含彼此混淆词。
	oldMsg := BuildCodeMessage("user@example.com", "change_email_old", "111111", 10*time.Minute)
	newMsg := BuildCodeMessage("user@example.com", "change_email_new", "222222", 10*time.Minute)
	if oldMsg.Subject == newMsg.Subject {
		t.Fatal("change_email_old 与 change_email_new 标题不能相同")
	}
	if !strings.Contains(oldMsg.Subject, "验证当前邮箱") {
		t.Errorf("change_email_old 标题 = %q,期望含「验证当前邮箱」", oldMsg.Subject)
	}
	if !strings.Contains(newMsg.Subject, "验证新邮箱地址") {
		t.Errorf("change_email_new 标题 = %q,期望含「验证新邮箱地址」", newMsg.Subject)
	}
	if strings.Contains(oldMsg.Subject, "新邮箱") || strings.Contains(oldMsg.Text, "新邮箱") {
		t.Errorf("change_email_old 不应出现「新邮箱」混淆词: subject=%q text=%q",
			oldMsg.Subject, oldMsg.Text)
	}
	if strings.Contains(newMsg.Subject, "当前邮箱") || strings.Contains(newMsg.Text, "当前邮箱") {
		t.Errorf("change_email_new 不应出现「当前邮箱」混淆词: subject=%q text=%q",
			newMsg.Subject, newMsg.Text)
	}

	// 有效期不足 1 分钟时至少显示 1 分钟。
	short := BuildCodeMessage("user@example.com", "login", "999999", 30*time.Second)
	if !strings.Contains(short.Text, "1 分钟") {
		t.Errorf("短 TTL 应至少显示 1 分钟: %s", short.Text)
	}
}

func TestNewFromConfig(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		s, err := NewFromConfig(config.Default().Mail)
		if err != nil || s != nil {
			t.Fatalf("空配置应返回 (nil,nil),实际 (%v,%v)", s, err)
		}
	})

	t.Run("log", func(t *testing.T) {
		s, err := NewFromConfig(config.Mail{Provider: " LOG ", Host: "smtp.example.com"})
		if err != nil {
			t.Fatalf("log 模式不应报错: %v", err)
		}
		if _, ok := s.(*LogSender); !ok {
			t.Fatalf("log 模式返回 %T,期望 *LogSender", s)
		}
	})

	t.Run("smtp", func(t *testing.T) {
		s, err := NewFromConfig(config.Mail{
			Provider: "smtp",
			Host:     "smtp.example.com",
			Port:     587,
			TLSMode:  "starttls",
			From:     "no-reply@example.com",
		})
		if err != nil {
			t.Fatalf("合法 smtp 配置应成功: %v", err)
		}
		if _, ok := s.(*SMTPSender); !ok {
			t.Fatalf("smtp 模式返回 %T,期望 *SMTPSender", s)
		}
	})

	t.Run("host implies smtp", func(t *testing.T) {
		s, err := NewFromConfig(config.Mail{
			Host:    "127.0.0.1",
			Port:    2525,
			TLSMode: "none",
			From:    "no-reply@example.com",
		})
		if err != nil {
			t.Fatalf("provider 空 + host 非空应按 smtp 构造: %v", err)
		}
		if _, ok := s.(*SMTPSender); !ok {
			t.Fatalf("返回 %T,期望 *SMTPSender", s)
		}
	})

	t.Run("tls mode defaults", func(t *testing.T) {
		implicitSender, err := NewFromConfig(config.Mail{
			Provider: "smtp", Host: "smtp.example.com", Port: 465, From: "a@example.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := implicitSender.(*SMTPSender).resolveTLSMode(); got != "implicit" {
			t.Errorf("465 端口默认 tls_mode = %q,期望 implicit", got)
		}
		startTLSSender, err := NewFromConfig(config.Mail{
			Provider: "smtp", Host: "smtp.example.com", Port: 587, From: "a@example.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := startTLSSender.(*SMTPSender).resolveTLSMode(); got != "starttls" {
			t.Errorf("587 端口默认 tls_mode = %q,期望 starttls", got)
		}
	})

	t.Run("timeout defaults", func(t *testing.T) {
		for _, timeout := range []time.Duration{0, -time.Second} {
			s, err := NewFromConfig(config.Mail{
				Provider: "smtp", Host: "smtp.example.com", Port: 587, From: "a@example.com",
				Timeout: config.Duration{Duration: timeout},
			})
			if err != nil {
				t.Fatalf("timeout=%v 应由 SMTPSender 回落默认值: %v", timeout, err)
			}
			if got := s.(*SMTPSender).timeout(); got != 10*time.Second {
				t.Errorf("timeout=%v 有效超时 = %v,期望 10s", timeout, got)
			}
		}
	})

	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		host := host
		t.Run("none loopback "+host, func(t *testing.T) {
			s, err := NewFromConfig(config.Mail{
				Provider: "smtp", Host: host, Port: 25, TLSMode: "none", From: "a@example.com",
			})
			if err != nil {
				t.Fatalf("tls_mode=none 回环主机 %q 应合法: %v", host, err)
			}
			if _, ok := s.(*SMTPSender); !ok {
				t.Fatalf("返回 %T,期望 *SMTPSender", s)
			}
		})
	}

	base := func() config.Mail {
		return config.Mail{
			Provider: "smtp",
			Host:     "127.0.0.1",
			Port:     25,
			TLSMode:  "none",
			From:     "no-reply@example.com",
		}
	}
	cases := []struct {
		name   string
		mutate func(*config.Mail)
	}{
		{"unknown provider", func(m *config.Mail) { m.Provider = "sendmail" }},
		{"smtp host empty", func(m *config.Mail) { m.Host = "" }},
		{"smtp port 0", func(m *config.Mail) { m.Port = 0 }},
		{"smtp port too large", func(m *config.Mail) { m.Port = 65536 }},
		{"smtp from empty", func(m *config.Mail) { m.From = "" }},
		{"smtp tls_mode invalid", func(m *config.Mail) { m.TLSMode = "ssl" }},
		{"tls none non-loopback", func(m *config.Mail) {
			m.Host = "smtp.example.com"
			m.TLSMode = "none"
		}},
		{"from CRLF", func(m *config.Mail) { m.From = "a@example.com\r\nBcc: x@example.com" }},
		{"from_name CRLF", func(m *config.Mail) { m.FromName = "x\nBcc: y" }},
	}
	for _, tc := range cases {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			m := base()
			tc.mutate(&m)
			if _, err := NewFromConfig(m); err == nil {
				t.Fatalf("%s: 期望报错,实际通过", tc.name)
			}
		})
	}
}

func TestSMTPSenderSendRejectsHeaderInjection(t *testing.T) {
	// 端口 1 未监听:用错误文案确认拦截发生在连接前。
	validCfg := config.Mail{
		Host:     "127.0.0.1",
		Port:     1,
		TLSMode:  "none",
		From:     "no-reply@example.com",
		FromName: "imtree",
	}
	sender := &SMTPSender{cfg: validCfg}
	cases := []struct {
		name       string
		msg        Message
		wantSubstr string
	}{
		{"empty to", Message{To: "  ", Subject: "s"}, "msg.To"},
		{"to CRLF", Message{To: "a@b.com\r\nBcc: x@example.com", Subject: "s"}, "CR/LF"},
		{"to LF", Message{To: "a@b.com\nBcc: x@example.com", Subject: "s"}, "CR/LF"},
		{"to NUL", Message{To: "a@b.com\x00", Subject: "s"}, "CR/LF"},
		{"subject CRLF", Message{To: "a@b.com", Subject: "hi\r\nBcc: x@example.com"}, "CR/LF"},
		{"subject CR", Message{To: "a@b.com", Subject: "hi\r"}, "CR/LF"},
		{"subject LF", Message{To: "a@b.com", Subject: "hi\nBcc: x@example.com"}, "CR/LF"},
		{"subject NUL", Message{To: "a@b.com", Subject: "hi\x00"}, "CR/LF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := sender.Send(context.Background(), tc.msg)
			if err == nil {
				t.Fatal("期望报错,实际通过")
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("错误未在头校验阶段拦截: %v", err)
			}
		})
	}

	// 构造层会拒绝 from/from_name 注入;直接构造 SMTPSender 时 Send 仍须兜底。
	for name, mutate := range map[string]func(*SMTPSender){
		"from CRLF":      func(s *SMTPSender) { s.cfg.From = "a@example.com\r\nBcc: x@example.com" },
		"from LF":        func(s *SMTPSender) { s.cfg.From = "a@example.com\nBcc: x@example.com" },
		"from_name CRLF": func(s *SMTPSender) { s.cfg.FromName = "x\r\nBcc: y" },
	} {
		s := &SMTPSender{cfg: validCfg}
		mutate(s)
		err := s.Send(context.Background(), Message{To: "user@example.com", Subject: "ok"})
		if err == nil || !strings.Contains(err.Error(), "CR/LF") {
			t.Errorf("%s: Send 应在头校验阶段拒绝,实际 err=%v", name, err)
		}
	}
}

type mockSMTPOptions struct {
	requireAuth bool
	startTLS    bool
	username    string
	password    string
}

type mockSMTPResult struct {
	mailFrom string
	rcptTo   string
	authLine string
	data     string
}

func startMockSMTP(t *testing.T, opts mockSMTPOptions) (port int, results <-chan mockSMTPResult, commands <-chan string, done <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock SMTP listen: %v", err)
	}
	resCh := make(chan mockSMTPResult, 1)
	cmdCh := make(chan string, 64)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := serveMockSMTP(conn, opts, resCh, cmdCh); err != nil {
			t.Errorf("mock SMTP: %v", err)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			t.Errorf("mock SMTP 未在预期时间内退出")
		}
	})
	return ln.Addr().(*net.TCPAddr).Port, resCh, cmdCh, doneCh
}

func serveMockSMTP(conn net.Conn, opts mockSMTPOptions, results chan<- mockSMTPResult, commands chan<- string) error {
	r := bufio.NewReader(conn)
	w := bufio.NewWriter(conn)
	reply := func(format string, args ...any) error {
		if _, err := fmt.Fprintf(w, format+"\r\n", args...); err != nil {
			return err
		}
		return w.Flush()
	}
	if err := reply("220 mock ESMTP ready"); err != nil {
		return err
	}

	var result mockSMTPResult
	authed := !opts.requireAuth
	inData := false
	var data strings.Builder

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			if inData {
				return fmt.Errorf("DATA 期间连接中断: %w", err)
			}
			return nil // 客户端主动断开(如拒绝 STARTTLS 后的关闭)
		}
		if inData {
			if line == ".\r\n" || line == ".\n" {
				inData = false
				result.data = data.String()
				select {
				case results <- result:
				default:
				}
				if err := reply("250 2.0.0 Ok: queued"); err != nil {
					return err
				}
				continue
			}
			if strings.HasPrefix(line, "..") {
				line = line[1:]
			}
			data.WriteString(line)
			continue
		}

		line = strings.TrimRight(line, "\r\n")
		select {
		case commands <- line:
		default:
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO "):
			lines := []string{"mock"}
			if opts.startTLS {
				lines = append(lines, "STARTTLS")
			}
			if opts.requireAuth {
				lines = append(lines, "AUTH PLAIN")
			}
			var b strings.Builder
			for i, l := range lines {
				sep := "-"
				if i == len(lines)-1 {
					sep = " "
				}
				fmt.Fprintf(&b, "250%s%s\r\n", sep, l)
			}
			if _, err := w.WriteString(b.String()); err != nil {
				return err
			}
			if err := w.Flush(); err != nil {
				return err
			}
		case strings.HasPrefix(upper, "HELO "):
			if err := reply("250 mock"); err != nil {
				return err
			}
		case upper == "STARTTLS":
			if !opts.startTLS {
				if err := reply("502 5.5.1 STARTTLS not supported"); err != nil {
					return err
				}
				continue
			}
			// 测试 mock 不实现 TLS 升级,仅用于确认客户端会真正发出 STARTTLS。
			if err := reply("454 4.7.0 TLS not available"); err != nil {
				return err
			}
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			result.authLine = line
			if !opts.requireAuth {
				if err := reply("503 5.5.1 AUTH not advertised"); err != nil {
					return err
				}
				continue
			}
			fields := strings.Fields(line)
			if len(fields) != 3 {
				if err := reply("501 5.5.4 bad AUTH syntax"); err != nil {
					return err
				}
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(fields[2])
			if err != nil {
				if err := reply("501 5.5.4 bad base64"); err != nil {
					return err
				}
				continue
			}
			want := "\x00" + opts.username + "\x00" + opts.password
			if string(raw) != want {
				if err := reply("535 5.7.8 Authentication credentials invalid"); err != nil {
					return err
				}
				continue
			}
			authed = true
			if err := reply("235 2.7.0 Authentication successful"); err != nil {
				return err
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			if !authed {
				if err := reply("530 5.7.0 Authentication required"); err != nil {
					return err
				}
				continue
			}
			result.mailFrom = line
			if err := reply("250 2.1.0 Ok"); err != nil {
				return err
			}
		case strings.HasPrefix(upper, "RCPT TO:"):
			if !authed {
				if err := reply("530 5.7.0 Authentication required"); err != nil {
					return err
				}
				continue
			}
			result.rcptTo = line
			if err := reply("250 2.1.5 Ok"); err != nil {
				return err
			}
		case upper == "DATA":
			if err := reply("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return err
			}
			inData = true
		case upper == "QUIT":
			return reply("221 2.0.0 Bye")
		case upper == "RSET", upper == "NOOP":
			if err := reply("250 2.0.0 Ok"); err != nil {
				return err
			}
		default:
			if err := reply("500 5.5.1 Command unrecognized"); err != nil {
				return err
			}
		}
	}
}

func TestSMTPSenderSendMockServer(t *testing.T) {
	const (
		user = "alice"
		pass = "s3cret"
	)
	port, results, _, _ := startMockSMTP(t, mockSMTPOptions{
		requireAuth: true,
		username:    user,
		password:    pass,
	})
	sender, err := NewFromConfig(config.Mail{
		Provider: "smtp",
		Host:     "127.0.0.1",
		Port:     port,
		TLSMode:  "none",
		Username: user,
		Password: pass,
		From:     "no-reply@example.com",
		FromName: "imtree 测试",
		Timeout:  config.Duration{Duration: 3 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	msg := Message{
		To:      "user@example.com",
		Subject: "登录验证码",
		Text:    "验证码：123456\n非本人操作请忽略",
	}
	if err := sender.Send(context.Background(), msg); err != nil {
		t.Fatalf("Send: %v", err)
	}

	var res mockSMTPResult
	select {
	case res = <-results:
	case <-time.After(2 * time.Second):
		t.Fatal("mock SMTP 未收到 DATA 内容")
	}
	if res.mailFrom != "MAIL FROM:<no-reply@example.com>" {
		t.Errorf("MAIL FROM = %q", res.mailFrom)
	}
	if res.rcptTo != "RCPT TO:<user@example.com>" {
		t.Errorf("RCPT TO = %q", res.rcptTo)
	}
	const authPrefix = "AUTH PLAIN "
	if !strings.HasPrefix(res.authLine, authPrefix) {
		t.Errorf("AUTH 命令 = %q,期望 PLAIN", res.authLine)
	} else {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(res.authLine, authPrefix))
		if err != nil || string(raw) != "\x00"+user+"\x00"+pass {
			t.Errorf("AUTH PLAIN 载荷 = %q (err=%v)", raw, err)
		}
	}

	parsed, err := netmail.ReadMessage(strings.NewReader(res.data))
	if err != nil {
		t.Fatalf("MIME 头解析失败: %v\n%s", err, res.data)
	}
	dec := new(mime.WordDecoder)
	subject, err := dec.DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil || subject != msg.Subject {
		t.Errorf("Subject 解码 = %q (err=%v),期望 %q", subject, err, msg.Subject)
	}
	to, err := dec.DecodeHeader(parsed.Header.Get("To"))
	if err != nil || to != msg.To {
		t.Errorf("To 解码 = %q (err=%v),期望 %q", to, err, msg.To)
	}
	from, err := dec.DecodeHeader(parsed.Header.Get("From"))
	if err != nil || from != "imtree 测试 <no-reply@example.com>" {
		t.Errorf("From 解码 = %q (err=%v)", from, err)
	}
	if parsed.Header.Get("Date") == "" {
		t.Error("缺少 Date 头")
	}
	if got := parsed.Header.Get("MIME-Version"); got != "1.0" {
		t.Errorf("MIME-Version = %q", got)
	}
	if got := parsed.Header.Get("Content-Type"); got != "text/plain; charset=UTF-8" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := parsed.Header.Get("Content-Transfer-Encoding"); got != "8bit" {
		t.Errorf("Content-Transfer-Encoding = %q", got)
	}
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatalf("读取正文: %v", err)
	}
	if !strings.Contains(string(body), "验证码：123456") ||
		!strings.Contains(string(body), "非本人操作请忽略") {
		t.Errorf("正文内容不符: %q", string(body))
	}
}

func TestSMTPSenderNoAuthMockServer(t *testing.T) {
	port, results, _, _ := startMockSMTP(t, mockSMTPOptions{})
	sender, err := NewFromConfig(config.Mail{
		Provider: "smtp",
		Host:     "127.0.0.1",
		Port:     port,
		TLSMode:  "none",
		From:     "no-reply@example.com",
	})
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	if err := sender.Send(context.Background(), Message{
		To:      "user@example.com",
		Subject: "hello",
		Text:    "body",
	}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	select {
	case res := <-results:
		if res.authLine != "" {
			t.Errorf("未配置用户名时不应发 AUTH: %q", res.authLine)
		}
		parsed, err := netmail.ReadMessage(strings.NewReader(res.data))
		if err != nil {
			t.Fatalf("MIME 头解析失败: %v", err)
		}
		from, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("From"))
		if err != nil || from != "imtree <no-reply@example.com>" {
			t.Errorf("From 默认展示名 = %q (err=%v),期望 imtree", from, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mock SMTP 未收到 DATA 内容")
	}
}

func TestSMTPSenderRefusesSTARTTLSFallback(t *testing.T) {
	port, _, commands, _ := startMockSMTP(t, mockSMTPOptions{}) // 不宣告 STARTTLS
	sender, err := NewFromConfig(config.Mail{
		Provider: "smtp",
		Host:     "127.0.0.1",
		Port:     port,
		TLSMode:  "starttls",
		From:     "no-reply@example.com",
	})
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	err = sender.Send(context.Background(), Message{
		To:      "user@example.com",
		Subject: "s",
		Text:    "t",
	})
	if err == nil {
		t.Fatal("服务器不支持 STARTTLS 时必须报错,禁止明文降级")
	}
	if !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("错误未说明 STARTTLS: %v", err)
	}

drain:
	for {
		select {
		case cmd := <-commands:
			upper := strings.ToUpper(cmd)
			if strings.HasPrefix(upper, "MAIL FROM:") ||
				strings.HasPrefix(upper, "RCPT TO:") || upper == "DATA" {
				t.Errorf("STARTTLS 失败后不得明文继续发送: %q", cmd)
			}
		default:
			break drain
		}
	}
}
