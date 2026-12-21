package mail

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"imtree/internal/config"
)

func TestSecretBoxEncryptDecrypt(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	box, err := NewSecretBoxFromKey(key)
	if err != nil {
		t.Fatalf("NewSecretBoxFromKey: %v", err)
	}
	if _, err := NewSecretBoxFromKey([]byte("short")); err == nil {
		t.Fatal("短密钥应报错")
	}

	const aad = "imtree-setting-mail-v1"
	const plain = "s3cret-pass-中文"
	ct, err := box.Encrypt(aad, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.HasPrefix(ct, secretPrefix) {
		t.Fatalf("密文缺少前缀 %q: %q", secretPrefix, ct)
	}
	if strings.Contains(ct, plain) {
		t.Fatal("密文不应包含明文")
	}
	ct2, err := box.Encrypt(aad, plain)
	if err != nil {
		t.Fatalf("Encrypt second: %v", err)
	}
	if ct == ct2 {
		t.Fatal("随机 nonce 应使两次密文不同")
	}
	got, err := box.Decrypt(aad, ct)
	if err != nil || got != plain {
		t.Fatalf("Decrypt = %q, %v,期望 %q", got, err, plain)
	}
	if got, err := box.Decrypt(aad, ct2); err != nil || got != plain {
		t.Fatalf("Decrypt second = %q, %v", got, err)
	}

	if got, err := box.Encrypt(aad, ""); got != "" || err != nil {
		t.Fatalf("空明文 Encrypt = %q, %v,期望空串 nil", got, err)
	}
	if got, err := box.Decrypt(aad, ""); got != "" || err != nil {
		t.Fatalf("空密文 Decrypt = %q, %v,期望空串 nil", got, err)
	}

	if _, err := box.Decrypt("other-aad", ct); err == nil {
		t.Fatal("错误 AAD 应解密失败")
	}
	otherBox, err := NewSecretBoxFromKey(bytes.Repeat([]byte{0x43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherBox.Decrypt(aad, ct); err == nil {
		t.Fatal("错误密钥应解密失败")
	}

	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(ct, secretPrefix))
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	badCT := secretPrefix + base64.RawStdEncoding.EncodeToString(tampered)
	if _, err := box.Decrypt(aad, badCT); err == nil {
		t.Fatal("篡改密文应解密失败")
	}

	for name, bad := range map[string]string{
		"missing prefix": ct[len(secretPrefix):],
		"bad prefix":     "v2:" + ct[len(secretPrefix):],
		"bad base64":     secretPrefix + "!!!",
		"too short":      secretPrefix + base64.RawStdEncoding.EncodeToString([]byte{1, 2, 3}),
	} {
		if _, err := box.Decrypt(aad, bad); err == nil {
			t.Errorf("%s: 应解密失败", name)
		}
	}

	var nilBox *SecretBox
	if _, err := nilBox.Encrypt(aad, "x"); err == nil {
		t.Error("nil SecretBox Encrypt 应报错")
	}
	if _, err := nilBox.Decrypt(aad, ct); err == nil {
		t.Error("nil SecretBox Decrypt 应报错")
	}
}

func TestLoadOrInitSecretBox(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	keyPath := filepath.Join(dir, "settings.key")
	box, err := LoadOrInitSecretBox(keyPath)
	if err != nil {
		t.Fatalf("LoadOrInitSecretBox create: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("密钥文件权限 = %o,期望 600", perm)
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 32 {
		t.Errorf("密钥文件长度 = %d,期望原始 32 字节", len(data))
	}

	reloaded, err := LoadOrInitSecretBox(keyPath)
	if err != nil {
		t.Fatalf("LoadOrInitSecretBox reload: %v", err)
	}
	ct, err := box.Encrypt(secretAADMail, "hello")
	if err != nil {
		t.Fatal(err)
	}
	got, err := reloaded.Decrypt(secretAADMail, ct)
	if err != nil || got != "hello" {
		t.Fatalf("重加载密钥无法解密: %q %v", got, err)
	}

	// 64 位 hex(允许末尾空白)同样兼容;权限不阻断读取。
	hexPath := filepath.Join(t.TempDir(), "settings.hex")
	rawKey := bytes.Repeat([]byte{0x7f}, 32)
	if err := os.WriteFile(hexPath, []byte("  "+hex.EncodeToString(rawKey)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hexBox, err := LoadOrInitSecretBox(hexPath)
	if err != nil {
		t.Fatalf("LoadOrInitSecretBox hex: %v", err)
	}
	wantBox, _ := NewSecretBoxFromKey(rawKey)
	ctHex, err := wantBox.Encrypt(secretAADMail, "hex-key")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := hexBox.Decrypt(secretAADMail, ctHex); err != nil || got != "hex-key" {
		t.Fatalf("hex 密钥解密失败: %q %v", got, err)
	}

	badPath := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(badPath, []byte("not-a-valid-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrInitSecretBox(badPath); err == nil {
		t.Error("非法密钥文件应报错")
	}
	if _, err := LoadOrInitSecretBox(""); err == nil {
		t.Error("空密钥路径应报错")
	}
}

func TestBuildTestMessage(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 11, 12, 0, time.FixedZone("CST", 8*3600))
	msg := BuildTestMessage("admin@example.com", now)
	if msg.To != "admin@example.com" {
		t.Errorf("To = %q", msg.To)
	}
	if msg.Subject != "【imtree】邮件服务测试邮件" {
		t.Errorf("Subject = %q", msg.Subject)
	}
	for _, want := range []string{
		now.UTC().Format(time.RFC3339),
		"管理员发起",
		"连通性测试",
		"收到即表明 SMTP 配置正常",
	} {
		if !strings.Contains(msg.Text, want) {
			t.Errorf("正文缺少 %q: %s", want, msg.Text)
		}
	}
}

func TestClassifyError(t *testing.T) {
	if stage, msg := ClassifyError(nil); stage != "" || msg != "" {
		t.Fatalf("nil error 分类 = (%q,%q),期望空", stage, msg)
	}
	cases := []struct {
		name      string
		err       error
		wantStage string
		wantMsg   string
	}{
		{"config 配置", errors.New("mail: 配置错误"), "config", "mail: 配置错误"},
		{"config empty", errors.New("mail: smtp host 不能为空"), "config", "mail: smtp host 不能为空"},
		{"config illegal", errors.New("mail: smtp port=0 非法(须 1..65535)"), "config", "mail: smtp port=0 非法(须 1..65535)"},
		{"config provider", errors.New(`mail: 未知 provider "x"`), "config", `mail: 未知 provider "x"`},
		{"connect dial", errors.New("mail: 连接 SMTP smtp.example.com:587 失败(starttls): dial tcp: i/o timeout"), "connect", "mail: 连接 SMTP smtp.example.com:587 失败(starttls): dial tcp: i/o timeout"},
		{"connect nil conn", errors.New("mail: 连接 SMTP 127.0.0.1:25 失败: 未建立连接"), "connect", "mail: 连接 SMTP 127.0.0.1:25 失败: 未建立连接"},
		{"connect handshake", errors.New("mail: SMTP 握手失败(127.0.0.1:25): EOF"), "connect", "mail: SMTP 握手失败(127.0.0.1:25): EOF"},
		{"tls starttls", errors.New("mail: STARTTLS 握手失败(smtp.example.com:587): EOF"), "tls", "mail: STARTTLS 握手失败(smtp.example.com:587): EOF"},
		{"tls certificate", errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"), "tls", "tls: failed to verify certificate: x509: certificate signed by unknown authority"},
		{"tls x509", errors.New("x509: certificate has expired or is not yet valid"), "tls", "x509: certificate has expired or is not yet valid"},
		{"auth", errors.New("mail: SMTP AUTH 失败(smtp.example.com:587): 535 5.7.8 bad credentials"), "auth", "mail: SMTP AUTH 失败(smtp.example.com:587): 535 5.7.8 bad credentials"},
		{"mail from", errors.New("mail: MAIL FROM 被拒: 550 5.1.0 sender rejected"), "mail_from", "mail: MAIL FROM 被拒: 550 5.1.0 sender rejected"},
		{"rcpt to", errors.New("mail: RCPT TO 被拒: 550 5.1.1 user unknown"), "rcpt_to", "mail: RCPT TO 被拒: 550 5.1.1 user unknown"},
		{"data open", errors.New("mail: DATA 被拒: 554 5.5.1 no valid recipients"), "data", "mail: DATA 被拒: 554 5.5.1 no valid recipients"},
		{"data write", errors.New("mail: 写入邮件数据失败: broken pipe"), "data", "mail: 写入邮件数据失败: broken pipe"},
		{"data close", errors.New("mail: 提交邮件数据失败: 451 temporary failure"), "data", "mail: 提交邮件数据失败: 451 temporary failure"},
		{"quit", errors.New("mail: SMTP QUIT 失败: EOF"), "quit", "mail: SMTP QUIT 失败: EOF"},
		{"unknown", errors.New("something exploded"), "unknown", "something exploded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage, msg := ClassifyError(tc.err)
			if stage != tc.wantStage {
				t.Errorf("stage = %q,期望 %q", stage, tc.wantStage)
			}
			if msg != tc.wantMsg {
				t.Errorf("msg = %q,期望 %q", msg, tc.wantMsg)
			}
		})
	}

	stage, msg := ClassifyError(errors.New("  \n boom \t "))
	if stage != "unknown" || msg != "boom" {
		t.Errorf("空白 trim 分类 = (%q,%q),期望 (unknown,boom)", stage, msg)
	}

	longErr := errors.New("前缀 " + strings.Repeat("错", 200))
	stage, msg = ClassifyError(longErr)
	if stage != "unknown" {
		t.Errorf("长错误 stage = %q,期望 unknown", stage)
	}
	if len(msg) > 300 {
		t.Errorf("长错误截断后 %d 字节,应 ≤300", len(msg))
	}
	if !strings.HasPrefix(msg, "前缀 ") {
		t.Errorf("长错误应保留前缀: %q", msg)
	}
	if !utf8.ValidString(msg) {
		t.Errorf("长错误截断破坏 UTF-8: %q", msg)
	}
}

func TestDNSCheckerValidMXAndCache(t *testing.T) {
	var mxCalls, ipCalls int
	now := time.Unix(1_700_000_000, 0)
	current := now
	checker := &DNSChecker{
		Now: func() time.Time { return current },
		LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
			mxCalls++
			if domain != "example.com" {
				t.Errorf("LookupMX domain = %q,期望 example.com", domain)
			}
			return []*net.MX{{Host: "mx.example.com.", Pref: 10}}, nil
		},
		LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
			ipCalls++
			t.Errorf("有 MX 时不应回落 A/AAAA: %s", domain)
			return nil, nil
		},
	}
	if err := checker.CheckDomain(context.Background(), " Example.COM. "); err != nil {
		t.Fatalf("正常 MX 应通过: %v", err)
	}
	if err := checker.CheckDomain(context.Background(), "example.com"); err != nil {
		t.Fatalf("缓存命中应通过: %v", err)
	}
	if mxCalls != 1 || ipCalls != 0 {
		t.Fatalf("缓存命中后 DNS 调用次数 mx=%d ip=%d,期望 1/0", mxCalls, ipCalls)
	}

	current = now.Add(4*time.Minute + 59*time.Second)
	if err := checker.CheckDomain(context.Background(), "example.com"); err != nil {
		t.Fatalf("TTL 内应命中缓存: %v", err)
	}
	if mxCalls != 1 {
		t.Fatalf("TTL 内不应重复查 DNS, calls=%d", mxCalls)
	}
	current = now.Add(5*time.Minute + time.Second)
	if err := checker.CheckDomain(context.Background(), "example.com"); err != nil {
		t.Fatalf("TTL 过期后重新查询应通过: %v", err)
	}
	if mxCalls != 2 {
		t.Fatalf("TTL 过期后应重查 DNS, calls=%d", mxCalls)
	}
}

func TestDNSCheckerNullMX(t *testing.T) {
	var mxCalls, ipCalls int
	now := time.Unix(1_700_000_000, 0)
	current := now
	checker := &DNSChecker{
		Now: func() time.Time { return current },
		LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
			mxCalls++
			return []*net.MX{{Host: ".", Pref: 0}}, nil
		},
		LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
			ipCalls++
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
	}
	if err := checker.CheckDomain(context.Background(), "no-mx.example"); !errors.Is(err, ErrDomainInvalid) {
		t.Fatalf("Null MX 应返回 ErrDomainInvalid: %v", err)
	}
	if err := checker.CheckDomain(context.Background(), "no-mx.example"); !errors.Is(err, ErrDomainInvalid) {
		t.Fatalf("无效缓存命中应返回 ErrDomainInvalid: %v", err)
	}
	if mxCalls != 1 || ipCalls != 0 {
		t.Fatalf("Null MX 不应回落且应缓存: mx=%d ip=%d", mxCalls, ipCalls)
	}
	current = now.Add(2*time.Minute + time.Second)
	if err := checker.CheckDomain(context.Background(), "no-mx.example"); !errors.Is(err, ErrDomainInvalid) {
		t.Fatalf("无效缓存过期后仍应拒绝: %v", err)
	}
	if mxCalls != 2 {
		t.Fatalf("无效缓存 2m 过期后应重查, calls=%d", mxCalls)
	}
}

func TestDNSCheckerFallbackAAAAAndReject(t *testing.T) {
	notFound := func() error {
		return &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}
	}
	t.Run("MX not found fallback A/AAAA ok", func(t *testing.T) {
		var mxDomain, ipDomain string
		checker := &DNSChecker{
			LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
				mxDomain = domain
				return nil, notFound()
			},
			LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				ipDomain = domain
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			},
		}
		if err := checker.CheckDomain(context.Background(), "example.com."); err != nil {
			t.Fatalf("MX IsNotFound 回落 A/AAAA 应通过: %v", err)
		}
		if mxDomain != "example.com" || ipDomain != "example.com" {
			t.Errorf("查询域名 = %q / %q", mxDomain, ipDomain)
		}
	})

	t.Run("both not found rejected", func(t *testing.T) {
		checker := &DNSChecker{
			LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
				return nil, notFound()
			},
			LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				return nil, notFound()
			},
		}
		if err := checker.CheckDomain(context.Background(), "example.com"); !errors.Is(err, ErrDomainInvalid) {
			t.Fatalf("MX/A/AAAA 均 IsNotFound 应返回 ErrDomainInvalid: %v", err)
		}
	})

	t.Run("only unspecified IP rejected", func(t *testing.T) {
		checker := &DNSChecker{
			LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
				return nil, notFound()
			},
			LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				return []net.IPAddr{
					{IP: nil},
					{IP: net.ParseIP("0.0.0.0")},
					{IP: net.ParseIP("::")},
				}, nil
			},
		}
		if err := checker.CheckDomain(context.Background(), "example.com"); !errors.Is(err, ErrDomainInvalid) {
			t.Fatalf("仅有 unspecified IP 应返回 ErrDomainInvalid: %v", err)
		}
	})

	t.Run("empty MX nil error falls back", func(t *testing.T) {
		checker := &DNSChecker{
			LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
				return nil, nil
			},
			LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}}, nil
			},
		}
		if err := checker.CheckDomain(context.Background(), "example.com"); err != nil {
			t.Fatalf("空 MX 且无错误应回落 A/AAAA: %v", err)
		}
	})
}

func TestDNSCheckerTransientNotCached(t *testing.T) {
	notFound := func() error {
		return &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	t.Run("MX transient", func(t *testing.T) {
		var calls int
		fail := true
		checker := &DNSChecker{
			LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
				calls++
				if fail {
					return nil, &net.DNSError{Err: "server misbehaving", IsTimeout: true}
				}
				return []*net.MX{{Host: "mx.example.com."}}, nil
			},
			LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				t.Error("MX 瞬时错误不应回落 A/AAAA")
				return nil, nil
			},
		}
		err := checker.CheckDomain(context.Background(), "example.com")
		if err == nil {
			t.Fatal("瞬时 DNS 错误应返回错误")
		}
		if errors.Is(err, ErrDomainInvalid) {
			t.Fatalf("瞬时错误不应归类为 ErrDomainInvalid: %v", err)
		}
		fail = false
		if err := checker.CheckDomain(context.Background(), "example.com"); err != nil {
			t.Fatalf("瞬时错误不缓存,重试应成功: %v", err)
		}
		if calls != 2 {
			t.Fatalf("DNS 调用次数 = %d,期望 2", calls)
		}
	})

	t.Run("IP transient", func(t *testing.T) {
		var ipCalls int
		fail := true
		checker := &DNSChecker{
			LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
				return nil, notFound()
			},
			LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
				ipCalls++
				if fail {
					return nil, &net.DNSError{Err: "server misbehaving", IsTimeout: false}
				}
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			},
		}
		err := checker.CheckDomain(context.Background(), "example.com")
		if err == nil || errors.Is(err, ErrDomainInvalid) {
			t.Fatalf("A/AAAA 瞬时错误应返回普通错误: %v", err)
		}
		fail = false
		if err := checker.CheckDomain(context.Background(), "example.com"); err != nil {
			t.Fatalf("A/AAAA 瞬时错误不缓存,重试应成功: %v", err)
		}
		if ipCalls != 2 {
			t.Fatalf("IP 查询次数 = %d,期望 2", ipCalls)
		}
	})
}

func TestDNSCheckerInvalidDomains(t *testing.T) {
	checker := &DNSChecker{
		LookupMX: func(_ context.Context, domain string) ([]*net.MX, error) {
			t.Errorf("非法域名不应触发 DNS 查询: %q", domain)
			return nil, nil
		},
		LookupIPAddr: func(_ context.Context, domain string) ([]net.IPAddr, error) {
			t.Errorf("非法域名不应触发 DNS 查询: %q", domain)
			return nil, nil
		},
	}
	for _, d := range []string{"", "   ", "localhost", "bad domain.com", "bad\t.com", "bad.com\x00", "a\nb.com"} {
		if err := checker.CheckDomain(context.Background(), d); !errors.Is(err, ErrDomainInvalid) {
			t.Errorf("CheckDomain(%q) = %v,期望 ErrDomainInvalid", d, err)
		}
	}
	if got := domainFromEmail(" user@example.com "); got != "example.com" {
		t.Errorf("domainFromEmail = %q,期望 example.com", got)
	}
	if got := domainFromEmail("no-at-sign"); got != "" {
		t.Errorf("domainFromEmail 无 @ = %q,期望空", got)
	}
}

type fakeSettingRow struct {
	valueJSON string
	updatedBy string
	updatedAt int64
}

type fakeSettingsStore struct {
	mu       sync.Mutex
	rows     map[string]fakeSettingRow
	getErr   error
	setErr   error
	delErr   error
	setCalls int
	delCalls int
}

func newFakeSettingsStore() *fakeSettingsStore {
	return &fakeSettingsStore{rows: make(map[string]fakeSettingRow)}
}

func (s *fakeSettingsStore) GetSetting(_ context.Context, key string) (string, string, int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return "", "", 0, false, s.getErr
	}
	row, ok := s.rows[key]
	if !ok {
		return "", "", 0, false, nil
	}
	return row.valueJSON, row.updatedBy, row.updatedAt, true, nil
}

func (s *fakeSettingsStore) SetSetting(_ context.Context, key, valueJSON, updatedBy string, updatedAt int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setCalls++
	if s.setErr != nil {
		return s.setErr
	}
	s.rows[key] = fakeSettingRow{valueJSON: valueJSON, updatedBy: updatedBy, updatedAt: updatedAt}
	return nil
}

func (s *fakeSettingsStore) DeleteSetting(_ context.Context, key string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delCalls++
	if s.delErr != nil {
		return false, s.delErr
	}
	_, ok := s.rows[key]
	delete(s.rows, key)
	return ok, nil
}

func testBox(t *testing.T) *SecretBox {
	t.Helper()
	box, err := NewSecretBoxFromKey(bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatalf("NewSecretBoxFromKey: %v", err)
	}
	return box
}

func validSMTPUpdate(password string) UpdateConfigRequest {
	return UpdateConfigRequest{
		Provider:           "smtp",
		Host:               "smtp.example.com",
		Port:               587,
		TLSMode:            "starttls",
		Username:           "noreply@example.com",
		Password:           password,
		From:               "noreply@example.com",
		FromName:           "imtree",
		TimeoutSecs:        15,
		DailyLimit:         200,
		DailySoftRatioPct:  80,
		PerEmailDailyLimit: 10,
		PerInviteSendLimit: 5,
	}
}

func storedPersisted(t *testing.T, store *fakeSettingsStore) persistedMailConfig {
	t.Helper()
	row, ok := store.rows[SettingKeyMail]
	if !ok {
		t.Fatal("system_settings 缺少 mail 配置")
	}
	var pc persistedMailConfig
	if err := json.Unmarshal([]byte(row.valueJSON), &pc); err != nil {
		t.Fatalf("解析落库配置失败: %v\n%s", err, row.valueJSON)
	}
	return pc
}

func TestManagerDefaultDisabled(t *testing.T) {
	m, err := NewManager(config.Mail{}, newFakeSettingsStore(), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	v := m.View()
	if v.Source != "disabled" || v.Enabled || v.Provider != "" {
		t.Errorf("默认视图 = %+v", v)
	}
	if v.TimeoutSecs != 10 || !v.MXCheck || !v.LoginCodeEnabled {
		t.Errorf("默认归一化字段不符: %+v", v)
	}
	if v.PasswordSet || v.PasswordDecryptError || v.UpdatedBy != "" || v.UpdatedAt != 0 {
		t.Errorf("默认密码/元数据字段不符: %+v", v)
	}
	if m.Enabled() || m.LoginCodeEnabled() || !m.MXCheckEnabled() {
		t.Errorf("默认状态方法不符: Enabled=%v LoginCode=%v MX=%v", m.Enabled(), m.LoginCodeEnabled(), m.MXCheckEnabled())
	}
	sender, provider := m.CurrentSender()
	if sender != nil || provider != "" {
		t.Errorf("CurrentSender = (%v,%q),期望 (nil,\"\")", sender, provider)
	}
	if qp := m.QuotaPolicy(); qp != (QuotaPolicy{}) {
		t.Errorf("QuotaPolicy = %+v,期望零值", qp)
	}
	ms := m.MetricsSnapshot()
	if ms.Enabled || ms.LoginCodeEnabled || len(ms.QuotaBlocked) != 4 || len(ms.MXChecks) != 4 {
		t.Errorf("默认指标快照 = %+v", ms)
	}

	if _, err := NewManager(config.Mail{Provider: "smtp"}, nil, nil); err == nil {
		t.Error("非法 base cfg 应返回错误")
	}
}

func TestManagerUpdateHotSwitch(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	store := newFakeSettingsStore()
	box := testBox(t)
	m, err := NewManager(config.Mail{}, store, box, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	view, err := m.Update(context.Background(), UpdateConfigRequest{
		Provider:           " LOG ",
		TimeoutSecs:        0,
		DailyLimit:         5,
		DailySoftRatioPct:  50,
		PerEmailDailyLimit: 2,
		PerInviteSendLimit: 3,
	}, "u-admin")
	if err != nil {
		t.Fatalf("Update log: %v", err)
	}
	if !view.Enabled || view.Source != "db" || view.Provider != "log" {
		t.Errorf("log 视图 = %+v", view)
	}
	if view.TimeoutSecs != 10 || view.DailyLimit != 5 || view.DailySoftRatioPct != 50 ||
		view.PerEmailDailyLimit != 2 || view.PerInviteSendLimit != 3 {
		t.Errorf("log 配额/超时视图 = %+v", view)
	}
	if !view.MXCheck || !view.LoginCodeEnabled || view.UpdatedBy != "u-admin" || view.UpdatedAt != now.Unix() {
		t.Errorf("log 默认/元数据视图 = %+v", view)
	}
	if sender, provider := m.CurrentSender(); provider != "log" {
		t.Errorf("CurrentSender provider = %q", provider)
	} else if _, ok := sender.(*LogSender); !ok {
		t.Errorf("sender 类型 = %T,期望 *LogSender", sender)
	}
	if !m.Enabled() || !m.LoginCodeEnabled() || !m.MXCheckEnabled() {
		t.Errorf("log 状态方法不符: Enabled=%v LoginCode=%v MX=%v", m.Enabled(), m.LoginCodeEnabled(), m.MXCheckEnabled())
	}
	if got := m.QuotaPolicy(); got != (QuotaPolicy{DailyLimit: 5, DailySoftRatioPct: 50, PerEmailDailyLimit: 2, PerInviteSendLimit: 3}) {
		t.Errorf("QuotaPolicy = %+v", got)
	}
	pc := storedPersisted(t, store)
	if pc.Provider != "log" || pc.TimeoutSecs != 10 || pc.DailyLimit != 5 || !pc.MXCheck || !pc.LoginCodeEnabled {
		t.Errorf("落库 log 配置 = %+v", pc)
	}

	// 热切换 smtp;密码只以密文落库。
	req := validSMTPUpdate("s3cret-pass")
	req.MXCheck = new(false)
	req.LoginCodeEnabled = new(false)
	view, err = m.Update(context.Background(), req, "u-root")
	if err != nil {
		t.Fatalf("Update smtp: %v", err)
	}
	if !view.Enabled || view.Source != "db" || view.Provider != "smtp" {
		t.Errorf("smtp 视图 = %+v", view)
	}
	if view.Host != "smtp.example.com" || view.Port != 587 || view.TLSMode != "starttls" ||
		view.Username != "noreply@example.com" || view.From != "noreply@example.com" ||
		view.FromName != "imtree" || view.TimeoutSecs != 15 {
		t.Errorf("smtp 连接字段视图 = %+v", view)
	}
	if !view.PasswordSet || view.PasswordDecryptError || view.MXCheck || view.LoginCodeEnabled {
		t.Errorf("smtp 密码/开关视图 = %+v", view)
	}
	if view.UpdatedBy != "u-root" || view.UpdatedAt != now.Unix() {
		t.Errorf("smtp 元数据视图 = %+v", view)
	}
	viewJSON, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(viewJSON), "s3cret-pass") {
		t.Fatalf("ConfigView JSON 泄露明文密码: %s", viewJSON)
	}
	pc = storedPersisted(t, store)
	if strings.Contains(store.rows[SettingKeyMail].valueJSON, "s3cret-pass") {
		t.Fatal("system_settings 落库 JSON 泄露明文密码")
	}
	if !strings.HasPrefix(pc.PasswordEnc, secretPrefix) {
		t.Fatalf("password_enc 前缀不符: %q", pc.PasswordEnc)
	}
	if plain, err := box.Decrypt(secretAADMail, pc.PasswordEnc); err != nil || plain != "s3cret-pass" {
		t.Fatalf("落库密码解密 = %q, %v", plain, err)
	}
	if pc.Provider != "smtp" || pc.MXCheck || pc.LoginCodeEnabled || pc.DailyLimit != 200 ||
		pc.DailySoftRatioPct != 80 || pc.PerEmailDailyLimit != 10 || pc.PerInviteSendLimit != 5 {
		t.Errorf("落库 smtp 配置 = %+v", pc)
	}
	sender, provider := m.CurrentSender()
	if provider != "smtp" {
		t.Errorf("smtp provider = %q", provider)
	}
	smtpSender, ok := sender.(*SMTPSender)
	if !ok {
		t.Fatalf("sender 类型 = %T,期望 *SMTPSender", sender)
	}
	if smtpSender.cfg.Password != "s3cret-pass" {
		t.Errorf("热切换 sender 密码未生效")
	}
	if m.Enabled() != true || m.LoginCodeEnabled() != false || m.MXCheckEnabled() != false {
		t.Errorf("smtp 状态方法不符: Enabled=%v LoginCode=%v MX=%v", m.Enabled(), m.LoginCodeEnabled(), m.MXCheckEnabled())
	}

	// 省略可选 bool 时沿用当前值(false)。
	req2 := validSMTPUpdate("")
	req2.FromName = "imtree 2"
	req2.MXCheck = nil
	req2.LoginCodeEnabled = nil
	view, err = m.Update(context.Background(), req2, "u-root")
	if err != nil {
		t.Fatalf("Update smtp2: %v", err)
	}
	if view.MXCheck || view.LoginCodeEnabled || view.FromName != "imtree 2" {
		t.Errorf("可选开关未沿用当前值: %+v", view)
	}
}

func TestManagerUpdatePreservesPasswordAndClear(t *testing.T) {
	store := newFakeSettingsStore()
	box := testBox(t)
	m, err := NewManager(config.Mail{}, store, box)
	if err != nil {
		t.Fatal(err)
	}
	first := validSMTPUpdate("first-pass")
	first.MXCheck = new(false)
	if _, err := m.Update(context.Background(), first, "u-admin"); err != nil {
		t.Fatalf("first update: %v", err)
	}

	// 不传 password:保留当前生效密码,清空密码字段不生效。
	second := validSMTPUpdate("")
	second.FromName = "changed"
	second.MXCheck = nil
	if _, err := m.Update(context.Background(), second, "u-admin"); err != nil {
		t.Fatalf("second update: %v", err)
	}
	sender, _ := m.CurrentSender()
	if got := sender.(*SMTPSender).cfg.Password; got != "first-pass" {
		t.Errorf("不传 password 后 sender 密码 = %q,期望保留 first-pass", got)
	}
	pc := storedPersisted(t, store)
	if plain, err := box.Decrypt(secretAADMail, pc.PasswordEnc); err != nil || plain != "first-pass" {
		t.Fatalf("保留密码落库解密 = %q, %v", plain, err)
	}
	if v := m.View(); !v.PasswordSet || v.MXCheck {
		t.Errorf("保留密码/沿用 MXCheck 视图 = %+v", v)
	}

	// clear_password 清空密码。
	clearReq := validSMTPUpdate("")
	clearReq.ClearPassword = true
	view, err := m.Update(context.Background(), clearReq, "u-admin")
	if err != nil {
		t.Fatalf("clear password update: %v", err)
	}
	if view.PasswordSet || !view.Enabled {
		t.Errorf("clear 后视图 = %+v", view)
	}
	sender, _ = m.CurrentSender()
	if got := sender.(*SMTPSender).cfg.Password; got != "" {
		t.Errorf("clear 后 sender 密码 = %q,期望空", got)
	}
	pc = storedPersisted(t, store)
	if pc.PasswordEnc != "" {
		t.Errorf("clear 后落库 password_enc = %q,期望空", pc.PasswordEnc)
	}
}

func TestManagerUpdateValidation(t *testing.T) {
	now := time.Unix(1_700_000_100, 0)
	store := newFakeSettingsStore()
	box := testBox(t)
	m, err := NewManager(config.Mail{}, store, box, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	assertValidation := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("期望参数校验错误,实际 nil")
		}
		if !IsValidationError(err) {
			t.Fatalf("应可识别为 ValidationError,实际 %T: %v", err, err)
		}
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Msg == "" {
			t.Fatalf("errors.As *ValidationError 失败或 Msg 为空: %v", err)
		}
	}

	t.Run("mutually exclusive password", func(t *testing.T) {
		req := validSMTPUpdate("secret")
		req.ClearPassword = true
		_, err := m.Update(context.Background(), req, "u-admin")
		assertValidation(t, err)
		if store.setCalls != 0 || m.Enabled() {
			t.Fatalf("校验失败不应落库或改内存: setCalls=%d enabled=%v", store.setCalls, m.Enabled())
		}
	})

	numericCases := []struct {
		name string
		req  UpdateConfigRequest
	}{
		{"timeout negative", UpdateConfigRequest{Provider: "log", TimeoutSecs: -1}},
		{"timeout too large", UpdateConfigRequest{Provider: "log", TimeoutSecs: 61}},
		{"daily negative", UpdateConfigRequest{Provider: "log", DailyLimit: -1}},
		{"soft ratio negative", UpdateConfigRequest{Provider: "log", DailySoftRatioPct: -1}},
		{"soft ratio too large", UpdateConfigRequest{Provider: "log", DailySoftRatioPct: 101}},
		{"per email negative", UpdateConfigRequest{Provider: "log", PerEmailDailyLimit: -1}},
		{"per invite negative", UpdateConfigRequest{Provider: "log", PerInviteSendLimit: -1}},
	}
	for _, tc := range numericCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := m.Update(context.Background(), tc.req, "u-admin")
			assertValidation(t, err)
		})
	}

	t.Run("NewFromConfig error wrapped as validation", func(t *testing.T) {
		req := validSMTPUpdate("")
		req.Host = ""
		_, err := m.Update(context.Background(), req, "u-admin")
		assertValidation(t, err)
		req = UpdateConfigRequest{Provider: "sendmail", Host: "smtp.example.com"}
		_, err = m.Update(context.Background(), req, "u-admin")
		assertValidation(t, err)
	})

	t.Run("nil box with password is internal error", func(t *testing.T) {
		noBoxStore := newFakeSettingsStore()
		noBox, err := NewManager(config.Mail{}, noBoxStore, nil, WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		req := validSMTPUpdate("secret")
		_, err = noBox.Update(context.Background(), req, "u-admin")
		if err == nil {
			t.Fatal("未初始化密钥保存密码应报错")
		}
		if IsValidationError(err) {
			t.Fatalf("nil box 应属内部错误而非 ValidationError: %v", err)
		}
		if noBoxStore.setCalls != 0 || noBox.Enabled() {
			t.Fatalf("加密前失败不应落库或改内存: setCalls=%d enabled=%v", noBoxStore.setCalls, noBox.Enabled())
		}
	})

	t.Run("store error keeps memory unchanged", func(t *testing.T) {
		errStore := newFakeSettingsStore()
		errStore.setErr = errors.New("db unavailable")
		base := config.Mail{Provider: "log"}
		mgr, err := NewManager(base, errStore, box, WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		_, err = mgr.Update(context.Background(), validSMTPUpdate("secret"), "u-admin")
		if err == nil || !strings.Contains(err.Error(), "db unavailable") {
			t.Fatalf("SetSetting 错误应透传: %v", err)
		}
		if v := mgr.View(); v.Source != "config" || v.Provider != "log" || !v.Enabled {
			t.Fatalf("落库失败内存被改: %+v", v)
		}
	})

	t.Run("host implies smtp provider", func(t *testing.T) {
		inferStore := newFakeSettingsStore()
		infer, err := NewManager(config.Mail{}, inferStore, nil, WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		view, err := infer.Update(context.Background(), UpdateConfigRequest{
			Provider: "",
			Host:     " 127.0.0.1 ",
			Port:     2525,
			TLSMode:  "none",
			From:     "a@example.com",
		}, "u-admin")
		if err != nil {
			t.Fatalf("host 推导 smtp 应成功: %v", err)
		}
		if view.Provider != "smtp" || !view.Enabled || view.Host != "127.0.0.1" {
			t.Errorf("host 推导视图 = %+v", view)
		}
		if sender, provider := infer.CurrentSender(); provider != "smtp" {
			t.Errorf("CurrentSender provider = %q", provider)
		} else if _, ok := sender.(*SMTPSender); !ok {
			t.Errorf("sender 类型 = %T,期望 *SMTPSender", sender)
		}
	})
}

func TestManagerLoadFromDB(t *testing.T) {
	now := time.Unix(1_700_000_200, 0)
	box := testBox(t)
	enc, err := box.Encrypt(secretAADMail, "db-pass")
	if err != nil {
		t.Fatal(err)
	}
	pc := persistedMailConfig{
		Provider:           "smtp",
		Host:               "smtp.db.example.com",
		Port:               465,
		TLSMode:            "implicit",
		Username:           "db-user",
		PasswordEnc:        enc,
		From:               "db@example.com",
		FromName:           "db-name",
		TimeoutSecs:        20,
		DailyLimit:         100,
		DailySoftRatioPct:  70,
		PerEmailDailyLimit: 8,
		PerInviteSendLimit: 4,
		MXCheck:            true,
		LoginCodeEnabled:   true,
	}
	raw, err := json.Marshal(pc)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("load success overrides base", func(t *testing.T) {
		store := newFakeSettingsStore()
		store.rows[SettingKeyMail] = fakeSettingRow{valueJSON: string(raw), updatedBy: "u-seed", updatedAt: 1_700_000_050}
		m, err := NewManager(config.Mail{Provider: "log"}, store, box, WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.LoadFromDB(context.Background()); err != nil {
			t.Fatalf("LoadFromDB: %v", err)
		}
		v := m.View()
		if v.Source != "db" || !v.Enabled || v.Provider != "smtp" ||
			v.Host != "smtp.db.example.com" || v.Port != 465 || v.TLSMode != "implicit" ||
			v.Username != "db-user" || !v.PasswordSet || v.PasswordDecryptError ||
			v.From != "db@example.com" || v.FromName != "db-name" ||
			v.TimeoutSecs != 20 || v.DailyLimit != 100 || v.DailySoftRatioPct != 70 ||
			v.PerEmailDailyLimit != 8 || v.PerInviteSendLimit != 4 ||
			!v.MXCheck || !v.LoginCodeEnabled ||
			v.UpdatedBy != "u-seed" || v.UpdatedAt != 1_700_000_050 {
			t.Errorf("DB 加载视图 = %+v", v)
		}
		sender, provider := m.CurrentSender()
		if provider != "smtp" {
			t.Errorf("provider = %q", provider)
		}
		if s, ok := sender.(*SMTPSender); !ok || s.cfg.Password != "db-pass" {
			t.Errorf("DB sender 密码未加载: %T", sender)
		}
	})

	t.Run("not found keeps base", func(t *testing.T) {
		store := newFakeSettingsStore()
		m, err := NewManager(config.Mail{Provider: "log"}, store, box, WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.LoadFromDB(context.Background()); err != nil {
			t.Fatalf("LoadFromDB not found: %v", err)
		}
		v := m.View()
		if v.Source != "config" || !v.Enabled || v.Provider != "log" {
			t.Errorf("not found 应保持 baseCfg: %+v", v)
		}
	})

	t.Run("nil store no-op", func(t *testing.T) {
		m, err := NewManager(config.Mail{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.LoadFromDB(context.Background()); err != nil {
			t.Fatalf("nil store LoadFromDB: %v", err)
		}
	})

	t.Run("invalid json and config errors", func(t *testing.T) {
		badStore := newFakeSettingsStore()
		badStore.rows[SettingKeyMail] = fakeSettingRow{valueJSON: "{bad"}
		m, err := NewManager(config.Mail{}, badStore, box)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.LoadFromDB(context.Background()); err == nil {
			t.Error("非法 JSON 应返回错误")
		}
		if v := m.View(); v.Source != "disabled" || v.Enabled {
			t.Errorf("解析失败不应改状态: %+v", v)
		}

		invalidStore := newFakeSettingsStore()
		rawInvalid, _ := json.Marshal(persistedMailConfig{Provider: "smtp", Host: "", From: "a@example.com"})
		invalidStore.rows[SettingKeyMail] = fakeSettingRow{valueJSON: string(rawInvalid)}
		m2, err := NewManager(config.Mail{}, invalidStore, box)
		if err != nil {
			t.Fatal(err)
		}
		if err := m2.LoadFromDB(context.Background()); err == nil {
			t.Error("DB 配置无法构造 sender 应返回错误")
		}
		if v := m2.View(); v.Source != "disabled" || v.Enabled {
			t.Errorf("构造失败不应改状态: %+v", v)
		}
	})

	t.Run("decrypt failure degrades and recovers via Update", func(t *testing.T) {
		store := newFakeSettingsStore()
		store.rows[SettingKeyMail] = fakeSettingRow{valueJSON: string(raw), updatedBy: "u-seed", updatedAt: 1_700_000_060}
		wrongBox, err := NewSecretBoxFromKey(bytes.Repeat([]byte{0xa5}, 32))
		if err != nil {
			t.Fatal(err)
		}
		m, err := NewManager(config.Mail{}, store, wrongBox, WithClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		if err := m.LoadFromDB(context.Background()); err != nil {
			t.Fatalf("解密失败不应阻断启动: %v", err)
		}
		v := m.View()
		if v.Source != "db" || v.Enabled || !v.PasswordDecryptError || v.PasswordSet {
			t.Errorf("降级视图 = %+v", v)
		}
		if v.Provider != "smtp" || v.Host != "smtp.db.example.com" || v.Port != 465 ||
			v.TLSMode != "implicit" || v.Username != "db-user" || v.From != "db@example.com" ||
			v.FromName != "db-name" || v.TimeoutSecs != 20 || v.DailyLimit != 100 ||
			v.DailySoftRatioPct != 70 || v.PerEmailDailyLimit != 8 || v.PerInviteSendLimit != 4 {
			t.Errorf("降级视图应保留非密字段: %+v", v)
		}
		if v.UpdatedBy != "u-seed" || v.UpdatedAt != 1_700_000_060 {
			t.Errorf("降级元数据 = %+v", v)
		}
		if m.Enabled() || m.LoginCodeEnabled() {
			t.Errorf("解密失败应暂停发信: Enabled=%v LoginCode=%v", m.Enabled(), m.LoginCodeEnabled())
		}
		sender, provider := m.CurrentSender()
		if sender != nil || provider != "smtp" {
			t.Errorf("降级 CurrentSender = (%v,%q),期望 (nil,smtp)", sender, provider)
		}

		// 管理员重新保存密码后恢复。
		req := validSMTPUpdate("new-pass")
		req.Provider = v.Provider
		req.Host = v.Host
		req.Port = v.Port
		req.TLSMode = v.TLSMode
		req.Username = v.Username
		req.From = v.From
		req.FromName = v.FromName
		req.DailyLimit = v.DailyLimit
		req.DailySoftRatioPct = v.DailySoftRatioPct
		req.PerEmailDailyLimit = v.PerEmailDailyLimit
		req.PerInviteSendLimit = v.PerInviteSendLimit
		req.MXCheck = new(true)
		req.LoginCodeEnabled = new(true)
		view, err := m.Update(context.Background(), req, "u-admin")
		if err != nil {
			t.Fatalf("恢复 Update: %v", err)
		}
		if !view.Enabled || view.PasswordDecryptError || !view.PasswordSet || view.Source != "db" {
			t.Errorf("恢复视图 = %+v", view)
		}
		if !m.Enabled() || !m.LoginCodeEnabled() {
			t.Errorf("恢复后状态方法 Enabled=%v LoginCode=%v", m.Enabled(), m.LoginCodeEnabled())
		}
		sender, provider = m.CurrentSender()
		if s, ok := sender.(*SMTPSender); !ok || s.cfg.Password != "new-pass" || provider != "smtp" {
			t.Errorf("恢复后 sender 错误: %T provider=%q", sender, provider)
		}
		pc2 := storedPersisted(t, store)
		if plain, err := wrongBox.Decrypt(secretAADMail, pc2.PasswordEnc); err != nil || plain != "new-pass" {
			t.Fatalf("恢复后落库密码解密 = %q, %v", plain, err)
		}
	})

	t.Run("nil box degrades without panic", func(t *testing.T) {
		store := newFakeSettingsStore()
		store.rows[SettingKeyMail] = fakeSettingRow{valueJSON: string(raw), updatedBy: "u-seed", updatedAt: 1_700_000_070}
		m, err := NewManager(config.Mail{}, store, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.LoadFromDB(context.Background()); err != nil {
			t.Fatalf("nil box LoadFromDB 不应返回错误: %v", err)
		}
		v := m.View()
		if !v.PasswordDecryptError || v.Enabled || v.Source != "db" {
			t.Errorf("nil box 降级视图 = %+v", v)
		}
	})
}

func TestManagerReset(t *testing.T) {
	now := time.Unix(1_700_000_300, 0)
	store := newFakeSettingsStore()
	box := testBox(t)
	base := config.Mail{Provider: "log", Host: "base.example.com"}
	m, err := NewManager(base, store, box, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	if v := m.View(); v.Source != "config" || !v.Enabled || v.Provider != "log" {
		t.Fatalf("base 视图 = %+v", v)
	}
	if _, err := m.Update(context.Background(), validSMTPUpdate("secret"), "u-admin"); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if v := m.View(); v.Source != "db" || v.Provider != "smtp" {
		t.Fatalf("更新后视图 = %+v", v)
	}
	view, err := m.Reset(context.Background())
	if err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if store.delCalls != 1 {
		t.Errorf("DeleteSetting 调用次数 = %d,期望 1", store.delCalls)
	}
	if _, ok := store.rows[SettingKeyMail]; ok {
		t.Error("Reset 后 system_settings 仍存在 mail 行")
	}
	if view.Source != "config" || !view.Enabled || view.Provider != "log" ||
		view.Host != "base.example.com" || view.PasswordSet || view.PasswordDecryptError ||
		view.UpdatedBy != "" || view.UpdatedAt != 0 {
		t.Errorf("Reset 视图 = %+v", view)
	}
	sender, provider := m.CurrentSender()
	if _, ok := sender.(*LogSender); !ok || provider != "log" {
		t.Errorf("Reset 后 sender 错误: %T provider=%q", sender, provider)
	}

	// 基础配置为未启用时 source=disabled。
	mOff, err := NewManager(config.Mail{}, newFakeSettingsStore(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mOff.Update(context.Background(), UpdateConfigRequest{Provider: "log"}, "u-admin"); err != nil {
		t.Fatal(err)
	}
	offView, err := mOff.Reset(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if offView.Source != "disabled" || offView.Enabled || mOff.Enabled() {
		t.Errorf("禁用 base Reset 视图 = %+v", offView)
	}

	// DeleteSetting 错误应透传且不改内存。
	errStore := newFakeSettingsStore()
	errStore.delErr = errors.New("delete failed")
	mErr, err := NewManager(config.Mail{Provider: "log"}, errStore, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mErr.Reset(context.Background()); err == nil || !strings.Contains(err.Error(), "delete failed") {
		t.Fatalf("DeleteSetting 错误应透传: %v", err)
	}
	if v := mErr.View(); v.Source != "config" || !v.Enabled {
		t.Errorf("Reset 失败不应改状态: %+v", v)
	}
}

type fakeDomainChecker struct {
	mu         sync.Mutex
	calls      int
	lastDomain string
	err        error
}

func (f *fakeDomainChecker) CheckDomain(_ context.Context, domain string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastDomain = domain
	return f.err
}

func (f *fakeDomainChecker) stats() (int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.lastDomain
}

func TestManagerCheckRecipientDomain(t *testing.T) {
	checker := &fakeDomainChecker{}

	t.Run("disabled skips", func(t *testing.T) {
		checker.err = ErrDomainInvalid
		m, err := NewManager(config.Mail{}, nil, nil, WithDomainChecker(checker))
		if err != nil {
			t.Fatal(err)
		}
		res, err := m.CheckRecipientDomain(context.Background(), "user@example.com")
		if res != "skipped" || err != nil {
			t.Fatalf("disabled = (%q,%v),期望 (skipped,nil)", res, err)
		}
		if calls, _ := checker.stats(); calls != 0 {
			t.Errorf("跳过时不应调用 checker, calls=%d", calls)
		}
	})

	t.Run("log skips", func(t *testing.T) {
		checker.err = ErrDomainInvalid
		m, err := NewManager(config.Mail{Provider: "log"}, nil, nil, WithDomainChecker(checker))
		if err != nil {
			t.Fatal(err)
		}
		res, err := m.CheckRecipientDomain(context.Background(), "user@example.com")
		if res != "skipped" || err != nil {
			t.Fatalf("log = (%q,%v),期望 (skipped,nil)", res, err)
		}
		if calls, _ := checker.stats(); calls != 0 {
			t.Errorf("log 模式不应调用 checker, calls=%d", calls)
		}
	})

	t.Run("smtp mx_check false skips", func(t *testing.T) {
		checker.err = ErrDomainInvalid
		m, err := NewManager(config.Mail{
			Provider: "smtp", Host: "smtp.example.com", Port: 587, TLSMode: "starttls",
			From: "a@example.com", MXCheck: new(false),
		}, nil, nil, WithDomainChecker(checker))
		if err != nil {
			t.Fatal(err)
		}
		if m.MXCheckEnabled() {
			t.Fatal("MXCheckEnabled 应为 false")
		}
		res, err := m.CheckRecipientDomain(context.Background(), "user@example.com")
		if res != "skipped" || err != nil {
			t.Fatalf("mx_check=false = (%q,%v),期望 (skipped,nil)", res, err)
		}
		if calls, _ := checker.stats(); calls != 0 {
			t.Errorf("mx_check=false 不应调用 checker, calls=%d", calls)
		}
	})

	t.Run("smtp ok rejected and fail-open error", func(t *testing.T) {
		checker.err = nil
		m, err := NewManager(config.Mail{
			Provider: "smtp", Host: "smtp.example.com", Port: 587, TLSMode: "starttls",
			From: "a@example.com",
		}, nil, nil, WithDomainChecker(checker))
		if err != nil {
			t.Fatal(err)
		}
		if !m.MXCheckEnabled() {
			t.Fatal("默认 MXCheckEnabled 应为 true")
		}
		before, _ := checker.stats()
		res, err := m.CheckRecipientDomain(context.Background(), "user@example.com")
		if res != "ok" || err != nil {
			t.Fatalf("ok = (%q,%v)", res, err)
		}
		calls, lastDomain := checker.stats()
		if calls != before+1 || lastDomain != "example.com" {
			t.Errorf("checker 调用 = calls:%d domain:%q", calls, lastDomain)
		}

		checker.err = ErrDomainInvalid
		res, err = m.CheckRecipientDomain(context.Background(), "user@bad.example")
		if res != "rejected" || !errors.Is(err, ErrDomainInvalid) {
			t.Fatalf("rejected = (%q,%v),期望 (rejected,ErrDomainInvalid)", res, err)
		}
		if calls, lastDomain = checker.stats(); lastDomain != "bad.example" {
			t.Errorf("checker domain = %q,期望 bad.example", lastDomain)
		}

		checker.err = errors.New("dns timeout")
		res, err = m.CheckRecipientDomain(context.Background(), "user@slow.example")
		if res != "error" || err != nil {
			t.Fatalf("瞬时错误应 fail-open 返回 (error,nil),实际 (%q,%v)", res, err)
		}

		ms := m.MetricsSnapshot()
		if ms.MXChecks["ok"] != 1 || ms.MXChecks["rejected"] != 1 || ms.MXChecks["error"] != 1 {
			t.Errorf("MX 指标 = %+v,期望 ok/rejected/error 各 1", ms.MXChecks)
		}
	})
}

func TestManagerMetrics(t *testing.T) {
	store := newFakeSettingsStore()
	box := testBox(t)
	m, err := NewManager(config.Mail{}, store, box)
	if err != nil {
		t.Fatal(err)
	}
	m.RecordSendOK()
	m.RecordSendOK()
	m.RecordSendFail()
	m.RecordQuotaBlocked("daily_hard")
	m.RecordQuotaBlocked("daily_hard")
	m.RecordQuotaBlocked("daily_soft")
	m.RecordQuotaBlocked("per_email_daily")
	m.RecordQuotaBlocked("per_email_daily")
	m.RecordQuotaBlocked("per_email_daily")
	m.RecordQuotaBlocked("per_invite")
	m.RecordQuotaBlocked("per_invite")
	m.RecordQuotaBlocked("per_invite")
	m.RecordQuotaBlocked("per_invite")
	m.RecordQuotaBlocked("unknown-reason")

	if _, err := m.Update(context.Background(), UpdateConfigRequest{
		Provider:          "log",
		DailyLimit:        50,
		DailySoftRatioPct: 60,
	}, "u-admin"); err != nil {
		t.Fatal(err)
	}
	ms := m.MetricsSnapshot()
	if !ms.Enabled || !ms.LoginCodeEnabled || ms.DailyLimit != 50 {
		t.Errorf("MetricsSnapshot 状态字段 = %+v", ms)
	}
	if ms.SendOK != 2 || ms.SendFail != 1 {
		t.Errorf("发送计数 = ok:%d fail:%d,期望 2/1", ms.SendOK, ms.SendFail)
	}
	wantQuota := map[string]int64{
		"daily_hard":      2,
		"daily_soft":      1,
		"per_email_daily": 3,
		"per_invite":      4,
	}
	if !reflect.DeepEqual(ms.QuotaBlocked, wantQuota) {
		t.Errorf("QuotaBlocked = %+v,期望 %+v", ms.QuotaBlocked, wantQuota)
	}
	wantMX := map[string]int64{"ok": 0, "rejected": 0, "error": 0, "skipped": 0}
	if !reflect.DeepEqual(ms.MXChecks, wantMX) {
		t.Errorf("MXChecks = %+v,期望 %+v", ms.MXChecks, wantMX)
	}

	if _, err := m.Update(context.Background(), UpdateConfigRequest{
		Provider:         "log",
		LoginCodeEnabled: new(false),
	}, "u-admin"); err != nil {
		t.Fatal(err)
	}
	ms = m.MetricsSnapshot()
	if !ms.Enabled || ms.LoginCodeEnabled {
		t.Errorf("关闭登录码后 MetricsSnapshot = %+v", ms)
	}
	if m.LoginCodeEnabled() {
		t.Error("关闭登录码后 Manager.LoginCodeEnabled 应为 false")
	}
}
