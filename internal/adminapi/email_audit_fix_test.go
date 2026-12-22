// email_audit_fix_test.go:审计修复回归——POST /v1/auth/email-code 的 login 响应
// cooldown_secs 对所有账号统一取配置值(EmailCodeCooldownSecs),真实与不存在
// 邮箱响应同形态,不再按 CreateEmailCode 返回值或硬编码默认值分叉。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// cooldownEmailAuth 邮箱验证码桩:CreateEmailCode 返回 c.secs,
// EmailCodeCooldownSecs 也返回 c.secs(统一走配置口径)。
type cooldownEmailAuth struct{ secs int }

func (c cooldownEmailAuth) CreateEmailCode(_ context.Context, _, _, _ string) (string, int64, int, error) {
	return "123456", time.Now().Unix() + 600, c.secs, nil
}

func (c cooldownEmailAuth) ChangePasswordByEmailCode(_ context.Context, _, _, _, _ string) error {
	return nil
}

func (c cooldownEmailAuth) ChangeEmailByPassword(_ context.Context, _, _, _, _, _ string) (string, error) {
	return "", nil
}

func (c cooldownEmailAuth) ChangeEmailByEmailCode(_ context.Context, _, _, _, _, _ string) (string, error) {
	return "", nil
}

func (c cooldownEmailAuth) EmailCodeCooldownSecs() int { return c.secs }

// TestEmailCodeCooldownResponseUniform:真实账号与不存在邮箱的 login 发码响应
// 均 HTTP 200 且 cooldown_secs 都等于配置值 120(防枚举同形态)。
func TestEmailCodeCooldownResponseUniform(t *testing.T) {
	env := newEmailTestEnv(t, true)
	env.seedUserAndToken(t, "u-cul", "cul", "cul@example.com", "pass-12345", "member", "dev-cul")
	env.h.emailAuth = cooldownEmailAuth{secs: 120}
	env.h.emailCodeTracked = nil

	for _, email := range []string{"cul@example.com", "nobody@example.com"} {
		rec := env.do(http.MethodPost, "/v1/auth/email-code",
			map[string]any{"email": email, "purpose": "login"}, "")
		env.h.WaitMail()
		if rec.Code != http.StatusOK {
			t.Fatalf("email=%s 应 200,实际 %d %s", email, rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("email=%s 响应非 JSON: %v (%s)", email, err, rec.Body.String())
		}
		got, ok := out["cooldown_secs"].(float64)
		if !ok || got != 120 {
			t.Fatalf("email=%s cooldown_secs 应 120,实际 %v (body=%s)", email, out["cooldown_secs"], rec.Body.String())
		}
	}
}
