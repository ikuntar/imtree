// auth_adapter_test.go:agent 登录(method=agent/agent_token,Q11)分派用例。
// agent 路径不触达存储(不带设备绑定),故用 noopStore 构造 Service。
package adapters

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"imtree/internal/auth"
	"imtree/internal/frame"
)

// noopStore 满足 auth.Store;仅为构造 Service(agent 路径不经存储)。
type noopStore struct{}

func (noopStore) InTx(context.Context, func(tx *sql.Tx) error) error       { return nil }
func (noopStore) QueryRow(context.Context, string, ...any) *sql.Row        { return nil }
func (noopStore) Query(context.Context, string, ...any) (*sql.Rows, error) { return nil, nil }

func newAgentAdapter(t *testing.T) *AuthAdapter {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := "k1"
	sign := func(msg []byte) (string, []byte, error) { return kid, ed25519.Sign(priv, msg), nil }
	verify := func(k string, msg, sig []byte) error {
		if k != kid {
			return fmt.Errorf("未知 kid %q", k)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("验签失败")
		}
		return nil
	}
	return &AuthAdapter{Svc: auth.NewService(noopStore{}, nil, sign, verify)}
}

func TestAuthenticateAgent(t *testing.T) {
	a := newAgentAdapter(t)
	ctx := context.Background()
	tok, err := a.Svc.IssueAgentToken(ctx, "agent-1", []string{"svc:connect"}, time.Minute)
	if err != nil {
		t.Fatalf("签发 agent 凭证: %v", err)
	}
	method, dev := "agent", "dev-1"

	// 正例:有效 agent token → L2 principal agent:<id>。
	res, err := a.Authenticate("agent", &frame.AuthPayload{Method: &method, Token: tok, DeviceID: &dev})
	if err != nil {
		t.Fatalf("agent 登录应成功: %v", err)
	}
	if res.AuthResult.UserID != "agent:agent-1" {
		t.Fatalf("principal 应为 agent:agent-1,得到 %q", res.AuthResult.UserID)
	}
	if res.OK == nil || res.OK.ExpiresAt == nil {
		t.Fatal("AUTH_OK 应带 expires_at")
	}
	// 别名 method=agent_token 同入口(帧层词表写法)。
	if _, err := a.Authenticate("agent_token", &frame.AuthPayload{Method: &method, Token: tok, DeviceID: &dev}); err != nil {
		t.Fatalf("method=agent_token 应成功: %v", err)
	}

	// 负例:坏 token → 拒。
	if _, err := a.Authenticate("agent", &frame.AuthPayload{Method: &method, Token: "not-a-token", DeviceID: &dev}); err == nil {
		t.Fatal("坏 token 应拒")
	}
	// 负例:空 token → 拒。
	if _, err := a.Authenticate("agent", &frame.AuthPayload{Method: &method, DeviceID: &dev}); err == nil {
		t.Fatal("空 token 应拒")
	}
}
