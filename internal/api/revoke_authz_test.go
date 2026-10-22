// revoke_authz_test.go:G-14 撤回授权规则回归(作者窗口 120 秒 / 管理员不限 / 他人禁止)。
//
// 背景:实现此前对撤回**不做任何授权判定** —— 任何会话成员都能撤他人消息(消息
// 完整性缺口)。本用例钉死三条规则,防回退。
package api

import (
	"testing"
	"time"

	"imtree/internal/frame"
)

// 设备号 → 用户 id 的鉴权桩(同服务器内模拟多用户;stubAuth 恒返回 u1,不够用)。
type mapAuth struct{ byDevice map[string]string }

func (a *mapAuth) Authenticate(_ string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	uid := "u1"
	if p != nil && p.DeviceID != nil {
		if v, ok := a.byDevice[*p.DeviceID]; ok {
			uid = v
		}
	}
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: uid, SessionID: "sess-" + uid,
			ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		OK: &frame.AuthOKPayload{},
	}, nil
}

// revokeFrame 撤回帧:kind=revoke + head.reply=目标 seq(§4.3)。
func revokeFrame(rid uint32, targetSeq uint64) *frame.Frame {
	cv, k, cmid := "c1", "revoke", "cm-revoke"
	return frame.MustJSONFrame(frame.TypeMsg, rid, frame.MsgPayload{
		ConvID: &cv, Kind: &k, ClientMsgID: &cmid,
		Head: map[string]any{"reply": float64(targetSeq)},
	})
}

func TestRevokeAuthz(t *testing.T) {
	now := time.Now().Unix()

	cases := []struct {
		name     string
		metaAt   int64
		author   string
		revoker  string
		role     string
		wantCode string // "" = 放行
	}{
		{name: "作者窗口内", metaAt: now - 10, author: "u1", revoker: "u1", wantCode: ""},
		{name: "作者超窗口", metaAt: now - 3600, author: "u1", revoker: "u1", wantCode: ErrScopeDenied},
		{name: "他人非管理员", metaAt: now - 10, author: "u1", revoker: "u2", role: "member", wantCode: ErrScopeDenied},
		{name: "管理员撤他人(不限时)", metaAt: now - 86400, author: "u1", revoker: "u2", role: "admin", wantCode: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newStubStore()
			st.metaAuthor = tc.author
			st.metaAt = tc.metaAt
			st.userRoles = map[string]string{"u2": tc.role}
			srv := NewServer(st, &mapAuth{byDevice: map[string]string{"d1": "u1", "d2": "u2"}})
			rev := login(t, srv, 1, "d2")
			if tc.revoker == "u1" {
				rev = login(t, srv, 2, "d1")
			}

			rev.send(t, revokeFrame(10, 7))
			f := rev.next(t)
			if tc.wantCode == "" {
				if f.Type != frame.TypeMsgAck {
					t.Fatalf("应放行(MSG_ACK),实际帧型 0x%02X", f.Type)
				}
				return
			}
			if f.Type != frame.TypeErr {
				t.Fatalf("应拒绝(ERR),实际帧型 0x%02X", f.Type)
			}
			code := errCodeOf(f)
			if code != tc.wantCode {
				t.Fatalf("应回 %s,实际 %s", tc.wantCode, code)
			}
		})
	}
}

// TestRevokeMissingTarget 目标不存在 → ERR_MSG_NOT_FOUND(不是 500)。
func TestRevokeMissingTarget(t *testing.T) {
	st := newStubStore()
	st.metaMissing = true
	srv := NewServer(st, &stubAuth{})
	s := login(t, srv, 1, "d1")
	s.send(t, revokeFrame(10, 7))
	f := s.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("期望 ERR,实际 0x%02X", f.Type)
	}
	if code := errCodeOf(f); code != ErrMsgNotFound {
		t.Fatalf("应回 %s,实际 %s", ErrMsgNotFound, code)
	}
}
