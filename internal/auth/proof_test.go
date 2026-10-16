// proof_test.go:§3.2 首用绑定 DPoP 式 proof 真验签回归(审计 D2 #1)。
// 直驱同包未导出 verifyProof(签名主题 = "imtree-proof-v1|"+codeHash+"|"+deviceID),
// 表驱动区分两类必须分离的失败面:
//   - 畸形 proof(缺/公钥非法/签名非 base64)      → ERR_NOT_AUTHENTICATED
//   - proof 结构合法但验签不过(伪造/换消息)        → ErrBadProof = ERR_DEVICE_MISMATCH
//
// 与源码对齐取舍:verifyProof 只在 decode 阶段把「非 base64」判 ERR_NOT_AUTHENTICATED;
// 对「合法 base64 但 sig 长度≠64」并不前置判错,直接落到 ed25519.Verify 返回 false →
// ErrBadProof(见下 bad_sig_len 用例注)。pubkey 长度≠32 则被显式拦为 ERR_NOT_AUTHENTICATED。
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// b64 RawURL(无填充)base64url,与 jwtB64/Proof 字段口径一致。
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestVerifyProofForgeReject(t *testing.T) {
	const codeHash = "f00dcafe"
	const deviceID = "device-D1"
	msg := "imtree-proof-v1|" + codeHash + "|" + deviceID

	victimPub, _, err := ed25519.GenerateKey(rand.Reader) // 他人(受害)公钥
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader) // 攻击者私钥
	if err != nil {
		t.Fatal(err)
	}
	goodPub, goodPriv, err := ed25519.GenerateKey(rand.Reader) // 正当方密钥对
	if err != nil {
		t.Fatal(err)
	}
	goodSig := ed25519.Sign(goodPriv, []byte(msg))

	tests := []struct {
		name     string
		codeHash string // 覆盖消息拼接的 codeHash(默认 = 签名时用值)
		deviceID string // 覆盖消息拼接的 deviceID
		proof    *Proof
		wantCode Code   // "" = 期望成功
		wantX    string // 成功时期望返回的规范化 base64url 公钥
	}{
		{
			// ① 合法 32B 公钥,但用「别的私钥」签同一消息 → 验签不过
			name: "other_key_forged_sig", codeHash: codeHash, deviceID: deviceID,
			proof: &Proof{PubkeyB64: b64(victimPub),
				SigB64: b64(ed25519.Sign(attackerPriv, []byte(msg)))},
			wantCode: ErrCodeDeviceMismatch,
		},
		{
			// ② 签名不变(签的是原 codeHash)但调用侧改了 codeHash → 消息变 → 验签不过
			name: "sig_reused_other_codehash", codeHash: "other-codehash", deviceID: deviceID,
			proof:    &Proof{PubkeyB64: b64(goodPub), SigB64: b64(goodSig)},
			wantCode: ErrCodeDeviceMismatch,
		},
		{
			// ② 签名不变但 deviceID 被改 → 消息变 → 验签不过
			name: "sig_reused_other_deviceid", codeHash: codeHash, deviceID: "device-other",
			proof:    &Proof{PubkeyB64: b64(goodPub), SigB64: b64(goodSig)},
			wantCode: ErrCodeDeviceMismatch,
		},
		{
			// ③ 公钥 base64url 非法 → ERR_NOT_AUTHENTICATED
			name: "bad_pub_b64", codeHash: codeHash, deviceID: deviceID,
			proof:    &Proof{PubkeyB64: "!!!not-base64!!!", SigB64: b64(goodSig)},
			wantCode: ErrCodeNotAuthenticated,
		},
		{
			// ③ 公钥合法 base64 但长度≠32(16B)→ ERR_NOT_AUTHENTICATED
			name: "pub_len_16", codeHash: codeHash, deviceID: deviceID,
			proof:    &Proof{PubkeyB64: b64(make([]byte, 16)), SigB64: b64(goodSig)},
			wantCode: ErrCodeNotAuthenticated,
		},
		{
			// ④ 签名 base64url 非法 → ERR_NOT_AUTHENTICATED
			name: "bad_sig_b64", codeHash: codeHash, deviceID: deviceID,
			proof:    &Proof{PubkeyB64: b64(goodPub), SigB64: "***"},
			wantCode: ErrCodeNotAuthenticated,
		},
		{
			// ④ 签名合法 base64 但长度≠64:源码不前置判长,落 ed25519.Verify=false
			// → 归 ErrBadProof(ERR_DEVICE_MISMATCH)。两类错误仍被区分(非 ERR_NOT_AUTHENTICATED)。
			name: "bad_sig_len", codeHash: codeHash, deviceID: deviceID,
			proof:    &Proof{PubkeyB64: b64(goodPub), SigB64: b64(make([]byte, 32))},
			wantCode: ErrCodeDeviceMismatch,
		},
		{
			// ⑤ proof 完全缺(nil)→ ERR_NOT_AUTHENTICATED
			name: "proof_nil", codeHash: codeHash, deviceID: deviceID,
			proof:    nil,
			wantCode: ErrCodeNotAuthenticated,
		},
		{
			// ⑤ proof 空结构(两字段皆空)→ 公钥 decode 失败 → ERR_NOT_AUTHENTICATED
			name: "proof_empty", codeHash: codeHash, deviceID: deviceID,
			proof:    &Proof{},
			wantCode: ErrCodeNotAuthenticated,
		},
		{
			// ⑥ 正当持有私钥签出正确消息 → 通过,返回规范化 base64url 公钥
			name: "valid_signature", codeHash: codeHash, deviceID: deviceID,
			proof: &Proof{PubkeyB64: b64(goodPub), SigB64: b64(goodSig)},
			wantX: b64(goodPub),
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cnfX, err := verifyProof(tc.codeHash, tc.deviceID, tc.proof)
			if tc.wantCode == "" { // 期望成功
				if err != nil {
					t.Fatalf("正当签名应通过,实际 err=%v", err)
				}
				if cnfX != tc.wantX {
					t.Fatalf("返回 cnfX=%q,期望规范化 base64url 公钥 %q", cnfX, tc.wantX)
				}
				return
			}
			if err == nil {
				t.Fatalf("应拒收(期望码 %s),却放行返回 %q", tc.wantCode, cnfX)
			}
			if got := errCode(err); got != tc.wantCode {
				t.Fatalf("错误码=%s,期望 %s(err=%v)", got, tc.wantCode, err)
			}
			if cnfX != "" {
				t.Fatalf("失败路径不得返回公钥,实际 %q", cnfX)
			}
		})
	}
}
