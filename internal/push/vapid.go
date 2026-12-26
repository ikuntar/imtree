// vapid.go:零依赖 VAPID P-256 ECDSA 密钥管理与 ES256 JWT 签发(RFC 8292)。
package push

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// VAPIDKeys 持有 VAPID P-256 密钥对与 subject。
type VAPIDKeys struct {
	priv    *ecdsa.PrivateKey
	pubB64  string
	subject string
}

// LoadOrGenerateVAPID 从 path 加载 PEM 私钥(0600);不存在则自动生成。
func LoadOrGenerateVAPID(path, subject string) (*VAPIDKeys, error) {
	if subject == "" {
		subject = "mailto:admin@imtree.local"
	}
	var priv *ecdsa.PrivateKey
	if path != "" {
		raw, err := os.ReadFile(path)
		if err == nil {
			block, _ := pem.Decode(raw)
			if block == nil {
				return nil, fmt.Errorf("push: VAPID 私钥 PEM 无效: %s", path)
			}
			key, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				k2, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
				if err2 != nil {
					return nil, fmt.Errorf("push: 解析 VAPID 私钥失败: %w", err)
				}
				var ok bool
				key, ok = k2.(*ecdsa.PrivateKey)
				if !ok {
					return nil, errors.New("push: VAPID 私钥不是 ECDSA")
				}
			}
			if key.Curve != elliptic.P256() {
				return nil, errors.New("push: VAPID 私钥必须为 P-256")
			}
			priv = key
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("push: 读取 VAPID 私钥: %w", err)
		}
	}
	if priv == nil {
		var err error
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("push: 生成 VAPID 密钥: %w", err)
		}
		if path != "" {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return nil, fmt.Errorf("push: 创建 pki 目录: %w", err)
			}
			der, err := x509.MarshalECPrivateKey(priv)
			if err != nil {
				return nil, err
			}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
			tmp := path + ".tmp"
			if err := os.WriteFile(tmp, pemBytes, 0o600); err != nil {
				return nil, fmt.Errorf("push: 写入 VAPID 私钥: %w", err)
			}
			if err := os.Rename(tmp, path); err != nil {
				_ = os.Remove(tmp)
				return nil, fmt.Errorf("push: 保存 VAPID 私钥: %w", err)
			}
		}
	}
	ecdhPub, err := priv.PublicKey.ECDH()
	if err != nil {
		return nil, err
	}
	return &VAPIDKeys{
		priv:    priv,
		pubB64:  base64.RawURLEncoding.EncodeToString(ecdhPub.Bytes()),
		subject: subject,
	}, nil
}

// PublicKeyBase64 返回未压缩 65 字节 P-256 公钥的 URL-safe base64(无填充)。
func (v *VAPIDKeys) PublicKeyBase64() string {
	if v == nil {
		return ""
	}
	return v.pubB64
}

// Authorization 生成 RFC 8292 `Authorization: vapid t=..., k=...` 请求头值。
func (v *VAPIDKeys) Authorization(endpoint string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("push: 无效 endpoint URL")
	}
	aud := u.Scheme + "://" + u.Host
	hdr, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "ES256"})
	claims, _ := json.Marshal(map[string]any{
		"aud": aud,
		"exp": now.Add(12 * time.Hour).Unix(),
		"sub": v.subject,
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, v.priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	return "vapid t=" + jwt + ", k=" + v.pubB64, nil
}
