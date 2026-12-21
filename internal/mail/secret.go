package mail

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// secretPrefix 是加密串版本前缀,便于未来算法/格式演进。
const secretPrefix = "v1:"

const secretKeySize = 32

// SecretBox 使用 AES-256-GCM 加密敏感配置(如 SMTP 密码)。
type SecretBox struct {
	aead cipher.AEAD
}

// NewSecretBoxFromKey 从 32 字节原始密钥构造 AES-256-GCM SecretBox。
func NewSecretBoxFromKey(key []byte) (*SecretBox, error) {
	if len(key) != secretKeySize {
		return nil, fmt.Errorf("mail: 加密密钥长度非法: %d 字节(须 %d)", len(key), secretKeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("mail: 初始化 AES 失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("mail: 初始化 AES-GCM 失败: %w", err)
	}
	return &SecretBox{aead: aead}, nil
}

// LoadOrInitSecretBox 读取 keyPath 处的 32 字节密钥(原始或 64 位 hex);
// 文件不存在时生成随机密钥并以 0600 权限原子落盘。
func LoadOrInitSecretBox(keyPath string) (*SecretBox, error) {
	if strings.TrimSpace(keyPath) == "" {
		return nil, errors.New("mail: 加密密钥路径不能为空")
	}
	data, err := os.ReadFile(keyPath)
	if err == nil {
		key, derr := decodeSecretKey(data)
		if derr != nil {
			return nil, fmt.Errorf("mail: 解析加密密钥 %s 失败: %w", keyPath, derr)
		}
		return NewSecretBoxFromKey(key)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("mail: 读取加密密钥 %s 失败: %w", keyPath, err)
	}

	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mail: 创建密钥目录 %s 失败: %w", dir, err)
	}
	key := make([]byte, secretKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("mail: 生成加密密钥随机数失败: %w", err)
	}
	if err := writeSecretKeyAtomically(dir, keyPath, key); err != nil {
		return nil, err
	}
	return NewSecretBoxFromKey(key)
}

func decodeSecretKey(data []byte) ([]byte, error) {
	if len(data) == secretKeySize {
		return data, nil
	}
	trimmed := strings.TrimSpace(string(data))
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("密钥格式非法(须 %d 字节原始或 %d 位 hex): %w", secretKeySize, secretKeySize*2, err)
	}
	if len(raw) != secretKeySize {
		return nil, fmt.Errorf("密钥长度非法: %d 字节(须 %d)", len(raw), secretKeySize)
	}
	return raw, nil
}

func writeSecretKeyAtomically(dir, keyPath string, key []byte) error {
	f, err := os.CreateTemp(dir, ".settings.key-*")
	if err != nil {
		return fmt.Errorf("mail: 创建临时密钥文件失败: %w", err)
	}
	tmpPath := f.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		return fmt.Errorf("mail: 写入临时密钥文件失败: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("mail: 设置密钥文件权限失败: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("mail: 同步密钥文件失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("mail: 关闭临时密钥文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		return fmt.Errorf("mail: 落盘加密密钥 %s 失败: %w", keyPath, err)
	}
	keep = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Encrypt 以随机 nonce 加密 plaintext;空串返回 ("", nil)。
// 输出格式为 "v1:" + base64url(无填充) 的 nonce||ciphertext||tag。
func (b *SecretBox) Encrypt(aad, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if b == nil || b.aead == nil {
		return "", errors.New("mail: SecretBox 未初始化")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("mail: 生成加密 nonce 失败: %w", err)
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return secretPrefix + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// Decrypt 解密 Encrypt 生成的字符串;空串返回 ("", nil)。
func (b *SecretBox) Decrypt(aad, encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if b == nil || b.aead == nil {
		return "", errors.New("mail: SecretBox 未初始化")
	}
	if !strings.HasPrefix(encoded, secretPrefix) {
		return "", fmt.Errorf("mail: 密文缺少合法前缀 %q", secretPrefix)
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(encoded, secretPrefix))
	if err != nil {
		return "", fmt.Errorf("mail: 密文 base64 解码失败: %w", err)
	}
	nonceSize := b.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", fmt.Errorf("mail: 密文长度非法: %d 字节(至少 %d)", len(raw), nonceSize)
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := b.aead.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return "", fmt.Errorf("mail: 解密失败: %w", err)
	}
	return string(plain), nil
}
