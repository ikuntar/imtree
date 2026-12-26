// webpush.go:零依赖 RFC 8291 (aes128gcm) Web Push 载荷加密(仅 Go 标准库)。
package push

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

const webPushRecordSize uint32 = 4096

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) []byte {
	var out []byte
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func deriveAES128GCMKeys(salt, authSecret, ecdhSecret, uaPubBytes, asPubBytes []byte) (cek, nonce []byte) {
	prkKey := hkdfExtract(authSecret, ecdhSecret)
	keyInfo := make([]byte, 0, len("WebPush: info\x00")+len(uaPubBytes)+len(asPubBytes))
	keyInfo = append(keyInfo, "WebPush: info\x00"...)
	keyInfo = append(keyInfo, uaPubBytes...)
	keyInfo = append(keyInfo, asPubBytes...)
	ikm := hkdfExpand(prkKey, keyInfo, 32)

	prk := hkdfExtract(salt, ikm)
	cek = hkdfExpand(prk, []byte("Content-Encoding: aes128gcm\x00"), 16)
	nonce = hkdfExpand(prk, []byte("Content-Encoding: nonce\x00"), 12)
	return cek, nonce
}

// EncryptRFC8291 使用订阅方 p256dh + auth_secret 按 RFC 8291 (aes128gcm) 加密载荷。
func EncryptRFC8291(payload []byte, p256dhB64, authB64 string) ([]byte, error) {
	uaPubBytes, err := decodeB64Flexible(p256dhB64)
	if err != nil {
		return nil, fmt.Errorf("push: 解码 p256dh: %w", err)
	}
	authSecret, err := decodeB64Flexible(authB64)
	if err != nil {
		return nil, fmt.Errorf("push: 解码 auth_secret: %w", err)
	}
	if len(authSecret) < 16 {
		return nil, errors.New("push: auth_secret 长度不足 16 字节")
	}
	curve := ecdh.P256()
	uaPub, err := curve.NewPublicKey(uaPubBytes)
	if err != nil {
		return nil, fmt.Errorf("push: 无效 p256dh 公钥: %w", err)
	}
	asPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("push: 生成临时密钥: %w", err)
	}
	asPubBytes := asPriv.PublicKey().Bytes()
	ecdhSecret, err := asPriv.ECDH(uaPub)
	if err != nil {
		return nil, fmt.Errorf("push: ECDH 失败: %w", err)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	cek, nonce := deriveAES128GCMKeys(salt, authSecret, ecdhSecret, uaPubBytes, asPubBytes)
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// 单记录末尾分隔符 0x02(RFC 8188)
	record := make([]byte, len(payload)+1)
	copy(record, payload)
	record[len(payload)] = 0x02
	ciphertext := gcm.Seal(nil, nonce, record, nil)

	out := make([]byte, 16+4+1+len(asPubBytes)+len(ciphertext))
	copy(out[:16], salt)
	binary.BigEndian.PutUint32(out[16:20], webPushRecordSize)
	out[20] = byte(len(asPubBytes))
	copy(out[21:21+len(asPubBytes)], asPubBytes)
	copy(out[21+len(asPubBytes):], ciphertext)
	return out, nil
}

// DecryptRFC8291 解密 RFC 8291 (aes128gcm) 密文(用于单元测试互操作校验)。
func DecryptRFC8291(body []byte, uaPriv *ecdh.PrivateKey, authSecret []byte) ([]byte, error) {
	if len(body) < 21 {
		return nil, errors.New("push: 密文头过短")
	}
	salt := body[:16]
	idLen := int(body[20])
	if len(body) < 21+idLen+16 {
		return nil, errors.New("push: 密文不完整")
	}
	asPubBytes := body[21 : 21+idLen]
	ciphertext := body[21+idLen:]
	asPub, err := ecdh.P256().NewPublicKey(asPubBytes)
	if err != nil {
		return nil, err
	}
	ecdhSecret, err := uaPriv.ECDH(asPub)
	if err != nil {
		return nil, err
	}
	cek, nonce := deriveAES128GCMKeys(salt, authSecret, ecdhSecret, uaPriv.PublicKey().Bytes(), asPubBytes)
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	for len(plain) > 0 && plain[len(plain)-1] == 0x00 {
		plain = plain[:len(plain)-1]
	}
	if len(plain) == 0 || plain[len(plain)-1] != 0x02 {
		return nil, errors.New("push: 缺少 RFC 8188 结束分隔符")
	}
	return plain[:len(plain)-1], nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}
