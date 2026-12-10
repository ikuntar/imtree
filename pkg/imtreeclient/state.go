// state.go:引擎状态的持久化面——设备号、设备私钥、refresh_token 的落盘接口。
//
// 引擎不规定宿主怎么存(文件/系统凭据库/移动端 Keychain 都是宿主责任),只要求实现
// StateStore。三条不变量:
//  1. 设备号跨进程重启恒定(eng-<hex16>),否则服务端按 device_id 互相顶号;
//  2. 设备私钥跨重启恒定,否则 kid 变化被服务端判 ERR_DEVICE_MISMATCH(§3.2/TV-12);
//  3. refresh 轮换「先落盘、后使用」:Save 未成功返回就不得启用新 refresh,否则崩溃
//     窗口里旧 refresh 被重用 → 服务端判重放 → 全端吊销。
package imtreeclient

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// State 一次落盘的引擎状态(字段 snake_case,与包内其它 JSON 载荷同风格)。
type State struct {
	DeviceID   string `json:"device_id"`     // 稳定设备号(eng-<hex16>)
	PrivKeyB64 string `json:"priv_key_b64"`  // Ed25519 私钥 seed(32B)base64url 无填充
	PubKeyB64  string `json:"pub_key_b64"`   // 裸公钥(32B)base64url 无填充(kid 指纹口径)
	Refresh    string `json:"refresh_token"` // 最近一次 AUTH_OK 轮换出的续期凭证
	// AccessToken/AccessExpiresAt 最近一次 AUTH_OK 的短时访问令牌及到期时刻
	// (RFC3339)。重连优先复用未临期 token:refresh 轮换次数最少,吊销面最小。
	// omitempty:旧宿主读到的状态文件缺这两个字段时视为「无 access token」。
	AccessToken     string `json:"access_token,omitempty"`
	AccessExpiresAt string `json:"access_expires_at,omitempty"`
}

// StateStore 引擎状态持久面(宿主实现:文件/系统凭据库/Keychain 均可)。
//
// 约定:
//   - Load 返回 (nil, nil) 表示尚无状态(首次启动),调用方据此生成设备号与密钥;
//   - Load 返回非 nil error 表示存储故障(读失败/内容损坏):调用方按「无状态」处理
//     并记日志,不得因此让启动失败;
//   - Save 必须成功返回后才能认为新值已生效:实现须保证崩溃后「要么旧值要么新值」,
//     不得出现半写状态(refresh 先落盘后使用的正确性依赖这一点)。
type StateStore interface {
	Load() (*State, error)
	Save(State) error
}

// FileStore 最简 StateStore:单个 JSON 文件(0600),供 CLI/桌面宿主直接使用。
// 目录不存在时按 0700 创建;写入走「同目录临时文件 + fsync + rename」原子替换。
type FileStore struct {
	Path string
}

// Load 读状态文件;文件不存在视为首次启动,返回 (nil, nil)。
func (s FileStore) Load() (*State, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("imtreeclient: 读状态文件: %w", err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("imtreeclient: 解析状态文件: %w", err)
	}
	return &st, nil
}

// Save 原子写状态文件(0600):临时文件写入并 fsync 后 rename 覆盖。
func (s FileStore) Save(st State) error {
	if s.Path == "" {
		return errors.New("imtreeclient: FileStore.Path 为空")
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("imtreeclient: 序列化状态: %w", err)
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("imtreeclient: 建状态目录: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".imtree-state-")
	if err != nil {
		return fmt.Errorf("imtreeclient: 建临时状态文件: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // rename 成功后已不存在;失败路径清残留
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("imtreeclient: 状态文件权限: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("imtreeclient: 写状态文件: %w", err)
	}
	if err := tmp.Sync(); err != nil { // 先落盘再 rename:崩溃不留半写状态
		_ = tmp.Close()
		return fmt.Errorf("imtreeclient: 刷状态文件: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("imtreeclient: 关状态文件: %w", err)
	}
	// Windows:状态文件含 refresh/access token,临时文件先收 ACL 再 rename,避免
	// 「已就位但仍继承目录宽松 ACL」的窗口;rename 后再对最终路径收紧一次
	// (覆盖目标已存在时继承/合并的行为差异)。Unix 由 0600 + 0700 目录保证。
	if err := restrictFileACL(tmpName); err != nil {
		return fmt.Errorf("imtreeclient: 收紧临时状态文件 ACL: %w", err)
	}
	if err := os.Rename(tmpName, s.Path); err != nil {
		return fmt.Errorf("imtreeclient: 替换状态文件: %w", err)
	}
	if err := restrictFileACL(s.Path); err != nil {
		return fmt.Errorf("imtreeclient: 收紧状态文件 ACL: %w", err)
	}
	return nil
}

// decodePrivKey 解设备私钥,兼容两种编码:32B seed(本包写入口径)与 64B 完整私钥
// (ed25519.PrivateKeySize,旧宿主/外部工具可能写入)。填充/无填充 base64url 都收。
func decodePrivKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		if b, err = base64.URLEncoding.DecodeString(s); err != nil {
			return nil, fmt.Errorf("imtreeclient: 设备私钥 base64 解码: %w", err)
		}
	}
	switch len(b) {
	case ed25519.SeedSize: // 32B:由 seed 推导完整私钥
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize: // 64B:直接用(key 内含公钥后缀)
		return ed25519.PrivateKey(b), nil
	default:
		return nil, fmt.Errorf("imtreeclient: 设备私钥长度非法 %d(应 32 或 64)", len(b))
	}
}

// privB64 当前私钥的落盘编码(seed 32B base64url 无填充);无私钥返回空。
func (c *Client) privB64() string {
	if len(c.priv) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(c.priv.Seed())
}

// snapshot 用内存已知值拼一份 State(空字段=未知,由 mergeState 从磁盘旧值补)。
func (c *Client) snapshot(deviceID, refresh string) State {
	return State{
		DeviceID:        deviceID,
		PrivKeyB64:      c.privB64(),
		PubKeyB64:       c.pubB64,
		Refresh:         refresh,
		AccessToken:     c.accessToken,
		AccessExpiresAt: c.accessExpiresAt,
	}
}

// mergeState 用 over 的非空字段覆盖 base(磁盘旧值),避免写回时把未知字段清空。
func mergeState(base, over State) State {
	if over.DeviceID != "" {
		base.DeviceID = over.DeviceID
	}
	if over.PrivKeyB64 != "" {
		base.PrivKeyB64 = over.PrivKeyB64
	}
	if over.PubKeyB64 != "" {
		base.PubKeyB64 = over.PubKeyB64
	}
	if over.Refresh != "" {
		base.Refresh = over.Refresh
	}
	if over.AccessToken != "" {
		base.AccessToken = over.AccessToken
	}
	if over.AccessExpiresAt != "" {
		base.AccessExpiresAt = over.AccessExpiresAt
	}
	return base
}

// loadState 读一次持久状态;Store 为空/无状态/读故障一律返回 nil(故障仅记日志:
// 存储不可用不能阻断启动,退化为纯内存会话)。
func (c *Client) loadState() *State {
	if c.Store == nil {
		return nil
	}
	st, err := c.Store.Load()
	if err != nil {
		c.logger().Warn("clid: 读引擎状态失败,按无状态继续", "err", err)
		return nil
	}
	return st
}

// saveMerged 在磁盘旧值之上写入 st 的非空字段,再落盘(未触及字段不被清空)。
// 错误原样上抛,由调用方决定是「记日志继续」还是「终止会话」。
func (c *Client) saveMerged(st State) error {
	if c.Store == nil {
		return nil // 纯内存:无持久面即无落盘约束
	}
	if old := c.loadState(); old != nil {
		st = mergeState(*old, st)
	}
	return c.Store.Save(st)
}

// persistRefresh refresh 轮换的唯一落盘出口:**先落盘、后使用**。
// 返回错误即表示新 refresh 未生效,调用方必须终止本次会话——带着未持久化的 refresh
// 继续跑会在崩溃窗口里重用旧 refresh,服务端判重放后全端吊销。
func (c *Client) persistRefresh(tok string) error {
	if c.Store == nil {
		return nil
	}
	if err := c.saveMerged(c.snapshot(c.deviceID(), tok)); err != nil {
		return fmt.Errorf("引擎状态持久化失败(refresh 未启用): %w", err)
	}
	return nil
}
