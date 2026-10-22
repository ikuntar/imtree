//go:build !windows

// daemon_unix.go:守护模式控制面的本地监听(unix domain socket)。
//
// 权限模型(威胁边界的主防线):socket 文件 chmod 0600,只有同 uid 的进程能 connect。
// 这与「控制面不做应用层鉴权」是配套的:同 uid 进程本来就能读状态文件、能 kill
// 本进程,再多一层令牌不会提高安全性,只会增加宿主接入成本。
//
// 已知残余风险:
//   - net.Listen 建 socket 时权限受进程 umask 影响(常见 022 → 0755),chmod 前有
//     极短窗口可能被同机其他用户抢连。彻底消除要「先设 umask 再 bind」,而 umask
//     是进程级全局状态,与并发建监听互相干扰;此处选择 chmod 收敛 + 记录风险。
//     对多用户主机,建议把 sockPath 放在 0700 目录($XDG_RUNTIME_DIR 即是)下,
//     目录权限先把大部分攻击面挡掉。
//   - 不校验对端身份(没有 SO_PEERCRED 白名单):0600 已把对端限定为同 uid;
//     若将来要区分同 uid 下的不同进程,再加 SO_PEERCRED + 一次性令牌。

package imtreeclient

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// listenLocal 在 path 上建 unix socket 监听并把权限收敛到 0600。
//
// 残留文件处理:上一个守护进程被 SIGKILL 时会留下 socket 文件(内核不会代为删除),
// 此时 Listen 会报 address already in use。判据是「能否连上」而不是「文件是否存在」:
// 能连上 = 有活着的守护进程占用,拒绝启动(避免两个进程抢同一控制面);连不上 =
// 死文件,删掉重建。
func listenLocal(path string) (net.Listener, error) {
	if _, err := os.Stat(path); err == nil {
		if c, derr := net.DialTimeout("unix", path, 200*time.Millisecond); derr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("imtreeclient: daemon socket 已被占用(另一实例在跑?): %s", path)
		} else if errors.Is(derr, os.ErrPermission) {
			// 存在但连不上且是权限问题:多半是别的用户的 socket,不要抢删。
			return nil, fmt.Errorf("imtreeclient: daemon socket 无权限访问: %s: %w", path, derr)
		}
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, fmt.Errorf("imtreeclient: 清理残留 socket %s: %w", path, rerr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("imtreeclient: 检查 socket 路径 %s: %w", path, err)
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("imtreeclient: daemon 监听 unix socket %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("imtreeclient: daemon socket 权限 0600 %s: %w", path, err)
	}
	return ln, nil
}

// cleanupLocal 关监听并删 socket 文件(只删自己建的那个路径)。
func cleanupLocal(path string, ln net.Listener) {
	_ = ln.Close()
	_ = os.Remove(path)
}
