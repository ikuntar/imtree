//go:build windows

// daemon_windows.go:守护模式控制面在 Windows 上的退化实现。
//
// 背景:Go 的 net 包在 Windows 上不支持 "unix" 网络(无 AF_UNIX 监听路径),而本仓
// 不想为控制面单独引一个命名管道库,故退化方案是:
//
//	sockPath 当成「会合文件」:守护进程绑 127.0.0.1 的随机端口,把实际 host:port
//	写进该文件(一行文本);客户端先读文件拿地址,再 normal TCP 连接。
//	`sockPath` 以 "tcp:" 开头时仍走通用 TCP 回环路径(此时根本不落文件)。
//
// 风险(必须知道,别当成安全等价物):
//   - TCP 回环端口**没有文件权限语义**:任何本机用户/进程都能连上(只要能猜/读到
//     端口)。Windows 上 os.Chmod 只影响只读位,受保护的是文件,不是端口;
//   - 因此会合文件应放在用户私有目录(如 %LOCALAPPDATA%\imtree\),靠目录 ACL 挡住
//     其他用户读端口号;单用户桌面机可接受,多用户/共享主机不可接受;
//   - 端口随机 + 只绑 127.0.0.1 只是降低被扫到的概率,不是鉴权。
//
// 后续计划:改用命名管道 \\.\pipe\imtree-engine-<user sid>,以 SDDL 建 owner-only
// DACL(等价 unix 0600),并用 GetNamedPipeClientProcessId/TokenUser 校验对端;
// 接口只需替换本文件的 listenLocal/cleanupLocal,daemon.go 与 CLI 不必改。

package imtreeclient

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// listenLocal Windows 退化:TCP 回环随机端口 + 会合文件(见文件头注释)。
func listenLocal(path string) (net.Listener, error) {
	// 残留会合文件:能连上说明旧的守护进程还活着,拒绝启动;连不上就覆盖。
	if b, err := os.ReadFile(path); err == nil {
		if addr := strings.TrimSpace(string(b)); addr != "" {
			if c, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond); derr == nil {
				_ = c.Close()
				return nil, fmt.Errorf("imtreeclient: daemon 会合文件已被占用(另一实例在跑?): %s → %s", path, addr)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("imtreeclient: 读会合文件 %s: %w", path, err)
	}

	ln, err := listenTCP("127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	addr := ln.Addr().String()
	// 0600 在 Windows 上只等价「非只读」;真正的隔离靠所在目录的 ACL。
	if werr := os.WriteFile(path, []byte(addr+"\n"), 0o600); werr != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("imtreeclient: 写会合文件 %s: %w", path, werr)
	}
	return ln, nil
}

// cleanupLocal 关监听并删会合文件。
func cleanupLocal(path string, ln net.Listener) {
	_ = ln.Close()
	_ = os.Remove(path)
}
