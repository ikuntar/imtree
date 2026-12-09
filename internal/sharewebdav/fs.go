// 本文件是 sharewebdav 的加固文件系统包装(审计缺陷 C3-07)。
//
// atomicFS 在 webdav.Dir 之上补两道防线:
//
//  1. 符号链接校验:每次操作把请求路径解析到宿主真实路径,逐段
//     EvalSymlinks 并做前缀包含校验(root 自身先 EvalSymlinks 归一化)。
//     解析结果越出 root 的读写一律以 os.ErrPermission 拒绝,阻断共享树内
//     “指向根外”的符号链接读/写根外文件(库自带的 Dir.resolve 只防 `..`)。
//
//  2. 原子写:收到写标志的 OpenFile 不直接覆盖目标,而是落到目标同目录的
//     唯一临时文件(<dir>/.imtree_tmp_<rand>)。写入内容全部落临时文件,
//     Close 成功时 os.Rename 原子替换目标(同目录、同文件系统,原子);
//     Close 失败或请求上下文已取消(客户端 PUT 中断)则删除临时文件。
//     目标文件在提交前始终是旧内容,客户端中断/并发同名写不会暴露半截文件。
package sharewebdav

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/net/webdav"
)

// tmpPrefix 是原子写临时文件的固定前缀;测试与清理逻辑依赖该前缀。
const tmpPrefix = ".imtree_tmp_"

// 编译期断言:包装必须满足 x/net/webdav 的 FileSystem 接口。
var _ webdav.FileSystem = (*atomicFS)(nil)

// atomicFS 实现 golang.org/x/net/webdav 的 FileSystem 接口。
// root 为经 EvalSymlinks 规范化后的共享根绝对路径。
type atomicFS struct {
	root string
}

// newAtomicFS 构造加固文件系统:root 先 Abs 再 EvalSymlinks 归一化,
// 以真实路径作为“是否越界”的比较基准(root 自身是符号链接时同样正确)。
// root 为空的语义与 webdav.Dir 一致(视作当前目录);root 不存在时退回
// Clean 形式,后续操作因 ENOENT 自然失败。
func newAtomicFS(root string) *atomicFS {
	d := root
	if d == "" {
		d = "."
	}
	abs, err := filepath.Abs(d)
	if err != nil {
		abs = filepath.Clean(d)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	return &atomicFS{root: abs}
}

func hasUnsafePathChars(name string) bool {
	return strings.ContainsRune(name, '\\') || strings.ContainsRune(name, ':')
}

// secureJoin 把 webdav 传入的 '/'-分隔路径解析为 root 内的宿主绝对路径。
//
// 拒绝 \x00、反斜杠 \、冒号 :(Windows 盘符/ADS);
// 逐段 Lstat/EvalSymlinks:任何一段(含最后一段)是符号链接且解析结果越出
// root、或为悬挂/环形链接,均返回 os.ErrPermission;所有返回路径强制校验 within。
func (fs *atomicFS) secureJoin(name string) (string, error) {
	return fs.secureJoinInternal(name, true)
}

// secureJoinNoFollowLast 解析父目录路径并验证边界,但对最后一段不解引用符号链接
// (供 RemoveAll/Rename 操作链接自身而非链接指向的目标目录)。
func (fs *atomicFS) secureJoinNoFollowLast(name string) (string, error) {
	return fs.secureJoinInternal(name, false)
}

func (fs *atomicFS) secureJoinInternal(name string, followLast bool) (string, error) {
	if strings.IndexByte(name, 0) >= 0 {
		return "", os.ErrNotExist
	}
	if hasUnsafePathChars(name) {
		return "", os.ErrPermission
	}
	rel := strings.TrimPrefix(path.Clean("/"+name), "/")
	if rel == "" {
		if !within(fs.root, fs.root) {
			return "", os.ErrPermission
		}
		return fs.root, nil
	}
	host := fs.root
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		if seg == "" || seg == "." || seg == ".." || hasUnsafePathChars(seg) {
			return "", os.ErrPermission
		}
		cand := filepath.Join(host, filepath.FromSlash(seg))
		if !within(fs.root, cand) {
			return "", os.ErrPermission
		}
		if !followLast && i == len(segs)-1 {
			if _, err := os.Lstat(cand); err != nil && !os.IsNotExist(err) {
				return "", os.ErrPermission
			}
			return cand, nil
		}
		fi, err := os.Lstat(cand)
		if err != nil {
			if !os.IsNotExist(err) {
				return "", os.ErrPermission
			}
			// 该段及其后尚不存在:已无符号链接可解析,拼接余下段返回并无条件校验 within。
			parts := make([]string, 0, len(segs)-i)
			for _, s := range segs[i:] {
				if s == "" || s == "." || s == ".." || hasUnsafePathChars(s) {
					return "", os.ErrPermission
				}
				parts = append(parts, filepath.FromSlash(s))
			}
			joined := filepath.Join(host, filepath.Join(parts...))
			if !within(fs.root, joined) {
				return "", os.ErrPermission
			}
			return joined, nil
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			host = cand
			continue
		}
		real, err := filepath.EvalSymlinks(cand)
		if err != nil {
			return "", os.ErrPermission // 悬挂/环形符号链接:无法确认边界,拒绝
		}
		if !within(fs.root, real) {
			return "", os.ErrPermission
		}
		host = real
	}
	if !within(fs.root, host) {
		return "", os.ErrPermission
	}
	return host, nil
}

// within 判断 p 是否位于 root 之内(root 自身算在内)。
// 两侧须为规范化后的绝对路径。
func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Mkdir 委派 os.Mkdir(路径已做越界校验)。
func (fs *atomicFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	host, err := fs.secureJoin(name)
	if err != nil {
		return err
	}
	return os.Mkdir(host, perm)
}

// Stat 直通 os.Stat(路径已做越界校验)。
func (fs *atomicFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	host, err := fs.secureJoin(name)
	if err != nil {
		return nil, err
	}
	return os.Stat(host)
}

// RemoveAll 直通 os.RemoveAll(禁止删除虚拟根;末端不解引用 symlink)。
func (fs *atomicFS) RemoveAll(ctx context.Context, name string) error {
	host, err := fs.secureJoinNoFollowLast(name)
	if err != nil {
		return err
	}
	if host == fs.root {
		return os.ErrInvalid
	}
	return os.RemoveAll(host)
}

// Rename 直通 os.Rename(两端均做越界校验,禁止移动虚拟根;末端不解引用 symlink)。
func (fs *atomicFS) Rename(ctx context.Context, oldName, newName string) error {
	oldHost, err := fs.secureJoinNoFollowLast(oldName)
	if err != nil {
		return err
	}
	newHost, err := fs.secureJoinNoFollowLast(newName)
	if err != nil {
		return err
	}
	if oldHost == fs.root || newHost == fs.root {
		return os.ErrInvalid
	}
	return os.Rename(oldHost, newHost)
}

// OpenFile 分流:写打开走原子临时文件;读/目录打开直通 os.OpenFile。
func (fs *atomicFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	host, err := fs.secureJoin(name)
	if err != nil {
		return nil, err
	}
	if isWriteFlag(flag) {
		return fs.openAtomic(ctx, host, perm)
	}
	return os.OpenFile(host, flag, perm)
}

// isWriteFlag 判断打开标志是否含写语义
// (O_WRONLY/O_RDWR/O_CREATE/O_TRUNC 组合;PUT/COPY 均命中)。
func isWriteFlag(flag int) bool {
	return flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0
}

// openAtomic 在目标同目录创建唯一临时文件并返回包装 File:
// 写入落临时文件,Close 成功时原子替换目标。
// 显式拒绝 dst==fs.root(防止 PUT / 向共享根父目录写临时文件)、目录与符号链接目标。
func (fs *atomicFS) openAtomic(ctx context.Context, dst string, perm os.FileMode) (webdav.File, error) {
	if dst == fs.root || !within(fs.root, filepath.Dir(dst)) {
		return nil, os.ErrPermission
	}
	if fi, err := os.Lstat(dst); err == nil {
		if fi.IsDir() {
			return nil, os.ErrInvalid
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, os.ErrPermission
		}
	}
	f, err := os.CreateTemp(filepath.Dir(dst), tmpPrefix)
	if err != nil {
		return nil, err
	}
	// CreateTemp 固定 0600:沿用既有目标权限;否则按请求 perm 落 0644 语义
	// (剥离组/其他可写位,避免 CreateTemp 绕过 umask 产生 0666)。
	mode := os.FileMode(0o644)
	if fi, serr := os.Stat(dst); serr == nil {
		mode = fi.Mode().Perm()
	} else if p := perm.Perm(); p != 0 {
		mode = p &^ 0o022
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	return &atomicFile{File: f, ctx: ctx, tmpPath: f.Name(), dstPath: dst}, nil
}

// atomicFile 包装临时文件:*os.File 提供 Read/Write/Seek/Readdir/Stat,
// Close 被覆写为“提交”——成功则由临时文件原子替换目标,否则删除临时
// 文件;保证目标文件在提交前保持旧内容。
type atomicFile struct {
	*os.File
	ctx     context.Context
	tmpPath string
	dstPath string
	closed  bool
}

var _ webdav.File = (*atomicFile)(nil)

// Close 提交临时文件(幂等):请求上下文已取消(客户端 PUT 中断)或底层
// 关闭失败时放弃提交并清理,目标文件保持旧内容。
func (f *atomicFile) Close() error {
	if f.closed {
		return nil
	}
	f.closed = true
	if f.ctx != nil {
		if err := f.ctx.Err(); err != nil {
			_ = f.File.Close()
			_ = os.Remove(f.tmpPath)
			return err
		}
	}
	if err := f.File.Close(); err != nil {
		_ = os.Remove(f.tmpPath)
		return err
	}
	if fi, err := os.Lstat(f.dstPath); err == nil && (fi.IsDir() || fi.Mode()&os.ModeSymlink != 0) {
		_ = os.Remove(f.tmpPath)
		return os.ErrPermission
	}
	if err := os.Rename(f.tmpPath, f.dstPath); err != nil {
		_ = os.Remove(f.tmpPath)
		return err
	}
	return nil
}
