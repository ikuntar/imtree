// trust.go:trust-ca 子命令——把 imtree 自产根 CA 装进 Windows 当前用户根存储。
//
// 为什么必须装根:imtree 全链路只信自家 CA(clid 严禁 InsecureSkipVerify),
// Windows 的 WebDAV 重定向器走 Schannel 校验,根不在信任库时映射必然失败
// (Q1 调研结论)。装「当前用户」根而非机器根:免 UAC 提权,只影响本用户。
//
// TOFU:首次连接前人工核对打印出的 SHA-256 指纹(管理员经带外渠道公布),
// 指纹不符即中止——装错根等于把 TLS 信任交给陌生人。
package imtreeclient

import (
	"bufio"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// TrustOptions trust-ca 输入。
type TrustOptions struct {
	CAPath      string    // 根 CA PEM 路径(必填;通常即 --ca/IMTREE_CA)
	PrintOnly   bool      // 只打印指引,不改系统状态
	Fingerprint string    // 期望的根 CA SHA-256 指纹(TOFU;非空即强校验)
	In          io.Reader // 交互确认输入(nil → os.Stdin)
}

// trustGOOS 当前系统标识;测试可替换,避免真走 Windows/certutil 分支。
var trustGOOS = runtime.GOOS

// CertFingerprint 证书 DER 的 SHA-256 冒号十六进制(TOFU 人读指纹)。
// 与 pki.SpkiFingerprint(裸 hex,作 pin 配置值)区分:此值只供人工比对。
func CertFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, strings.ToUpper(fmt.Sprintf("%02x", b)))
	}
	return strings.Join(parts, ":")
}

// normalizeFingerprint 归一化指纹比较值:去掉所有 ':' 与空白并转大写,
// 让 "ab:cd" / "AB CD" / "abcd" 这类人工抄写差异不影响 TOFU 校验。
func normalizeFingerprint(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == ':' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(unicode.ToUpper(r))
	}
	return b.String()
}

// printManualTrustGuide 打印各平台手动导入步骤(非 Windows 或 --print 时用)。
func printManualTrustGuide(out io.Writer, caPath string) {
	fmt.Fprintln(out, "\n手动导入指引:")
	fmt.Fprintln(out, "  Windows(当前用户,免提权):")
	fmt.Fprintf(out, "    certutil -addstore -user Root %q\n", caPath)
	fmt.Fprintln(out, "    或: certmgr.msc → 受信任的根证书颁发机构 → 导入 → 选该 PEM")
	fmt.Fprintln(out, "  macOS:")
	fmt.Fprintf(out, "    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %q\n", caPath)
	fmt.Fprintln(out, "  Linux:")
	fmt.Fprintf(out, "    sudo cp %q /usr/local/share/ca-certificates/imtree-root.crt && sudo update-ca-certificates\n", caPath)
}

// RunTrustCA 读根 CA、打印指纹(TOFU 核对)→ Windows 下 certutil 装入当前
// 用户根存储;其它平台或 --print 只打印指引。
func RunTrustCA(o TrustOptions, out io.Writer) error {
	path := strings.TrimSpace(o.CAPath)
	if path == "" {
		return errors.New("缺 --ca:根 CA PEM 路径")
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取根 CA 失败: %w", err)
	}
	certs, err := parseCertsFromPEM(pemBytes) // session.go 同包复用(PEM 解析 + 报错口径)
	if err != nil {
		return err
	}
	if want := strings.TrimSpace(o.Fingerprint); want != "" {
		if len(certs) != 1 {
			return errors.New("根 CA 文件含多张证书,无法按指纹校验")
		}
		got := CertFingerprint(certs[0])
		if normalizeFingerprint(want) != normalizeFingerprint(got) {
			return fmt.Errorf("根 CA 指纹不一致(期望 %s,实际 %s),已中止且未安装", want, got)
		}
	}
	fmt.Fprintf(out, "根 CA: %s(%d 张证书)\n", path, len(certs))
	for _, c := range certs {
		fmt.Fprintf(out, "  Subject: %s\n", c.Subject.String())
		fmt.Fprintf(out, "  有效期:  %s → %s\n",
			c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339))
		fmt.Fprintf(out, "  SHA-256: %s\n", CertFingerprint(c))
	}
	fmt.Fprintln(out, "\nTOFU 提示: 首次连接前请与管理员带外公布的 SHA-256 指纹逐段核对;"+
		"不一致立即中止,别把陌生根装进信任库。")

	if trustGOOS != "windows" || o.PrintOnly {
		if trustGOOS != "windows" {
			fmt.Fprintf(out, "\n当前系统 %s 不支持自动导入,按下面步骤在目标 Windows 上执行。\n", trustGOOS)
		}
		printManualTrustGuide(out, path)
		return nil
	}

	// 未给指纹时,安装前必须由人工逐段核对并显式确认;非 y/yes 一律中止。
	if strings.TrimSpace(o.Fingerprint) == "" {
		fmt.Fprint(out, "确认指纹已与管理员带外公布值核对一致,继续安装? [y/N]: ")
		in := o.In
		if in == nil {
			in = os.Stdin
		}
		line, rerr := bufio.NewReader(in).ReadString('\n')
		if rerr != nil && rerr != io.EOF {
			return fmt.Errorf("读取确认输入失败: %w", rerr)
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
		default:
			return errors.New("未确认指纹一致,已中止(根 CA 未安装)")
		}
	}

	if _, err := runExec(30*time.Second, "certutil", "-addstore", "-user", "Root", path); err != nil {
		fmt.Fprintf(out, "\ncertutil 自动导入失败: %v\n", err)
		printManualTrustGuide(out, path)
		return fmt.Errorf("根 CA 未装入(按上面的指引手动导入): %w", err)
	}
	fmt.Fprintln(out, "\n已装入当前用户根证书存储(certutil -addstore -user Root)。")
	fmt.Fprintln(out, "校验: certutil -user -store Root | findstr /i imtree")
	return nil
}
