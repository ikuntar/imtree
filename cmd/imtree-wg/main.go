// imtree-wg:imtree 的 WireGuard 轮廓生成工具(opt-in 补充,非默认路径)。
//
// 用法:
//
//	imtree-wg init -endpoint 1.2.3.4:51820 -state hub.json
//	imtree-wg add -state hub.json -name phone-a [-out phone-a.conf]
//	imtree-wg server-conf -state hub.json [-out wg0.conf]
//
// 生成物一律 0600(hub 私钥 / peer 私钥与 PSK),含私钥,勿入库勿外传。
// 本工具不调用 wg/wg-quick,只产出配置文本;上线请在 ECS 上手工 wg-quick up。
// WG 是「整机/手机出网互通」形态的补充,不替代统一应用协议的 L1/L2 鉴权与 mTLS。
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"imtree/internal/wgprofile"
)

// secretWarn 所有含私钥/materials 的输出都要带这句提示。
const secretWarn = "含私钥,勿入库勿外传"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(os.Args[2:])
	case "add":
		err = runAdd(os.Args[2:])
	case "server-conf":
		err = runServerConf(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `imtree-wg —— imtree WireGuard 轮廓生成器(opt-in 补充,默认仍走统一应用协议)

子命令:
  init        -endpoint host:port -state hub.json [ -subnet 10.77.0.0/24 -listen-port 51820 ]
  add         -state hub.json -name <设备名> [ -out <设备名>.conf ]
  server-conf -state hub.json [ -out wg0.conf ]

说明:星型拓扑,中心 hub 占子网 .1,peer 从 .2 起各分配一个 /32。
安全:输出与落盘文件均`+secretWarn+`;UDP 端口需在云安全组放行。
`)
}

// writeSecret 以 0600 写文件,并强制修正已存在文件的权限。
func writeSecret(path, content string) error {
	if err := os.WriteFile(path, []byte(content), wgprofile.StatePerm); err != nil {
		return fmt.Errorf("写 %s: %w", path, err)
	}
	return os.Chmod(path, wgprofile.StatePerm)
}

// runInit 生成 hub 密钥对,写出初始状态文件。
func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	endpoint := fs.String("endpoint", "", "hub 公网端点 host:port(必填,如 1.2.3.4:51820)")
	state := fs.String("state", "hub.json", "状态文件路径")
	subnet := fs.String("subnet", wgprofile.DefaultSubnet, "内网子网(IPv4)")
	port := fs.Int("listen-port", wgprofile.DefaultListenPort, "hub UDP 监听端口")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !strings.Contains(strings.TrimSpace(*endpoint), ":") {
		return fmt.Errorf("必填 -endpoint host:port")
	}
	if _, _, err := net.ParseCIDR(strings.TrimSpace(*subnet)); err != nil {
		return fmt.Errorf("子网 %q 非法: %w", *subnet, err)
	}
	if *port <= 0 || *port > 65535 {
		return fmt.Errorf("监听端口 %d 非法", *port)
	}
	h, err := wgprofile.NewHub(*endpoint)
	if err != nil {
		return err
	}
	h.Subnet = *subnet
	h.ListenPort = *port
	if err := h.Save(*state); err != nil {
		return err
	}
	fmt.Printf("已初始化 hub:状态写入 %s(0600,%s)\n", *state, secretWarn)
	fmt.Printf("  hub 公钥: %s\n  Endpoint: %s\n  子网: %s(hub 占 .1)  监听: %d/udp\n",
		h.PublicKey, h.Endpoint, h.Subnet, h.ListenPort)
	fmt.Printf("下一步:imtree-wg add -state %s -name <设备名>\n", *state)
	return nil
}

// runAdd 读取状态、为设备分配地址并输出其 wg-quick 客户端配置。
func runAdd(args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	state := fs.String("state", "hub.json", "状态文件路径")
	name := fs.String("name", "", "peer/设备名(必填,状态内唯一)")
	out := fs.String("out", "", "客户端配置输出路径(缺省打印到标准输出)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("必填 -name <设备名>")
	}
	h, err := wgprofile.Load(*state)
	if err != nil {
		return err
	}
	conf, err := h.AddPeer(*name)
	if err != nil {
		return err
	}
	if err := h.Save(*state); err != nil { // 先记住 peer,再交付配置(否则服务端会放行未知公钥)
		return err
	}
	peer := h.Peers[len(h.Peers)-1]
	if *out != "" {
		if err := writeSecret(*out, conf); err != nil {
			return err
		}
		fmt.Printf("已新增 peer %s(地址 %s),客户端配置写入 %s(0600,%s)\n", peer.Name, peer.AllowedIP, *out, secretWarn)
	} else {
		fmt.Printf("# 已新增 peer %s(地址 %s)。以下内容%s,请立即导入设备后删除。\n", peer.Name, peer.AllowedIP, secretWarn)
		fmt.Print(conf)
	}
	fmt.Printf("服务端生效:imtree-wg server-conf -state %s -out wg0.conf,拷到 ECS 执行 wg-quick up wg0\n", *state)
	return nil
}

// runServerConf 输出 hub 的 wg-quick 服务端配置(每 peer 一个 [Peer] 段)。
func runServerConf(args []string) error {
	fs := flag.NewFlagSet("server-conf", flag.ExitOnError)
	state := fs.String("state", "hub.json", "状态文件路径")
	out := fs.String("out", "", "服务端配置输出路径(缺省打印到标准输出)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	h, err := wgprofile.Load(*state)
	if err != nil {
		return err
	}
	conf := h.ServerConf()
	if *out != "" {
		if err := writeSecret(*out, conf); err != nil {
			return err
		}
		fmt.Printf("服务端配置写入 %s(0600,%s),共 %d 个 peer\n", *out, secretWarn, len(h.Peers))
		fmt.Printf("在 ECS 上:装 wireguard-tools → wg-quick up wg0 → 放行 UDP %d\n", h.ListenPort)
	} else {
		fmt.Printf("# hub 服务端配置(%s),共 %d 个 peer\n", secretWarn, len(h.Peers))
		fmt.Print(conf)
	}
	return nil
}
