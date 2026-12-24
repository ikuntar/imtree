// imtree-certgen:节点证书签发工具(安全红线三/§3.3;LAN 转发入口服务端叶见 §6.4)。
// 用法:
//
//	客户端叶(默认):imtree-certgen -data /var/lib/imtree -cn node-a [-ip 192.168.1.50] -out node-a
//	LAN 服务端叶:  imtree-certgen -data /var/lib/imtree -cn node-a -server -out node-a-lan
//
// 输出:<out>.crt(CERTIFICATE PEM)与 <out>.key(PKCS8 PEM,0600)。
// 默认仅 ClientAuth(EKU ClientOnly,兼容既有节点 mTLS 证书);-server 或 -eku server
// 签 ServerAuth-only 服务端叶;-dns 指定 DNS SAN(缺省取 -cn,节点 LAN 入口
// 要求 CN/DNS SAN 均=node_id,便于客户端按 ServerName=node_id 校验)。
// 部署:客户端叶/私钥拷到节点,imtree-node 以 IMTREE_NODE_CERT/IMTREE_NODE_KEY
// 及 IMTREE_NODE_LAN_RELAY_CERT/KEY 指向。
// 吊销语义=不续签(397 天上限,到期前重签;不做 CRL,pki.go 注释申报)。
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	"imtree/internal/config"
	"imtree/internal/nodeid"
	"imtree/internal/pki"
)

func main() {
	dataDir := flag.String("data", "/var/lib/imtree", "网关数据目录(内含 pki/ 根)")
	cn := flag.String("cn", "", "节点名(证书 CN,必填;LAN 服务端叶须=node_id)")
	dns := flag.String("dns", "", "DNS SAN,逗号分隔(默认取 -cn;LAN 入口服务端叶须含 node_id)")
	ips := flag.String("ip", "", "可选节点 IP,逗号分隔(证书 IP SAN)")
	out := flag.String("out", "node", "输出文件前缀")
	server := flag.Bool("server", false, "签发 ServerAuth-only 服务端叶(LAN 转发入口证书);默认 ClientAuth-only 客户端叶")
	eku := flag.String("eku", "client", "叶密钥用途: client(默认,ClientAuth-only)|server(ServerAuth-only)")
	flag.Parse()
	if *cn == "" {
		fmt.Fprintln(os.Stderr, "必填 -cn <节点名>")
		os.Exit(2)
	}
	if !nodeid.Valid(*cn) {
		fmt.Fprintln(os.Stderr, "非法 -cn(节点 ID 须 1..59 位小写字母/数字/连字符,首字符非连字符)")
		os.Exit(2)
	}
	serverOnly := *server
	switch strings.ToLower(strings.TrimSpace(*eku)) {
	case "", "client":
		// 默认保持 ClientOnly;显式 -server 仍可切服务端叶。
	case "server":
		serverOnly = true
	default:
		fmt.Fprintf(os.Stderr, "非法 -eku %q(仅 client|server)\n", *eku)
		os.Exit(2)
	}
	dnsList := make([]string, 0, 4)
	for _, s := range strings.Split(strings.TrimSpace(*dns), ",") {
		if s = strings.TrimSpace(s); s != "" {
			dnsList = append(dnsList, s)
		}
	}
	if len(dnsList) == 0 {
		dnsList = []string{*cn}
	}

	cfg := config.Default()
	cfg.DataDir = *dataDir
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "加载根 CA:", err)
		os.Exit(1)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, "生成密钥:", err)
		os.Exit(1)
	}
	var ipList []net.IP
	for _, s := range strings.Split(*ips, ",") {
		if s = strings.TrimSpace(s); s != "" {
			ipList = append(ipList, net.ParseIP(s))
		}
	}
	certPEM, serial, err := ca.IssueLeaf(pki.LeafRequest{
		CommonName: *cn,
		DNSNames:   dnsList,
		IPs:        ipList,
		PublicKey:  pub,
		// 红线三:默认仅 ClientAuth(客户端叶);-server/-eku server 仅 ServerAuth。
		ClientOnly: !serverOnly,
		ServerOnly: serverOnly,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "签发叶:", err)
		os.Exit(1)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "编码私钥:", err)
		os.Exit(1)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(*out+".crt", certPEM, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "写证书:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out+".key", keyPEM, 0o600); err != nil { // 私钥 0600
		fmt.Fprintln(os.Stderr, "写私钥:", err)
		os.Exit(1)
	}
	ekuLabel := "ClientOnly"
	if serverOnly {
		ekuLabel = "ServerOnly"
	}
	fmt.Printf("已签发: %s.crt / %s.key(序列 %s,CN=%s,DNS=%v,%s)\n", *out, *out, serial, *cn, dnsList, ekuLabel)
}
