// imtree-certgen:节点 mTLS 客户端证书签发工具(安全红线三/§3.3)。
// 用法:imtree-certgen -data /var/lib/imtree -cn node-a [-ip 192.168.1.50] -out node-a
// 输出:<out>.crt(CERTIFICATE PEM)与 <out>.key(PKCS8 PEM,0600)。
// 部署:证书/私钥拷到节点,imtree-node 以 IMTREE_NODE_CERT/IMTREE_NODE_KEY 指向。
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
	"imtree/internal/pki"
)

func main() {
	dataDir := flag.String("data", "/var/lib/imtree", "网关数据目录(内含 pki/ 根)")
	cn := flag.String("cn", "", "节点名(证书 CN,必填)")
	ips := flag.String("ip", "", "可选节点 IP,逗号分隔(证书 IP SAN)")
	out := flag.String("out", "node", "输出文件前缀")
	flag.Parse()
	if *cn == "" {
		fmt.Fprintln(os.Stderr, "必填 -cn <节点名>")
		os.Exit(2)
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
		IPs:        ipList,
		PublicKey:  pub,
		ClientOnly: true, // 红线三:仅 ClientAuth(不当服务端证书用)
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
	fmt.Printf("已签发: %s.crt / %s.key(序列 %s,CN=%s,ClientOnly)\n", *out, *out, serial, *cn)
}
