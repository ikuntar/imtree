package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"net"
	"testing"
)

func TestBrowserSelfSignedCert(t *testing.T) {
	cert, err := browserSelfSignedCert("host1", []string{"imtree.example.com"}, []net.IP{net.ParseIP("203.0.113.10")})
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("empty cert chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("浏览器回退证书应为 ECDSA P-256, got %T", leaf.PublicKey)
	}
	hasServer := false
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			hasServer = true
		}
	}
	if !hasServer {
		t.Fatalf("缺 ServerAuth EKU: %v", leaf.ExtKeyUsage)
	}
	foundIP := false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.ParseIP("203.0.113.10")) {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatalf("公网 IP 未进 SAN: %v", leaf.IPAddresses)
	}
}
