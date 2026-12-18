package main

import (
	"net"
	"testing"
)

func TestParseExtraSANs(t *testing.T) {
	dns, ips := parseExtraSANs(" 203.0.113.10, imtree.example.com, 127.0.0.1, imtree.example.com, , ::1 ")
	if len(dns) != 1 || dns[0] != "imtree.example.com" {
		t.Fatalf("dns=%v", dns)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("ips=%v", ips)
	}
	dns, ips = parseExtraSANs("")
	if len(dns) != 0 || len(ips) != 0 {
		t.Fatalf("empty raw should yield none, got %v %v", dns, ips)
	}
}
