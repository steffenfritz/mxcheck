package main

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func aMsg(ips ...string) *dns.Msg {
	m := new(dns.Msg)
	for _, ip := range ips {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET},
			A:   net.ParseIP(ip),
		})
	}
	return m
}

func Test_dnsblRefused(t *testing.T) {
	tests := []struct {
		name string
		in   *dns.Msg
		want bool
	}{
		{"refused code", aMsg("127.255.255.254"), true},
		{"typing error code", aMsg("127.255.255.252"), true},
		{"excessive queries code", aMsg("127.255.255.255"), true},
		{"listing code", aMsg("127.0.1.2"), false},
		{"mixed", aMsg("127.255.255.254", "127.0.1.2"), false},
		{"empty", aMsg(), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dnsblRefused(tt.in); got != tt.want {
				t.Errorf("dnsblRefused() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Test_isRefusalCode covers the IP list path, which gets the first A record
// of the answer from getA as a string ("" if there is none).
func Test_isRefusalCode(t *testing.T) {
	tests := []struct {
		name string
		resp string
		want bool
	}{
		{"listing code", "127.0.0.2", false},
		{"typing error code", "127.255.255.252", true},
		{"refused code", "127.255.255.254", true},
		{"excessive queries code", "127.255.255.255", true},
		{"next to the range", "127.255.254.254", false},
		{"no answer", "", false},
		{"IPv6", "::1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isRefusalCode(net.ParseIP(tt.resp)); got != tt.want {
				t.Errorf("isRefusalCode(%q) = %v, want %v", tt.resp, got, tt.want)
			}
		})
	}
}
