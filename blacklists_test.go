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
