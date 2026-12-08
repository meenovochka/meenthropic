package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestBootstrapAsksConfiguredServersForEndpointOnly(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}
	var calls int
	addresses, err := queryBootstrapDNS(context.Background(), "vpn.example.test", servers, func(_ context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		calls++
		if req.Question[0].Name != "vpn.example.test." {
			t.Fatalf("unexpected bootstrap question: %v", req.Question)
		}
		if server == "192.0.2.53:53" {
			return nil, errors.New("test server unavailable")
		}
		if server != "192.0.2.54:53" || req.Question[0].Qtype != dns.TypeA {
			t.Fatalf("unexpected bootstrap request: %s %v", server, req.Question)
		}
		response := new(dns.Msg).SetReply(req)
		response.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: "other.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.8")},
			&dns.CNAME{Hdr: dns.RR_Header{Name: "VPN.example.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "peer.example.test."},
			&dns.A{Hdr: dns.RR_Header{Name: "peer.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("198.51.100.20")},
		}
		return response, nil
	})
	if err != nil || len(addresses) != 1 || addresses[0].String() != "198.51.100.20" || calls != 3 {
		t.Fatalf("unexpected verified bootstrap response: %v %v (calls=%d)", addresses, err, calls)
	}
}

func TestBootstrapCannotExpandAnUnqualifiedName(t *testing.T) {
	_, err := queryBootstrapDNS(context.Background(), "vpn", []netip.Addr{netip.MustParseAddr("192.0.2.53")}, func(context.Context, *dns.Msg, string) (*dns.Msg, error) {
		t.Error("an unqualified name should not trigger a bootstrap query")
		return nil, errors.New("unexpected query")
	})
	if err == nil {
		t.Fatal("an unqualified hostname was accepted")
	}
}
