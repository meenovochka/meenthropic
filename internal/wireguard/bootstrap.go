package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"meenthropic/internal/dnsname"

	"github.com/miekg/dns"
)

var errProtectedEndpointDNS = errors.New("cannot resolve the WireGuard server hostname using adapter DNS while meenthropic protection is active")

func lookupBootstrapDNS(ctx context.Context, name string, servers []netip.Addr) ([]netip.Addr, error) {
	return queryBootstrapDNS(ctx, name, servers, func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		client := &dns.Client{Net: "udp", Timeout: 1250 * time.Millisecond}
		answer, _, err := client.ExchangeContext(ctx, req, server)
		if err == nil && answer.Truncated {
			client.Net = "tcp"
			answer, _, err = client.ExchangeContext(ctx, req, server)
		}
		return answer, err
	})
}

func queryBootstrapDNS(ctx context.Context, name string, servers []netip.Addr, exchange func(context.Context, *dns.Msg, string) (*dns.Msg, error)) ([]netip.Addr, error) {
	if !strings.ContainsRune(strings.TrimSuffix(name, "."), '.') || !dnsname.IsHostname(name) {
		return nil, errors.New("endpoint bootstrap requires a qualified hostname")
	}
	name = dns.Fqdn(name)
	for _, server := range servers {
		if ctx.Err() != nil {
			break
		}
		for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
			req := new(dns.Msg).SetQuestion(name, kind)
			answer, err := exchange(ctx, req, net.JoinHostPort(server.String(), "53"))
			if err != nil || answer == nil || !answer.Response || answer.Rcode != dns.RcodeSuccess ||
				len(answer.Question) != 1 || !strings.EqualFold(answer.Question[0].Name, name) ||
				answer.Question[0].Qtype != kind || answer.Question[0].Qclass != dns.ClassINET {
				continue
			}
			addresses := bootstrapAddresses(answer.Answer, name, kind)
			if len(addresses) > 0 {
				return addresses, nil
			}
		}
	}
	return nil, errors.New("the configured adapter DNS did not return a usable WireGuard endpoint")
}

func bootstrapAddresses(records []dns.RR, name string, kind uint16) []netip.Addr {
	// An address may belong to an alias in the recursive reply. Ignore records outside that chain.
	names := map[string]bool{strings.ToLower(name): true}
	for range records {
		changed := false
		for _, record := range records {
			cname, ok := record.(*dns.CNAME)
			if !ok || !names[strings.ToLower(cname.Hdr.Name)] || names[strings.ToLower(cname.Target)] {
				continue
			}
			names[strings.ToLower(cname.Target)] = true
			changed = true
		}
		if !changed {
			break
		}
	}
	var addresses []netip.Addr
	for _, record := range records {
		header := record.Header()
		if !names[strings.ToLower(header.Name)] || header.Class != dns.ClassINET || header.Rrtype != kind {
			continue
		}
		var raw net.IP
		switch record := record.(type) {
		case *dns.A:
			raw = record.A
		case *dns.AAAA:
			raw = record.AAAA
		}
		if address, ok := netip.AddrFromSlice(raw); ok && usablePeerIP(address.Unmap()) {
			addresses = append(addresses, address.Unmap())
		}
	}
	return addresses
}
