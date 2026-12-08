package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"meenthropic/internal/wireguard"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func TestWireGuardDNSAndTCP(t *testing.T) {
	if os.Getenv("MEENTHROPIC_WG_SMOKE") != "1" {
		t.Skip("set MEENTHROPIC_WG_SMOKE=1 to run the real local UDP integration test")
	}
	generate := func() *ecdh.PrivateKey {
		t.Helper()
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	serverKey, clientKey := generate(), generate()
	serverIP, clientIP := netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2")
	serverTun, serverStack, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	link := device.NewDevice(serverTun, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer link.Close()
	if err := link.IpcSet("private_key=" + hex.EncodeToString(serverKey.Bytes()) + "\npublic_key=" +
		hex.EncodeToString(clientKey.PublicKey().Bytes()) + "\nallowed_ip=" + clientIP.String() + "/32\n"); err != nil {
		t.Fatal("cannot configure the synthetic server peer")
	}
	if err := link.Up(); err != nil {
		t.Fatal(err)
	}
	attributes, err := link.IpcGet()
	if err != nil {
		t.Fatal("cannot read the synthetic server port")
	}
	var port string
	for _, line := range strings.Split(attributes, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
		}
	}
	if port == "" || port == "0" {
		t.Fatal("WireGuard did not allocate an outer UDP port")
	}
	serverPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal("WireGuard returned an invalid outer UDP port")
	}

	udp, err := serverStack.ListenUDPAddrPort(netip.AddrPortFrom(serverIP, 53))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	resolver := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg).SetReply(m)
		if m.Question[0].Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
				A:   net.IP(serverIP.AsSlice()),
			}}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = resolver.ActivateAndServe() }()
	https, err := serverStack.ListenTCPAddrPort(netip.AddrPortFrom(serverIP, 443))
	if err != nil {
		t.Fatal(err)
	}
	defer https.Close()
	go func() {
		conn, err := https.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = conn.Write([]byte("inner TCP"))
		}
	}()
	cfg, err := wireguard.ParseProfile(strings.NewReader(fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:%s\nAllowedIPs = %s/32\n",
		base64.StdEncoding.EncodeToString(clientKey.Bytes()), clientIP, serverIP,
		base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()), port, serverIP)))
	if err != nil {
		t.Fatal(err)
	}
	// The production profile parser rejects loopback peers. Keep the fixture on the local machine.
	endpoint := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(serverPort))
	client, closeClient, err := cfg.Open(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient()
	r := runtime{stack: client, resolvers: cfg.Resolvers()}
	query := new(dns.Msg).SetQuestion("meenthropic.invalid.", dns.TypeA)
	localDNS, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localDNS.Close()
	dnsServer := &dns.Server{PacketConn: localDNS, Handler: dns.HandlerFunc(r.serveDNS)}
	r.probeDNS = query.Question[0].Name
	go func() { _ = dnsServer.ActivateAndServe() }()
	answer, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(query, localDNS.LocalAddr().String())
	if err != nil || len(answer.Answer) != 1 {
		t.Fatalf("the local DNS listener did not reach the resolver inside WireGuard: %v", err)
	}
	if !r.state().DNS {
		t.Fatal("the challenge was not observed on the tunneled DNS path")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tcp, err := client.DialContext(ctx, "tcp", "meenthropic.invalid:443")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	_ = tcp.SetReadDeadline(time.Now().Add(3 * time.Second))
	data, err := io.ReadAll(tcp)
	if err != nil || string(data) != "inner TCP" {
		t.Fatalf("the virtual TCP connection did not reach the WireGuard peer: %v, %q", err, data)
	}
	if err := link.Down(); err != nil {
		t.Fatal(err)
	}
	r.verified = time.Now()
	r.enableLocked()
	transport := r.control("test")
	prepare := httptest.NewRequest(http.MethodPost, "/prepare", nil)
	prepare.Header.Set("Authorization", "Bearer test")
	transport.ServeHTTP(httptest.NewRecorder(), prepare)
	lost := new(dns.Msg).SetQuestion(r.probeDNS, dns.TypeA)
	reply, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(lost, localDNS.LocalAddr().String())
	if err != nil || reply.Rcode != dns.RcodeServerFailure {
		t.Fatalf("the DNS resolver did not fail closed when WireGuard stopped: %v", err)
	}
	verify := httptest.NewRequest(http.MethodPost, "/verify", nil)
	verify.Header.Set("Authorization", "Bearer test")
	verification := httptest.NewRecorder()
	transport.ServeHTTP(verification, verify)
	if verification.Code != http.StatusConflict || r.state().Unlocked {
		t.Fatal("proxy remained unlocked after the WireGuard peer went down")
	}
}
