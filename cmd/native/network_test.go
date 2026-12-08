package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleProfile() string {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n[Peer]\nEndpoint = 192.0.2.1:51820\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n", key, key)
}

func TestProfileRequiresTunneledDNSAndAConfiguredPeer(t *testing.T) {
	raw := sampleProfile()
	cfg, err := parseProfile(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.resolvers[0].String() != "10.77.0.1" || cfg.endpoint != (peerEndpoint{host: "192.0.2.1", port: 51820}) ||
		strings.Index(cfg.ipc, "public_key") > strings.Index(cfg.ipc, "allowed_ip") {
		t.Fatal("profile did not produce the configured private network")
	}
	for _, invalid := range []string{
		strings.Replace(raw, "DNS = 10.77.0.1\n", "", 1),
		strings.Replace(raw, "192.0.2.1:51820", "two words:51820", 1),
		strings.Replace(raw, "AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/0\nAllowedIps = 0.0.0.0/0", 1),
		raw + "[Peer]\nPublicKey = secret\n",
		strings.Replace(raw, "Address", "PostUp", 1),
	} {
		_, err := parseProfile(strings.NewReader(invalid))
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid input accepted or sensitive values exposed: %v", err)
		}
	}
}

func TestProfileAllowsKeyCaseAndEndpointHostname(t *testing.T) {
	raw := strings.NewReplacer("[Interface]", "[INTERFACE]", "[Peer]", "[peer]",
		"AllowedIPs", "AllowedIps", "192.0.2.1:51820", "wireguard.example.test:51820").Replace(sampleProfile())
	cfg, err := parseProfile(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	address, err := cfg.endpoint.resolve(context.Background(), func(_ context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "wireguard.example.test." {
			t.Fatalf("unexpected bootstrap lookup: %s %s", network, name)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.42")}, nil
	})
	if err != nil || address.String() != "192.0.2.42:51820" {
		t.Fatalf("incorrect resolved endpoint: %v, %v", address, err)
	}
}

func TestProfileReportsInvalidKeyWithoutItsValue(t *testing.T) {
	raw := strings.Replace(sampleProfile(), "PrivateKey = "+base64.StdEncoding.EncodeToString(make([]byte, 32)), "PrivateKey = eHl6", 1)
	_, err := parseProfile(strings.NewReader(raw))
	if err == nil || !strings.Contains(err.Error(), "PrivateKey on line 2") || strings.Contains(err.Error(), "eHl6") {
		t.Fatalf("unexpected key validation result: %v", err)
	}
}

type testStack struct {
	connect func(context.Context, string, string) (net.Conn, error)
}

func (s testStack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.connect(ctx, network, address)
}

func (s testStack) DialUDPAddrPort(_, _ netip.AddrPort) (net.Conn, error) {
	return nil, errors.New("no simulated UDP path")
}

func TestLockedProxyNeverDials(t *testing.T) {
	r := runtime{stack: testStack{connect: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("locked proxy attempted a dial")
		return nil, errors.New("unexpected dial")
	}}}
	response := httptest.NewRecorder()
	r.proxy(response, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d for the locked proxy", response.Code)
	}
}

type pipeWriter struct {
	*httptest.ResponseRecorder
	connection net.Conn
}

func (w pipeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.connection, bufio.NewReadWriter(bufio.NewReader(w.connection), bufio.NewWriter(w.connection)), nil
}

func TestProxyUsesTunnelAndLockClosesOpenStreams(t *testing.T) {
	upstream, remote := net.Pipe()
	proxy, client := net.Pipe()
	defer remote.Close()
	defer client.Close()
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log, stack: testStack{connect: func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "claude.ai:443" {
			t.Errorf("unexpected tunneled destination %s %s", network, address)
		}
		return upstream, nil
	}}}
	r.enableLocked()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.proxy(pipeWriter{httptest.NewRecorder(), proxy}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	deadline := time.Now().Add(time.Second)
	_ = client.SetDeadline(deadline)
	_ = remote.SetDeadline(deadline)
	reader := bufio.NewReader(client)
	if line, _ := reader.ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("proxy did not establish the tunnel: %q", line)
	}
	if line, _ := reader.ReadString('\n'); line != "\r\n" {
		t.Fatalf("unexpected proxy header %q", line)
	}
	go func() { _, _ = client.Write([]byte("payload")) }()
	b := make([]byte, len("payload"))
	if _, err := io.ReadFull(remote, b); err != nil || string(b) != "payload" {
		t.Fatalf("payload did not pass through the selected tunnel: %q, %v", b, err)
	}
	r.lock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("locking the proxy did not close the active stream")
	}
	if _, err := io.ReadFull(remote, b); !errors.Is(err, io.EOF) {
		t.Fatalf("upstream connection remains open: %v", err)
	}
	events := readConnectionEvents(t, logPath)
	if len(events) != 2 || events[0].Result != "established" || events[1].Result != "locked" ||
		events[0].Connection != events[1].Connection || events[1].ToPeer != int64(len("payload")) {
		t.Fatalf("missing connection lifecycle: %+v", events)
	}
}

func TestControlRequiresProofAndAnAuthenticatedCaller(t *testing.T) {
	r := new(runtime)
	handler := r.control("test")
	for _, check := range []struct {
		key, endpoint string
		status        int
	}{
		{"wrong", "/unlock", http.StatusUnauthorized},
		{"test", "/unlock", http.StatusConflict},
		{"test", "/prepare", http.StatusOK},
		{"test", "/lock", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, check.endpoint, nil)
		req.Header.Set("Authorization", "Bearer "+check.key)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != check.status || r.state().Unlocked {
			t.Fatalf("unexpected control result for %s: %d", check.endpoint, response.Code)
		}
	}
}
