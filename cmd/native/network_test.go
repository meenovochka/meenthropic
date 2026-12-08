package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testStack struct {
	connect func(context.Context, string, string) (net.Conn, error)
}

func (s testStack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return s.connect(ctx, network, address)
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

func TestKillSwitchRejectsFailedProbeAndExpiresWithoutUI(t *testing.T) {
	for _, mode := range []string{"failed DNS", "expired proof"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			r := runtime{probeDNS: "new", verified: now, verifiedProbe: "old"}
			r.enableLocked()
			a, b := net.Pipe()
			defer b.Close()
			if !r.track(r.active, a) {
				t.Fatal("could not track the stream")
			}
			r.rejectProbe("old")
			if !r.state().Unlocked {
				t.Fatal("stale probe locked a newer session")
			}
			if mode == "expired proof" {
				r.expireProof(now.Add(proofLifetime - time.Second))
				if !r.state().Unlocked {
					t.Fatal("fresh proof expired early")
				}
				r.expireProof(now.Add(proofLifetime))
			} else {
				req := httptest.NewRequest(http.MethodPost, "/verify", nil)
				req.Header.Set("Authorization", "Bearer test")
				response := httptest.NewRecorder()
				r.control("test").ServeHTTP(response, req)
				if response.Code != http.StatusConflict {
					t.Fatalf("missing DNS proof returned %d", response.Code)
				}
			}
			if r.state().Unlocked {
				t.Fatal("connection remained unlocked")
			}
			_ = b.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("active stream survived the kill switch: %v", err)
			}
		})
	}
}

func TestDNSPortConflictReleasesFirstListener(t *testing.T) {
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	address := blocker.Addr().String()
	if udp, tcp, err := listenLocalDNS(address); err == nil {
		udp.Close()
		tcp.Close()
		t.Fatal("a second DNS listener took the occupied TCP port")
	}
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	udp, tcp, err := listenLocalDNS(address)
	if err != nil {
		t.Fatalf("could not retry after the port was freed: %v", err)
	}
	defer udp.Close()
	defer tcp.Close()
}
