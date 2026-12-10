package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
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

// dnsStub captures the response code served to a local DNS query.
type dnsStub struct {
	dns.ResponseWriter
	rcode int
}

func (s *dnsStub) LocalAddr() net.Addr { return &net.TCPAddr{} }

func (s *dnsStub) WriteMsg(m *dns.Msg) error { s.rcode = m.Rcode; return nil }

func TestTunnelSessionLimitAndIdleBudget(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	dials := 0
	r := runtime{log: log, maxSessions: 1, stack: testStack{connect: func(_ context.Context, network, address string) (net.Conn, error) {
		dials++
		upstream, remote := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, remote)
			_ = remote.Close()
		}()
		return upstream, nil
	}}}
	r.enableLocked()
	establish := func() (chan struct{}, net.Conn) {
		proxy, client := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.proxy(pipeWriter{httptest.NewRecorder(), proxy}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
		}()
		return done, client
	}
	done1, client1 := establish()
	if line, _ := bufio.NewReader(client1).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the first session was not established: %q", line)
	}
	// The single session slot is occupied: a second CONNECT must be refused
	// before any tunnel dial happens.
	refused := httptest.NewRecorder()
	r.proxy(refused, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	if refused.Code != http.StatusTooManyRequests || dials != 1 {
		t.Fatalf("the saturated proxy returned %d after %d dials", refused.Code, dials)
	}
	// An active session survives a sweep inside the idle budget...
	r.expireIdle(time.Now().Add(time.Minute))
	select {
	case <-done1:
		t.Fatal("an active session was closed inside the idle budget")
	case <-time.After(100 * time.Millisecond):
	}
	// ...and is closed once the budget is exceeded, releasing the slot.
	r.expireIdle(time.Now().Add(tunnelIdleBudget + time.Minute))
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("the idle tunnel was not closed after the budget")
	}
	done2, client2 := establish()
	if line, _ := bufio.NewReader(client2).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the released session slot did not admit a new tunnel: %q", line)
	}
	_ = client2.Close()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("the second session did not finish after the client closed")
	}
	if dials != 2 {
		t.Fatalf("expected exactly two tunneled dials, got %d", dials)
	}
}

func TestDNSLimitHoldsAndReleasesSlots(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{}, 4)
	var dials int
	var dialsMu sync.Mutex
	r := runtime{maxDNS: 1, resolvers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, stack: testStack{connect: func(context.Context, string, string) (net.Conn, error) {
		dialsMu.Lock()
		dials++
		dialsMu.Unlock()
		entered <- struct{}{}
		<-gate
		return nil, errors.New("dial failed after the gate opened")
	}}}
	req := new(dns.Msg).SetQuestion("limit.example.com.", dns.TypeA)
	done := make(chan int, 1)
	go func() {
		stub := &dnsStub{}
		r.serveDNS(stub, req)
		done <- stub.rcode
	}()
	<-entered
	// The only DNS slot is busy: a second query must be refused without a dial.
	second := &dnsStub{}
	r.serveDNS(second, req)
	if second.rcode != dns.RcodeServerFailure {
		t.Fatalf("the saturated resolver returned %d instead of SERVFAIL", second.rcode)
	}
	dialsMu.Lock()
	n := dials
	dialsMu.Unlock()
	if n != 1 {
		t.Fatalf("the second DNS query dialed while the slot was busy: %d dials", n)
	}
	close(gate)
	if code := <-done; code != dns.RcodeServerFailure {
		t.Fatalf("the failed exchange returned %d instead of SERVFAIL", code)
	}
	// The released slot admits a new query.
	third := &dnsStub{}
	r.serveDNS(third, req)
	dialsMu.Lock()
	n = dials
	dialsMu.Unlock()
	if n != 2 || third.rcode != dns.RcodeServerFailure {
		t.Fatalf("the released DNS slot was not reused: %d dials, rcode %d", n, third.rcode)
	}
}

func TestStaleDNSAnswerAfterGenerationChange(t *testing.T) {
	gate := make(chan struct{})
	answer := make(chan struct{})
	read := make(chan struct{})
	r := runtime{resolvers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, probeDNS: "stale.example.com.", stack: testStack{connect: func(context.Context, string, string) (net.Conn, error) {
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			// net.Pipe is a stream, so dns.Conn frames messages with a
			// two-byte length prefix instead of datagram boundaries.
			buf := make([]byte, 4096)
			n, err := peer.Read(buf)
			if err != nil || n < 2 {
				return
			}
			msg := new(dns.Msg)
			if err := msg.Unpack(buf[2:n]); err != nil {
				return
			}
			close(read)
			<-answer
			reply := new(dns.Msg).SetReply(msg)
			reply.Rcode = dns.RcodeNameError
			packed, err := reply.Pack()
			if err != nil {
				return
			}
			var header [2]byte
			binary.BigEndian.PutUint16(header[:], uint16(len(packed)))
			_, _ = peer.Write(append(header[:], packed...))
		}()
		<-gate
		return client, nil
	}}}
	req := new(dns.Msg).SetQuestion("stale.example.com.", dns.TypeA)
	done := make(chan int, 1)
	go func() {
		stub := &dnsStub{}
		r.serveDNS(stub, req)
		done <- stub.rcode
	}()
	close(gate)
	<-read
	// The route changes while the query is in flight: the late answer must not
	// be delivered and must not count as the observed DNS challenge.
	r.invalidateTransport()
	close(answer)
	if code := <-done; code != dns.RcodeServerFailure {
		t.Fatalf("the stale answer was returned with rcode %d", code)
	}
	if r.state().DNS {
		t.Fatal("the stale answer marked the challenge as observed")
	}
}

type staticStatus int

func (s staticStatus) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: int(s), Body: http.NoBody, Header: make(http.Header)}, nil
}

type gateStatus struct {
	entered chan struct{}
	release chan struct{}
}

func (g gateStatus) RoundTrip(*http.Request) (*http.Response, error) {
	close(g.entered)
	<-g.release
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
}

func TestChallengeSingleUseAndExpiry(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log, probeClient: &http.Client{Transport: staticStatus(http.StatusOK)}}
	prepare := func() controlState {
		req := httptest.NewRequest(http.MethodPost, "/prepare", nil)
		req.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		r.control("test").ServeHTTP(response, req)
		if response.Code != http.StatusOK {
			t.Fatalf("prepare returned %d", response.Code)
		}
		var state controlState
		if err := json.Unmarshal(response.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	observe := func(probe string, age time.Duration) {
		r.mu.Lock()
		r.probeSeen, r.probeIssued, r.probeUsed = true, time.Now().Add(-age), false
		r.mu.Unlock()
	}
	verify := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/verify", nil)
		req.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		r.control("test").ServeHTTP(response, req)
		return response
	}
	fresh := prepare()
	observe(fresh.Probe, 0)
	response := verify()
	if response.Code != http.StatusOK {
		t.Fatalf("the fresh proof returned %d", response.Code)
	}
	var state controlState
	if err := json.Unmarshal(response.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if !state.DNS || state.HTTPS != http.StatusOK {
		t.Fatalf("the verify response lost the fields the GUI reads: %+v", state)
	}
	// The same challenge cannot verify twice.
	if replay := verify(); replay.Code != http.StatusConflict {
		t.Fatalf("the replayed challenge returned %d", replay.Code)
	}
	// An old challenge expires even if Windows DNS observed it.
	expired := prepare()
	observe(expired.Probe, probeChallengeLifetime+time.Second)
	if stale := verify(); stale.Code != http.StatusConflict {
		t.Fatalf("the expired challenge returned %d", stale.Code)
	}
	events := readConnectionEvents(t, logPath)
	results := make([]string, 0, len(events))
	for _, event := range events {
		results = append(results, event.Result)
	}
	if !slices.Contains(results, "probe_replayed") || !slices.Contains(results, "probe_expired") {
		t.Fatalf("the journal is missing rejection reasons: %v", results)
	}
}

func TestVerifyRejectsGenerationChangedDuringHTTPS(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	entered := make(chan struct{})
	release := make(chan struct{})
	r := runtime{log: log, probeClient: &http.Client{Transport: gateStatus{entered, release}}}
	prepare := httptest.NewRequest(http.MethodPost, "/prepare", nil)
	prepare.Header.Set("Authorization", "Bearer test")
	prepareResponse := httptest.NewRecorder()
	r.control("test").ServeHTTP(prepareResponse, prepare)
	var state controlState
	if err := json.Unmarshal(prepareResponse.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.probeSeen, r.probeIssued, r.probeUsed = true, time.Now(), false
	r.mu.Unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/verify", nil)
		req.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		r.control("test").ServeHTTP(response, req)
		done <- response
	}()
	<-entered
	// The route changes while the HTTPS proof is in flight.
	r.invalidateTransport()
	close(release)
	if response := <-done; response.Code != http.StatusConflict {
		t.Fatalf("the proof returned %d after the generation change", response.Code)
	}
	r.mu.Lock()
	verified := r.verified
	r.mu.Unlock()
	if !verified.IsZero() {
		t.Fatal("a proof captured before the generation change was accepted")
	}
}
