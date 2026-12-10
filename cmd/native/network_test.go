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
	"os"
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

type stuckDNSWriter struct {
	dns.ResponseWriter
	entered chan struct{}
	closed  chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *stuckDNSWriter) LocalAddr() net.Addr { return &net.TCPAddr{} }

func (s *stuckDNSWriter) WriteMsg(*dns.Msg) error {
	close(s.entered)
	select {
	case <-s.closed:
		return errors.New("write aborted")
	case <-s.release:
		return errors.New("write released")
	}
}

func (s *stuckDNSWriter) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

type udpDNSStub struct {
	dns.ResponseWriter
	rcode int
}

func (s *udpDNSStub) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (s *udpDNSStub) WriteMsg(m *dns.Msg) error { s.rcode = m.Rcode; return nil }

func TestTransportChangeIgnoresStuckDNSWrite(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	stub := &stuckDNSWriter{entered: make(chan struct{}), closed: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { stub.once.Do(func() { close(stub.release) }) })
	var dialsMu sync.Mutex
	dials := 0
	countDial := func() {
		dialsMu.Lock()
		defer dialsMu.Unlock()
		dials++
	}
	r := runtime{log: log, maxDNS: 1, resolvers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, stack: testStack{connect: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "1.1.1.1:53" {
			countDial()
			return nxdomainStack{}.DialContext(ctx, network, address)
		}
		upstream, remote := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, remote)
			_ = remote.Close()
		}()
		return upstream, nil
	}}}
	r.enableLocked()
	proxy1, client1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		r.proxy(pipeWriter{httptest.NewRecorder(), proxy1}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	if line, _ := bufio.NewReader(client1).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the active session was not established: %q", line)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		r.serveDNS(stub, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	}()
	<-stub.entered
	invalidated := make(chan struct{})
	go func() {
		r.invalidateTransport()
		close(invalidated)
	}()
	select {
	case <-invalidated:
	case <-time.After(2 * time.Second):
		t.Fatal("the transport change waited for the stuck DNS write")
	}
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("the active CONNECT survived the transport change")
	}
	refused := httptest.NewRecorder()
	r.proxy(refused, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	if refused.Code != http.StatusServiceUnavailable {
		t.Fatalf("the rejected CONNECT after the transport change returned %d", refused.Code)
	}
	select {
	case <-served:
		t.Fatal("the transport change released the DNS handler before the write finished")
	case <-time.After(100 * time.Millisecond):
	}
	select {
	case <-stub.closed:
		t.Fatal("the DNS writer was closed while the write was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	second := &dnsStub{}
	r.serveDNS(second, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	if second.rcode != dns.RcodeServerFailure {
		t.Fatalf("the held DNS slot returned %d instead of SERVFAIL", second.rcode)
	}
	dialsMu.Lock()
	n := dials
	dialsMu.Unlock()
	if n != 1 {
		t.Fatalf("the second DNS query dialed while the slot was held: %d dials", n)
	}
	stub.once.Do(func() { close(stub.release) })
	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("the held DNS write never finished after release")
	}
	next := &udpDNSStub{}
	r.serveDNS(next, new(dns.Msg).SetQuestion("example.com.", dns.TypeA))
	if next.rcode != dns.RcodeNameError {
		t.Fatalf("the next UDP query after the release returned %d", next.rcode)
	}
	dialsMu.Lock()
	n = dials
	dialsMu.Unlock()
	if n != 2 {
		t.Fatalf("the released DNS slot was not reused: %d dials", n)
	}
}

func TestDNSWriteDeadlineBoundsStuckTCPWrite(t *testing.T) {
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	wrapped := dnsWriteListener{raw}
	client, err := net.Dial("tcp4", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := wrapped.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		var err error
		for i := 0; i < 512 && err == nil; i++ {
			_, err = server.Write(buf)
		}
		done <- err
	}()
	select {
	case err := <-done:
		var timedOut net.Error
		if err == nil || !errors.As(err, &timedOut) || !timedOut.Timeout() {
			t.Fatalf("the write to the client that never reads ended with %v", err)
		}
	case <-time.After(dnsWriteBudget + 5*time.Second):
		t.Fatal("the TCP write was not bounded by the deadline")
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

func controlPost(t *testing.T, r *runtime, endpoint string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, endpoint, nil)
	req.Header.Set("Authorization", "Bearer test")
	response := httptest.NewRecorder()
	r.control("test").ServeHTTP(response, req)
	return response
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type sequencingStatus struct {
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	calls   int
}

func (s *sequencingStatus) RoundTrip(*http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls++
	first := s.calls == 1
	s.mu.Unlock()
	if first {
		close(s.entered)
		<-s.release
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
	}
	return nil, errors.New("tunnel unavailable")
}

type nxdomainStack struct{}

func (nxdomainStack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		buf := make([]byte, 4096)
		n, err := peer.Read(buf)
		if err != nil || n < 2 {
			return
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[2:n]); err != nil {
			return
		}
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
	return client, nil
}

type closeTracker struct {
	net.Conn
	mu         sync.Mutex
	closes     int
	halfCloses int
}

func (c *closeTracker) Close() error {
	c.mu.Lock()
	c.closes++
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *closeTracker) CloseWrite() error {
	c.mu.Lock()
	c.halfCloses++
	c.mu.Unlock()
	return nil
}

func eventResults(t *testing.T, path string) []string {
	t.Helper()
	results := make([]string, 0)
	for _, event := range readConnectionEvents(t, path) {
		results = append(results, event.Result)
	}
	return results
}

func TestRejectProbeClearsChallengeForStrictSingleUse(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log, resolvers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}, stack: nxdomainStack{}, probeClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("tunnel unavailable")
	})}}
	prepare := controlPost(t, &r, "/prepare")
	if prepare.Code != http.StatusOK {
		t.Fatalf("prepare returned %d", prepare.Code)
	}
	var state controlState
	if err := json.Unmarshal(prepare.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.probeSeen, r.probeIssued, r.probeUsed = true, time.Now(), false
	r.mu.Unlock()
	if failed := controlPost(t, &r, "/verify"); failed.Code != http.StatusBadGateway {
		t.Fatalf("the failed verification returned %d", failed.Code)
	}
	r.mu.Lock()
	probeDNS := r.probeDNS
	r.mu.Unlock()
	if probeDNS != "" {
		t.Fatal("the rejected challenge survived rejectProbe")
	}
	r.serveDNS(&dnsStub{}, new(dns.Msg).SetQuestion(state.Probe, dns.TypeA))
	if r.state().DNS {
		t.Fatal("the rejected challenge was reactivated by a repeated query")
	}
	if again := controlPost(t, &r, "/verify"); again.Code != http.StatusConflict {
		t.Fatalf("the reactivated challenge returned %d", again.Code)
	}
}

func TestVerifyRejectsChallengeWithoutIssuedTime(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log}
	r.mu.Lock()
	r.probeDNS, r.probeSeen = "orphan.example.com.", true
	r.mu.Unlock()
	if response := controlPost(t, &r, "/verify"); response.Code != http.StatusConflict {
		t.Fatalf("the unissued challenge returned %d", response.Code)
	}
	r.mu.Lock()
	probeDNS, seen := r.probeDNS, r.probeSeen
	r.mu.Unlock()
	if probeDNS != "" || seen {
		t.Fatal("the unissued challenge was not rejected")
	}
	if !slices.Contains(eventResults(t, logPath), "probe_not_issued") {
		t.Fatalf("the journal is missing probe_not_issued: %v", eventResults(t, logPath))
	}
}

func TestVerifyRejectsChallengeExpiringDuringHTTPS(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	r := runtime{log: log, clock: clock, probeClient: &http.Client{Transport: gateStatus{entered, release}}}
	if prepare := controlPost(t, &r, "/prepare"); prepare.Code != http.StatusOK {
		t.Fatalf("prepare returned %d", prepare.Code)
	}
	r.mu.Lock()
	r.probeSeen, r.probeUsed = true, false
	r.mu.Unlock()
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/verify", nil)
		req.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		r.control("test").ServeHTTP(response, req)
		first <- response
	}()
	<-entered
	mu.Lock()
	now = now.Add(probeChallengeLifetime + time.Second)
	mu.Unlock()
	close(release)
	if response := <-first; response.Code != http.StatusConflict {
		t.Fatalf("the challenge expired during HTTPS but returned %d", response.Code)
	}
	r.mu.Lock()
	verified := r.verified
	r.mu.Unlock()
	if !verified.IsZero() {
		t.Fatal("a challenge that expired during HTTPS was accepted")
	}
}

func TestVerifyFailureAfterSuccessKeepsProof(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log, probeClient: &http.Client{Transport: staticStatus(http.StatusOK)}}
	if prepare := controlPost(t, &r, "/prepare"); prepare.Code != http.StatusOK {
		t.Fatalf("prepare returned %d", prepare.Code)
	}
	r.mu.Lock()
	r.probeSeen, r.probeIssued, r.probeUsed = true, time.Now(), false
	r.mu.Unlock()
	if success := controlPost(t, &r, "/verify"); success.Code != http.StatusOK {
		t.Fatalf("the first verification returned %d", success.Code)
	}
	r.mu.Lock()
	r.probeClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("tunnel unavailable")
	})}
	r.mu.Unlock()
	if replay := controlPost(t, &r, "/verify"); replay.Code != http.StatusConflict {
		t.Fatalf("the failing replay returned %d", replay.Code)
	}
	if unlock := controlPost(t, &r, "/unlock"); unlock.Code != http.StatusOK {
		t.Fatalf("the established proof no longer unlocks: %d", unlock.Code)
	}
	if !r.state().Unlocked {
		t.Fatal("the proof did not unlock the network")
	}
	if !slices.Contains(eventResults(t, logPath), "probe_replayed") {
		t.Fatalf("the journal is missing probe_replayed: %v", eventResults(t, logPath))
	}
}

func TestVerifyFailureRacingInFlightSuccess(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	entered := make(chan struct{})
	release := make(chan struct{})
	r := runtime{log: log, probeClient: &http.Client{Transport: &sequencingStatus{entered: entered, release: release}}}
	r.enableLocked()
	if prepare := controlPost(t, &r, "/prepare"); prepare.Code != http.StatusOK {
		t.Fatalf("prepare returned %d", prepare.Code)
	}
	r.mu.Lock()
	r.probeSeen, r.probeUsed = true, false
	r.mu.Unlock()
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/verify", nil)
		req.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		r.control("test").ServeHTTP(response, req)
		first <- response
	}()
	<-entered
	if second := controlPost(t, &r, "/verify"); second.Code != http.StatusBadGateway {
		t.Fatalf("the racing failure returned %d", second.Code)
	}
	close(release)
	if response := <-first; response.Code != http.StatusConflict {
		t.Fatalf("the in-flight verification returned %d after the challenge was rejected", response.Code)
	}
	r.mu.Lock()
	verified := r.verified
	r.mu.Unlock()
	if !verified.IsZero() {
		t.Fatal("a verification that raced a rejected challenge was accepted")
	}
	if r.state().Unlocked {
		t.Fatal("the rejected challenge left the network unlocked")
	}
}

func TestHalfCloseThroughIdleConn(t *testing.T) {
	tracked, remote := net.Pipe()
	recorder := &closeTracker{Conn: tracked}
	wrapped := &idleConn{Conn: recorder, activity: newTunnelActivity(nil)}
	observed := make(chan string, 2)
	go func() {
		buf := make([]byte, len("payload"))
		if _, err := io.ReadFull(remote, buf); err == nil {
			observed <- string(buf)
		} else {
			observed <- "read error"
		}
		_ = remote.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := remote.Read(make([]byte, 1)); err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			observed <- "closed"
		}
		close(observed)
	}()
	if count := copyHalf(wrapped, strings.NewReader("payload"), remote); count != int64(len("payload")) {
		t.Fatalf("half close copied %d bytes", count)
	}
	recorder.mu.Lock()
	half, full := recorder.halfCloses, recorder.closes
	recorder.mu.Unlock()
	if half != 1 || full != 0 {
		t.Fatalf("half close was not forwarded: %d half, %d full", half, full)
	}
	if got := <-observed; got != "payload" {
		t.Fatalf("the peer observed %q after the half close", got)
	}
	remote.Close()

	plain, peer := net.Pipe()
	wrappedPlain := &idleConn{Conn: plain, activity: newTunnelActivity(nil)}
	peerState := make(chan error, 1)
	go func() {
		buf := make([]byte, len("payload"))
		if _, err := io.ReadFull(peer, buf); err != nil {
			peerState <- err
			return
		}
		if _, err := peer.Read(make([]byte, 1)); err == nil {
			peerState <- errors.New("the peer stayed open after the full close")
			return
		}
		peerState <- nil
	}()
	copyHalf(wrappedPlain, strings.NewReader("payload"), peer)
	if err := <-peerState; err != nil {
		t.Fatalf("the destination without half-close support was not fully closed: %v", err)
	}
	peer.Close()
}

func TestIdleBudgetTracksSharedSessionActivity(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(delta time.Duration) {
		mu.Lock()
		now = now.Add(delta)
		mu.Unlock()
	}
	payload := make(chan string, 1)
	r := runtime{log: log, idle: 2 * time.Minute, clock: clock, stack: testStack{connect: func(context.Context, string, string) (net.Conn, error) {
		upstream, remote := net.Pipe()
		go func() {
			buf := make([]byte, len("payload"))
			if _, err := io.ReadFull(remote, buf); err == nil {
				payload <- string(buf)
			}
			_, _ = io.Copy(io.Discard, remote)
		}()
		return upstream, nil
	}}}
	r.enableLocked()
	proxy, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.proxy(pipeWriter{httptest.NewRecorder(), proxy}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	reader := bufio.NewReader(client)
	if line, _ := reader.ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the session was not established: %q", line)
	}
	if line, _ := reader.ReadString('\n'); line != "\r\n" {
		t.Fatalf("unexpected proxy header %q", line)
	}
	advance(90 * time.Second)
	go func() { _, _ = client.Write([]byte("payload")) }()
	select {
	case got := <-payload:
		if got != "payload" {
			t.Fatalf("the tunnel delivered %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the one-way client traffic did not traverse the tunnel")
	}
	r.expireIdle(clock().Add(30 * time.Second))
	select {
	case <-done:
		t.Fatal("the idle sweep closed a session with recent one-way traffic")
	case <-time.After(100 * time.Millisecond):
	}
	r.expireIdle(clock().Add(2*time.Minute + time.Second))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the idle session was not closed after the budget")
	}
	_ = client.Close()
}

func TestDialTimeoutReleasesSessionSlot(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log, maxSessions: 1, dialTimeout: 100 * time.Millisecond, stack: testStack{connect: func(ctx context.Context, network, address string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}}
	r.enableLocked()
	response := httptest.NewRecorder()
	r.proxy(response, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	if response.Code != http.StatusBadGateway {
		t.Fatalf("the timed-out dial returned %d", response.Code)
	}
	events := readConnectionEvents(t, logPath)
	if len(events) == 0 || events[len(events)-1].Result != "dial_timeout" {
		t.Fatalf("the journal is missing the dial timeout: %+v", events)
	}
	r.stack = testStack{connect: func(context.Context, string, string) (net.Conn, error) {
		upstream, remote := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, remote)
			_ = remote.Close()
		}()
		return upstream, nil
	}}
	proxy, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.proxy(pipeWriter{httptest.NewRecorder(), proxy}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	if line, _ := bufio.NewReader(client).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the released session slot did not admit a new tunnel: %q", line)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the second session did not finish after the client closed")
	}
}

func TestGenerationChangeInvalidatesPendingConnect(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	dialed := make(chan struct{})
	gate := make(chan struct{})
	defer close(gate)
	r := runtime{log: log, maxSessions: 1, stack: testStack{connect: func(ctx context.Context, network, address string) (net.Conn, error) {
		close(dialed)
		select {
		case <-gate:
			upstream, remote := net.Pipe()
			go func() {
				_, _ = io.Copy(io.Discard, remote)
				_ = remote.Close()
			}()
			return upstream, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}}
	r.enableLocked()
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.proxy(response, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	<-dialed
	r.invalidateTransport()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the pending CONNECT survived the generation change")
	}
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("the invalidated CONNECT returned %d", response.Code)
	}
	if r.state().Unlocked {
		t.Fatal("the generation change left the network unlocked")
	}
	events := readConnectionEvents(t, logPath)
	if len(events) == 0 || events[len(events)-1].Result != "locked" {
		t.Fatalf("the journal is missing the locked CONNECT: %+v", events)
	}
}

type eofOnCloseConn struct {
	closed chan struct{}
	once   sync.Once
}

func (c *eofOnCloseConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *eofOnCloseConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, io.ErrClosedPipe
	default:
		return len(p), nil
	}
}

func (c *eofOnCloseConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *eofOnCloseConn) CloseWrite() error { return nil }

func (c *eofOnCloseConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *eofOnCloseConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *eofOnCloseConn) SetDeadline(time.Time) error      { return nil }
func (c *eofOnCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *eofOnCloseConn) SetWriteDeadline(time.Time) error { return nil }

func TestIdleBudgetFreesSlotWhileClientStaysOpen(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	var mu sync.Mutex
	upstreams := make([]*eofOnCloseConn, 0, 2)
	dials := 0
	stack := testStack{connect: func(context.Context, string, string) (net.Conn, error) {
		upstream := &eofOnCloseConn{closed: make(chan struct{})}
		mu.Lock()
		dials++
		upstreams = append(upstreams, upstream)
		mu.Unlock()
		return upstream, nil
	}}
	r := runtime{log: log, maxSessions: 1, idle: time.Minute, stack: stack}
	r.enableLocked()
	proxy1, client1 := net.Pipe()
	tracked := &closeTracker{Conn: proxy1}
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		r.proxy(pipeWriter{httptest.NewRecorder(), tracked}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	reader := bufio.NewReader(client1)
	if line, _ := reader.ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the first session was not established: %q", line)
	}
	if line, _ := reader.ReadString('\n'); line != "\r\n" {
		t.Fatalf("unexpected proxy header %q", line)
	}
	r.expireIdle(time.Now().Add(2 * time.Minute))
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("the idle session did not finish while the client kept its connection open")
	}
	proxy2, client2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		r.proxy(pipeWriter{httptest.NewRecorder(), proxy2}, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	}()
	if line, _ := bufio.NewReader(client2).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the slot freed by the idle budget did not admit a new tunnel: %q", line)
	}
	mu.Lock()
	n := dials
	mu.Unlock()
	if n != 2 {
		t.Fatalf("expected exactly two tunneled dials, got %d", n)
	}
	_ = client1.Close()
	_ = client2.Close()
	mu.Lock()
	for _, upstream := range upstreams {
		_ = upstream.Close()
	}
	mu.Unlock()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("the second session did not finish after the tunnel closed")
	}
}

func TestSessionLimitFollowsActiveSelection(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(logPath, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log, maxSessions: 1, stack: testStack{connect: func(context.Context, string, string) (net.Conn, error) {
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
	refused := httptest.NewRecorder()
	r.proxy(refused, httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil))
	if refused.Code != http.StatusTooManyRequests {
		t.Fatalf("the saturated selection returned %d", refused.Code)
	}
	r.invalidateTransport()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("the old selection kept its session after invalidation")
	}
	r.enableLocked()
	done2, client2 := establish()
	if line, _ := bufio.NewReader(client2).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("the new selection did not admit a tunnel: %q", line)
	}
	_ = client2.Close()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("the second session did not finish after the client closed")
	}
}
