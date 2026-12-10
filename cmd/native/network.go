package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"meenthropic/internal/dnsname"
	tailtransport "meenthropic/internal/tailscale"

	"github.com/miekg/dns"
)

type selection struct {
	ctx      context.Context
	cancel   context.CancelFunc
	conns    map[net.Conn]struct{}
	tunnels  map[*tunnelActivity]tunnelPair
	sessions int
}

type tunnelPair struct {
	upstream net.Conn
	client   net.Conn
}

// outbound dials only over the selected transport. There is no host-network fallback.
type outbound interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type runtime struct {
	stack         outbound
	tailscale     *tailtransport.Transport
	route         string
	resolvers     []netip.Addr
	mu            sync.Mutex
	active        *selection
	probeDNS      string
	probeSeen     bool
	probeIssued   time.Time
	probeUsed     bool
	generation    uint64
	accepted      uint64
	verified      time.Time
	verifiedProbe string
	dnsActive     int
	maxSessions   int
	maxDNS        int
	idle          time.Duration
	dialTimeout   time.Duration
	clock         func() time.Time
	probeClient   *http.Client
	log           *connectionLog
	nextConn      atomic.Uint64
}

func (r *runtime) now() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

func (r *runtime) invalidateTransport() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probeDNS, r.verifiedProbe = "", ""
	r.probeSeen = false
	r.probeIssued, r.probeUsed = time.Time{}, false
	r.verified = time.Time{}
	// Every route change bumps the generation so DNS answers and HTTPS proofs
	// captured before the change cannot be presented as current afterwards.
	r.generation++
	r.disableLocked()
}

func (r *runtime) enableLocked() {
	if r.active == nil {
		ctx, cancel := context.WithCancel(context.Background())
		r.active = &selection{ctx: ctx, cancel: cancel, conns: make(map[net.Conn]struct{}), tunnels: make(map[*tunnelActivity]tunnelPair)}
	}
}

func (r *runtime) lock() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.disableLocked()
}

func (r *runtime) disableLocked() {
	if s := r.active; s != nil {
		r.active = nil
		s.cancel()
		for c := range s.conns {
			_ = c.Close()
		}
	}
}

const (
	proofLifetime = 70 * time.Second
	// probeChallengeLifetime bounds how long an issued DNS challenge may stay
	// unverified before it is treated as stale and the session is rejected.
	probeChallengeLifetime = 60 * time.Second
	// maxTunnelSessions bounds concurrent hijacked CONNECT sessions.
	maxTunnelSessions = 32
	// tunnelIdleBudget closes a tunnel that carried no traffic for this long.
	tunnelIdleBudget = 10 * time.Minute
	// maxConcurrentDNS bounds simultaneous tunneled DNS exchanges.
	maxConcurrentDNS = 32
)

func (r *runtime) expireProof(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active != nil && now.Sub(r.verified) >= proofLifetime {
		r.disableLocked()
	}
}

func (r *runtime) idleBudget() time.Duration {
	if r.idle > 0 {
		return r.idle
	}
	return tunnelIdleBudget
}

// expireIdle closes tunnels that carried no traffic for the whole idle budget.
// Closing unblocks copyHalf, whose deferred cleanup releases the tracked
// connections and the reserved session slot.
func (r *runtime) expireIdle(now time.Time) {
	budget := r.idleBudget()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == nil {
		return
	}
	for activity, pair := range r.active.tunnels {
		if now.Sub(time.Unix(0, activity.last.Load())) >= budget {
			_ = pair.upstream.Close()
			_ = pair.client.Close()
		}
	}
}

type tunnelActivity struct {
	clock func() time.Time
	last  atomic.Int64
}

func newTunnelActivity(clock func() time.Time) *tunnelActivity {
	activity := &tunnelActivity{clock: clock}
	activity.touch()
	return activity
}

func (a *tunnelActivity) touch() {
	a.last.Store(a.now().UnixNano())
}

func (a *tunnelActivity) now() time.Time {
	if a.clock != nil {
		return a.clock()
	}
	return time.Now()
}

// idleConn records completed traffic on the shared activity of its CONNECT
// session and forwards CloseWrite so TCP half-close semantics survive.
type idleConn struct {
	net.Conn
	activity *tunnelActivity
}

func (c *idleConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.activity.touch()
	}
	return n, err
}

func (c *idleConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.activity.touch()
	}
	return n, err
}

func (c *idleConn) CloseWrite() error {
	half, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errHalfCloseUnsupported
	}
	return half.CloseWrite()
}

var errHalfCloseUnsupported = errors.New("half close is not supported")

type activityReader struct {
	reader   io.Reader
	activity *tunnelActivity
}

func (a activityReader) Read(p []byte) (int, error) {
	n, err := a.reader.Read(p)
	if n > 0 {
		a.activity.touch()
	}
	return n, err
}

func (r *runtime) rejectProbe(challenge string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.probeDNS != challenge || r.probeUsed {
		return
	}
	r.probeDNS, r.verifiedProbe = "", ""
	r.probeSeen = false
	r.probeIssued, r.probeUsed = time.Time{}, false
	r.verified = time.Time{}
	r.disableLocked()
}

// reserveSession claims one tunnel slot for the active selection. The second
// result reports whether the network is locked rather than saturated.
func (r *runtime) reserveSession() (*selection, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.active
	if s == nil {
		return nil, true
	}
	limit := r.maxSessions
	if limit <= 0 {
		limit = maxTunnelSessions
	}
	if s.sessions >= limit {
		return nil, false
	}
	s.sessions++
	return s, false
}

func (r *runtime) releaseSession(s *selection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.sessions > 0 {
		s.sessions--
	}
}

func (r *runtime) track(s *selection, c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active != s {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (r *runtime) remove(s *selection, c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(s.conns, c)
}

func (r *runtime) trackTunnel(s *selection, upstream, client net.Conn, activity *tunnelActivity) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active != s {
		return false
	}
	s.conns[upstream] = struct{}{}
	s.conns[client] = struct{}{}
	s.tunnels[activity] = tunnelPair{upstream: upstream, client: client}
	return true
}

func (r *runtime) removeTunnel(s *selection, upstream, client net.Conn, activity *tunnelActivity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(s.conns, upstream)
	delete(s.conns, client)
	delete(s.tunnels, activity)
}

func (r *runtime) dialBudget() time.Duration {
	if r.dialTimeout > 0 {
		return r.dialTimeout
	}
	return 12 * time.Second
}

func (r *runtime) proxy(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodConnect {
		http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	id := r.nextConn.Add(1)
	started := time.Now()
	event := connectionEvent{Event: "connect", Connection: id, Route: r.route}
	reject := func(status int, result, message string) {
		event.Status, event.Result = status, result
		event.ElapsedMS = time.Since(started).Milliseconds()
		r.log.write(event)
		http.Error(w, message, status)
	}
	target := req.RequestURI
	host, port, err := net.SplitHostPort(target)
	if err != nil || port != "443" || host == "" || strings.ContainsAny(host, "/\\% \t\r\n") ||
		strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		reject(http.StatusBadRequest, "invalid_destination", "invalid tunnel destination")
		return
	}
	event.Target = logDestination(host, port)
	s, locked := r.reserveSession()
	if s == nil {
		if locked {
			reject(http.StatusServiceUnavailable, "locked", "Claude network is locked")
		} else {
			reject(http.StatusTooManyRequests, "capacity", "tunnel session limit reached")
		}
		return
	}
	defer r.releaseSession(s)
	ctx, cancel := context.WithTimeout(s.ctx, r.dialBudget())
	upstream, err := r.stack.DialContext(ctx, "tcp", target)
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	cancel()
	if err != nil {
		if s.ctx.Err() != nil {
			reject(http.StatusServiceUnavailable, "locked", "Claude network is locked")
		} else if timedOut {
			reject(http.StatusBadGateway, "dial_timeout", "tunnel destination unavailable")
		} else {
			reject(http.StatusBadGateway, "dial_failed", "tunnel destination unavailable")
		}
		return
	}
	activity := newTunnelActivity(r.now)
	upstream = &idleConn{Conn: upstream, activity: activity}
	defer upstream.Close()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		reject(http.StatusInternalServerError, "proxy_unavailable", "proxy connection unavailable")
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		event.Result = "client_disconnected"
		r.log.write(event)
		return
	}
	client = &idleConn{Conn: client, activity: activity}
	defer client.Close()
	if !r.trackTunnel(s, upstream, client, activity) {
		event.Result = "locked"
		r.log.write(event)
		return
	}
	defer r.removeTunnel(s, upstream, client, activity)
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
		event.Result = "client_disconnected"
		r.log.write(event)
		return
	}
	r.mu.Lock()
	r.accepted++
	r.mu.Unlock()
	event.Status, event.Result = http.StatusOK, "established"
	event.ElapsedMS = time.Since(started).Milliseconds()
	r.log.write(event)
	tunneledAt := r.now()
	done := make(chan int64, 1)
	go func() {
		done <- copyHalf(upstream, activityReader{reader: buffered.Reader, activity: activity}, client)
	}()
	fromPeer := copyHalf(client, upstream, upstream)
	toPeer := <-done
	event.Event, event.Status, event.Result = "disconnect", 0, "closed"
	if s.ctx.Err() != nil {
		event.Result = "locked"
	}
	event.ElapsedMS, event.ToPeer, event.FromPeer = time.Since(tunneledAt).Milliseconds(), toPeer, fromPeer
	r.log.write(event)
}

func logDestination(host, port string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return net.JoinHostPort(ip.String(), port)
	}
	if dnsname.IsHostname(host) {
		return net.JoinHostPort(strings.ToLower(host), port)
	}
	return ""
}

func copyHalf(destination net.Conn, source io.Reader, sourceConn net.Conn) int64 {
	count, err := io.Copy(destination, source)
	if halfCloser, ok := destination.(interface{ CloseWrite() error }); ok && err == nil {
		if closeErr := halfCloser.CloseWrite(); closeErr == nil {
			return count
		}
	}
	_ = destination.Close()
	_ = sourceConn.Close()
	return count
}

func (r *runtime) exchange(req *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for index, resolver := range r.resolvers {
		attempt, end := context.WithTimeout(ctx, 3*time.Second)
		addr := netip.AddrPortFrom(resolver, 53)
		response, err := r.query(attempt, req, addr, false)
		if err == nil && response.Truncated {
			response, err = r.query(attempt, req, addr, true)
		}
		end()
		if err == nil && (response.Rcode != dns.RcodeServerFailure || index == len(r.resolvers)-1) {
			return response, nil
		}
	}
	return nil, errors.New("tunneled DNS did not respond")
}

func (r *runtime) query(ctx context.Context, req *dns.Msg, resolver netip.AddrPort, tcp bool) (*dns.Msg, error) {
	method := "udp"
	if tcp {
		method = "tcp"
	}
	upstream, err := r.stack.DialContext(ctx, method, resolver.String())
	if err != nil {
		return nil, err
	}
	defer upstream.Close()
	client := &dns.Client{Net: method, Timeout: 3 * time.Second, UDPSize: 1232}
	response, _, err := client.ExchangeWithConnContext(ctx, req, &dns.Conn{Conn: upstream, UDPSize: 1232})
	if err != nil {
		return nil, err
	}
	if !response.Response || len(response.Question) != 1 || !strings.EqualFold(response.Question[0].Name, req.Question[0].Name) ||
		response.Question[0].Qtype != req.Question[0].Qtype || response.Question[0].Qclass != req.Question[0].Qclass {
		return nil, errors.New("resolver replied to a different question")
	}
	return response, nil
}

func (r *runtime) serveDNS(w dns.ResponseWriter, req *dns.Msg) {
	failed := new(dns.Msg)
	if req.Opcode != dns.OpcodeQuery || req.Response || len(req.Question) != 1 ||
		req.Question[0].Qclass != dns.ClassINET || req.Question[0].Qtype == dns.TypeAXFR || req.Question[0].Qtype == dns.TypeIXFR {
		_ = w.WriteMsg(failed.SetRcode(req, dns.RcodeRefused))
		return
	}
	name := strings.ToLower(req.Question[0].Name)
	if !r.beginDNS() {
		_ = w.WriteMsg(failed.SetRcode(req, dns.RcodeServerFailure))
		return
	}
	defer r.endDNS()
	r.mu.Lock()
	generation := r.generation
	r.mu.Unlock()
	answer, err := r.exchange(req)
	if err != nil {
		_ = w.WriteMsg(failed.SetRcode(req, dns.RcodeServerFailure))
		return
	}
	r.mu.Lock()
	fresh := r.generation == generation
	if fresh && (answer.Rcode == dns.RcodeSuccess || answer.Rcode == dns.RcodeNameError) && name == r.probeDNS {
		r.probeSeen = true
	}
	r.mu.Unlock()
	if !fresh {
		// The route generation changed while the query was in flight, so the
		// answer arrived over a transport that is no longer selected.
		_ = w.WriteMsg(failed.SetRcode(req, dns.RcodeServerFailure))
		return
	}
	r.writeAnswer(w, req, answer)
}

func (r *runtime) writeAnswer(w dns.ResponseWriter, req *dns.Msg, answer *dns.Msg) {
	if w.LocalAddr().Network() == "udp" {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
			size = min(int(opt.UDPSize()), 1232)
		}
		answer.Truncate(size)
	}
	_ = w.WriteMsg(answer)
}

const dnsWriteBudget = 2 * time.Second

type dnsWriteConn struct {
	net.Conn
}

func (c *dnsWriteConn) Write(p []byte) (int, error) {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(dnsWriteBudget)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		_ = c.Conn.Close()
	}
	return n, err
}

type dnsWriteListener struct {
	net.Listener
}

func (l dnsWriteListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &dnsWriteConn{Conn: conn}, nil
}

func (r *runtime) beginDNS() bool {
	limit := r.maxDNS
	if limit <= 0 {
		limit = maxConcurrentDNS
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dnsActive >= limit {
		return false
	}
	r.dnsActive++
	return true
}

func (r *runtime) endDNS() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dnsActive > 0 {
		r.dnsActive--
	}
}

// probeEndpoint is the HTTPS destination used to prove that the tunnel carries
// real traffic. A successful response proves reachability of this endpoint
// only; it is never presented as the availability of the Claude service itself.
func (r *runtime) probeEndpoint() string {
	if r.tailscale != nil {
		return "https://example.com/"
	}
	return "https://claude.ai/"
}

func (r *runtime) checkHTTPS(ctx context.Context) (int, error) {
	client := r.probeClient
	if client == nil {
		transport := &http.Transport{
			DialContext: r.stack.DialContext, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
		}
		defer transport.CloseIdleConnections()
		client = &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, r.probeEndpoint(), nil)
	if err != nil {
		return 0, err
	}
	response, err := client.Do(req)
	if err != nil {
		return 0, errors.New("HTTPS over the selected tunnel is unavailable")
	}
	defer response.Body.Close()
	return response.StatusCode, nil
}
