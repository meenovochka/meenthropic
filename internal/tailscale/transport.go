// Package tailscale provides the isolated Tailscale data path for meenthropic.
package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"meenthropic/internal/dnsname"

	"tailscale.com/client/local"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

var (
	errUnavailable = errors.New("selected Tailscale exit node is unavailable")
	dnsIP          = netip.MustParseAddr("1.1.1.1")
	carrierRange   = netip.MustParsePrefix("100.64.0.0/10")
)

type Node struct {
	ID     tailcfg.StableNodeID
	Name   string
	Online bool
}

type Status struct {
	State    string
	AuthURL  string
	Nodes    []Node
	Selected tailcfg.StableNodeID
	Ready    bool
}

type Transport struct {
	started  chan struct{}
	exitPath string
	api      *local.Client
	tcp      func(context.Context, netip.AddrPort) (net.Conn, error)
	udp      func(context.Context, netip.AddrPort) (net.Conn, error)
	resolver net.Resolver
	refresh  sync.Mutex
	mu       sync.RWMutex
	status   Status
}

func Open(dir string) (*Transport, func(), error) {
	// Upstream tsnet prints the one-time browser URL through its own logtail
	// writer before calling UserLogf. Refuse that build before requesting login.
	if buildfeatures.HasLogTail {
		return nil, nil, errors.New("Tailscale requires a build with the ts_omit_logtail tag; use Build.cmd")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, errors.New("cannot create the Tailscale state directory")
	}
	// Browser authorization is explicit. Never consume enrollment credentials
	// inherited from the environment of an unrelated Tailscale application.
	for _, key := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE"} {
		_ = os.Unsetenv(key)
	}
	node := &tsnet.Server{
		Dir: dir, Hostname: "meenthropic", ControlURL: "https://controlplane.tailscale.com",
		Logf: logger.Discard, UserLogf: logger.Discard,
	}
	t := newTransport()
	// tsnet starts with fresh preference defaults even when its node key
	// survives. The selected ID belongs to meenthropic, not those defaults.
	t.exitPath = filepath.Join(dir, "meenthropic-exit-node")
	saved, err := os.ReadFile(t.exitPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, errors.New("cannot read the saved Tailscale exit node")
	}
	if len(saved) <= 128 {
		t.status.Selected = tailcfg.StableNodeID(strings.TrimSpace(string(saved)))
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer node.Close()
		if t.start(node) == nil {
			<-ctx.Done()
		}
	}()
	return t, func() {
		cancel()
		// tsnet.Close must follow Start. Shutdown of the backend process
		// should not wait for a slow initialization or network flush.
		select {
		case <-done:
		case <-time.After(300 * time.Millisecond):
		}
	}, nil
}

func newTransport() *Transport {
	t := &Transport{started: make(chan struct{}), status: Status{State: "Starting"}}
	t.resolver = net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return t.dialIP(ctx, network, netip.AddrPortFrom(dnsIP, 53))
	}}
	return t
}

func (t *Transport) start(node *tsnet.Server) error {
	defer close(t.started)
	api, err := node.LocalClient()
	if err != nil {
		t.publish(Status{State: "Unavailable"})
		return errors.New("cannot start the embedded Tailscale node")
	}
	// Server.Dial may fall back to the OS when no peer owns a destination.
	// These callbacks use only the fake-TUN userspace stack. This is the sole
	// dependency on the unstable Sys API of the pinned tsnet version.
	dialer, ok := node.Sys().Dialer.GetOK()
	if !ok || !node.Sys().IsNetstack() || dialer.NetstackDialTCP == nil || dialer.NetstackDialUDP == nil {
		t.publish(Status{State: "Unavailable"})
		return errors.New("Tailscale userspace stack is unavailable")
	}
	t.api, t.tcp, t.udp = api, dialer.NetstackDialTCP, dialer.NetstackDialUDP
	return nil
}

func (t *Transport) Resolvers() []netip.Addr { return []netip.Addr{dnsIP} }

func (t *Transport) Snapshot() Status {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status
}

func (t *Transport) publish(s Status) {
	t.mu.Lock()
	t.status = s
	t.mu.Unlock()
}

func (t *Transport) Refresh(ctx context.Context) Status {
	t.refresh.Lock()
	defer t.refresh.Unlock()
	return t.refreshStatus(ctx)
}

func (t *Transport) refreshStatus(ctx context.Context) Status {
	previous := t.Snapshot()
	select {
	case <-t.started:
		if t.api == nil {
			return previous
		}
	default:
		return previous
	}
	status, err := t.api.Status(ctx)
	if err != nil {
		s := Status{State: "Unavailable", Selected: previous.Selected}
		t.publish(s)
		return s
	}
	s := summarize(status, previous.Selected, time.Now())
	// Read the persisted preference only to restore the user's previous choice.
	// A revoked choice stays unavailable rather than selecting another peer.
	if s.Selected == "" && s.State == ipn.Running.String() {
		if prefs, err := t.api.GetPrefs(ctx); err == nil {
			s = summarize(status, prefs.ExitNodeID, time.Now())
		}
	}
	if s.Selected != "" && !s.Ready && s.hasOnlineExit(s.Selected) {
		if prefs, err := t.api.GetPrefs(ctx); err == nil && prefs.ExitNodeID != s.Selected {
			_ = t.applyExit(ctx, s.Selected)
		}
	}
	t.publish(s)
	return s
}

func (s Status) hasOnlineExit(id tailcfg.StableNodeID) bool {
	return slices.ContainsFunc(s.Nodes, func(node Node) bool { return node.ID == id && node.Online })
}

func summarize(status *ipnstate.Status, selected tailcfg.StableNodeID, now time.Time) Status {
	s := Status{State: status.BackendState, Selected: selected}
	if s.State == ipn.NeedsLogin.String() {
		if u, err := url.Parse(status.AuthURL); err == nil && u.Scheme == "https" && u.Host == "login.tailscale.com" && u.User == nil {
			s.AuthURL = status.AuthURL
		}
	}
	if s.State != ipn.Running.String() || status.Self == nil || status.Self.Expired ||
		(status.Self.KeyExpiry != nil && !status.Self.KeyExpiry.IsZero() && !now.Before(*status.Self.KeyExpiry)) {
		return s
	}
	for _, peer := range status.Peer {
		if peer == nil || !peer.ExitNodeOption || peer.ID.IsZero() {
			continue
		}
		name := strings.TrimSuffix(peer.DNSName, ".")
		if name == "" {
			name = peer.HostName
		}
		online := peer.Online && !peer.Expired && (peer.KeyExpiry == nil || peer.KeyExpiry.IsZero() || now.Before(*peer.KeyExpiry))
		s.Nodes = append(s.Nodes, Node{ID: peer.ID, Name: name, Online: online})
		if selected == peer.ID && online && status.ExitNodeStatus != nil && status.ExitNodeStatus.ID == selected && status.ExitNodeStatus.Online {
			s.Ready = true
		}
	}
	slices.SortFunc(s.Nodes, func(a, b Node) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return strings.Compare(string(a.ID), string(b.ID))
	})
	return s
}

func (t *Transport) Login(ctx context.Context) error {
	s := t.Snapshot()
	if s.State != ipn.NeedsLogin.String() && s.State != ipn.Stopped.String() {
		return errors.New("Tailscale is not requesting login")
	}
	if err := t.api.StartLoginInteractive(ctx); err != nil {
		return errors.New("cannot request Tailscale login")
	}
	return nil
}

func (t *Transport) Select(ctx context.Context, id string) error {
	t.refresh.Lock()
	defer t.refresh.Unlock()
	s := t.refreshStatus(ctx)
	selected := tailcfg.StableNodeID(id)
	if !s.hasOnlineExit(selected) {
		return errUnavailable
	}
	s.Ready = false
	t.publish(s)
	if err := t.applyExit(ctx, selected); err != nil {
		return err
	}
	if err := t.saveExit(selected); err != nil {
		return err
	}
	s.Selected = selected
	t.publish(s)
	t.refreshStatus(ctx)
	return nil
}

func (t *Transport) applyExit(ctx context.Context, id tailcfg.StableNodeID) error {
	prefs := &ipn.MaskedPrefs{
		Prefs:         ipn.Prefs{ExitNodeID: id},
		ExitNodeIDSet: true, ExitNodeIPSet: true, AutoExitNodeSet: true, ExitNodeAllowLANAccessSet: true, RouteAllSet: true,
	}
	if _, err := t.api.EditPrefs(ctx, prefs); err != nil {
		return errors.New("cannot select the Tailscale exit node")
	}
	return nil
}

func (t *Transport) saveExit(id tailcfg.StableNodeID) error {
	failure := errors.New("cannot save the selected Tailscale exit node")
	f, err := os.CreateTemp(filepath.Dir(t.exitPath), "exit-*")
	if err != nil {
		return failure
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(string(id) + "\n")
	closeErr := f.Close()
	if err != nil || closeErr != nil || os.Rename(f.Name(), t.exitPath) != nil {
		return failure
	}
	return nil
}

func (t *Transport) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !t.Snapshot().Ready {
		return nil, errUnavailable
	}
	if endpoint, err := netip.ParseAddrPort(address); err == nil {
		return t.dialIP(ctx, network, endpoint)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || !dnsname.IsHostname(host) {
		return nil, errors.New("invalid Tailscale destination")
	}
	endpoint, err := netip.ParseAddrPort("0.0.0.0:" + port)
	if err != nil || endpoint.Port() == 0 {
		return nil, errors.New("invalid Tailscale destination port")
	}
	ips, err := t.resolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
	if err != nil {
		return nil, errors.New("DNS through the Tailscale exit node is unavailable")
	}
	// Try IPv4 first because many exit nodes have no IPv6 uplink.
	for _, ipv6 := range []bool{false, true} {
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.Is6() != ipv6 {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			conn, err := t.dialIP(attempt, network, netip.AddrPortFrom(ip, endpoint.Port()))
			cancel()
			if err == nil {
				return conn, nil
			}
		}
	}
	return nil, errUnavailable
}

func (t *Transport) dialIP(ctx context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s := t.Snapshot()
	if !s.Ready {
		return nil, errUnavailable
	}
	ip := endpoint.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || carrierRange.Contains(ip) || endpoint.Port() == 0 {
		return nil, errors.New("Tailscale exit transport requires a public destination")
	}
	var dial func(context.Context, netip.AddrPort) (net.Conn, error)
	switch network {
	case "tcp":
		dial = t.tcp
	case "udp":
		dial = t.udp
	default:
		return nil, errors.New("unsupported Tailscale protocol")
	}
	conn, err := dial(ctx, netip.AddrPortFrom(ip, endpoint.Port()))
	if err != nil {
		return nil, errUnavailable
	}
	current := t.Snapshot()
	if !current.Ready || current.Selected != s.Selected {
		_ = conn.Close()
		return nil, errUnavailable
	}
	return conn, nil
}
