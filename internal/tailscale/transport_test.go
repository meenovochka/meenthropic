package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestEmbeddedNodeWithoutAuthorization(t *testing.T) {
	if buildfeatures.HasLogTail {
		if _, _, err := Open(t.TempDir()); err == nil {
			t.Fatal("an untagged build must refuse to start before requesting authorization")
		}
	}
	node := &tsnet.Server{
		Dir: t.TempDir(), Hostname: "meenthropic-test", ControlURL: "http://127.0.0.1:1",
		Logf: logger.Discard, UserLogf: logger.Discard,
		SystemDial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no system dial in test")
		},
	}
	transport := newTransport()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if got := transport.Refresh(ctx); got.State != "Starting" || got.Ready {
		t.Fatalf("initialization exposed an unverified route: %+v", got)
	}
	t.Cleanup(func() { _ = node.Close() })
	if err := transport.start(node); err != nil {
		t.Fatal(err)
	}
	if transport.Snapshot().Ready {
		t.Fatal("a userspace node without authorization must stay blocked")
	}
	if _, err := transport.DialContext(context.Background(), "tcp", "1.1.1.1:443"); !errors.Is(err, errUnavailable) {
		t.Fatalf("unexpected dial result: %v", err)
	}
}

func TestExitEligibility(t *testing.T) {
	now := time.Now()
	expired := now.Add(-time.Second)
	peer := &ipnstate.PeerStatus{ID: "shared-exit", DNSName: "shared.example.ts.net.", ExitNodeOption: true, Online: true}
	status := &ipnstate.Status{
		BackendState:   "Running",
		Self:           &ipnstate.PeerStatus{},
		ExitNodeStatus: &ipnstate.ExitNodeStatus{ID: peer.ID, Online: true},
		Peer:           map[key.NodePublic]*ipnstate.PeerStatus{peer.PublicKey: peer},
	}
	s := summarize(status, peer.ID, now)
	if !s.Ready || len(s.Nodes) != 1 || s.Nodes[0].Name != "shared.example.ts.net" {
		t.Fatal("a visible shared exit with an active route must be eligible")
	}
	for _, tc := range []struct {
		name    string
		change  func()
		restore func()
	}{
		{"peer offline", func() { peer.Online = false }, func() { peer.Online = true }},
		{"share revoked", func() { peer.ExitNodeOption = false }, func() { peer.ExitNodeOption = true }},
		{"key expired", func() { status.Self.KeyExpiry = &expired }, func() { status.Self.KeyExpiry = nil }},
		{"exit key expired", func() { peer.KeyExpiry = &expired }, func() { peer.KeyExpiry = nil }},
		{"other exit configured", func() { status.ExitNodeStatus.ID = "other" }, func() { status.ExitNodeStatus.ID = peer.ID }},
		{"local logout", func() { status.BackendState = "NeedsLogin" }, func() { status.BackendState = "Running" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change()
			defer tc.restore()
			if summarize(status, peer.ID, now).Ready {
				t.Fatal("traffic must stay disabled")
			}
		})
	}
}

func TestDialDisallowsFallback(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			calls := 0
			tr := &Transport{status: Status{Selected: tailcfg.StableNodeID("shared-exit")}}
			netstack := func(context.Context, netip.AddrPort) (net.Conn, error) {
				calls++
				return nil, errors.New("no WireGuard peer for the destination")
			}
			tr.tcp, tr.udp = netstack, netstack
			ctx := context.Background()
			if _, err := tr.DialContext(ctx, network, "1.1.1.1:53"); !errors.Is(err, errUnavailable) || calls != 0 {
				t.Fatalf("unselected transport dialed, got %v with %d stack calls", err, calls)
			}
			tr.status.Ready = true
			for _, addr := range []string{"127.0.0.1:443", "192.168.0.1:443", "100.64.0.1:443", "[fc00::1]:443"} {
				if _, err := tr.DialContext(ctx, network, addr); err == nil || calls != 0 {
					t.Fatalf("non-public destination %s was passed to the stack", addr)
				}
			}
			if _, err := tr.DialContext(ctx, network, "1.1.1.1:53"); !errors.Is(err, errUnavailable) || calls != 1 {
				t.Fatalf("expected only the userspace stack attempt, got %v with %d calls", err, calls)
			}
		})
	}
}

func TestSavesLatestExitSelection(t *testing.T) {
	p := filepath.Join(t.TempDir(), "meenthropic-exit-node")
	tr := &Transport{exitPath: p}
	for _, id := range []tailcfg.StableNodeID{"first", "second"} {
		if err := tr.saveExit(id); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(p)
		if err != nil || string(got) != string(id)+"\n" {
			t.Fatalf("exit selection was not saved: %q, %v", got, err)
		}
	}
}
