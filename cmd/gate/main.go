package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"
)

const guestFreshness = 25 * time.Second

type guestStatus struct {
	Tunnel string `json:"tunnel"`
	DNS    string `json:"dns"`
	HTTPS  string `json:"https"`
	Claude string `json:"claude"`
	Ready  bool   `json:"ready"`
}

type gateStatus struct {
	Connected bool         `json:"connected"`
	Open      bool         `json:"open"`
	PeerSeen  bool         `json:"peerSeen"`
	Guest     *guestStatus `json:"guest"`
}

type gateway struct {
	mu          sync.Mutex
	endpoint    netip.AddrPort
	stream      net.Conn
	peer        net.Conn
	dialPeer    func(netip.AddrPort) (net.Conn, error)
	guestPort   uint16
	lastPeer    time.Time
	guest       guestStatus
	lastGuest   time.Time
	guestAction string
	awaitProbe  bool
	probeSent   bool
}

func parseEndpoint(value string) (netip.AddrPort, error) {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsGlobalUnicast() ||
		endpoint.Port() == 0 || endpoint.Port() == 53 || endpoint.Port() == 5353 || endpoint.Port() == 5355 {
		return netip.AddrPort{}, errors.New("expected a unicast IPv4 WireGuard endpoint with a non-DNS UDP port")
	}
	return endpoint, nil
}

func (g *gateway) status() gateStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	status := gateStatus{Connected: g.stream != nil, Open: g.peer != nil, PeerSeen: time.Since(g.lastPeer) < 45*time.Second}
	if time.Since(g.lastGuest) < guestFreshness {
		guest := g.guest
		status.Guest = &guest
	}
	return status
}

func (g *gateway) open() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.peer != nil {
		return nil
	}
	if g.stream == nil {
		return errors.New("the isolated VM is not connected")
	}
	dial := g.dialPeer
	if dial == nil {
		dial = func(endpoint netip.AddrPort) (net.Conn, error) {
			return net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(endpoint))
		}
	}
	peer, err := dial(g.endpoint)
	if err != nil {
		return err
	}
	g.peer = peer
	g.guestAction = "probe"
	g.lastGuest = time.Time{}
	g.awaitProbe, g.probeSent = true, false
	go g.readPeer(peer)
	return nil
}

func (g *gateway) closePeer() {
	if g.peer != nil {
		_ = g.peer.Close()
	}
	g.peer = nil
	g.guestPort = 0
	g.lastPeer = time.Time{}
	g.lastGuest = time.Time{}
	g.guestAction = ""
	g.awaitProbe, g.probeSent = false, false
}

func (g *gateway) lock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closePeer()
}

func (g *gateway) attach(stream net.Conn) {
	g.mu.Lock()
	if g.stream != nil {
		g.mu.Unlock()
		_ = stream.Close()
		return
	}
	g.stream = stream
	g.mu.Unlock()
	defer func() {
		_ = stream.Close()
		g.mu.Lock()
		g.closePeer()
		g.stream = nil
		g.mu.Unlock()
	}()
	for {
		frame, err := readFrame(stream)
		if err != nil || g.handleFrame(frame) != nil {
			return
		}
	}
}

func (g *gateway) sendFrame(frame []byte) error {
	if err := g.stream.SetWriteDeadline(time.Now().Add(350 * time.Millisecond)); err != nil {
		return err
	}
	return writeFrame(g.stream, frame)
}

func (g *gateway) handleFrame(frame []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if answer := answerARP(frame); answer != nil {
		return g.sendFrame(answer)
	}
	packet, ok := guestDatagram(frame)
	if !ok {
		return nil
	}
	if packet.destination == netip.AddrPortFrom(gatewayIP, controlPort) {
		return g.handleGuestStatus(packet)
	}
	if g.peer == nil || packet.destination != g.endpoint || wireGuardType(packet.payload) == 0 {
		return nil
	}
	_ = g.peer.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := g.peer.Write(packet.payload); err == nil {
		g.guestPort = packet.sourcePort
	}
	return nil
}

func (g *gateway) readPeer(peer net.Conn) {
	payload := make([]byte, 65536)
	for {
		n, err := peer.Read(payload)
		g.mu.Lock()
		if g.peer != peer {
			g.mu.Unlock()
			return
		}
		if err != nil {
			g.closePeer()
			g.mu.Unlock()
			return
		}
		if g.guestPort != 0 && wireGuardType(payload[:n]) != 0 {
			g.lastPeer = time.Now()
			if err := g.sendFrame(replyFrame(g.endpoint, g.guestPort, payload[:n])); err != nil {
				_ = g.stream.Close()
				g.closePeer()
				g.mu.Unlock()
				return
			}
		}
		g.mu.Unlock()
	}
}

func (g *gateway) handleGuestStatus(packet datagram) error {
	var status guestStatus
	if len(packet.payload) > 750 || json.Unmarshal(packet.payload, &status) != nil || status.Claude == "" {
		return nil
	}
	if g.awaitProbe {
		if g.probeSent {
			g.awaitProbe = false
		} else {
			status.Ready, status.DNS, status.HTTPS = false, "", ""
		}
	}
	g.guest, g.lastGuest = status, time.Now()
	action := g.guestAction
	g.guestAction = ""
	if g.peer == nil {
		action = "locked"
	}
	if action == "" {
		action = "status"
	}
	if action == "probe" {
		g.probeSent = true
	}
	return g.sendFrame(replyFrame(packet.destination, packet.sourcePort, []byte(action)))
}

func (g *gateway) requestGuest(action string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.peer == nil || time.Since(g.lastGuest) >= guestFreshness {
		return errors.New("open the tunnel and start Guest.cmd inside the VM")
	}
	if g.guestAction == "launch" {
		return errors.New("a Claude launch is already pending")
	}
	if action == "launch" && (!g.guest.Ready || g.awaitProbe) {
		return errors.New("the guest DNS and HTTPS probe has not succeeded")
	}
	g.guestAction = action
	return nil
}

func (g *gateway) control(key string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var err error
		switch r.Method + " " + r.URL.Path {
		case "GET /state":
		case "POST /open":
			err = g.open()
		case "POST /lock":
			g.lock()
		case "POST /probe":
			err = g.requestGuest("probe")
		case "POST /launch":
			err = g.requestGuest("launch")
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(g.status())
	})
}

func run() error {
	peer := flag.String("peer", "", "literal IPv4:UDP port for the WireGuard peer")
	flag.Parse()
	endpoint, err := parseEndpoint(*peer)
	if err != nil {
		return err
	}
	key := os.Getenv("MEENTHROPIC_CONTROL_KEY")
	if len(key) < 32 {
		return errors.New("missing local control key")
	}
	g := &gateway{endpoint: endpoint}
	nic, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer nic.Close()
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer control.Close()
	server := &http.Server{Handler: g.control(key), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second}
	errors := make(chan error, 2)
	go func() { errors <- server.Serve(control) }()
	go func() {
		for {
			stream, err := nic.Accept()
			if err != nil {
				errors <- err
				return
			}
			go g.attach(stream)
		}
	}()
	parentDone := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(parentDone) }()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"control": "http://" + control.Addr().String(), "nic": nic.Addr().String()}); err != nil {
		return err
	}
	select {
	case <-parentDone:
		g.lock()
		return nil
	case err := <-errors:
		g.lock()
		return err
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
