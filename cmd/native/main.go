package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"meenthropic/internal/wireguard"

	"github.com/miekg/dns"
)

type controlState struct {
	Unlocked bool
	DNS      bool
	Probe    string
	HTTPS    int
	Accepted uint64
	Logging  bool
}

func (r *runtime) state() controlState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return controlState{Unlocked: r.active != nil, DNS: r.probeSeen, Accepted: r.accepted, Logging: r.log.ready()}
}

func (r *runtime) control(key string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if subtle.ConstantTimeCompare([]byte(req.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch req.Method + " " + req.URL.Path {
		case "GET /state":
		case "POST /prepare":
			nonce := make([]byte, 12)
			if _, err := rand.Read(nonce); err != nil {
				http.Error(w, "probe unavailable", http.StatusServiceUnavailable)
				return
			}
			r.mu.Lock()
			r.probeDNS = hex.EncodeToString(nonce) + ".example.com."
			r.probeSeen = false
			state := controlState{Unlocked: r.active != nil, Probe: r.probeDNS}
			r.mu.Unlock()
			jsonResponse(w, state)
			return
		case "POST /verify":
			r.mu.Lock()
			challenge, seen := r.probeDNS, r.probeSeen
			r.mu.Unlock()
			if !seen {
				r.rejectProbe(challenge)
				r.log.write(connectionEvent{Event: "probe", Route: r.route, Result: "dns_not_observed"})
				http.Error(w, "Windows DNS path has not been observed", http.StatusConflict)
				return
			}
			ctx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
			defer cancel()
			status, err := r.checkHTTPS(ctx)
			if err != nil {
				r.rejectProbe(challenge)
				r.log.write(connectionEvent{Event: "probe", Route: r.route, Result: "https_unavailable"})
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			r.mu.Lock()
			current := r.probeDNS == challenge && r.probeSeen
			if current {
				r.verified = time.Now()
				r.verifiedProbe = challenge
			}
			r.mu.Unlock()
			if !current {
				http.Error(w, "a newer DNS probe is pending", http.StatusConflict)
				return
			}
			state := r.state()
			state.HTTPS = status
			r.log.write(connectionEvent{Event: "probe", Route: r.route, Result: "https_reached", Status: status})
			jsonResponse(w, state)
			return
		case "POST /unlock":
			r.mu.Lock()
			proved := r.probeSeen && r.verifiedProbe == r.probeDNS && !r.verified.IsZero() && time.Since(r.verified) < proofLifetime
			if proved {
				r.enableLocked()
			}
			r.mu.Unlock()
			if !proved {
				http.Error(w, "fresh Windows DNS and tunneled HTTPS proof required", http.StatusConflict)
				return
			}
			r.log.write(connectionEvent{Event: "proxy", Route: r.route, Result: "unlocked"})
		case "POST /lock":
			r.lock()
			r.log.write(connectionEvent{Event: "proxy", Route: r.route, Result: "locked"})
		default:
			http.NotFound(w, req)
			return
		}
		jsonResponse(w, r.state())
	})
}

func jsonResponse(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func listenLocalDNS(address string) (net.PacketConn, net.Listener, error) {
	udp, err := net.ListenPacket("udp4", address)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot bind the local DNS resolver to UDP %s: %w", address, err)
	}
	tcp, err := net.Listen("tcp4", address)
	if err != nil {
		_ = udp.Close()
		return nil, nil, fmt.Errorf("cannot bind the local DNS resolver to TCP %s: %w", address, err)
	}
	return udp, tcp, nil
}

func run() error {
	profilePath := flag.String("profile", "", "WireGuard profile path")
	checkProfile := flag.Bool("check-profile", false, "validate the profile without starting the tunnel")
	checkEndpoint := flag.Bool("check-endpoint", false, "resolve the VPN endpoint without starting the tunnel")
	logPath := flag.String("connection-log", "", "append connection events to this local JSONL file")
	flag.Parse()
	key := os.Getenv("MEENTHROPIC_CONTROL_KEY")
	if *profilePath == "" || !*checkProfile && !*checkEndpoint && len(key) < 32 {
		return errors.New("a WireGuard profile and local control key are required")
	}
	file, err := os.Open(*profilePath)
	if err != nil {
		return errors.New("cannot open the WireGuard profile")
	}
	cfg, err := wireguard.ParseProfile(file)
	_ = file.Close()
	if err != nil {
		return err
	}
	if *checkProfile {
		fmt.Println("WireGuard profile OK")
		return nil
	}
	endpoint, err := cfg.ResolveEndpoint()
	if err != nil {
		return err
	}
	if *checkEndpoint {
		fmt.Println("WireGuard endpoint DNS OK")
		return nil
	}
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("cannot start the local proxy")
	}
	defer proxy.Close()
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return errors.New("cannot start local controls")
	}
	defer control.Close()
	udp, tcp, err := listenLocalDNS("127.0.0.1:53")
	if err != nil {
		return err
	}
	defer udp.Close()
	defer tcp.Close()

	var log *connectionLog
	if *logPath != "" {
		log, err = openConnectionLog(*logPath, connectionLogLimit)
		if err != nil {
			return errors.New("cannot open the local connection journal")
		}
		defer log.close()
		log.write(connectionEvent{Event: "engine", Result: "starting"})
		defer log.write(connectionEvent{Event: "engine", Result: "stopped"})
	}
	stack, closeTunnel, err := cfg.Open(endpoint)
	if err != nil {
		return err
	}
	defer closeTunnel()
	r := &runtime{stack: stack, route: "wireguard", resolvers: cfg.Resolvers(), log: log}
	defer r.lock()
	proxyServer := &http.Server{Handler: http.HandlerFunc(r.proxy), ReadHeaderTimeout: 3 * time.Second, MaxHeaderBytes: 16 * 1024}
	controlServer := &http.Server{Handler: r.control(key), ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 16 * time.Second}
	defer proxyServer.Close()
	defer controlServer.Close()
	udpDNS := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(r.serveDNS), UDPSize: 1232}
	tcpDNS := &dns.Server{Listener: tcp, Handler: dns.HandlerFunc(r.serveDNS)}
	failures := make(chan string, 4)
	go func() { _ = proxyServer.Serve(proxy); failures <- "local proxy stopped" }()
	go func() { _ = controlServer.Serve(control); failures <- "local controls stopped" }()
	go func() { _ = udpDNS.ActivateAndServe(); failures <- "local UDP DNS stopped" }()
	go func() { _ = tcpDNS.ActivateAndServe(); failures <- "local TCP DNS stopped" }()

	parentDone := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(parentDone) }()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{
		"control": "http://" + control.Addr().String(), "proxy": proxy.Addr().String(),
	}); err != nil {
		return errors.New("cannot publish local listener addresses")
	}
	proofTimer := time.NewTicker(time.Second)
	defer proofTimer.Stop()
	for {
		select {
		case <-parentDone:
			return nil
		case failure := <-failures:
			return errors.New(failure)
		case now := <-proofTimer.C:
			r.expireProof(now)
		}
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
