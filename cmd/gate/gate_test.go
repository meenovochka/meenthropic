package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func fromGuest(sourcePort uint16, destination netip.AddrPort, payload []byte) []byte {
	frame := replyFrame(netip.AddrPortFrom(guestIP, sourcePort), destination.Port(), payload)
	copy(frame[:6], gatewayMAC)
	copy(frame[6:12], guestMAC)
	copy(frame[30:34], destination.Addr().AsSlice())
	return frame
}

func waitFor(t *testing.T, test func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !test() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPacketGate(t *testing.T) {
	endpoint := netip.MustParseAddrPort("192.0.2.1:51820")
	var peer net.Conn
	gate := &gateway{endpoint: endpoint, dialPeer: func(address netip.AddrPort) (net.Conn, error) {
		if address != endpoint {
			t.Errorf("unexpected dial destination %v", address)
		}
		outer, simulatedPeer := net.Pipe()
		peer = simulatedPeer
		t.Cleanup(func() { _ = simulatedPeer.Close() })
		return outer, nil
	}}
	server, vm := net.Pipe()
	defer vm.Close()
	go gate.attach(server)
	waitFor(t, func() bool { return gate.status().Connected })

	send := func(frame []byte) {
		t.Helper()
		if err := vm.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(vm, frame); err != nil {
			t.Fatal(err)
		}
	}
	receive := func() []byte {
		t.Helper()
		if err := vm.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		frame, err := readFrame(vm)
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	expectNoUDP := func() {
		t.Helper()
		if err := peer.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 1500)
		if _, err := peer.Read(buffer); err == nil {
			t.Fatal("unexpected UDP egress")
		} else if failure, ok := err.(net.Error); !ok || !failure.Timeout() {
			t.Fatal(err)
		}
	}

	initiation := make([]byte, 148)
	initiation[0] = 1
	parsed, ok := guestDatagram(fromGuest(51820, endpoint, initiation))
	if !ok || parsed.destination != endpoint || wireGuardType(parsed.payload) != 1 {
		t.Fatalf("malformed test initiation: parsed=%v, destination=%v, want %v", ok, parsed.destination, endpoint)
	}
	send(fromGuest(51820, endpoint, initiation))
	if gate.status().Open {
		t.Fatal("guest traffic must never open the transport")
	}
	if err := gate.open(); err != nil {
		t.Fatal(err)
	}

	send(fromGuest(41000, netip.MustParseAddrPort("192.0.2.2:53"), initiation))
	send(fromGuest(41000, netip.AddrPortFrom(endpoint.Addr(), 53), initiation))
	send(fromGuest(41000, endpoint, make([]byte, 40)))
	doh := fromGuest(52000, endpoint, initiation)
	doh[23] = 6
	send(doh)
	ipv6 := fromGuest(52000, endpoint, initiation)
	binary.BigEndian.PutUint16(ipv6[12:14], 0x86dd)
	send(ipv6)
	fragment := fromGuest(52000, endpoint, initiation)
	fragment[20] = 0x20
	send(fragment)
	expectNoUDP()

	send(fromGuest(51820, endpoint, initiation))
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1500)
	n, err := peer.Read(buffer)
	if err != nil || !bytes.Equal(buffer[:n], initiation) {
		t.Fatalf("WireGuard initiation mismatch: %v", err)
	}
	reply := make([]byte, 92)
	reply[0] = 2
	if _, err := peer.Write(reply); err != nil {
		t.Fatal(err)
	}
	if frame := receive(); !bytes.Equal(frame[42:], reply) || headerChecksum(frame[14:34]) != 0 {
		t.Fatal("reply did not reach the guest with a valid IPv4 header")
	}
	if !gate.status().PeerSeen {
		t.Fatal("valid peer response should be reflected in status")
	}

	gate.lock()
	send(fromGuest(51820, endpoint, initiation))
	if _, err := peer.Read(buffer); err == nil {
		t.Fatal("old peer connection was retained")
	}
	if state := gate.status(); state.Open || state.PeerSeen {
		t.Fatal("manual lock should clear the transport state")
	}

	if err := gate.open(); err != nil {
		t.Fatal(err)
	}
	guestReport, err := json.Marshal(guestStatus{Claude: "Running", Ready: true, DNS: "OK"})
	if err != nil {
		t.Fatal(err)
	}
	management := netip.AddrPortFrom(gatewayIP, controlPort)
	sendReport := func(want string) {
		t.Helper()
		send(fromGuest(41000, management, guestReport))
		if frame := receive(); string(bytes.TrimRight(frame[42:], "\x00")) != want {
			t.Fatalf("missing guest action %q", want)
		}
	}
	sendReport("probe")
	if gate.status().Guest.Ready {
		t.Fatal("stale guest status was accepted when reopening the tunnel")
	}
	sendReport("status")
	if !gate.status().Guest.Ready {
		t.Fatal("fresh guest status did not reach management")
	}
	if err := gate.requestGuest("launch"); err != nil {
		t.Fatal(err)
	}
	sendReport("launch")
	if err := vm.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return !gate.status().Connected && !gate.status().Open })
}

func TestControlRequiresKey(t *testing.T) {
	gate := &gateway{}
	handler := gate.control("test-key")
	for _, test := range []struct {
		method, path, key string
		want              int
	}{
		{"GET", "/state", "", http.StatusUnauthorized},
		{"POST", "/lock", "wrong", http.StatusUnauthorized},
		{"GET", "/lock", "test-key", http.StatusNotFound},
		{"POST", "/lock", "test-key", http.StatusOK},
		{"POST", "/open", "test-key", http.StatusConflict},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", "Bearer "+test.key)
		output := httptest.NewRecorder()
		handler.ServeHTTP(output, request)
		if output.Code != test.want {
			t.Errorf("%s %s: got %d, want %d", test.method, test.path, output.Code, test.want)
		}
	}
}

func TestGatewayARP(t *testing.T) {
	frame := make([]byte, 60)
	copy(frame[:6], broadcast)
	copy(frame[6:12], guestMAC)
	copy(frame[12:22], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 1})
	copy(frame[22:28], guestMAC)
	copy(frame[28:32], guestIP.AsSlice())
	copy(frame[38:42], gatewayIP.AsSlice())
	reply := answerARP(frame)
	if len(reply) != 60 || !bytes.Equal(reply[:6], guestMAC) || !bytes.Equal(reply[22:28], gatewayMAC) || !bytes.Equal(reply[32:38], guestMAC) {
		t.Fatal("gateway did not answer ARP on its own address")
	}
	copy(frame[38:42], netip.MustParseAddr("10.192.90.3").AsSlice())
	if answerARP(frame) != nil {
		t.Fatal("gateway answered ARP for an unrelated address")
	}
}
