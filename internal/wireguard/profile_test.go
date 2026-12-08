package wireguard

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func sampleProfile() string {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\n[Peer]\nEndpoint = 192.0.2.1:51820\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n", key, key)
}

func TestProfileRequiresTunneledDNSAndAConfiguredPeer(t *testing.T) {
	raw := sampleProfile()
	cfg, err := ParseProfile(strings.NewReader(raw))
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
		_, err := ParseProfile(strings.NewReader(invalid))
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid input accepted or sensitive values exposed: %v", err)
		}
	}
}

func TestProfileAllowsKeyCaseAndEndpointHostname(t *testing.T) {
	raw := strings.NewReplacer("[Interface]", "[INTERFACE]", "[Peer]", "[peer]",
		"AllowedIPs", "AllowedIps", "192.0.2.1:51820", "wireguard.example.test:51820").Replace(sampleProfile())
	cfg, err := ParseProfile(strings.NewReader(raw))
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
	_, err := ParseProfile(strings.NewReader(raw))
	if err == nil || !strings.Contains(err.Error(), "PrivateKey on line 2") || strings.Contains(err.Error(), "eHl6") {
		t.Fatalf("unexpected key validation result: %v", err)
	}
}
