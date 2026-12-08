package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type profile struct {
	addresses []netip.Addr
	resolvers []netip.Addr
	mtu       int
	ipc       string
	endpoint  peerEndpoint
}

func parseProfile(input io.Reader) (profile, error) {
	cfg := profile{mtu: 1420}
	scanner := bufio.NewScanner(io.LimitReader(input, 128*1024+1))
	scanner.Buffer(make([]byte, 4096), 16384)
	var private, peer []string
	var public string
	var section string
	seen := map[string]bool{}
	for line := 1; scanner.Scan(); line++ {
		value := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		value, _, _ = strings.Cut(value, "#")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.EqualFold(value, "[interface]") || strings.EqualFold(value, "[peer]") {
			header := strings.ToLower(value)
			if seen[header] || header == "[peer]" && section != "[interface]" {
				return profile{}, errors.New("profile must contain one interface and one peer")
			}
			seen[header] = true
			section = header
			continue
		}
		name, setting, found := strings.Cut(value, "=")
		name, setting = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(setting)
		invalid := func() (profile, error) {
			return profile{}, fmt.Errorf("invalid or unsupported WireGuard setting on line %d", line)
		}
		if !found || setting == "" || seen[section+name] {
			return invalid()
		}
		seen[section+name] = true
		switch section + name {
		case "[interface]privatekey":
			key, err := decodeKey(setting)
			if err != nil {
				return profile{}, fmt.Errorf("invalid WireGuard PrivateKey on line %d: expected 32 bytes encoded in Base64", line)
			}
			private = append(private, "private_key="+key)
		case "[interface]address", "[interface]dns":
			for _, entry := range strings.Split(setting, ",") {
				entry = strings.TrimSpace(entry)
				if name == "address" {
					if prefix, err := netip.ParsePrefix(entry); err == nil {
						entry = prefix.Addr().String()
					}
				}
				ip, err := netip.ParseAddr(entry)
				if err != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Zone() != "" {
					return invalid()
				}
				if name == "address" {
					cfg.addresses = append(cfg.addresses, ip)
				} else {
					cfg.resolvers = append(cfg.resolvers, ip)
				}
			}
		case "[interface]mtu":
			mtu, err := strconv.Atoi(setting)
			if err != nil || mtu < 1280 || mtu > 1500 {
				return invalid()
			}
			cfg.mtu = mtu
		case "[interface]listenport":
			port, err := strconv.ParseUint(setting, 10, 16)
			if err != nil {
				return invalid()
			}
			private = append(private, "listen_port="+strconv.FormatUint(port, 10))
		case "[interface]table":
			if setting != "off" && setting != "auto" {
				return invalid()
			}
		case "[peer]publickey", "[peer]presharedkey":
			key, err := decodeKey(setting)
			if err != nil {
				field := "PublicKey"
				if name == "presharedkey" {
					field = "PresharedKey"
				}
				return profile{}, fmt.Errorf("invalid WireGuard %s on line %d: expected 32 bytes encoded in Base64", field, line)
			}
			if name == "publickey" {
				public = "public_key=" + key
			} else {
				peer = append(peer, "preshared_key="+key)
			}
		case "[peer]endpoint":
			endpoint, err := parsePeerEndpoint(setting)
			if err != nil {
				return profile{}, fmt.Errorf("invalid WireGuard Endpoint on line %d: expected IP or hostname and UDP port", line)
			}
			cfg.endpoint = endpoint
		case "[peer]allowedips":
			for _, entry := range strings.Split(setting, ",") {
				prefix, err := netip.ParsePrefix(strings.TrimSpace(entry))
				if err != nil {
					return invalid()
				}
				peer = append(peer, "allowed_ip="+prefix.Masked().String())
			}
		case "[peer]persistentkeepalive":
			seconds, err := strconv.ParseUint(setting, 10, 16)
			if err != nil {
				return invalid()
			}
			peer = append(peer, "persistent_keepalive_interval="+strconv.FormatUint(seconds, 10))
		default:
			return invalid()
		}
	}
	if err := scanner.Err(); err != nil {
		return profile{}, errors.New("cannot read WireGuard profile")
	}
	if len(cfg.addresses) == 0 || len(cfg.resolvers) == 0 || !seen["[interface]privatekey"] ||
		!seen["[peer]publickey"] || !seen["[peer]endpoint"] || !seen["[peer]allowedips"] {
		return profile{}, errors.New("profile requires Address, DNS, interface and peer keys, Endpoint and AllowedIPs")
	}
	// UAPI peer settings must follow its public key, even when the profile lists it later.
	cfg.ipc = strings.Join(append(append(private, public), peer...), "\n") + "\n"
	return cfg, nil
}

type peerEndpoint struct {
	host string
	port uint16
}

func parsePeerEndpoint(setting string) (peerEndpoint, error) {
	host, portText, err := net.SplitHostPort(setting)
	if err != nil {
		return peerEndpoint{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return peerEndpoint{}, errors.New("invalid endpoint port")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !usablePeerIP(ip) {
			return peerEndpoint{}, errors.New("invalid endpoint address")
		}
	} else if !validPeerHostname(host) {
		return peerEndpoint{}, errors.New("invalid endpoint hostname")
	}
	return peerEndpoint{host: host, port: uint16(port)}, nil
}

func validPeerHostname(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	hasLetter := false
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			switch {
			case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z':
				hasLetter = true
			case character >= '0' && character <= '9', character == '-':
			default:
				return false
			}
		}
	}
	return hasLetter
}

func usablePeerIP(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && ip.Zone() == ""
}

func (endpoint peerEndpoint) resolve(ctx context.Context, lookup func(context.Context, string, string) ([]netip.Addr, error)) (netip.AddrPort, error) {
	if ip, err := netip.ParseAddr(endpoint.host); err == nil {
		return netip.AddrPortFrom(ip, endpoint.port), nil
	}
	name := endpoint.host
	if strings.ContainsRune(name, '.') && !strings.HasSuffix(name, ".") {
		name += "."
	}
	addresses, err := lookup(ctx, "ip", name)
	if err != nil {
		if errors.Is(err, errProtectedEndpointDNS) {
			return netip.AddrPort{}, errProtectedEndpointDNS
		}
		return netip.AddrPort{}, errors.New("cannot resolve the WireGuard server hostname using Windows DNS")
	}
	for _, ip := range addresses {
		if usablePeerIP(ip) {
			return netip.AddrPortFrom(ip, endpoint.port), nil
		}
	}
	return netip.AddrPort{}, errors.New("the WireGuard server hostname has no usable IP address")
}

func decodeKey(s string) (string, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(key) != 32 {
		return "", errors.New("invalid WireGuard key")
	}
	return hex.EncodeToString(key), nil
}

type tunnelStack interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	DialUDPAddrPort(netip.AddrPort, netip.AddrPort) (net.Conn, error)
}

type userspaceStack struct{ *netstack.Net }

func (s userspaceStack) DialUDPAddrPort(local, remote netip.AddrPort) (net.Conn, error) {
	return s.Net.DialUDPAddrPort(local, remote)
}

func openTunnel(cfg profile) (tunnelStack, func(), error) {
	endpoint, err := resolveTunnelEndpoint(cfg)
	if err != nil {
		return nil, nil, err
	}
	return openResolvedTunnel(cfg, endpoint)
}

func resolveTunnelEndpoint(cfg profile) (netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// Resolve only the VPN endpoint on the host. Tunnel destinations use the private stack's resolver.
	return cfg.endpoint.resolve(ctx, lookupVPNEndpoint)
}

func openResolvedTunnel(cfg profile, endpoint netip.AddrPort) (tunnelStack, func(), error) {
	tun, stack, err := netstack.CreateNetTUN(cfg.addresses, cfg.resolvers, cfg.mtu)
	if err != nil {
		return nil, nil, errors.New("cannot create the private WireGuard network stack")
	}
	link := device.NewDevice(tun, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	if link.IpcSet(cfg.ipc+"endpoint="+endpoint.String()+"\n") != nil || link.Up() != nil {
		link.Close()
		return nil, nil, errors.New("cannot start WireGuard with this profile")
	}
	return userspaceStack{stack}, link.Close, nil
}
