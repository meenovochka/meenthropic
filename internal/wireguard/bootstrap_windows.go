package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func lookupVPNEndpoint(ctx context.Context, network, name string) ([]netip.Addr, error) {
	if !ownLoopbackDNSPolicy() {
		return net.DefaultResolver.LookupNetIP(ctx, network, name)
	}
	// An earlier protected session left the root NRPT pointing to our offline listener.
	// Bootstrap only the VPN server name via adapter DNS, keeping the Claude policy intact.
	servers, err := adapterDNSServers()
	if err != nil {
		return nil, errProtectedEndpointDNS
	}
	addresses, err := lookupBootstrapDNS(ctx, name, servers)
	if err != nil {
		return nil, errProtectedEndpointDNS
	}
	return addresses, nil
}

func ownLoopbackDNSPolicy() bool {
	const marker = "meenthropic-nrpt-loopback-v1"
	found := false
	for _, path := range []string{
		`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
		`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`,
	} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return false
		}
		names, err := root.ReadSubKeyNames(-1)
		if err != nil {
			_ = root.Close()
			return false
		}
		for _, child := range names {
			key, err := registry.OpenKey(root, child, registry.QUERY_VALUE)
			if err != nil {
				_ = root.Close()
				return false
			}
			display, _, _ := key.GetStringValue("DisplayName")
			comment, _, _ := key.GetStringValue("Comment")
			namespace, _, _ := key.GetStringValue("Name")
			if namespace == "" {
				namespaces, _, _ := key.GetStringsValue("Name")
				if len(namespaces) == 1 {
					namespace = namespaces[0]
				}
			}
			resolver, _, _ := key.GetStringValue("GenericDNSServers")
			if resolver == "" {
				resolvers, _, _ := key.GetStringsValue("GenericDNSServers")
				if len(resolvers) == 1 {
					resolver = resolvers[0]
				}
			}
			_ = key.Close()
			if found || display != marker || comment != marker || namespace != "." ||
				strings.TrimSpace(resolver) != "127.0.0.1" {
				_ = root.Close()
				return false
			}
			found = true
		}
		_ = root.Close()
	}
	return found
}

func adapterDNSServers() ([]netip.Addr, error) {
	size := uint32(15000)
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME
	for attempts := 0; attempts < 3; attempts++ {
		buffer := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, head, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var servers []netip.Addr
		seen := make(map[netip.Addr]bool)
		for adapter := head; adapter != nil; adapter = adapter.Next {
			if adapter.OperStatus != windows.IfOperStatusUp || adapter.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
				continue
			}
			for entry := adapter.FirstDnsServerAddress; entry != nil; entry = entry.Next {
				ip, ok := netip.AddrFromSlice(entry.Address.IP())
				ip = ip.Unmap()
				if !ok || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
					continue
				}
				if ip.Is6() && ip.IsLinkLocalUnicast() {
					ip = ip.WithZone(strconv.FormatUint(uint64(adapter.Ipv6IfIndex), 10))
				}
				if !seen[ip] {
					servers = append(servers, ip)
					seen[ip] = true
				}
			}
		}
		if len(servers) == 0 {
			return nil, errors.New("no active Windows adapter has a usable DNS server")
		}
		return servers, nil
	}
	return nil, errors.New("Windows adapter addresses changed during endpoint bootstrap")
}
