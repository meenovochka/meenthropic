//go:build !windows

package wireguard

import "net"

var lookupVPNEndpoint = net.DefaultResolver.LookupNetIP
