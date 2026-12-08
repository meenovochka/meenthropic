//go:build !windows

package main

import "net"

var lookupVPNEndpoint = net.DefaultResolver.LookupNetIP
