package dnsname

import "strings"

func IsHostname(host string) bool {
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
