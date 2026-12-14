// Package netaddr classifies interface addresses reported by the agent into
// public and private sets for the dashboard's system information card.
package netaddr

import (
	"net/netip"
	"sort"
	"strings"
)

// Scope is the routability class of an address.
type Scope string

const (
	Public    Scope = "public"
	Private   Scope = "private"
	Loopback  Scope = "loopback"
	LinkLocal Scope = "link_local"
	Invalid   Scope = "invalid"
)

// cgnat is RFC 6598 shared address space; not globally routable.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Parse accepts "1.2.3.4", "1.2.3.4/24", "fe80::1%eth0" and "fe80::1%eth0/64".
func Parse(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

// Classify returns the scope of a single address string.
func Classify(s string) Scope {
	a, ok := Parse(s)
	if !ok || a.IsUnspecified() || a.IsMulticast() {
		return Invalid
	}
	switch {
	case a.IsLoopback():
		return Loopback
	case a.IsLinkLocalUnicast():
		return LinkLocal
	case a.IsPrivate() || (a.Is4() && cgnat.Contains(a)):
		return Private
	case a.IsGlobalUnicast():
		return Public
	}
	return Invalid
}

// Addresses is the API shape of a classified address set.
type Addresses struct {
	PublicIPs  []string `json:"public_ips"`
	PrivateIPs []string `json:"private_ips"`
	// PrimaryPublicIP / PrimaryPrivateIP prefer IPv4 for display.
	PrimaryPublicIP  string `json:"primary_public_ip,omitempty"`
	PrimaryPrivateIP string `json:"primary_private_ip,omitempty"`
}

// Summarize de-duplicates and classifies addresses (prefix lengths and zones
// removed). Loopback, link-local and invalid addresses are dropped.
func Summarize(addrs []string) Addresses {
	out := Addresses{PublicIPs: []string{}, PrivateIPs: []string{}}
	seen := map[string]bool{}
	for _, raw := range addrs {
		a, ok := Parse(raw)
		if !ok {
			continue
		}
		s := a.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		switch Classify(s) {
		case Public:
			out.PublicIPs = append(out.PublicIPs, s)
		case Private:
			out.PrivateIPs = append(out.PrivateIPs, s)
		}
	}
	sortV4First(out.PublicIPs)
	sortV4First(out.PrivateIPs)
	if len(out.PublicIPs) > 0 {
		out.PrimaryPublicIP = out.PublicIPs[0]
	}
	if len(out.PrivateIPs) > 0 {
		out.PrimaryPrivateIP = out.PrivateIPs[0]
	}
	return out
}

func sortV4First(s []string) {
	sort.SliceStable(s, func(i, j int) bool {
		ai, _ := netip.ParseAddr(s[i])
		aj, _ := netip.ParseAddr(s[j])
		return ai.Is4() && !aj.Is4()
	})
}
