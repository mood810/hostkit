package metrics

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NetCounters are cumulative counters from /proc/net/dev.
type NetCounters struct {
	RxBytes   uint64 `json:"rx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	RxErrors  uint64 `json:"rx_errors"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxPackets uint64 `json:"tx_packets"`
	TxErrors  uint64 `json:"tx_errors"`
}

// ParseNetDev parses /proc/net/dev keyed by interface name.
func ParseNetDev(r io.Reader) map[string]NetCounters {
	out := map[string]NetCounters{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue // header lines
		}
		name := strings.TrimSpace(line[:i])
		f := strings.Fields(line[i+1:])
		if len(f) < 16 {
			continue
		}
		n := func(k int) uint64 { v, _ := strconv.ParseUint(f[k], 10, 64); return v }
		out[name] = NetCounters{RxBytes: n(0), RxPackets: n(1), RxErrors: n(2), TxBytes: n(8), TxPackets: n(9), TxErrors: n(10)}
	}
	return out
}

// IfaceInfo is per-interface metadata gathered outside /proc/net/dev.
type IfaceInfo struct {
	Addresses []string
	Up        bool
	Virtual   bool
	MTU       int
}

// Interface is the reported state of one network interface.
type Interface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Up        bool     `json:"up"`
	// Virtual marks loopback, bridges, veth pairs, tunnels etc. Their traffic
	// is usually also seen on a physical interface, so totals exclude them.
	Virtual bool `json:"virtual"`
	MTU     int  `json:"mtu,omitempty"`
	NetCounters
	RxBytesPerSec   float64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec   float64 `json:"tx_bytes_per_sec"`
	RxPacketsPerSec float64 `json:"rx_packets_per_sec"`
	TxPacketsPerSec float64 `json:"tx_packets_per_sec"`
}

// Totals scopes describe which interfaces were summed into the totals.
const (
	ScopePhysical       = "physical"
	ScopeAllNonLoopback = "all_non_loopback"
)

// Network is the reported network section.
type Network struct {
	Interfaces      []Interface `json:"interfaces"`
	RxBytesPerSec   float64     `json:"rx_bytes_per_sec"`
	TxBytesPerSec   float64     `json:"tx_bytes_per_sec"`
	RxPacketsPerSec float64     `json:"rx_packets_per_sec"`
	TxPacketsPerSec float64     `json:"tx_packets_per_sec"`
	// TotalsScope is "physical" when totals sum physical NICs only, or
	// "all_non_loopback" when no physical NIC is visible (e.g. a container).
	TotalsScope string `json:"totals_scope"`
	// IntervalSeconds is the time between the two counter reads.
	IntervalSeconds float64 `json:"interval_seconds"`
	// RateValid is false on the first sample, when there is no baseline yet.
	RateValid bool `json:"rate_valid"`
}

// NetSampler turns cumulative counters into per-second rates.
type NetSampler struct {
	mu   sync.Mutex
	prev map[string]NetCounters
	at   time.Time
}

// Rate computes a per-second rate for one counter. A decreasing counter means
// the interface was reset, the counter wrapped or the host rebooted; the rate
// is 0 for that interval rather than a huge bogus value.
func Rate(prev, cur uint64, secs float64) float64 {
	if secs <= 0 || cur < prev {
		return 0
	}
	return round2(float64(cur-prev) / secs)
}

// Sample builds the network section from counters read at time now.
func (s *NetSampler) Sample(cur map[string]NetCounters, info map[string]IfaceInfo, now time.Time) Network {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Network{Interfaces: []Interface{}, TotalsScope: ScopeAllNonLoopback}
	secs := 0.0
	if s.prev != nil {
		secs = now.Sub(s.at).Seconds()
		out.RateValid = secs > 0
		out.IntervalSeconds = round2(secs)
	}
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	sortStrings(names)
	physical := false
	for _, name := range names {
		c := cur[name]
		in := info[name]
		virt := in.Virtual || name == "lo"
		it := Interface{Name: name, Addresses: in.Addresses, Up: in.Up, Virtual: virt, MTU: in.MTU, NetCounters: c}
		if p, ok := s.prev[name]; ok && out.RateValid {
			it.RxBytesPerSec = Rate(p.RxBytes, c.RxBytes, secs)
			it.TxBytesPerSec = Rate(p.TxBytes, c.TxBytes, secs)
			it.RxPacketsPerSec = Rate(p.RxPackets, c.RxPackets, secs)
			it.TxPacketsPerSec = Rate(p.TxPackets, c.TxPackets, secs)
		}
		if !virt {
			physical = true
		}
		out.Interfaces = append(out.Interfaces, it)
	}
	if physical {
		out.TotalsScope = ScopePhysical
	}
	for _, it := range out.Interfaces {
		if it.Name == "lo" || (physical && it.Virtual) {
			continue
		}
		out.RxBytesPerSec += it.RxBytesPerSec
		out.TxBytesPerSec += it.TxBytesPerSec
		out.RxPacketsPerSec += it.RxPacketsPerSec
		out.TxPacketsPerSec += it.TxPacketsPerSec
	}
	out.RxBytesPerSec, out.TxBytesPerSec = round2(out.RxBytesPerSec), round2(out.TxBytesPerSec)
	out.RxPacketsPerSec, out.TxPacketsPerSec = round2(out.RxPacketsPerSec), round2(out.TxPacketsPerSec)
	s.prev, s.at = cur, now
	return out
}

// virtualPrefixes identify software interfaces when sysfs is unavailable.
var virtualPrefixes = []string{"lo", "veth", "docker", "br-", "virbr", "vnet", "cni", "flannel", "cali", "cilium", "vxlan", "tun", "tap", "kube-", "lxc", "lxdbr", "wg", "tailscale", "zt", "dummy", "ifb", "gre", "sit", "ip6tnl", "ipip", "bond-slave"}

// IsVirtualInterface reports whether name is a software interface. Linux
// lists every virtual netdev under /sys/devices/virtual/net; when sysRoot is
// not readable a name-based heuristic is used instead.
func IsVirtualInterface(sysRoot, name string) bool {
	if sysRoot != "" {
		if _, err := os.Stat(filepath.Join(sysRoot, "class", "net", name)); err == nil {
			_, err := os.Stat(filepath.Join(sysRoot, "devices", "virtual", "net", name))
			return err == nil
		}
	}
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
