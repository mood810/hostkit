//go:build linux

package metrics

import (
	"os"
	"testing"
)

// TestLiveCollect exercises the collector against the real host /proc.
func TestLiveCollect(t *testing.T) {
	if _, err := os.Stat("/proc/stat"); err != nil {
		t.Skip("no procfs")
	}
	c := NewCollector("", "")
	c.Collect() // baseline for network rates
	s := c.Collect()
	if s.CPU.Cores == 0 || s.Memory.TotalBytes == 0 || s.System.UptimeSeconds == 0 {
		t.Fatalf("live snapshot incomplete: %+v", s)
	}
	if !s.Network.RateValid {
		t.Fatal("second network sample should have a valid rate")
	}
	t.Logf("cpu=%.2f%% cores=%d mem=%.1f%% swap=%.1f%% disks=%d ifaces=%d load1=%.2f errors=%v",
		s.CPU.UsagePercent, s.CPU.Cores, s.Memory.UsedPercent, s.Swap.UsedPercent, len(s.Disks), len(s.Network.Interfaces), s.System.Load1, s.Errors)
}
