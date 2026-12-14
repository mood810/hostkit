package telemetry

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

const sid = "6f1c1a52-7b7a-4c55-9a4b-1f0c1f6d3a11"

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func valid() Heartbeat {
	return Heartbeat{
		SchemaVersion: 2, ServerID: sid, Hostname: "web1", OS: "Ubuntu 24.04",
		Metrics: &Snapshot{
			CollectedAt: now.Add(-time.Second),
			CPU:         CPU{UsagePercent: 12.5, PerCore: []float64{10, 15}, Cores: 2},
			Memory:      Memory{TotalBytes: 8 << 30, UsedBytes: 2 << 30, AvailableBytes: 6 << 30, FreeBytes: 1 << 30, UsedPercent: 25},
			Swap:        Swap{TotalBytes: 2 << 30, UsedBytes: 1 << 30, AvailableBytes: 1 << 30, UsedPercent: 50},
			Disks: []Disk{
				{Device: "/dev/sda1", MountPoint: "/", FSType: "ext4", TotalBytes: 100, UsedBytes: 40, AvailableBytes: 55, UsedPercent: 42.11},
				{Device: "/dev/sdb1", MountPoint: "/data", FSType: "xfs", TotalBytes: 200, UsedBytes: 100, AvailableBytes: 100, UsedPercent: 50},
			},
			Network: Network{Interfaces: []Interface{{Name: "eth0", Addresses: []string{"10.0.0.2/24"}, RxBytesPerSec: 1000}}, RxBytesPerSec: 1000, RateValid: true},
			System:  System{Kernel: "6.8.0", Arch: "amd64", LogicalCores: 2, Load1: 0.5, Load5: 0.4, Load15: 0.3, UptimeSeconds: 3600, BootTime: now.Unix() - 3600},
		},
	}
}

func TestNormalizeValid(t *testing.T) {
	h := valid()
	s, err := Normalize(&h, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.System.Hostname != "web1" || s.System.OS != "Ubuntu 24.04" || len(s.Disks) != 2 {
		t.Fatalf("unexpected snapshot %+v", s)
	}
}

func TestNormalizeLegacy(t *testing.T) {
	body := `{"server_id":"` + sid + `","hostname":"old","os":"linux/amd64","cpu_percent":33.3,"memory_total_bytes":1000,"memory_used_bytes":250,"disk_total_bytes":4000,"disk_used_bytes":1000,"load1":0.7}`
	var h Heartbeat
	if err := json.Unmarshal([]byte(body), &h); err != nil {
		t.Fatal(err)
	}
	s, err := Normalize(&h, now)
	if err != nil {
		t.Fatal(err)
	}
	if s.CPU.UsagePercent != 33.3 || s.Memory.UsedPercent != 25 || s.Memory.AvailableBytes != 750 || len(s.Disks) != 1 || s.Disks[0].UsedPercent != 25 || s.System.Load1 != 0.7 {
		t.Fatalf("legacy conversion wrong %+v", s)
	}
	if !s.CollectedAt.Equal(now) {
		t.Fatalf("missing timestamp should default to receive time, got %v", s.CollectedAt)
	}
}

func TestNormalizeRejects(t *testing.T) {
	cases := map[string]func(h *Heartbeat){
		"bad uuid":        func(h *Heartbeat) { h.ServerID = "1; DROP TABLE servers" },
		"cpu > 100":       func(h *Heartbeat) { h.Metrics.CPU.UsagePercent = 101 },
		"cpu NaN":         func(h *Heartbeat) { h.Metrics.CPU.UsagePercent = math.NaN() },
		"mem used>total":  func(h *Heartbeat) { h.Metrics.Memory.UsedBytes = 9 << 30 },
		"swap avail":      func(h *Heartbeat) { h.Metrics.Swap.AvailableBytes = 3 << 30 },
		"future":          func(h *Heartbeat) { h.Metrics.CollectedAt = now.Add(10 * time.Minute) },
		"too old":         func(h *Heartbeat) { h.Metrics.CollectedAt = now.Add(-25 * time.Hour) },
		"dup mount":       func(h *Heartbeat) { h.Metrics.Disks[1].MountPoint = "/" },
		"relative mount":  func(h *Heartbeat) { h.Metrics.Disks[0].MountPoint = "data" },
		"negative rate":   func(h *Heartbeat) { h.Metrics.Network.RxBytesPerSec = -1 },
		"per core > core": func(h *Heartbeat) { h.Metrics.CPU.PerCore = []float64{1, 2, 3} },
		"long hostname":   func(h *Heartbeat) { h.Hostname = strings.Repeat("a", 300) },
		"schema":          func(h *Heartbeat) { h.SchemaVersion = 9 },
		"too many disks": func(h *Heartbeat) {
			for i := 0; i < MaxDisks+1; i++ {
				h.Metrics.Disks = append(h.Metrics.Disks, Disk{MountPoint: "/m" + strings.Repeat("x", i)})
			}
		},
	}
	for name, mut := range cases {
		h := valid()
		mut(&h)
		_, err := Normalize(&h, now)
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: expected validation error, got %v", name, err)
		}
	}
}
