// Package telemetry defines the agent heartbeat payload and validates it.
package telemetry

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Limits protect the API and database from oversized or abusive payloads.
const (
	MaxDisks       = 64
	MaxInterfaces  = 256
	MaxAddresses   = 32
	MaxCores       = 4096
	MaxString      = 255
	MaxPath        = 1024
	MaxFutureSkew  = 2 * time.Minute
	MaxSampleAge   = 24 * time.Hour
	MaxBytesPerSec = 1e12 // 8 Tbps; anything above is a corrupt counter
)

// CPU is total utilization plus an optional breakdown (agent >= 0.4).
// Breakdown fields are nil when sent by older agents.
type CPU struct {
	UsagePercent  float64   `json:"usage_percent"`
	UserPercent   *float64  `json:"user_percent,omitempty"`
	SystemPercent *float64  `json:"system_percent,omitempty"`
	IOWaitPercent *float64  `json:"iowait_percent,omitempty"`
	StealPercent  *float64  `json:"steal_percent,omitempty"`
	IdlePercent   *float64  `json:"idle_percent,omitempty"`
	PerCore       []float64 `json:"per_core_percent,omitempty"`
	Cores         int       `json:"cores"`
	SampleSeconds float64   `json:"sample_seconds,omitempty"`
}

type Memory struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	FreeBytes      uint64  `json:"free_bytes"`
	CachedBytes    uint64  `json:"cached_bytes"`
	BuffersBytes   uint64  `json:"buffers_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

type Swap struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

type Disk struct {
	Device         string  `json:"device"`
	MountPoint     string  `json:"mount_point"`
	FSType         string  `json:"fs_type"`
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

type Interface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Up        bool     `json:"up"`
	// Virtual marks loopback/bridge/veth/tunnel interfaces (agent >= 0.4).
	Virtual         bool    `json:"virtual"`
	MTU             int     `json:"mtu,omitempty"`
	RxBytes         uint64  `json:"rx_bytes"`
	RxPackets       uint64  `json:"rx_packets"`
	RxErrors        uint64  `json:"rx_errors"`
	TxBytes         uint64  `json:"tx_bytes"`
	TxPackets       uint64  `json:"tx_packets"`
	TxErrors        uint64  `json:"tx_errors"`
	RxBytesPerSec   float64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec   float64 `json:"tx_bytes_per_sec"`
	RxPacketsPerSec float64 `json:"rx_packets_per_sec"`
	TxPacketsPerSec float64 `json:"tx_packets_per_sec"`
}

// UnmarshalJSON also accepts the CamelCase counter keys sent by agent 0.2.x.
func (it *Interface) UnmarshalJSON(b []byte) error {
	type plain Interface
	var v struct {
		plain
		LRxBytes   *uint64 `json:"RxBytes"`
		LRxPackets *uint64 `json:"RxPackets"`
		LRxErrors  *uint64 `json:"RxErrors"`
		LTxBytes   *uint64 `json:"TxBytes"`
		LTxPackets *uint64 `json:"TxPackets"`
		LTxErrors  *uint64 `json:"TxErrors"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*it = Interface(v.plain)
	pick := func(dst *uint64, legacy *uint64) {
		if *dst == 0 && legacy != nil {
			*dst = *legacy
		}
	}
	pick(&it.RxBytes, v.LRxBytes)
	pick(&it.RxPackets, v.LRxPackets)
	pick(&it.RxErrors, v.LRxErrors)
	pick(&it.TxBytes, v.LTxBytes)
	pick(&it.TxPackets, v.LTxPackets)
	pick(&it.TxErrors, v.LTxErrors)
	return nil
}

type Network struct {
	Interfaces      []Interface `json:"interfaces"`
	RxBytesPerSec   float64     `json:"rx_bytes_per_sec"`
	TxBytesPerSec   float64     `json:"tx_bytes_per_sec"`
	RxPacketsPerSec float64     `json:"rx_packets_per_sec"`
	TxPacketsPerSec float64     `json:"tx_packets_per_sec"`
	// TotalsScope is "physical" or "all_non_loopback"; empty for old agents.
	TotalsScope     string  `json:"totals_scope,omitempty"`
	IntervalSeconds float64 `json:"interval_seconds,omitempty"`
	RateValid       bool    `json:"rate_valid"`
}

// MaxPacketsPerSec bounds packet rates (well above any real NIC).
const MaxPacketsPerSec = 1e10

type System struct {
	Hostname      string  `json:"hostname"`
	OS            string  `json:"os"`
	Kernel        string  `json:"kernel"`
	Arch          string  `json:"arch"`
	CPUModel      string  `json:"cpu_model"`
	LogicalCores  int     `json:"logical_cores"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
	UptimeSeconds uint64  `json:"uptime_seconds"`
	BootTime      int64   `json:"boot_time"`
}

// Snapshot is the structured section sent by schema_version >= 2 agents.
type Snapshot struct {
	CollectedAt time.Time `json:"collected_at"`
	CPU         CPU       `json:"cpu"`
	Memory      Memory    `json:"memory"`
	Swap        Swap      `json:"swap"`
	Disks       []Disk    `json:"disks"`
	Network     Network   `json:"network"`
	System      System    `json:"system"`
	Errors      []string  `json:"errors,omitempty"`
}

// Heartbeat is the full request body. Flat fields come from legacy agents.
type Heartbeat struct {
	SchemaVersion int       `json:"schema_version"`
	AgentVersion  string    `json:"agent_version"`
	ServerID      string    `json:"server_id"`
	Hostname      string    `json:"hostname"`
	OS            string    `json:"os"`
	CollectedAt   time.Time `json:"collected_at"`

	CPU       float64 `json:"cpu_percent"`
	MemTotal  uint64  `json:"memory_total_bytes"`
	MemUsed   uint64  `json:"memory_used_bytes"`
	DiskTotal uint64  `json:"disk_total_bytes"`
	DiskUsed  uint64  `json:"disk_used_bytes"`
	Load1     float64 `json:"load1"`

	Metrics *Snapshot `json:"metrics,omitempty"`
}

// ValidationError is returned for payloads that must be rejected with 400/422.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid telemetry: " + strings.Join(e.Problems, "; ")
}

// Normalize validates h and returns a structured snapshot. Legacy flat
// payloads are converted. now is the server receive time.
func Normalize(h *Heartbeat, now time.Time) (Snapshot, error) {
	v := &validator{}
	if _, err := uuid.Parse(h.ServerID); err != nil {
		v.add("server_id must be a UUID")
	}
	if h.SchemaVersion < 0 || h.SchemaVersion > 2 {
		v.add(fmt.Sprintf("unsupported schema_version %d", h.SchemaVersion))
	}
	v.str("agent_version", h.AgentVersion, MaxString)
	v.str("hostname", h.Hostname, MaxString)
	v.str("os", h.OS, MaxString)

	var s Snapshot
	if h.Metrics != nil {
		s = *h.Metrics
	} else {
		s = legacySnapshot(h)
	}
	if s.CollectedAt.IsZero() {
		s.CollectedAt = h.CollectedAt
	}
	if s.CollectedAt.IsZero() {
		s.CollectedAt = now
	}
	s.CollectedAt = s.CollectedAt.UTC().Truncate(time.Millisecond)
	if s.CollectedAt.After(now.Add(MaxFutureSkew)) {
		v.add("collected_at is in the future; check the agent clock")
	}
	if s.CollectedAt.Before(now.Add(-MaxSampleAge)) {
		v.add("collected_at is older than 24h")
	}
	if s.System.Hostname == "" {
		s.System.Hostname = h.Hostname
	}
	if s.System.OS == "" {
		s.System.OS = h.OS
	}
	if s.Disks == nil {
		s.Disks = []Disk{}
	}
	if s.Network.Interfaces == nil {
		s.Network.Interfaces = []Interface{}
	}
	v.snapshot(&s)
	if len(v.problems) > 0 {
		return s, &ValidationError{Problems: v.problems}
	}
	return s, nil
}

func legacySnapshot(h *Heartbeat) Snapshot {
	s := Snapshot{
		CPU:    CPU{UsagePercent: h.CPU},
		Memory: Memory{TotalBytes: h.MemTotal, UsedBytes: h.MemUsed},
		System: System{Hostname: h.Hostname, OS: h.OS, Load1: h.Load1},
	}
	if h.MemTotal >= h.MemUsed {
		s.Memory.AvailableBytes = h.MemTotal - h.MemUsed
	}
	s.Memory.UsedPercent = percent(h.MemUsed, h.MemTotal)
	if h.DiskTotal > 0 {
		d := Disk{MountPoint: "/", TotalBytes: h.DiskTotal, UsedBytes: h.DiskUsed, UsedPercent: percent(h.DiskUsed, h.DiskTotal)}
		if h.DiskTotal >= h.DiskUsed {
			d.AvailableBytes = h.DiskTotal - h.DiskUsed
		}
		s.Disks = []Disk{d}
	}
	return s
}

func percent(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return math.Round(float64(part)/float64(whole)*10000) / 100
}

type validator struct{ problems []string }

func (v *validator) add(p string) { v.problems = append(v.problems, p) }

func (v *validator) pct(name string, x float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 || x > 100 {
		v.add(fmt.Sprintf("%s must be between 0 and 100", name))
	}
}

func (v *validator) nonneg(name string, x float64, max float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 || x > max {
		v.add(fmt.Sprintf("%s out of range", name))
	}
}

func (v *validator) str(name, s string, max int) {
	if len(s) > max {
		v.add(fmt.Sprintf("%s longer than %d bytes", name, max))
	}
	if strings.ContainsRune(s, 0) {
		v.add(fmt.Sprintf("%s contains NUL", name))
	}
}

func (v *validator) usage(name string, total, used, avail uint64) {
	if used > total {
		v.add(name + ": used exceeds total")
	}
	if avail > total {
		v.add(name + ": available exceeds total")
	}
}

func (v *validator) optPct(name string, x *float64) {
	if x != nil {
		v.pct(name, *x)
	}
}

func (v *validator) snapshot(s *Snapshot) {
	v.pct("cpu.usage_percent", s.CPU.UsagePercent)
	v.optPct("cpu.user_percent", s.CPU.UserPercent)
	v.optPct("cpu.system_percent", s.CPU.SystemPercent)
	v.optPct("cpu.iowait_percent", s.CPU.IOWaitPercent)
	v.optPct("cpu.steal_percent", s.CPU.StealPercent)
	v.optPct("cpu.idle_percent", s.CPU.IdlePercent)
	v.nonneg("cpu.sample_seconds", s.CPU.SampleSeconds, 3600)
	if s.CPU.Cores < 0 || s.CPU.Cores > MaxCores {
		v.add("cpu.cores out of range")
	}
	if len(s.CPU.PerCore) > MaxCores || (s.CPU.Cores > 0 && len(s.CPU.PerCore) > s.CPU.Cores) {
		v.add("cpu.per_core_percent has more entries than cores")
	}
	for i, p := range s.CPU.PerCore {
		if math.IsNaN(p) || p < 0 || p > 100 {
			v.add(fmt.Sprintf("cpu.per_core_percent[%d] must be between 0 and 100", i))
			break
		}
	}

	m := s.Memory
	v.usage("memory", m.TotalBytes, m.UsedBytes, m.AvailableBytes)
	if m.FreeBytes > m.TotalBytes {
		v.add("memory: free exceeds total")
	}
	v.pct("memory.used_percent", m.UsedPercent)

	v.usage("swap", s.Swap.TotalBytes, s.Swap.UsedBytes, s.Swap.AvailableBytes)
	v.pct("swap.used_percent", s.Swap.UsedPercent)

	if len(s.Disks) > MaxDisks {
		v.add(fmt.Sprintf("too many disks (max %d)", MaxDisks))
	} else {
		seen := map[string]bool{}
		for i, d := range s.Disks {
			n := fmt.Sprintf("disks[%d]", i)
			if d.MountPoint == "" || !strings.HasPrefix(d.MountPoint, "/") {
				v.add(n + ".mount_point must be an absolute path")
			}
			if seen[d.MountPoint] {
				v.add(n + ".mount_point duplicated")
			}
			seen[d.MountPoint] = true
			v.str(n+".mount_point", d.MountPoint, MaxPath)
			v.str(n+".device", d.Device, MaxPath)
			v.str(n+".fs_type", d.FSType, 64)
			v.usage(n, d.TotalBytes, d.UsedBytes, d.AvailableBytes)
			v.pct(n+".used_percent", d.UsedPercent)
		}
	}

	if len(s.Network.Interfaces) > MaxInterfaces {
		v.add(fmt.Sprintf("too many network interfaces (max %d)", MaxInterfaces))
	} else {
		seen := map[string]bool{}
		for i, it := range s.Network.Interfaces {
			n := fmt.Sprintf("network.interfaces[%d]", i)
			if it.Name == "" || seen[it.Name] {
				v.add(n + ".name missing or duplicated")
			}
			seen[it.Name] = true
			v.str(n+".name", it.Name, 64)
			if len(it.Addresses) > MaxAddresses {
				v.add(n + ": too many addresses")
			}
			for _, a := range it.Addresses {
				v.str(n+".addresses", a, 64)
			}
			v.nonneg(n+".rx_bytes_per_sec", it.RxBytesPerSec, MaxBytesPerSec)
			v.nonneg(n+".tx_bytes_per_sec", it.TxBytesPerSec, MaxBytesPerSec)
			v.nonneg(n+".rx_packets_per_sec", it.RxPacketsPerSec, MaxPacketsPerSec)
			v.nonneg(n+".tx_packets_per_sec", it.TxPacketsPerSec, MaxPacketsPerSec)
			if it.MTU < 0 || it.MTU > 1<<20 {
				v.add(n + ".mtu out of range")
			}
		}
	}
	v.nonneg("network.rx_packets_per_sec", s.Network.RxPacketsPerSec, MaxPacketsPerSec)
	v.nonneg("network.tx_packets_per_sec", s.Network.TxPacketsPerSec, MaxPacketsPerSec)
	v.nonneg("network.interval_seconds", s.Network.IntervalSeconds, 86400)
	switch s.Network.TotalsScope {
	case "", "physical", "all_non_loopback":
	default:
		v.add("network.totals_scope must be physical or all_non_loopback")
	}
	v.nonneg("network.rx_bytes_per_sec", s.Network.RxBytesPerSec, MaxBytesPerSec)
	v.nonneg("network.tx_bytes_per_sec", s.Network.TxBytesPerSec, MaxBytesPerSec)

	sy := s.System
	v.str("system.hostname", sy.Hostname, MaxString)
	v.str("system.os", sy.OS, MaxString)
	v.str("system.kernel", sy.Kernel, MaxString)
	v.str("system.arch", sy.Arch, 32)
	v.str("system.cpu_model", sy.CPUModel, MaxString)
	if sy.LogicalCores < 0 || sy.LogicalCores > MaxCores {
		v.add("system.logical_cores out of range")
	}
	v.nonneg("system.load1", sy.Load1, 1e6)
	v.nonneg("system.load5", sy.Load5, 1e6)
	v.nonneg("system.load15", sy.Load15, 1e6)
	if sy.BootTime < 0 {
		v.add("system.boot_time must not be negative")
	}
	if len(s.Errors) > 32 {
		s.Errors = s.Errors[:32]
	}
	for i := range s.Errors {
		if len(s.Errors[i]) > 512 {
			s.Errors[i] = s.Errors[i][:512]
		}
	}
}

// ErrServerMismatch is returned when header and body server IDs differ.
var ErrServerMismatch = errors.New("server id in header does not match payload")
