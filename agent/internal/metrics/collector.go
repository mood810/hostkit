package metrics

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Snapshot is one complete host telemetry sample.
type Snapshot struct {
	CollectedAt time.Time `json:"collected_at"`
	CPU         CPU       `json:"cpu"`
	Memory      Memory    `json:"memory"`
	Swap        Swap      `json:"swap"`
	Disks       []Disk    `json:"disks"`
	Network     Network   `json:"network"`
	System      System    `json:"system"`
	// Errors lists sections that could not be collected this round, as
	// "<section>: <reason>". The API stores those sections as missing.
	Errors []string `json:"errors,omitempty"`
}

// Collector gathers host metrics from procfs, sysfs and statfs.
type Collector struct {
	ProcRoot string // usually /proc; /host/proc inside a container
	HostRoot string // "" or "/" on the host; e.g. /host inside a container
	SysRoot  string // usually /sys; /host/sys inside a container
	EtcRoot  string // directory holding os-release
	cpu      *CPUSampler
	net      NetSampler
	// ifaces lists local interfaces with addresses; replaceable in tests.
	ifaces func() map[string]IfaceInfo
}

// NewCollector builds a collector. Empty roots default to the local host.
func NewCollector(procRoot, hostRoot string) *Collector {
	if procRoot == "" {
		procRoot = "/proc"
	}
	etc, sys := "/etc", "/sys"
	if hostRoot != "" && hostRoot != "/" {
		etc = filepath.Join(hostRoot, "etc")
		sys = filepath.Join(hostRoot, "sys")
	}
	if v := os.Getenv("HOST_SYS"); v != "" {
		sys = v
	}
	c := &Collector{ProcRoot: procRoot, HostRoot: hostRoot, SysRoot: sys, EtcRoot: etc}
	c.cpu = NewCPUSampler(func() (CPUStat, error) {
		b, err := os.ReadFile(filepath.Join(procRoot, "stat"))
		if err != nil {
			return CPUStat{}, err
		}
		return ParseProcStat(bytes.NewReader(b))
	}, time.Second)
	c.ifaces = func() map[string]IfaceInfo { return interfaceInfo(c.SysRoot) }
	return c
}

func (c *Collector) read(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(c.ProcRoot, name))
}

// mounts returns the mount table of the host. Inside a container with the
// host's /proc mounted, PID 1's table is the host's; "self" would be the
// container's own namespace.
func (c *Collector) mounts() ([]byte, error) {
	if c.HostRoot != "" && c.HostRoot != "/" {
		if b, err := c.read("1/mounts"); err == nil {
			return b, nil
		}
	}
	return c.read("self/mounts")
}

// Collect takes one snapshot. Individual section failures are recorded in
// Errors instead of aborting, so partial telemetry still reaches the API.
func (c *Collector) Collect() Snapshot {
	s := Snapshot{CollectedAt: time.Now().UTC(), Disks: []Disk{}, Network: Network{Interfaces: []Interface{}}}
	fail := func(sec string, err error) { s.Errors = append(s.Errors, sec+": "+err.Error()) }

	if cpu, err := c.cpu.Sample(); err != nil {
		fail("cpu", err)
	} else {
		s.CPU = cpu
	}

	if b, err := c.read("meminfo"); err != nil {
		fail("memory", err)
	} else if m, sw, err := ParseMeminfo(bytes.NewReader(b)); err != nil {
		fail("memory", err)
	} else {
		s.Memory, s.Swap = m, sw
	}

	if b, err := c.mounts(); err != nil {
		fail("disk", err)
	} else {
		s.Disks = CollectDisks(ParseMounts(bytes.NewReader(b)), c.HostRoot, Statfs)
	}

	if b, err := c.read("net/dev"); err != nil {
		fail("network", err)
	} else {
		s.Network = c.net.Sample(ParseNetDev(bytes.NewReader(b)), c.ifaces(), time.Now())
	}

	s.System = c.system(&s)
	if s.CPU.Cores == 0 {
		s.CPU.Cores = s.System.LogicalCores
	}
	return s
}

func (c *Collector) system(s *Snapshot) System {
	sys := System{Arch: runtime.GOARCH, LogicalCores: runtime.NumCPU()}
	if s.CPU.Cores > 0 {
		sys.LogicalCores = s.CPU.Cores
	}
	if b, err := c.read("sys/kernel/hostname"); err == nil {
		sys.Hostname = strings.TrimSpace(string(b))
	}
	if sys.Hostname == "" {
		sys.Hostname, _ = os.Hostname()
	}
	if b, err := c.read("sys/kernel/osrelease"); err == nil {
		sys.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(c.EtcRoot, "os-release")); err == nil {
		sys.OS = ParseOSRelease(bytes.NewReader(b))
	}
	if sys.OS == "" {
		sys.OS = runtime.GOOS
	}
	if b, err := c.read("cpuinfo"); err == nil {
		sys.CPUModel = ParseCPUModel(bytes.NewReader(b))
	}
	if b, err := c.read("loadavg"); err != nil {
		s.Errors = append(s.Errors, "load: "+err.Error())
	} else if l1, l5, l15, err := ParseLoadavg(string(b)); err == nil {
		sys.Load1, sys.Load5, sys.Load15 = l1, l5, l15
	}
	if b, err := c.read("uptime"); err == nil {
		if up, err := ParseUptime(string(b)); err == nil {
			sys.UptimeSeconds = up
			sys.BootTime = time.Now().Unix() - int64(up)
		}
	}
	return sys
}

// interfaceInfo maps interface names to their addresses, link state and
// whether they are virtual. Inside a container without host networking this
// only sees the container's interfaces.
func interfaceInfo(sysRoot string) map[string]IfaceInfo {
	out := map[string]IfaceInfo{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, it := range ifs {
		info := IfaceInfo{
			Up:      it.Flags&net.FlagUp != 0,
			Virtual: it.Flags&net.FlagLoopback != 0 || IsVirtualInterface(sysRoot, it.Name),
			MTU:     it.MTU,
		}
		if addrs, err := it.Addrs(); err == nil {
			for _, a := range addrs {
				info.Addresses = append(info.Addresses, a.String())
			}
		}
		out[it.Name] = info
	}
	return out
}

// RootDisk returns the "/" filesystem, used for the legacy flat fields.
func (s Snapshot) RootDisk() (Disk, bool) {
	for _, d := range s.Disks {
		if d.MountPoint == "/" {
			return d, true
		}
	}
	return Disk{}, false
}
