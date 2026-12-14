package metrics

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stat(s string) CPUStat {
	st, err := ParseProcStat(strings.NewReader(s))
	if err != nil {
		panic(err)
	}
	return st
}

func TestParseProcStat(t *testing.T) {
	st := stat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0\ncpu1 50 0 25 400 25 0 0 0\nintr 1 2\nbtime 1700000000\n")
	if len(st.Cores) != 2 || st.Total.Idle != 800 || st.Total.IOWait != 50 || st.BootTime != 1700000000 {
		t.Fatalf("unexpected parse: %+v", st)
	}
	if _, err := ParseProcStat(strings.NewReader("intr 1\n")); err == nil {
		t.Fatal("expected error when aggregate line missing")
	}
}

func TestUtilizationCountsIOWaitAsIdle(t *testing.T) {
	prev := CPUTimes{User: 100, System: 50, Idle: 800, IOWait: 50}
	// +100 busy (user), +50 idle, +50 iowait => 100/200 = 50%
	cur := CPUTimes{User: 200, System: 50, Idle: 850, IOWait: 100}
	p, ok := Utilization(prev, cur)
	if !ok || p != 50 {
		t.Fatalf("want 50%% got %v ok=%v", p, ok)
	}
}

func TestUtilizationCounterReset(t *testing.T) {
	prev := CPUTimes{User: 1000, Idle: 9000}
	cur := CPUTimes{User: 10, Idle: 90} // host rebooted
	if _, ok := Utilization(prev, cur); ok {
		t.Fatal("reset must not be reported as valid")
	}
	if _, ok := Utilization(prev, prev); ok {
		t.Fatal("zero elapsed must not be valid")
	}
}

// fakeStat returns a sequence of /proc/stat samples.
type fakeStat struct {
	seq []CPUStat
	i   int
}

func (f *fakeStat) read() (CPUStat, error) {
	if f.i >= len(f.seq) {
		return CPUStat{}, errors.New("exhausted")
	}
	s := f.seq[f.i]
	f.i++
	return s, nil
}

func TestCPUSamplerMultipleIntervals(t *testing.T) {
	f := &fakeStat{seq: []CPUStat{
		stat("cpu 0 0 0 100 0 0 0 0\ncpu0 0 0 0 100 0 0 0 0\n"),
		stat("cpu 25 0 0 175 0 0 0 0\ncpu0 25 0 0 175 0 0 0 0\n"),   // priming: 25%
		stat("cpu 125 0 0 175 0 0 0 0\ncpu0 125 0 0 175 0 0 0 0\n"), // interval 2: 100%
		stat("cpu 125 0 0 275 0 0 0 0\ncpu0 125 0 0 275 0 0 0 0\n"), // interval 3: 0%
		stat("cpu 1 0 0 1 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0\n"),         // reboot -> rebaseline
		stat("cpu 11 0 0 11 0 0 0 0\ncpu0 11 0 0 11 0 0 0 0\n"),     // 50%
	}}
	s := NewCPUSampler(f.read, 0)
	s.sleep = func(time.Duration) {}
	want := []float64{25, 100, 0, 50}
	for i, w := range want {
		c, err := s.Sample()
		if err != nil {
			t.Fatalf("sample %d: %v", i, err)
		}
		if c.UsagePercent != w {
			t.Fatalf("sample %d: want %v got %v", i, w, c.UsagePercent)
		}
		if c.Cores != 1 || len(c.PerCore) != 1 || c.PerCore[0] != w {
			t.Fatalf("sample %d: per-core mismatch %+v", i, c)
		}
	}
}

func TestFirstSampleNotZero(t *testing.T) {
	f := &fakeStat{seq: []CPUStat{
		stat("cpu 0 0 0 0 0 0 0 0\n"),
		stat("cpu 30 0 10 60 0 0 0 0\n"),
	}}
	s := NewCPUSampler(f.read, 0)
	s.sleep = func(time.Duration) {}
	c, err := s.Sample()
	if err != nil || c.UsagePercent != 40 {
		t.Fatalf("want 40%% on first sample, got %v err=%v", c.UsagePercent, err)
	}
}

const meminfo = `MemTotal:        8000000 kB
MemFree:          500000 kB
MemAvailable:    6000000 kB
Buffers:          200000 kB
Cached:          3000000 kB
SReclaimable:     100000 kB
Shmem:             50000 kB
SwapTotal:       2000000 kB
SwapFree:        1500000 kB
`

func TestParseMeminfoUsesAvailable(t *testing.T) {
	m, s, err := ParseMeminfo(strings.NewReader(meminfo))
	if err != nil {
		t.Fatal(err)
	}
	k := uint64(1024)
	if m.TotalBytes != 8000000*k || m.AvailableBytes != 6000000*k || m.FreeBytes != 500000*k {
		t.Fatalf("bad memory %+v", m)
	}
	if m.UsedBytes != 2000000*k || m.UsedPercent != 25 {
		t.Fatalf("used must be total-available: %+v", m)
	}
	if m.CachedBytes != 3100000*k || m.BuffersBytes != 200000*k {
		t.Fatalf("bad cache/buffers %+v", m)
	}
	if s.TotalBytes != 2000000*k || s.UsedBytes != 500000*k || s.AvailableBytes != 1500000*k || s.UsedPercent != 25 {
		t.Fatalf("bad swap %+v", s)
	}
}

func TestParseMeminfoNoSwapAndOldKernel(t *testing.T) {
	m, s, err := ParseMeminfo(strings.NewReader("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 100 kB\nCached: 300 kB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.AvailableBytes != 500*1024 || s.TotalBytes != 0 || s.UsedPercent != 0 {
		t.Fatalf("fallback wrong: %+v %+v", m, s)
	}
	if _, _, err := ParseMeminfo(strings.NewReader("")); err == nil {
		t.Fatal("expected error on empty meminfo")
	}
}

const mounts = `sysfs /sys sysfs rw 0 0
proc /proc proc rw 0 0
udev /dev devtmpfs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/sda1 / ext4 rw 0 0
/dev/sda1 /var/lib/docker/bind ext4 rw 0 0
/dev/sdb1 /mnt/data\040disk xfs rw 0 0
/dev/sdc1 /boot vfat rw 0 0
overlay /var/lib/docker/overlay2/x/merged overlay rw 0 0
server:/export /mnt/nfs nfs4 rw 0 0
`

func TestCollectDisksMultipleMounts(t *testing.T) {
	usage := map[string]FSUsage{
		"/":              {Blocks: 1000, BFree: 400, BAvail: 350, BlockSize: 4096},
		"/mnt/data disk": {Blocks: 2000, BFree: 1000, BAvail: 1000, BlockSize: 4096},
		"/boot":          {Blocks: 100, BFree: 90, BAvail: 90, BlockSize: 1024},
		"/mnt/nfs":       {Blocks: 5000, BFree: 2500, BAvail: 2500, BlockSize: 4096},
	}
	statfs := func(p string) (FSUsage, error) {
		u, ok := usage[p]
		if !ok {
			return FSUsage{}, errors.New("unexpected statfs " + p)
		}
		return u, nil
	}
	d := CollectDisks(ParseMounts(strings.NewReader(mounts)), "", statfs)
	if len(d) != 4 {
		t.Fatalf("want 4 disks (pseudo fs, overlay and bind mount excluded), got %d: %+v", len(d), d)
	}
	got := map[string]Disk{}
	for _, x := range d {
		got[x.MountPoint] = x
	}
	root := got["/"]
	if root.TotalBytes != 1000*4096 || root.UsedBytes != 600*4096 || root.AvailableBytes != 350*4096 || root.FSType != "ext4" {
		t.Fatalf("root wrong %+v", root)
	}
	// df semantics: 600/(600+350)
	if root.UsedPercent != 63.16 {
		t.Fatalf("root pct want 63.16 got %v", root.UsedPercent)
	}
	if got["/mnt/data disk"].UsedPercent != 50 {
		t.Fatalf("escaped mount wrong %+v", got["/mnt/data disk"])
	}
	if _, ok := got["/var/lib/docker/bind"]; ok {
		t.Fatal("bind mount double counted")
	}
}

func TestCollectDisksHostRoot(t *testing.T) {
	var seen []string
	CollectDisks([]Mount{{"/dev/sda1", "/", "ext4"}}, "/host", func(p string) (FSUsage, error) {
		seen = append(seen, p)
		return FSUsage{Blocks: 1, BlockSize: 1}, nil
	})
	if len(seen) != 1 || seen[0] != "/host" {
		t.Fatalf("host root not applied: %v", seen)
	}
}

const netdev1 = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 1000000 1000 1 0 0 0 0 0 500000 800 2 0 0 0 0 0
`
const netdev2 = `    lo: 9000 90 0 0 0 0 0 0 9000 90 0 0 0 0 0 0
  eth0: 11000000 2000 1 0 0 0 0 0 2500000 1800 2 0 0 0 0 0
`

func TestNetworkThroughput(t *testing.T) {
	var s NetSampler
	t0 := time.Unix(1000, 0)
	n := s.Sample(ParseNetDev(strings.NewReader(netdev1)), map[string]IfaceInfo{"eth0": {Addresses: []string{"10.0.0.2/24"}, Up: true}, "lo": {Virtual: true}}, t0)
	if n.RateValid || n.RxBytesPerSec != 0 {
		t.Fatalf("first sample must have no rate: %+v", n)
	}
	eth := n.Interfaces[0]
	if eth.Name != "eth0" || eth.RxBytes != 1000000 || eth.TxPackets != 800 || eth.RxErrors != 1 || eth.TxErrors != 2 || eth.Addresses[0] != "10.0.0.2/24" {
		t.Fatalf("counters wrong %+v", eth)
	}
	n = s.Sample(ParseNetDev(strings.NewReader(netdev2)), nil, t0.Add(10*time.Second))
	if !n.RateValid {
		t.Fatal("second sample should be valid")
	}
	// eth0 rx +10MB/10s = 1MB/s, tx +2MB/10s = 200KB/s; loopback excluded from totals
	if n.RxBytesPerSec != 1000000 || n.TxBytesPerSec != 200000 {
		t.Fatalf("totals wrong rx=%v tx=%v", n.RxBytesPerSec, n.TxBytesPerSec)
	}
	// counter reset
	n = s.Sample(ParseNetDev(strings.NewReader(netdev1)), nil, t0.Add(20*time.Second))
	if n.RxBytesPerSec != 0 || n.TxBytesPerSec != 0 {
		t.Fatalf("reset must yield 0, got %+v", n)
	}
}

func TestSystemParsers(t *testing.T) {
	l1, l5, l15, err := ParseLoadavg("0.50 1.25 2.00 1/123 4567\n")
	if err != nil || l1 != 0.5 || l5 != 1.25 || l15 != 2 {
		t.Fatalf("loadavg %v %v %v %v", l1, l5, l15, err)
	}
	up, err := ParseUptime("12345.67 99999.00\n")
	if err != nil || up != 12345 {
		t.Fatalf("uptime %v %v", up, err)
	}
	if m := ParseCPUModel(strings.NewReader("processor\t: 0\nmodel name\t: AMD EPYC 7B13\n")); m != "AMD EPYC 7B13" {
		t.Fatalf("cpu model %q", m)
	}
	if o := ParseOSRelease(strings.NewReader("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")); o != "Ubuntu 24.04 LTS" {
		t.Fatalf("os %q", o)
	}
}

func TestCPUBreakdownAndIOWaitDecrease(t *testing.T) {
	prev := CPUTimes{User: 100, Nice: 0, System: 50, Idle: 800, IOWait: 50, Steal: 0}
	// +40 user, +10 nice, +20 system, +10 irq, +100 idle, +10 iowait, +10 steal = 200
	cur := CPUTimes{User: 140, Nice: 10, System: 70, IRQ: 10, Idle: 900, IOWait: 60, Steal: 10}
	out, ok := cpuFrom(CPUStat{Total: prev}, CPUStat{Total: cur})
	if !ok {
		t.Fatal("expected valid delta")
	}
	if out.UsagePercent != 45 || out.UserPercent != 25 || out.SystemPercent != 15 || out.IOWaitPercent != 5 || out.StealPercent != 5 || out.IdlePercent != 50 {
		t.Fatalf("breakdown wrong: %+v", out)
	}
	// iowait going backwards on SMP must not be treated as a reset.
	cur2 := cur
	cur2.User += 100
	cur2.Idle += 100
	cur2.IOWait -= 5
	if p, ok := Utilization(cur, cur2); !ok || p != 50 {
		t.Fatalf("iowait decrease: want 50%% ok, got %v ok=%v", p, ok)
	}
}

func TestCPUSamplerRebaselinesOnReboot(t *testing.T) {
	f := &fakeStat{seq: []CPUStat{
		stat("cpu 0 0 0 100 0 0 0 0\nbtime 1700000000\n"),
		stat("cpu 50 0 0 150 0 0 0 0\nbtime 1700000000\n"), // 50%
		// Reboot where new counters happen to exceed old ones: btime changes.
		stat("cpu 900 0 0 900 0 0 0 0\nbtime 1700100000\n"),
		stat("cpu 1000 0 0 1000 0 0 0 0\nbtime 1700100000\n"), // 50% vs new baseline
	}}
	s := NewCPUSampler(f.read, 0)
	s.sleep = func(time.Duration) {}
	for i, w := range []float64{50, 50} {
		c, err := s.Sample()
		if err != nil || c.UsagePercent != w {
			t.Fatalf("sample %d: want %v got %v err=%v", i, w, c.UsagePercent, err)
		}
	}
	if f.i != 4 {
		t.Fatalf("reboot should force a fresh baseline read, reads=%d", f.i)
	}
}

func TestCPUSamplerPerCoreHotplug(t *testing.T) {
	f := &fakeStat{seq: []CPUStat{
		stat("cpu 0 0 0 200 0 0 0 0\ncpu0 0 0 0 100 0 0 0 0\ncpu1 0 0 0 100 0 0 0 0\n"),
		stat("cpu 100 0 0 300 0 0 0 0\ncpu0 100 0 0 100 0 0 0 0\ncpu1 0 0 0 200 0 0 0 0\n"),
		stat("cpu 200 0 0 300 0 0 0 0\ncpu0 200 0 0 100 0 0 0 0\n"), // cpu1 offlined
	}}
	s := NewCPUSampler(f.read, 0)
	s.sleep = func(time.Duration) {}
	c, _ := s.Sample()
	if len(c.PerCore) != 2 || c.PerCore[0] != 100 || c.PerCore[1] != 0 || c.UsagePercent != 50 {
		t.Fatalf("per-core wrong %+v", c)
	}
	c, err := s.Sample()
	if err != nil || c.PerCore != nil || c.Cores != 1 || c.UsagePercent != 100 {
		t.Fatalf("hotplug: per-core must be omitted, got %+v err=%v", c, err)
	}
}

const netdevVirt1 = `    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
docker0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
vethab12: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
`
const netdevVirt2 = `    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
  eth0: 4000 40 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
docker0: 3000 30 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
vethab12: 3000 30 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
`

func TestNetworkTotalsExcludeVirtual(t *testing.T) {
	info := map[string]IfaceInfo{"eth0": {Up: true}, "docker0": {Virtual: true}, "vethab12": {Virtual: true}, "lo": {Virtual: true}}
	var s NetSampler
	t0 := time.Unix(0, 0)
	s.Sample(ParseNetDev(strings.NewReader(netdevVirt1)), info, t0)
	n := s.Sample(ParseNetDev(strings.NewReader(netdevVirt2)), info, t0.Add(2*time.Second))
	if n.TotalsScope != ScopePhysical || n.RxBytesPerSec != 2000 || n.TxBytesPerSec != 1000 || n.RxPacketsPerSec != 20 || n.IntervalSeconds != 2 {
		t.Fatalf("container bridge traffic must not be double counted: %+v", n)
	}
	// No physical NIC visible (container): fall back to all non-loopback.
	var c NetSampler
	only := map[string]IfaceInfo{"vethab12": {Virtual: true}, "lo": {Virtual: true}}
	c.Sample(map[string]NetCounters{"vethab12": {}, "lo": {}}, only, t0)
	n = c.Sample(map[string]NetCounters{"vethab12": {RxBytes: 100}, "lo": {RxBytes: 999}}, only, t0.Add(time.Second))
	if n.TotalsScope != ScopeAllNonLoopback || n.RxBytesPerSec != 100 {
		t.Fatalf("fallback totals wrong: %+v", n)
	}
}

func TestIsVirtualInterfaceHeuristic(t *testing.T) {
	for name, want := range map[string]bool{"eth0": false, "ens3": false, "enp0s31f6": false, "docker0": true, "veth1a2b": true, "br-12ab": true, "lo": true, "wg0": true} {
		if got := IsVirtualInterface("", name); got != want {
			t.Errorf("%s: want virtual=%v", name, want)
		}
	}
}

func TestIsVirtualInterfaceSysfs(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"class/net/eth0", "class/net/br0", "devices/virtual/net/br0"} {
		if err := os.MkdirAll(filepath.Join(root, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if IsVirtualInterface(root, "eth0") || !IsVirtualInterface(root, "br0") {
		t.Fatal("sysfs classification wrong")
	}
}
