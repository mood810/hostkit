package metrics

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CPUTimes holds the cumulative jiffy counters of one "cpu" line in /proc/stat.
type CPUTimes struct {
	User, Nice, System, Idle, IOWait, IRQ, SoftIRQ, Steal uint64
}

// Total returns all accounted time. Guest/guest_nice are already included in
// user/nice by the kernel, so they are intentionally not added again.
func (t CPUTimes) Total() uint64 {
	return t.User + t.Nice + t.System + t.Idle + t.IOWait + t.IRQ + t.SoftIRQ + t.Steal
}

// IdleAll is time the CPU did no work: idle plus waiting on I/O.
func (t CPUTimes) IdleAll() uint64 { return t.Idle + t.IOWait }

// CPUStat is one parsed snapshot of /proc/stat.
type CPUStat struct {
	Total CPUTimes
	Cores []CPUTimes
	// BootTime is the "btime" line (seconds since epoch), 0 when absent.
	BootTime int64
}

// ParseProcStat parses /proc/stat content.
func ParseProcStat(r io.Reader) (CPUStat, error) {
	var st CPUStat
	found := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		switch {
		case f[0] == "cpu":
			t, err := parseCPUFields(f[1:])
			if err != nil {
				return st, err
			}
			st.Total, found = t, true
		case strings.HasPrefix(f[0], "cpu"):
			t, err := parseCPUFields(f[1:])
			if err != nil {
				return st, err
			}
			st.Cores = append(st.Cores, t)
		case f[0] == "btime" && len(f) > 1:
			st.BootTime, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if err := sc.Err(); err != nil {
		return st, err
	}
	if !found {
		return st, fmt.Errorf("/proc/stat: aggregate cpu line not found")
	}
	return st, nil
}

func parseCPUFields(f []string) (CPUTimes, error) {
	if len(f) < 4 {
		return CPUTimes{}, fmt.Errorf("/proc/stat: too few cpu fields")
	}
	v := make([]uint64, 8)
	for i := 0; i < len(v) && i < len(f); i++ {
		n, err := strconv.ParseUint(f[i], 10, 64)
		if err != nil {
			return CPUTimes{}, fmt.Errorf("/proc/stat: %w", err)
		}
		v[i] = n
	}
	return CPUTimes{v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]}, nil
}

// sub is a saturating subtraction for per-field counter deltas.
func sub(cur, prev uint64) uint64 {
	if cur < prev {
		return 0
	}
	return cur - prev
}

// CPUDelta is the time spent in each state between two samples, in jiffies.
type CPUDelta struct {
	User, System, Idle, IOWait, Steal, Total uint64
}

// Delta computes per-state time between two samples. ok is false when the
// aggregate counters went backwards (reboot / counter reset) or no time
// elapsed; the caller must then take a fresh baseline.
//
// Individual fields are subtracted with saturation: the kernel documents that
// iowait in particular can decrease between reads on SMP systems, which must
// not be mistaken for a reboot or produce negative utilization.
func Delta(prev, cur CPUTimes) (CPUDelta, bool) {
	if cur.Total() < prev.Total() {
		return CPUDelta{}, false
	}
	d := CPUDelta{
		User:   sub(cur.User, prev.User) + sub(cur.Nice, prev.Nice),
		System: sub(cur.System, prev.System) + sub(cur.IRQ, prev.IRQ) + sub(cur.SoftIRQ, prev.SoftIRQ),
		Idle:   sub(cur.Idle, prev.Idle),
		IOWait: sub(cur.IOWait, prev.IOWait),
		Steal:  sub(cur.Steal, prev.Steal),
	}
	d.Total = d.User + d.System + d.Idle + d.IOWait + d.Steal
	if d.Total == 0 {
		return d, false
	}
	return d, true
}

// Utilization returns the busy percentage between two snapshots: everything
// except idle and iowait. ok is false on counter reset or zero elapsed time.
func Utilization(prev, cur CPUTimes) (pct float64, ok bool) {
	d, ok := Delta(prev, cur)
	if !ok {
		return 0, false
	}
	return share(d.Total-d.Idle-d.IOWait, d.Total), true
}

func share(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return clampPct(float64(part) / float64(total) * 100)
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return round2(v)
}

// CPU is the reported CPU section. UsagePercent is total utilization
// (100 - idle - iowait). The breakdown fields add up to ~100 together with
// IdlePercent.
type CPU struct {
	UsagePercent  float64   `json:"usage_percent"`
	UserPercent   float64   `json:"user_percent"`
	SystemPercent float64   `json:"system_percent"`
	IOWaitPercent float64   `json:"iowait_percent"`
	StealPercent  float64   `json:"steal_percent"`
	IdlePercent   float64   `json:"idle_percent"`
	PerCore       []float64 `json:"per_core_percent,omitempty"`
	Cores         int       `json:"cores"`
	// SampleSeconds is the wall-clock length of the measured interval.
	SampleSeconds float64 `json:"sample_seconds"`
}

// CPUSampler computes utilization from consecutive /proc/stat samples.
type CPUSampler struct {
	mu    sync.Mutex
	read  func() (CPUStat, error)
	sleep func(time.Duration)
	now   func() time.Time
	prime time.Duration
	prev  *CPUStat
	at    time.Time
}

// NewCPUSampler creates a sampler reading through read. prime is the delay
// used to take a second sample when no valid baseline exists, so the first
// report is never a meaningless 0%.
func NewCPUSampler(read func() (CPUStat, error), prime time.Duration) *CPUSampler {
	return &CPUSampler{read: read, sleep: time.Sleep, now: time.Now, prime: prime}
}

// rebooted reports whether two samples come from different boots. btime can
// jitter by a second when the clock is adjusted, so small drifts are ignored.
func rebooted(prev, cur CPUStat) bool {
	if prev.BootTime == 0 || cur.BootTime == 0 {
		return false
	}
	d := cur.BootTime - prev.BootTime
	return d > 60 || d < -60
}

// Sample returns utilization since the previous call.
func (s *CPUSampler) Sample() (CPU, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.read()
	if err != nil {
		return CPU{}, err
	}
	now := s.now()
	if s.prev != nil && !rebooted(*s.prev, cur) {
		if out, ok := cpuFrom(*s.prev, cur); ok {
			out.SampleSeconds = round2(now.Sub(s.at).Seconds())
			s.prev, s.at = &cur, now
			return out, nil
		}
	}
	// No baseline, reboot, or counters reset: re-baseline now.
	base, baseAt := cur, now
	s.sleep(s.prime)
	cur, err = s.read()
	if err != nil {
		return CPU{}, err
	}
	now = s.now()
	s.prev, s.at = &cur, now
	out, ok := cpuFrom(base, cur)
	if !ok {
		return CPU{Cores: len(cur.Cores)}, fmt.Errorf("cpu counters did not advance")
	}
	out.SampleSeconds = round2(now.Sub(baseAt).Seconds())
	return out, nil
}

func cpuFrom(prev, cur CPUStat) (CPU, bool) {
	d, ok := Delta(prev.Total, cur.Total)
	if !ok {
		return CPU{}, false
	}
	out := CPU{
		UsagePercent:  share(d.Total-d.Idle-d.IOWait, d.Total),
		UserPercent:   share(d.User, d.Total),
		SystemPercent: share(d.System, d.Total),
		IOWaitPercent: share(d.IOWait, d.Total),
		StealPercent:  share(d.Steal, d.Total),
		IdlePercent:   share(d.Idle, d.Total),
		Cores:         len(cur.Cores),
	}
	// Per-core values are only meaningful when the set of online CPUs did not
	// change (CPU hotplug changes the number of cpuN lines).
	if len(prev.Cores) == len(cur.Cores) {
		out.PerCore = make([]float64, len(cur.Cores))
		for i := range cur.Cores {
			// An idle/offline core may not advance at all; report 0 for it.
			out.PerCore[i], _ = Utilization(prev.Cores[i], cur.Cores[i])
		}
	}
	return out, true
}
