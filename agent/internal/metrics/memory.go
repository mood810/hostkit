package metrics

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// Memory is physical RAM. Used = Total - Available (MemAvailable), which is
// the kernel's estimate of memory usable without swapping. Free is MemFree,
// the strictly unused pages, and is NOT the same as available.
type Memory struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	FreeBytes      uint64  `json:"free_bytes"`
	CachedBytes    uint64  `json:"cached_bytes"`
	BuffersBytes   uint64  `json:"buffers_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// Swap is reported separately from physical memory.
type Swap struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// ParseMeminfo parses /proc/meminfo into memory and swap sections.
func ParseMeminfo(r io.Reader) (Memory, Swap, error) {
	v := map[string]uint64{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		if len(f) >= 3 && f[2] == "kB" {
			n *= 1024
		}
		v[strings.TrimSuffix(f[0], ":")] = n
	}
	if err := sc.Err(); err != nil {
		return Memory{}, Swap{}, err
	}
	total, ok := v["MemTotal"]
	if !ok || total == 0 {
		return Memory{}, Swap{}, fmt.Errorf("/proc/meminfo: MemTotal missing")
	}
	avail, ok := v["MemAvailable"]
	if !ok {
		// Kernels < 3.14 lack MemAvailable; approximate as the kernel used to.
		avail = v["MemFree"] + v["Buffers"] + v["Cached"] + v["SReclaimable"] - v["Shmem"]
	}
	if avail > total {
		avail = total
	}
	m := Memory{
		TotalBytes:     total,
		AvailableBytes: avail,
		UsedBytes:      total - avail,
		FreeBytes:      v["MemFree"],
		CachedBytes:    v["Cached"] + v["SReclaimable"],
		BuffersBytes:   v["Buffers"],
	}
	m.UsedPercent = pct(m.UsedBytes, m.TotalBytes)

	s := Swap{TotalBytes: v["SwapTotal"], AvailableBytes: v["SwapFree"]}
	if s.AvailableBytes > s.TotalBytes {
		s.AvailableBytes = s.TotalBytes
	}
	s.UsedBytes = s.TotalBytes - s.AvailableBytes
	s.UsedPercent = pct(s.UsedBytes, s.TotalBytes)
	return m, s, nil
}

func pct(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return clampPct(float64(part) / float64(whole) * 100)
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
