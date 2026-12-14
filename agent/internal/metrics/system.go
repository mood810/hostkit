package metrics

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// System holds host identity, load and uptime.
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

// ParseLoadavg parses /proc/loadavg.
func ParseLoadavg(s string) (l1, l5, l15 float64, err error) {
	f := strings.Fields(s)
	if len(f) < 3 {
		return 0, 0, 0, fmt.Errorf("/proc/loadavg: unexpected format")
	}
	if l1, err = strconv.ParseFloat(f[0], 64); err != nil {
		return
	}
	if l5, err = strconv.ParseFloat(f[1], 64); err != nil {
		return
	}
	l15, err = strconv.ParseFloat(f[2], 64)
	return
}

// ParseUptime parses /proc/uptime and returns whole seconds since boot.
func ParseUptime(s string) (uint64, error) {
	f := strings.Fields(s)
	if len(f) < 1 {
		return 0, fmt.Errorf("/proc/uptime: unexpected format")
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0, err
	}
	return uint64(v), nil
}

// ParseCPUModel returns the first "model name" (x86) or "Model"/"Processor" (ARM).
func ParseCPUModel(r io.Reader) string {
	sc := bufio.NewScanner(r)
	fallback := ""
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "model name":
			return v
		case "Model", "Processor", "cpu model":
			if fallback == "" {
				fallback = v
			}
		}
	}
	return fallback
}

// ParseOSRelease returns PRETTY_NAME from /etc/os-release.
func ParseOSRelease(r io.Reader) string {
	sc := bufio.NewScanner(r)
	name := ""
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		if k == "PRETTY_NAME" {
			return v
		}
		if k == "NAME" {
			name = v
		}
	}
	return name
}

func sortStrings(s []string) { sort.Strings(s) }
