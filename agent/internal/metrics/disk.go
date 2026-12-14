package metrics

import (
	"bufio"
	"io"
	"path/filepath"
	"sort"
	"strings"
)

// Mount is one line of /proc/self/mounts.
type Mount struct {
	Device, MountPoint, FSType string
}

// Disk is the usage of one mounted filesystem.
type Disk struct {
	Device         string  `json:"device"`
	MountPoint     string  `json:"mount_point"`
	FSType         string  `json:"fs_type"`
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// FSUsage is the raw result of statfs for one mount point.
type FSUsage struct {
	Blocks, BFree, BAvail uint64
	BlockSize             uint64
}

// pseudoFS are virtual/temporary filesystems that never represent disk space.
var pseudoFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "tmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "securityfs": true, "pstore": true, "debugfs": true,
	"tracefs": true, "configfs": true, "fusectl": true, "mqueue": true, "hugetlbfs": true,
	"bpf": true, "autofs": true, "binfmt_misc": true, "rpc_pipefs": true, "nsfs": true,
	"ramfs": true, "squashfs": true, "overlay": true, "efivarfs": true, "selinuxfs": true,
	"fuse.lxcfs": true, "fuse.gvfsd-fuse": true, "fuse.portal": true, "devfs": true, "iso9660": true,
	"erofs": true, "cramfs": true, "udf": true,
}

// networkFS have no /dev device but do represent real storage.
var networkFS = map[string]bool{"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "zfs": true, "fuse.sshfs": true, "ceph": true, "glusterfs": true}

// ParseMounts parses /proc/self/mounts, unescaping octal sequences (\040 etc.).
func ParseMounts(r io.Reader) []Mount {
	var out []Mount
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		out = append(out, Mount{Device: unescape(f[0]), MountPoint: unescape(f[1]), FSType: f[2]})
	}
	return out
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOct(s[i+1]) && isOct(s[i+2]) && isOct(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOct(c byte) bool { return c >= '0' && c <= '7' }

// RelevantMounts drops pseudo filesystems and keeps one mount per device, so
// bind mounts and repeated mounts of the same device are not double counted.
// For a device mounted several times the shortest mount path wins ("/" over
// "/var/lib/docker/...").
func RelevantMounts(ms []Mount) []Mount {
	best := map[string]Mount{}
	for _, m := range ms {
		if pseudoFS[m.FSType] {
			continue
		}
		if !strings.HasPrefix(m.Device, "/") && !networkFS[m.FSType] {
			continue
		}
		key := m.Device
		if cur, ok := best[key]; !ok || len(m.MountPoint) < len(cur.MountPoint) {
			best[key] = m
		}
	}
	out := make([]Mount, 0, len(best))
	for _, m := range best {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MountPoint < out[j].MountPoint })
	return out
}

// CollectDisks stats each relevant mount. hostRoot prefixes paths when the
// agent runs in a container with the host filesystem mounted (e.g. /host).
func CollectDisks(ms []Mount, hostRoot string, statfs func(path string) (FSUsage, error)) []Disk {
	disks := []Disk{}
	seen := map[[2]uint64]bool{}
	for _, m := range RelevantMounts(ms) {
		path := m.MountPoint
		if hostRoot != "" && hostRoot != "/" {
			path = filepath.Join(hostRoot, m.MountPoint)
		}
		u, err := statfs(path)
		if err != nil || u.Blocks == 0 {
			continue
		}
		d := DiskFromUsage(m, u)
		// Different device names for the same filesystem (e.g. btrfs subvolumes)
		// share identical totals and free counts; count them once.
		sig := [2]uint64{d.TotalBytes, u.BFree}
		if seen[sig] {
			continue
		}
		seen[sig] = true
		disks = append(disks, d)
	}
	return disks
}

// DiskFromUsage converts statfs counters the same way df does: used excludes
// reserved blocks, and percentage is used / (used + available-to-users).
func DiskFromUsage(m Mount, u FSUsage) Disk {
	total := u.Blocks * u.BlockSize
	free := u.BFree * u.BlockSize
	avail := u.BAvail * u.BlockSize
	used := total - free
	d := Disk{Device: m.Device, MountPoint: m.MountPoint, FSType: m.FSType, TotalBytes: total, UsedBytes: used, AvailableBytes: avail}
	d.UsedPercent = pct(used, used+avail)
	return d
}
