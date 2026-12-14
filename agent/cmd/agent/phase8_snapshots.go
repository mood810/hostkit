package main

// Phase 8: ZFS, LVM and Btrfs snapshots. Fixed argument lists only; no shell.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

func init() {
	handlers["snapshot.create"] = runSnapshotCreate
	handlers["snapshot.rollback"] = runSnapshotRollback
	handlers["snapshot.delete"] = runSnapshotDelete
	handlers["snapshot.list"] = runSnapshotList
}

var snapVolumeRe = regexp.MustCompile(`^[A-Za-z0-9/][A-Za-z0-9_./:-]{0,254}$`)

type snapParams struct {
	SnapshotID  string `json:"snapshot_id"`
	Kind        string `json:"kind"`
	Provider    string `json:"provider"`
	Volume      string `json:"volume"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type snapListParams struct {
	Kind     string `json:"kind"`
	Provider string `json:"provider"`
}

func (p snapParams) valid() error {
	if !bkUUIDRe.MatchString(p.SnapshotID) || !bkNameRe.MatchString(p.Name) || !snapVolumeRe.MatchString(p.Volume) || strings.Contains(p.Volume, "..") {
		return errors.New("invalid parameters")
	}
	switch p.Provider {
	case "zfs", "lvm":
	case "btrfs":
		if !strings.HasPrefix(p.Volume, "/") {
			return errors.New("btrfs volume must be an absolute subvolume path")
		}
	default:
		return errors.New("unsupported snapshot provider")
	}
	return nil
}

// btrfsSnapDir is where read-only Btrfs snapshots of a subvolume live.
func btrfsSnapDir(vol string) string { return filepath.Join(filepath.Dir(vol), ".edgicode-snapshots") }

// lvmSnapVolume returns VG/name for an origin VG/LV.
func lvmSnapVolume(vol, name string) string { return filepath.Join(filepath.Dir(vol), name) }

// snapshotCommands returns the command(s) to run for an action.
func snapshotCommands(action string, p snapParams) ([][]string, error) {
	switch p.Provider + "." + action {
	case "zfs.create":
		return [][]string{{"zfs", "snapshot", p.Volume + "@" + p.Name}}, nil
	case "zfs.rollback":
		return [][]string{{"zfs", "rollback", "-r", p.Volume + "@" + p.Name}}, nil
	case "zfs.delete":
		return [][]string{{"zfs", "destroy", p.Volume + "@" + p.Name}}, nil
	case "lvm.create":
		return [][]string{{"lvcreate", "--size", "1G", "--snapshot", "--name", p.Name, p.Volume}}, nil
	case "lvm.rollback":
		return [][]string{{"lvconvert", "--merge", lvmSnapVolume(p.Volume, p.Name)}}, nil
	case "lvm.delete":
		return [][]string{{"lvremove", "-y", lvmSnapVolume(p.Volume, p.Name)}}, nil
	case "btrfs.create":
		dir := btrfsSnapDir(p.Volume)
		return [][]string{{"mkdir", "-p", dir}, {"btrfs", "subvolume", "snapshot", "-r", p.Volume, filepath.Join(dir, p.Name)}}, nil
	case "btrfs.rollback":
		// Keep the current state as <vol>.pre-rollback-<name>, then put a
		// writable copy of the snapshot in its place.
		bak := p.Volume + ".pre-rollback-" + p.Name
		return [][]string{{"mv", p.Volume, bak}, {"btrfs", "subvolume", "snapshot", filepath.Join(btrfsSnapDir(p.Volume), p.Name), p.Volume}}, nil
	case "btrfs.delete":
		return [][]string{{"btrfs", "subvolume", "delete", filepath.Join(btrfsSnapDir(p.Volume), p.Name)}}, nil
	}
	return nil, errors.New("unsupported snapshot action")
}

func snapshotAction(action string) handler {
	return func(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
		var p snapParams
		if err := bkDecode(params, &p); err != nil {
			return opResult{}, errors.New("invalid parameters")
		}
		if err := p.valid(); err != nil {
			return opResult{}, err
		}
		cmds, err := snapshotCommands(action, p)
		if err != nil {
			return opResult{}, err
		}
		var log []string
		for i, c := range cmds {
			if c[0] != "mkdir" && c[0] != "mv" && !lookPath(c[0]) {
				return opResult{}, fmt.Errorf("%s is not installed on this server", c[0])
			}
			pr(10+80*i/len(cmds), strings.Join(c, " "))
			out, err := privExec(ctx, privOpts{Combined: true}, c[0], c[1:]...)
			log = append(log, "$ "+strings.Join(c, " "), strings.TrimSpace(string(out)))
			if err != nil {
				return opResult{Output: limit(strings.Join(log, "\n"), 4000)}, fmt.Errorf("%s failed: %v", c[0], err)
			}
		}
		res := map[string]any{"action": action, "provider": p.Provider, "volume": p.Volume, "name": p.Name}
		if action == "create" {
			res["external_id"] = externalID(p)
		}
		return opResult{Output: limit(strings.Join(log, "\n"), 4000), Result: res}, nil
	}
}

func externalID(p snapParams) string {
	switch p.Provider {
	case "zfs":
		return p.Volume + "@" + p.Name
	case "lvm":
		return lvmSnapVolume(p.Volume, p.Name)
	}
	return filepath.Join(btrfsSnapDir(p.Volume), p.Name)
}

var (
	runSnapshotCreate   = snapshotAction("create")
	runSnapshotRollback = snapshotAction("rollback")
	runSnapshotDelete   = snapshotAction("delete")
)

type listedSnapshot struct {
	Provider  string `json:"provider"`
	Volume    string `json:"volume"`
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	Created   string `json:"created,omitempty"`
}

func parseZFSList(out []byte) []listedSnapshot {
	var r []listedSnapshot
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 2 {
			continue
		}
		vol, name, ok := strings.Cut(f[0], "@")
		if !ok {
			continue
		}
		s := listedSnapshot{Provider: "zfs", Volume: vol, Name: name}
		s.SizeBytes, _ = strconv.ParseInt(f[1], 10, 64)
		if len(f) > 2 {
			s.Created = f[2]
		}
		r = append(r, s)
	}
	return r
}

// parseLVSList parses `lvs --noheadings --units b --nosuffix -o vg_name,lv_name,origin,lv_size --separator ,`.
func parseLVSList(out []byte) []listedSnapshot {
	var r []listedSnapshot
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(strings.TrimSpace(sc.Text()), ",")
		if len(f) < 4 || strings.TrimSpace(f[2]) == "" {
			continue
		}
		s := listedSnapshot{Provider: "lvm", Volume: strings.TrimSpace(f[0]) + "/" + strings.TrimSpace(f[2]), Name: strings.TrimSpace(f[1])}
		s.SizeBytes, _ = strconv.ParseInt(strings.TrimSpace(f[3]), 10, 64)
		r = append(r, s)
	}
	return r
}

// parseBtrfsList parses `btrfs subvolume list -s <mount>` (path is the last field).
func parseBtrfsList(out []byte) []listedSnapshot {
	var r []listedSnapshot
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		p := f[len(f)-1]
		r = append(r, listedSnapshot{Provider: "btrfs", Volume: filepath.Dir(p), Name: filepath.Base(p)})
	}
	return r
}

func runSnapshotList(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p snapListParams
	if len(params) > 0 && string(params) != "null" {
		if err := bkDecode(params, &p); err != nil {
			return opResult{}, errors.New("invalid parameters")
		}
	}
	all := []listedSnapshot{}
	var notes []string
	want := func(x string) bool { return p.Provider == "" || p.Provider == x }
	if want("zfs") && lookPath("zfs") {
		if out, err := privExec(ctx, privOpts{}, "zfs", "list", "-H", "-p", "-t", "snapshot", "-o", "name,used,creation"); err == nil {
			all = append(all, parseZFSList(out)...)
		} else {
			notes = append(notes, "zfs: "+err.Error())
		}
	}
	if want("lvm") && lookPath("lvs") {
		if out, err := privExec(ctx, privOpts{}, "lvs", "--noheadings", "--units", "b", "--nosuffix", "-o", "vg_name,lv_name,origin,lv_size", "--separator", ","); err == nil {
			all = append(all, parseLVSList(out)...)
		} else {
			notes = append(notes, "lvm: "+err.Error())
		}
	}
	if want("btrfs") && lookPath("btrfs") {
		if out, err := privExec(ctx, privOpts{}, "btrfs", "subvolume", "list", "-s", "/"); err == nil {
			all = append(all, parseBtrfsList(out)...)
		}
	}
	return opResult{Output: fmt.Sprintf("%d snapshot(s) found", len(all)), Result: map[string]any{"snapshots": all, "notes": notes}}, nil
}
