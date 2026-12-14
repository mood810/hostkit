package main

import (
	"strings"
	"testing"
)

const tid = "11111111-2222-3333-4444-555555555555"

func TestSnapshotHandlersRegistered(t *testing.T) {
	for _, op := range []string{"snapshot.create", "snapshot.rollback", "snapshot.delete", "snapshot.list"} {
		if handlers[op] == nil {
			t.Errorf("%s not registered", op)
		}
	}
}

func TestSnapParamsValidation(t *testing.T) {
	bad := []snapParams{
		{SnapshotID: "x", Provider: "zfs", Volume: "tank/data", Name: "s1"},
		{SnapshotID: tid, Provider: "zfs", Volume: "tank/../etc", Name: "s1"},
		{SnapshotID: tid, Provider: "zfs", Volume: "tank/data", Name: "s1;rm"},
		{SnapshotID: tid, Provider: "btrfs", Volume: "relative", Name: "s1"},
		{SnapshotID: tid, Provider: "ntfs", Volume: "tank", Name: "s1"},
	}
	for i, p := range bad {
		if p.valid() == nil {
			t.Errorf("case %d: expected rejection", i)
		}
	}
	if err := (snapParams{SnapshotID: tid, Provider: "lvm", Volume: "vg0/root", Name: "pre-upgrade"}).valid(); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotCommands(t *testing.T) {
	cases := map[string]string{
		"zfs.create":   "zfs snapshot tank/data@s1",
		"zfs.rollback": "zfs rollback -r tank/data@s1",
		"zfs.delete":   "zfs destroy tank/data@s1",
		"lvm.rollback": "lvconvert --merge vg0/s1",
		"lvm.delete":   "lvremove -y vg0/s1",
		"btrfs.delete": "btrfs subvolume delete /mnt/.edgicode-snapshots/s1",
	}
	vols := map[string]string{"zfs": "tank/data", "lvm": "vg0/root", "btrfs": "/mnt/data"}
	for k, want := range cases {
		prov, action, _ := strings.Cut(k, ".")
		cmds, err := snapshotCommands(action, snapParams{Provider: prov, Volume: vols[prov], Name: "s1"})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(cmds[len(cmds)-1], " "); got != want {
			t.Errorf("%s: got %q want %q", k, got, want)
		}
	}
}

func TestParseSnapshotLists(t *testing.T) {
	z := parseZFSList([]byte("tank/data@s1\t1024\t1700000000\nbad line\n"))
	if len(z) != 1 || z[0].Volume != "tank/data" || z[0].Name != "s1" || z[0].SizeBytes != 1024 {
		t.Fatalf("zfs: %+v", z)
	}
	l := parseLVSList([]byte("  vg0,snap1,root,2048\n  vg0,root,,9999\n"))
	if len(l) != 1 || l[0].Volume != "vg0/root" || l[0].Name != "snap1" || l[0].SizeBytes != 2048 {
		t.Fatalf("lvm: %+v", l)
	}
	b := parseBtrfsList([]byte("ID 257 gen 10 cgen 9 top level 5 otime 2026-01-01 10:00:00 path .edgicode-snapshots/s1\n"))
	if len(b) != 1 || b[0].Name != "s1" {
		t.Fatalf("btrfs: %+v", b)
	}
}
