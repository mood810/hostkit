package buffer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func makeTestRec(seq int) Record {
	raw, _ := json.Marshal(map[string]int{"seq": seq})
	return Record{
		Kind:      KindTelemetry,
		Payload:   raw,
		CreatedAt: time.Unix(1700000000+int64(seq), 0).UTC(),
	}
}

func decodeSeq(t *testing.T, r Record) int {
	t.Helper()
	var m map[string]int
	if err := json.Unmarshal(r.Payload, &m); err != nil {
		t.Fatalf("unmarshal seq: %v", err)
	}
	return m["seq"]
}

func TestMemoryToDiskSpillOnCapacityAndFailure(t *testing.T) {
	spillPath := filepath.Join(t.TempDir(), "telemetry.spill")
	b, err := New(Config{
		SpillPath:      spillPath,
		MemoryCapacity: 3,
		MaxDiskBytes:   1 << 20,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Push 5 items into memory capacity 3 -> oldest items spill to disk automatically.
	for i := 1; i <= 5; i++ {
		if err := b.Push(makeTestRec(i)); err != nil {
			t.Fatalf("Push(%d): %v", i, err)
		}
	}
	if b.Len() != 5 || b.DiskLen() == 0 {
		t.Fatalf("expected spill to disk, total=%d disk=%d mem=%d", b.Len(), b.DiskLen(), b.MemLen())
	}

	// Simulate backend unreachable -> remaining memory items spill safely to disk.
	errDown := errors.New("connection refused")
	_, fErr := b.Flush(func(Record) error { return errDown }, 10)
	if !errors.Is(fErr, errDown) {
		t.Fatalf("expected connection refused, got %v", fErr)
	}
	if b.MemLen() != 0 || b.DiskLen() != 5 {
		t.Fatalf("expected all items spilled to disk on outage, mem=%d disk=%d", b.MemLen(), b.DiskLen())
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(spillPath)
		if err != nil {
			t.Fatalf("Stat spill: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
		}
	}

	var delivered []int
	n, err := b.Flush(func(r Record) error {
		delivered = append(delivered, decodeSeq(t, r))
		return nil
	}, 0)
	if err != nil || n != 5 || b.Len() != 0 {
		t.Fatalf("drain failed: n=%d err=%v len=%d", n, err, b.Len())
	}
	for i, want := range []int{1, 2, 3, 4, 5} {
		if delivered[i] != want {
			t.Fatalf("FIFO order violated: got %v", delivered)
		}
	}
}

func TestCrashRecoveryAndGracefulShutdown(t *testing.T) {
	spillPath := filepath.Join(t.TempDir(), "telemetry.spill")

	// Session 1 queues records and closes (SIGINT/SIGTERM shutdown flush).
	b1, err := New(Config{SpillPath: spillPath, MemoryCapacity: 10, MaxDiskBytes: 1 << 20})
	if err != nil {
		t.Fatalf("New b1: %v", err)
	}
	for i := 1; i <= 4; i++ {
		if err := b1.Push(makeTestRec(i)); err != nil {
			t.Fatalf("Push(%d): %v", i, err)
		}
	}
	if err := b1.Close(); err != nil {
		t.Fatalf("Close b1: %v", err)
	}

	// Simulate an interrupted trailing line appended before abrupt crash.
	f, err := os.OpenFile(spillPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	_, _ = f.WriteString(`{"kind":"telemetry","truncated`)
	_ = f.Close()

	// Session 2 starts fresh and reloads unconsumed items in FIFO order before new telemetry.
	b2, err := New(Config{SpillPath: spillPath, MemoryCapacity: 10, MaxDiskBytes: 1 << 20})
	if err != nil {
		t.Fatalf("New b2: %v", err)
	}
	if b2.DiskLen() != 4 {
		t.Fatalf("expected 4 recovered disk records, got %d", b2.DiskLen())
	}
	if err := b2.Push(makeTestRec(5)); err != nil {
		t.Fatalf("Push(5): %v", err)
	}

	var got []int
	_, err = b2.Flush(func(r Record) error {
		got = append(got, decodeSeq(t, r))
		return nil
	}, 0)
	if err != nil {
		t.Fatalf("Flush b2: %v", err)
	}
	for i, want := range []int{1, 2, 3, 4, 5} {
		if i >= len(got) || got[i] != want {
			t.Fatalf("recovery FIFO mismatch: got=%v", got)
		}
	}
}

func TestDiskCapFIFORotation(t *testing.T) {
	spillPath := filepath.Join(t.TempDir(), "telemetry.spill")
	b, err := New(Config{
		SpillPath:      spillPath,
		MemoryCapacity: 1,
		MaxDiskBytes:   450,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for i := 1; i <= 10; i++ {
		if err := b.Push(makeTestRec(i)); err != nil {
			t.Fatalf("Push(%d): %v", i, err)
		}
	}
	if err := b.SpillMemory(); err != nil {
		t.Fatalf("SpillMemory: %v", err)
	}

	info, err := os.Stat(spillPath)
	if err != nil {
		t.Fatalf("Stat spill: %v", err)
	}
	if info.Size() > 450 {
		t.Fatalf("disk cap exceeded: size=%d max=450", info.Size())
	}
	if b.Dropped == 0 {
		t.Fatal("expected oldest records to be rotated/dropped under disk cap")
	}

	var remaining []int
	_, _ = b.Flush(func(r Record) error {
		remaining = append(remaining, decodeSeq(t, r))
		return nil
	}, 0)
	if len(remaining) == 0 || remaining[len(remaining)-1] != 10 {
		t.Fatalf("expected newest records retained in FIFO order, got %v", remaining)
	}
}

func TestSpillRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlinks test")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	_ = os.WriteFile(target, []byte("x"), 0o600)
	link := filepath.Join(dir, "telemetry.spill")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := New(Config{SpillPath: link}); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink, got %v", err)
	}
}
