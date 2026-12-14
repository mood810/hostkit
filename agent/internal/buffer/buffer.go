// Package buffer provides a dual-tier, crash-resilient FIFO queue for
// telemetry snapshots and operation reports with an in-memory ring and a
// bounded 0600 O_NOFOLLOW disk spill file.
package buffer

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSpillPath is the default location for offline telemetry/report spills.
	DefaultSpillPath = "/var/lib/edge-dhibix/telemetry.spill"
	// DefaultMaxDiskBytes enforces a 64 MiB strict cap on the spill file.
	DefaultMaxDiskBytes int64 = 64 << 20
	// DefaultMemoryCapacity bounds active in-memory items before spilling.
	DefaultMemoryCapacity = 240
)

var (
	ErrSymlink          = errors.New("refusing to follow symlink at spill path")
	ErrLoosePermissions = errors.New("spill file permissions must be 0600 or stricter")
)

// Kind identifies the payload queued inside a Record.
type Kind string

const (
	KindTelemetry Kind = "telemetry"
	KindOpReport  Kind = "op_report"
)

// Record represents a single queued telemetry sample or operation progress/final report.
type Record struct {
	Kind      Kind            `json:"kind"`
	TargetID  string          `json:"target_id,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// PermanentError wraps delivery failures that should drop the offending record
// rather than keeping it queued forever (for example HTTP 400/422 validation errors).
type PermanentError struct {
	Err error
}

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// IsPermanent reports whether err (or a wrapped error) is permanent.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// Config configures a SpillBuffer instance.
type Config struct {
	SpillPath      string
	MemoryCapacity int
	MaxDiskBytes   int64
}

// SpillBuffer pairs a bounded in-memory queue with an on-disk FIFO spill file.
// Unconsumed records from disk are always delivered before in-memory records.
type SpillBuffer struct {
	mu           sync.Mutex
	spillPath    string
	memCap       int
	maxDiskBytes int64
	mem          []Record
	disk         []Record
	diskBytes    int64
	notify       chan struct{}
	closed       bool

	Dropped int64
}

// DefaultSpillFile returns SPILL_FILE if set, otherwise DefaultSpillPath.
func DefaultSpillFile() string {
	if v := strings.TrimSpace(os.Getenv("SPILL_FILE")); v != "" {
		return v
	}
	return DefaultSpillPath
}

// New initializes a SpillBuffer and recovers any unconsumed records from disk in FIFO order.
func New(cfg Config) (*SpillBuffer, error) {
	path := strings.TrimSpace(cfg.SpillPath)
	if path == "" {
		path = DefaultSpillFile()
	}
	memCap := cfg.MemoryCapacity
	if memCap < 1 {
		memCap = DefaultMemoryCapacity
	}
	maxDisk := cfg.MaxDiskBytes
	if maxDisk <= 0 {
		maxDisk = DefaultMaxDiskBytes
	}

	b := &SpillBuffer{
		spillPath:    path,
		memCap:       memCap,
		maxDiskBytes: maxDisk,
		mem:          make([]Record, 0, memCap),
		notify:       make(chan struct{}, 1),
	}
	if err := b.recoverFromDisk(); err != nil {
		return nil, err
	}
	return b, nil
}

// Notify returns a channel signaled whenever new records are queued.
func (b *SpillBuffer) Notify() <-chan struct{} {
	return b.notify
}

func (b *SpillBuffer) signal() {
	select {
	case b.notify <- struct{}{}:
	default:
	}
}

// Push appends a record to memory, spilling to disk cleanly if memory is full.
func (b *SpillBuffer) Push(rec Record) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if b.closed {
		return b.appendDiskLocked([]Record{rec})
	}

	if len(b.mem) >= b.memCap {
		// Preserve FIFO order: flush oldest memory items to the disk tail first.
		flushCount := len(b.mem) / 2
		if flushCount < 1 {
			flushCount = len(b.mem)
		}
		if err := b.appendDiskLocked(b.mem[:flushCount]); err != nil {
			return err
		}
		b.mem = append([]Record(nil), b.mem[flushCount:]...)
	}

	b.mem = append(b.mem, rec)
	b.signal()
	return nil
}

// SpillMemory moves all active in-memory items to the disk spill file cleanly.
// Useful when the backend becomes unreachable or during graceful shutdown.
func (b *SpillBuffer) SpillMemory() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.mem) == 0 {
		return nil
	}
	if err := b.appendDiskLocked(b.mem); err != nil {
		return err
	}
	b.mem = b.mem[:0]
	return nil
}

// Close marks the buffer closed and flushes all active in-memory items to disk.
func (b *SpillBuffer) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	if len(b.mem) == 0 {
		return nil
	}
	if err := b.appendDiskLocked(b.mem); err != nil {
		return err
	}
	b.mem = b.mem[:0]
	return nil
}

// Len returns total unconsumed records (disk + memory).
func (b *SpillBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.disk) + len(b.mem)
}

// DiskLen returns the number of records currently persisted in the spill file.
func (b *SpillBuffer) DiskLen() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.disk)
}

// MemLen returns the number of records currently in memory.
func (b *SpillBuffer) MemLen() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.mem)
}

// Flush delivers queued records in strict FIFO order (disk first, then memory)
// up to limit items (<= 0 means no limit). On a retryable delivery failure, any
// in-memory records are spilled to disk so they survive crashes/restarts.
func (b *SpillBuffer) Flush(deliver func(Record) error, limit int) (sent int, err error) {
	diskDirty := false
	defer func() {
		if diskDirty {
			b.mu.Lock()
			_ = b.rewriteDiskLocked()
			b.mu.Unlock()
		}
	}()

	for limit <= 0 || sent < limit {
		b.mu.Lock()
		fromDisk := false
		var rec Record
		if len(b.disk) > 0 {
			rec = b.disk[0]
			fromDisk = true
		} else if len(b.mem) > 0 {
			rec = b.mem[0]
		} else {
			b.mu.Unlock()
			return sent, nil
		}
		b.mu.Unlock()

		dErr := deliver(rec)
		if dErr != nil && !IsPermanent(dErr) {
			// Backend is unreachable: ensure remaining in-memory items are persisted to disk.
			b.mu.Lock()
			if len(b.mem) > 0 {
				if !diskDirty {
					_ = b.appendDiskLocked(b.mem)
					b.mem = b.mem[:0]
				} else {
					b.disk = append(b.disk, b.mem...)
					b.mem = b.mem[:0]
				}
			}
			b.mu.Unlock()
			return sent, dErr
		}

		b.mu.Lock()
		if fromDisk {
			if len(b.disk) > 0 {
				lineBytes := recordLineSize(b.disk[0])
				b.disk = b.disk[1:]
				b.diskBytes -= lineBytes
				if b.diskBytes < 0 || len(b.disk) == 0 {
					b.diskBytes = 0
				}
				diskDirty = true
			}
		} else if len(b.mem) > 0 {
			b.mem = b.mem[1:]
		}
		b.mu.Unlock()

		if dErr == nil {
			sent++
		}
	}

	return sent, nil
}

func recordLineSize(rec Record) int64 {
	raw, err := json.Marshal(rec)
	if err != nil {
		return 0
	}
	return int64(len(raw) + 1)
}

func (b *SpillBuffer) ensureSpillDir() error {
	dir := filepath.Dir(b.spillPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if info, err := os.Lstat(b.spillPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrSymlink
		}
		if err := checkPermissions(info.Mode()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (b *SpillBuffer) recoverFromDisk() error {
	if err := b.ensureSpillDir(); err != nil {
		return err
	}
	f, err := openReadNoFollow(b.spillPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := checkPermissions(info.Mode()); err != nil {
		return err
	}

	reader := bufio.NewReader(io.LimitReader(f, b.maxDiskBytes+(1<<20)))
	var recovered []Record
	var totalBytes int64
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var rec Record
			if jErr := json.Unmarshal(trimmed, &rec); jErr == nil && rec.Kind != "" {
				sz := int64(len(trimmed) + 1)
				for len(recovered) > 0 && totalBytes+sz > b.maxDiskBytes {
					totalBytes -= recordLineSize(recovered[0])
					recovered = recovered[1:]
					b.Dropped++
				}
				if sz <= b.maxDiskBytes {
					recovered = append(recovered, rec)
					totalBytes += sz
				} else {
					b.Dropped++
				}
			}
			// Ignore malformed/truncated tail records created by hard crashes.
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	b.disk = recovered
	b.diskBytes = totalBytes
	return nil
}

func (b *SpillBuffer) appendDiskLocked(recs []Record) error {
	if len(recs) == 0 {
		return nil
	}
	if err := b.ensureSpillDir(); err != nil {
		return err
	}

	var toAppend []byte
	exceedsCap := false
	pendingBytes := b.diskBytes
	for _, r := range recs {
		raw, err := json.Marshal(r)
		if err != nil {
			continue
		}
		sz := int64(len(raw) + 1)
		if sz > b.maxDiskBytes {
			b.Dropped++
			continue
		}
		if pendingBytes+sz > b.maxDiskBytes {
			exceedsCap = true
		}
		b.disk = append(b.disk, r)
		pendingBytes += sz
		toAppend = append(toAppend, raw...)
		toAppend = append(toAppend, '\n')
	}

	if len(toAppend) == 0 && !exceedsCap {
		return nil
	}

	b.diskBytes = pendingBytes
	if exceedsCap {
		// Enforce FIFO rotation on disk by trimming oldest items and rewriting cleanly.
		for len(b.disk) > 0 && b.diskBytes > b.maxDiskBytes {
			b.diskBytes -= recordLineSize(b.disk[0])
			b.disk = b.disk[1:]
			b.Dropped++
		}
		if b.diskBytes < 0 {
			b.diskBytes = 0
		}
		return b.rewriteDiskLocked()
	}

	f, err := openAppendNoFollow0600(b.spillPath)
	if err != nil {
		return err
	}
	defer f.Close()

	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(toAppend); err != nil {
		return err
	}
	return f.Sync()
}

func (b *SpillBuffer) rewriteDiskLocked() error {
	if err := b.ensureSpillDir(); err != nil {
		return err
	}
	if len(b.disk) == 0 {
		err := os.Remove(b.spillPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	var buf bytes.Buffer
	var total int64
	for _, r := range b.disk {
		raw, err := json.Marshal(r)
		if err != nil {
			continue
		}
		buf.Write(raw)
		buf.WriteByte('\n')
		total += int64(len(raw) + 1)
	}
	b.diskBytes = total

	dir := filepath.Dir(b.spillPath)
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(b.spillPath)+".tmp."+hex.EncodeToString(rnd))
	f, err := openCreateExclusiveNoFollow0600(tmp)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if info, err := os.Lstat(b.spillPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if err := os.Rename(tmp, b.spillPath); err != nil {
		return fmt.Errorf("atomic spill replace: %w", err)
	}
	cleanup = false
	return nil
}
