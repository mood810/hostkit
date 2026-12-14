package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/edgicode/edge-dhibix/agent/internal/buffer"
)

func rep(sec int) Report { return Report{CollectedAt: time.Unix(int64(sec), 0).UTC()} }

func TestBacklogReplaysInOrderAfterOutage(t *testing.T) {
	b := NewBacklog(10)
	down := true
	var got []int64
	send := func(r Report) error {
		if down {
			return errors.New("connection refused")
		}
		got = append(got, r.CollectedAt.Unix())
		return nil
	}
	for i := 1; i <= 3; i++ {
		b.Push(rep(i))
		if _, err := b.Flush(send, 30); err == nil {
			t.Fatal("expected failure while API is down")
		}
	}
	if b.Len() != 3 {
		t.Fatalf("want 3 queued, got %d", b.Len())
	}
	down = false
	b.Push(rep(4))
	n, err := b.Flush(send, 30)
	if err != nil || n != 4 || b.Len() != 0 {
		t.Fatalf("flush: n=%d err=%v len=%d", n, err, b.Len())
	}
	for i, v := range []int64{1, 2, 3, 4} {
		if got[i] != v {
			t.Fatalf("out of order: %v", got)
		}
	}
}

func TestBacklogBoundedAndDropsPermanent(t *testing.T) {
	b := NewBacklog(2)
	for i := 1; i <= 5; i++ {
		b.Push(rep(i))
	}
	if b.Len() != 2 || b.Dropped != 3 {
		t.Fatalf("bound not enforced len=%d dropped=%d", b.Len(), b.Dropped)
	}
	// A permanently rejected (422) report is dropped, the next one delivered.
	calls := 0
	n, err := b.Flush(func(r Report) error {
		calls++
		if calls == 1 {
			return &permanentError{status: http.StatusUnprocessableEntity}
		}
		return nil
	}, 0)
	if err != nil || n != 1 || b.Len() != 0 {
		t.Fatalf("n=%d err=%v len=%d", n, err, b.Len())
	}
}

func TestBacklogFlushLimit(t *testing.T) {
	b := NewBacklog(100)
	for i := 0; i < 50; i++ {
		b.Push(rep(i))
	}
	n, _ := b.Flush(func(Report) error { return nil }, 30)
	if n != 30 || b.Len() != 20 {
		t.Fatalf("limit ignored: n=%d len=%d", n, b.Len())
	}
}

func TestRetryableStatus(t *testing.T) {
	for code, want := range map[int]bool{400: false, 413: false, 422: false, 401: true, 429: true, 500: true, 503: true} {
		if retryable(code) != want {
			t.Errorf("%d: want retryable=%v", code, want)
		}
	}
}

func TestBacklogSpillRecoveryAndMixedOrder(t *testing.T) {
	spillPath := filepath.Join(t.TempDir(), "telemetry.spill")
	sb1, err := buffer.New(buffer.Config{SpillPath: spillPath, MemoryCapacity: 10, MaxDiskBytes: 1 << 20})
	if err != nil {
		t.Fatalf("buffer.New: %v", err)
	}
	b1 := NewBacklogWithSpill(sb1)
	b1.Push(rep(10))
	if err := sb1.Push(buffer.Record{
		Kind:      buffer.KindOpReport,
		TargetID:  "op-9",
		Payload:   json.RawMessage(`{"status":"succeeded"}`),
		CreatedAt: time.Unix(11, 0).UTC(),
	}); err != nil {
		t.Fatalf("push op report: %v", err)
	}
	if err := b1.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	sb2, err := buffer.New(buffer.Config{SpillPath: spillPath, MemoryCapacity: 10, MaxDiskBytes: 1 << 20})
	if err != nil {
		t.Fatalf("recover buffer.New: %v", err)
	}
	b2 := NewBacklogWithSpill(sb2)
	if b2.Len() != 2 {
		t.Fatalf("expected 2 recovered records, got %d", b2.Len())
	}

	var seq []string
	n, err := b2.FlushAll(
		func(r Report) error {
			seq = append(seq, "telemetry")
			return nil
		},
		func(id string, _ json.RawMessage) error {
			seq = append(seq, "op:"+id)
			return nil
		},
		0,
	)
	if err != nil || n != 2 || b2.Len() != 0 {
		t.Fatalf("flush recovered: n=%d err=%v len=%d", n, err, b2.Len())
	}
	if len(seq) != 2 || seq[0] != "telemetry" || seq[1] != "op:op-9" {
		t.Fatalf("unexpected FIFO order: %v", seq)
	}
}
