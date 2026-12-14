package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/edgicode/edge-dhibix/agent/internal/buffer"
)

// permanentError marks an API rejection that retrying cannot fix (invalid
// payload). Authentication failures are NOT permanent: the operator may fix
// the token, so those reports are kept and retried.
type permanentError struct{ status int }

func (e *permanentError) Error() string { return http.StatusText(e.status) }

// isPermanent reports whether a send error means the report must be dropped.
func isPermanent(err error) bool {
	var pe *permanentError
	return errors.As(err, &pe)
}

// retryable classifies an HTTP status. 2xx never reaches here.
func retryable(status int) bool {
	switch {
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests,
		status == http.StatusUnauthorized, status == http.StatusForbidden:
		return true
	case status >= 500:
		return true
	default:
		return false
	}
}

// Backlog keeps reports that could not be delivered (API outage, network
// failure) and replays them oldest-first, so history has no gaps after short
// outages. When backed by a buffer.SpillBuffer, overflow and offline records
// spill safely to disk (0600, O_NOFOLLOW) and survive restarts/crashes.
type Backlog struct {
	mu    sync.Mutex
	items []Report
	max   int
	spill *buffer.SpillBuffer
	// Dropped counts reports discarded because memory/disk capacity was full.
	Dropped int
}

// NewBacklog creates a bounded in-memory backlog.
func NewBacklog(max int) *Backlog {
	if max < 1 {
		max = 1
	}
	return &Backlog{max: max}
}

// NewBacklogWithSpill creates a dual-tier backlog backed by a crash-resilient
// disk spill buffer.
func NewBacklogWithSpill(spill *buffer.SpillBuffer) *Backlog {
	b := &Backlog{spill: spill}
	if spill != nil {
		b.Dropped = int(spill.Dropped)
	}
	return b
}

// Push appends r, spilling to disk when backed by SpillBuffer or evicting the
// oldest entry when operating in memory-only mode.
func (b *Backlog) Push(r Report) {
	if b.spill != nil {
		raw, err := json.Marshal(r)
		if err != nil {
			return
		}
		_ = b.spill.Push(buffer.Record{
			Kind:      buffer.KindTelemetry,
			TargetID:  r.ServerID,
			Payload:   raw,
			CreatedAt: r.CollectedAt,
		})
		b.mu.Lock()
		b.Dropped = int(b.spill.Dropped)
		b.mu.Unlock()
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.items) >= b.max {
		b.items = b.items[1:]
		b.Dropped++
	}
	b.items = append(b.items, r)
}

// Len returns the number of queued records (disk + memory when spill-backed).
func (b *Backlog) Len() int {
	if b.spill != nil {
		return b.spill.Len()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.items)
}

// Close flushes any active in-memory records to disk on shutdown.
func (b *Backlog) Close() error {
	if b.spill == nil {
		return nil
	}
	err := b.spill.Close()
	b.mu.Lock()
	b.Dropped = int(b.spill.Dropped)
	b.mu.Unlock()
	return err
}

// Flush sends queued telemetry reports in FIFO order until one fails with a
// retryable error. Permanently rejected reports are dropped.
func (b *Backlog) Flush(send func(Report) error, limit int) (sent int, err error) {
	if b.spill != nil {
		return b.FlushAll(send, nil, limit)
	}

	for limit <= 0 || sent < limit {
		b.mu.Lock()
		if len(b.items) == 0 {
			b.mu.Unlock()
			return sent, nil
		}
		r := b.items[0]
		b.mu.Unlock()

		e := send(r)
		if e != nil && !isPermanent(e) {
			return sent, e
		}
		b.mu.Lock()
		if len(b.items) > 0 && b.items[0].CollectedAt.Equal(r.CollectedAt) {
			b.items = b.items[1:]
		}
		b.mu.Unlock()
		if e == nil {
			sent++
		}
	}
	return sent, nil
}

// FlushAll replays both telemetry and queued operational progress/final reports
// in strict FIFO order from the dual-tier spill buffer.
func (b *Backlog) FlushAll(
	sendTelemetry func(Report) error,
	sendOpReport func(targetID string, payload json.RawMessage) error,
	limit int,
) (int, error) {
	if b.spill == nil {
		return b.Flush(sendTelemetry, limit)
	}

	sent, err := b.spill.Flush(func(rec buffer.Record) error {
		switch rec.Kind {
		case buffer.KindOpReport:
			if sendOpReport == nil {
				return errors.New("operation report handler unavailable")
			}
			e := sendOpReport(rec.TargetID, rec.Payload)
			if e != nil && isPermanent(e) {
				return &buffer.PermanentError{Err: e}
			}
			return e
		default:
			var rep Report
			if uErr := json.Unmarshal(rec.Payload, &rep); uErr != nil {
				return &buffer.PermanentError{Err: uErr}
			}
			if sendTelemetry == nil {
				return errors.New("telemetry sender unavailable")
			}
			e := sendTelemetry(rep)
			if e != nil && isPermanent(e) {
				return &buffer.PermanentError{Err: e}
			}
			return e
		}
	}, limit)

	b.mu.Lock()
	b.Dropped = int(b.spill.Dropped)
	b.mu.Unlock()
	return sent, err
}
