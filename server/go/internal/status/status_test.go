package status

import (
	"testing"
	"time"
)

func TestCompute(t *testing.T) {
	th := Thresholds{OnlineWindow: 90 * time.Second, OfflineAfter: 5 * time.Minute}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(-d); return &v }
	cases := []struct {
		last *time.Time
		want string
	}{
		{nil, Pending},
		{at(0), Online},
		{at(90 * time.Second), Online},
		{at(91 * time.Second), Stale},
		{at(5 * time.Minute), Stale},
		{at(5*time.Minute + time.Second), Offline},
		{at(48 * time.Hour), Offline},
	}
	for _, c := range cases {
		if got := Compute(c.last, now, th); got != c.want {
			t.Errorf("last=%v want %s got %s", c.last, c.want, got)
		}
	}
}

func TestComputeCustomThresholds(t *testing.T) {
	th := Thresholds{OnlineWindow: 30 * time.Second, OfflineAfter: time.Minute}
	now := time.Now()
	v := now.Add(-45 * time.Second)
	if got := Compute(&v, now, th); got != Stale {
		t.Fatalf("want stale got %s", got)
	}
}

func TestResolveDisconnected(t *testing.T) {
	th := Thresholds{OnlineWindow: 90 * time.Second, OfflineAfter: 5 * time.Minute}
	now := time.Now()
	fresh := now.Add(-10 * time.Second)
	if got := Resolve(&fresh, true, now, th); got != Disconnected {
		t.Fatalf("revoked credential must be disconnected, got %s", got)
	}
	if got := Resolve(&fresh, false, now, th); got != Online {
		t.Fatalf("want online got %s", got)
	}
	if got := Resolve(nil, true, now, th); got != Disconnected {
		t.Fatalf("revoked without heartbeat must be disconnected, got %s", got)
	}
}
