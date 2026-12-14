package maintenance

import (
	"testing"
	"time"
)

func mustLocal(t *testing.T, s, tz string) time.Time {
	t.Helper()
	v, err := ParseLocal(s, tz)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestParseLocalUsesTimezone(t *testing.T) {
	got := mustLocal(t, "2026-11-05T02:00", "Africa/Kampala")
	if want := time.Date(2026, 11, 4, 23, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if _, err := ParseLocal("2026-11-05T02:00", "Nowhere/City"); err == nil {
		t.Fatal("expected unknown timezone error")
	}
}

func TestValidateDuration(t *testing.T) {
	s := mustLocal(t, "2026-11-05T02:00", "UTC")
	if err := (Window{Start: s, End: s.Add(time.Minute), Timezone: "UTC", Recurrence: None}).Validate(); err == nil {
		t.Fatal("1 minute window must be rejected")
	}
	if err := (Window{Start: s, End: s.Add(25 * time.Hour), Timezone: "UTC", Recurrence: Daily}).Validate(); err == nil {
		t.Fatal("daily window longer than a day must be rejected")
	}
	if err := (Window{Start: s, End: s.Add(time.Hour), Timezone: "UTC", Recurrence: Weekly}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDailyKeepsWallClockAcrossDST(t *testing.T) {
	tz := "Europe/London" // DST ends 2026-10-25
	s := mustLocal(t, "2026-10-24T03:00", tz)
	w := Window{Start: s, End: s.Add(time.Hour), Timezone: tz, Recurrence: Daily}
	occ := w.Occurrences(s, s.AddDate(0, 0, 3), 3)
	if len(occ) != 3 {
		t.Fatalf("got %d occurrences", len(occ))
	}
	loc, _ := time.LoadLocation(tz)
	for _, o := range occ {
		if h := o.Start.In(loc).Hour(); h != 3 {
			t.Fatalf("occurrence %v at local hour %d", o.Start, h)
		}
	}
}

func TestMonthlyClampsToMonthEnd(t *testing.T) {
	s := mustLocal(t, "2026-01-31T01:00", "UTC")
	w := Window{Start: s, End: s.Add(time.Hour), Timezone: "UTC", Recurrence: Monthly}
	occ := w.Occurrences(s, s.AddDate(0, 3, 0), 3)
	if len(occ) != 3 || occ[1].Start.Day() != 28 || occ[2].Start.Day() != 31 {
		t.Fatalf("unexpected monthly occurrences: %v", occ)
	}
}

func TestUntilAndOneOff(t *testing.T) {
	s := mustLocal(t, "2026-11-05T01:00", "UTC")
	until := s.AddDate(0, 0, 2)
	w := Window{Start: s, End: s.Add(time.Hour), Timezone: "UTC", Recurrence: Daily, Until: &until}
	if n := len(w.Occurrences(s, s.AddDate(0, 1, 0), 100)); n != 3 {
		t.Fatalf("until: got %d want 3", n)
	}
	one := Window{Start: s, End: s.Add(time.Hour), Timezone: "UTC", Recurrence: None}
	if n := len(one.Occurrences(s.Add(-time.Hour), s.AddDate(1, 0, 0), 100)); n != 1 {
		t.Fatalf("one-off: got %d", n)
	}
}

func TestStepExpansion(t *testing.T) {
	acts, err := Step{Kind: "docker_update", Image: "nginx:latest", Container: "web"}.Expand("t")
	if err != nil || len(acts) != 2 || acts[0].Type != "docker.image_pull" || acts[1].Type != "docker.action" {
		t.Fatalf("docker_update: %v %v", acts, err)
	}
	if acts, err := (Step{Kind: "reboot"}).Expand("t"); err != nil || acts[0].Verify != "reboot" {
		t.Fatalf("reboot: %v %v", acts, err)
	}
	for _, bad := range []Step{{Kind: "service_restart"}, {Kind: "docker_update"}, {Kind: "backup"}, {Kind: "custom"}, {Kind: "rm -rf"}} {
		if _, err := bad.Expand("t"); err == nil {
			t.Fatalf("%q should fail", bad.Kind)
		}
	}
	if _, err := Definitions(nil, "t"); err == nil {
		t.Fatal("empty plan must fail")
	}
}
