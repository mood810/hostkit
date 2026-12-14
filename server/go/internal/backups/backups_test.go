package backups

import (
	"testing"
	"time"
)

func TestScheduleDaily(t *testing.T) {
	s, err := ParseSchedule("daily", "02:30")
	if err != nil {
		t.Fatal(err)
	}
	loc, _ := time.LoadLocation("Africa/Kampala") // UTC+3
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := s.Next(from, loc)
	want := time.Date(2026, 1, 1, 23, 30, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("next = %v, want %v", got, want)
	}
}

func TestCronAndWindow(t *testing.T) {
	s, err := ParseSchedule("cron:*/15 * * * *", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 10, 16, 0, 0, time.UTC)
	if _, ok := s.Due(time.Date(2026, 1, 1, 10, 14, 0, 0, time.UTC), now, time.UTC, 0); !ok {
		t.Fatal("10:15 firing should be due")
	}
	if _, ok := s.Due(time.Date(2026, 1, 1, 10, 15, 0, 0, time.UTC), now, time.UTC, 0); ok {
		t.Fatal("already handled firing must not be due again")
	}
	late := time.Date(2026, 1, 1, 10, 29, 0, 0, time.UTC)
	if _, ok := s.Due(time.Date(2026, 1, 1, 10, 14, 0, 0, time.UTC), late, time.UTC, 5*time.Minute); ok {
		t.Fatal("firing outside the backup window must be skipped")
	}
	if _, err := ParseSchedule("cron:61 * * * *", ""); err == nil {
		t.Fatal("expected range error")
	}
	if _, err := ParseSchedule("rm -rf", ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestRetentionNeverDeletesOnlyVerified(t *testing.T) {
	base := time.Date(2026, 1, 10, 2, 0, 0, 0, time.UTC)
	var ps []Point
	for i := 0; i < 10; i++ {
		ps = append(ps, Point{ID: string(rune('a' + i)), Time: base.Add(-time.Duration(i) * 24 * time.Hour)})
	}
	ps[9].Verified = true // the oldest is the only verified one
	ps[8].Locked = true
	plan := PlanRetention(ps, Retention{Last: 2}, time.UTC)
	if _, ok := plan.Keep["j"]; !ok {
		t.Fatal("only verified point was scheduled for deletion")
	}
	if _, ok := plan.Keep["i"]; !ok {
		t.Fatal("locked point was scheduled for deletion")
	}
	for _, id := range plan.Delete {
		if id == "j" || id == "i" {
			t.Fatal("protected point deleted")
		}
	}
}

func TestRetentionGFS(t *testing.T) {
	base := time.Date(2026, 3, 31, 2, 0, 0, 0, time.UTC)
	var ps []Point
	for i := 0; i < 60; i++ {
		ps = append(ps, Point{ID: base.Add(-time.Duration(i) * 24 * time.Hour).Format("0102"), Time: base.Add(-time.Duration(i) * 24 * time.Hour), Verified: true})
	}
	plan := PlanRetention(ps, Retention{Daily: 7, Monthly: 2}, time.UTC)
	// 7 dailies (25..31 Mar) + newest of February (28 Feb) = 8.
	if len(plan.Keep) != 8 {
		t.Fatalf("kept %d, want 8: %v", len(plan.Keep), plan.Keep)
	}
	if _, ok := plan.Keep["0228"]; !ok {
		t.Fatal("monthly point for February missing")
	}
}

func TestDestValidationAndRepo(t *testing.T) {
	c := DestConfig{Bucket: "backups", AccountID: "abc123"}
	if err := ValidateDest("r2", &c, DestSecrets{AccessKeyID: "k", SecretAccessKey: "s"}, true); err != nil {
		t.Fatal(err)
	}
	if got := Repository("r2", c, "srv"); got != "s3:https://abc123.r2.cloudflarestorage.com/backups/hostkit/srv" {
		t.Fatalf("repo = %s", got)
	}
	bad := DestConfig{Host: "h", User: "u", Path: "/b"}
	if err := ValidateDest("sftp", &bad, DestSecrets{SFTPPrivateKey: "k"}, true); err == nil {
		t.Fatal("sftp without known_hosts must be rejected")
	}
	m := Mask(DestSecrets{SecretAccessKey: "x"})
	if !m["secret_access_key"] || m["access_key_id"] {
		t.Fatal("mask wrong")
	}
}

func TestPolicyValidate(t *testing.T) {
	p := Policy{Name: "db", Kind: "postgres", Schedule: "daily", DestinationIDs: []string{"d"}, Retention: Retention{Daily: 7}}
	if err := p.Validate(); err == nil {
		t.Fatal("postgres without databases must fail")
	}
	p.Targets = []string{"app; drop"}
	if err := p.Validate(); err == nil {
		t.Fatal("unsafe target must fail")
	}
	p.Targets = []string{"app"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Retention = Retention{}
	if err := p.Validate(); err == nil {
		t.Fatal("zero retention must fail")
	}
}
