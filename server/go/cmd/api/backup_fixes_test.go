package main

import (
	"encoding/json"
	"testing"

	"github.com/mood810/hostkit/server/go/internal/operations"
)

// The dashboard sends keep_* retention fields; they must reach the policy.
func TestPolicyInputDecodesRetention(t *testing.T) {
	var in policyInput
	body := `{"keep_last":4,"keep_hourly":1,"keep_daily":9,"keep_weekly":5,"keep_monthly":7,"keep_yearly":2}`
	if err := json.Unmarshal([]byte(body), &in); err != nil {
		t.Fatal(err)
	}
	if in.Last != 4 || in.Hourly != 1 || in.Daily != 9 || in.Weekly != 5 || in.Monthly != 7 || in.Yearly != 2 {
		t.Fatalf("retention not decoded: %+v", in.Retention)
	}
}

func TestPointCheckOutcome(t *testing.T) {
	cases := []struct {
		st   operations.Status
		v    string
		done bool
	}{
		{operations.Succeeded, "integrity_ok", true},
		{operations.Failed, "failed", true},
		{operations.Cancelled, "", true},
		{operations.TimedOut, "", true},
		{operations.Running, "", false},
		{operations.Queued, "", false},
	}
	for _, c := range cases {
		v, done := pointCheckOutcome(c.st)
		if v != c.v || done != c.done {
			t.Errorf("%s: got (%q,%v) want (%q,%v)", c.st, v, done, c.v, c.done)
		}
	}
}
