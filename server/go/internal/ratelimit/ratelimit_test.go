package ratelimit

import (
	"testing"
	"time"
)

func TestBurstThenRefill(t *testing.T) {
	now := time.Unix(0, 0)
	l := New(1, 3)
	l.Now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow("s1"); !ok {
			t.Fatalf("burst request %d denied", i)
		}
	}
	ok, wait := l.Allow("s1")
	if ok || wait != time.Second {
		t.Fatalf("4th request must wait 1s, got ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("s2"); !ok {
		t.Fatal("keys must be independent")
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("s1"); !ok {
		t.Fatal("token should refill after 1s")
	}
}

func TestDisabled(t *testing.T) {
	l := New(0, 1)
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow("x"); !ok {
			t.Fatal("rate 0 must disable limiting")
		}
	}
}
