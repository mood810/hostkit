package netaddr

import (
	"reflect"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := map[string]Scope{
		"10.0.0.5/24":     Private,
		"172.16.3.1":      Private,
		"192.168.1.10/24": Private,
		"100.64.1.1":      Private,
		"fd00::1/64":      Private,
		"8.8.8.8":         Public,
		"2001:4860::8888": Public,
		"127.0.0.1/8":     Loopback,
		"::1/128":         Loopback,
		"169.254.1.1":     LinkLocal,
		"fe80::1%eth0/64": LinkLocal,
		"0.0.0.0":         Invalid,
		"not-an-ip":       Invalid,
		"224.0.0.1":       Invalid,
	}
	for in, want := range cases {
		if got := Classify(in); got != want {
			t.Errorf("Classify(%q)=%s want %s", in, got, want)
		}
	}
}

func TestSummarize(t *testing.T) {
	got := Summarize([]string{"2001:db8::1/64", "127.0.0.1/8", "203.0.113.7/24", "10.0.0.2/8", "10.0.0.2/8", "fe80::1%eth0/64"})
	want := Addresses{
		PublicIPs:        []string{"203.0.113.7", "2001:db8::1"},
		PrivateIPs:       []string{"10.0.0.2"},
		PrimaryPublicIP:  "203.0.113.7",
		PrimaryPrivateIP: "10.0.0.2",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	empty := Summarize(nil)
	if empty.PublicIPs == nil || empty.PrivateIPs == nil || empty.PrimaryPublicIP != "" {
		t.Fatalf("empty summary should have non-nil slices: %+v", empty)
	}
}
