package version

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var semver = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// The compiled-in default must match backend/VERSION so `go run` and release
// builds report the same number.
func TestDefaultMatchesVersionFile(t *testing.T) {
	b, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	file := strings.TrimSpace(string(b))
	if !semver.MatchString(file) {
		t.Fatalf("VERSION %q is not semantic versioning", file)
	}
	if Version != file {
		t.Fatalf("version.Version=%q but VERSION file says %q", Version, file)
	}
}

func TestString(t *testing.T) {
	defer func(v, c, b string) { Version, Commit, BuildTime = v, c, b }(Version, Commit, BuildTime)
	Version, Commit, BuildTime = "1.2.3", "", ""
	if String() != "1.2.3" {
		t.Fatal(String())
	}
	Commit = "abc1234"
	if String() != "1.2.3 (abc1234)" {
		t.Fatal(String())
	}
	BuildTime = "2026-11-03T00:00:00Z"
	if String() != "1.2.3 (abc1234, 2026-11-03T00:00:00Z)" {
		t.Fatal(String())
	}
	if Get().GoVersion == "" {
		t.Fatal("go version missing")
	}
}
