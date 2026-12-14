// Package version identifies the backend (API and worker) build.
//
// The release number lives in backend/VERSION. Builds inject it, together with
// the commit and build time, through -ldflags:
//
//	go build -ldflags "-X github.com/mood810/hostkit/server/go/internal/version.Version=$(cat VERSION) \
//	  -X github.com/mood810/hostkit/server/go/internal/version.Commit=$(git rev-parse --short HEAD) \
//	  -X github.com/mood810/hostkit/server/go/internal/version.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
//
// The default below is used by `go run` / `go test` and is kept equal to the
// VERSION file by TestDefaultMatchesVersionFile.
package version

import "runtime"

// Version is the backend release (semantic versioning).
var Version = "0.5.3"

// Commit is the source revision the binary was built from, when known.
var Commit = ""

// BuildTime is the UTC build timestamp (RFC 3339), when known.
var BuildTime = ""

// Info is the public build description returned by the API.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit,omitempty"`
	BuildTime string `json:"build_time,omitempty"`
	GoVersion string `json:"go_version"`
}

// Get returns the build description.
func Get() Info {
	return Info{Version: Version, Commit: Commit, BuildTime: BuildTime, GoVersion: runtime.Version()}
}

// String renders the version for logs, e.g. "0.5.0 (abc1234, 2026-11-03T03:40:00Z)".
func String() string {
	s := Version
	switch {
	case Commit != "" && BuildTime != "":
		s += " (" + Commit + ", " + BuildTime + ")"
	case Commit != "":
		s += " (" + Commit + ")"
	}
	return s
}
