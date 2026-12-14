package operations

// agent.update: self-update of the agent to a published release.
//
// The dashboard never sends a download URL. It names a release tag, the
// architecture asset and the SHA-256 published in that release's
// checksums.txt; the agent downloads the asset from its own configured API
// (authenticated with its agent credential), verifies the hash and installs it
// with automatic rollback.

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// AgentUpdateParams are the agent.update parameters.
type AgentUpdateParams struct {
	Version string `json:"version"` // release tag, e.g. v0.5.2
	Asset   string `json:"asset"`   // hostkit-agent-linux-amd64 | hostkit-agent-linux-arm64
	SHA256  string `json:"sha256"`  // lowercase hex digest from checksums.txt
}

// AgentReleaseAssets are the only release assets agents may download.
var AgentReleaseAssets = map[string]string{
	"amd64": "hostkit-agent-linux-amd64",
	"arm64": "hostkit-agent-linux-arm64",
}

var (
	releaseTagRe = regexp.MustCompile(`^(agent-)?v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]{1,32})?$`)
	sha256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidReleaseTag reports whether s looks like an agent release tag.
func ValidReleaseTag(s string) bool { return releaseTagRe.MatchString(s) }

func validateAgentUpdate(p json.RawMessage) (json.RawMessage, error) {
	var v AgentUpdateParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	v.SHA256 = strings.ToLower(strings.TrimSpace(v.SHA256))
	if !ValidReleaseTag(v.Version) {
		return nil, errors.New("version must be a release tag such as v0.5.2")
	}
	known := false
	for _, a := range AgentReleaseAssets {
		known = known || a == v.Asset
	}
	if !known {
		return nil, errors.New("asset must be an agent release binary")
	}
	if !sha256Re.MatchString(v.SHA256) {
		return nil, errors.New("sha256 must be a 64-character hex digest")
	}
	b, _ := json.Marshal(v)
	return b, nil
}

func init() {
	registry["agent.update"] = Definition{
		Type: "agent.update", Title: "Update agent",
		Description: "Downloads a published agent release, verifies its SHA-256, replaces the binary and restarts the agent. Rolls back automatically if the new agent does not start.",
		Destructive: true, Privileged: true,
		DefaultTimeout: 5 * time.Minute, MaxTimeout: 10 * time.Minute, validate: validateAgentUpdate,
	}
}

// ParseVersion parses "v1.2.3", "agent-v1.2.3", "1.2.3-rc.1". ok is false
// when the string is not a semantic version.
func ParseVersion(s string) (core [3]int, pre string, ok bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "agent-")
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s, pre = s[:i], s[i+1:]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return core, "", false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return core, "", false
		}
		core[i] = n
	}
	return core, pre, true
}

// CompareVersions returns -1, 0 or 1. Unparsable versions sort lowest.
// A pre-release sorts below the same version without one (1.0.0-rc < 1.0.0).
func CompareVersions(a, b string) int {
	ca, pa, oka := ParseVersion(a)
	cb, pb, okb := ParseVersion(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := 0; i < 3; i++ {
		if ca[i] != cb[i] {
			if ca[i] < cb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	case pa < pb:
		return -1
	}
	return 1
}
