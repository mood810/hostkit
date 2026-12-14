// Package status derives server state from heartbeat freshness. The agent
// never reports its own online state; the API decides.
package status

import "time"

const (
	Pending = "pending" // registered, no heartbeat ever received
	Online  = "online"
	Stale   = "stale"
	Offline = "offline"
	// Disconnected means the agent credential was revoked: the agent can no
	// longer report, regardless of how recent its last heartbeat was.
	Disconnected = "disconnected"
)

// Thresholds configure the freshness windows.
type Thresholds struct {
	OnlineWindow time.Duration
	OfflineAfter time.Duration
}

// Compute returns the status for a server last seen at lastSeen.
func Compute(lastSeen *time.Time, now time.Time, th Thresholds) string {
	if lastSeen == nil || lastSeen.IsZero() {
		return Pending
	}
	age := now.Sub(*lastSeen)
	switch {
	case age <= th.OnlineWindow:
		return Online
	case age <= th.OfflineAfter:
		return Stale
	default:
		return Offline
	}
}

// Resolve is Compute plus credential state. A revoked agent credential always
// wins, because heartbeats can no longer be accepted for that server.
func Resolve(lastSeen *time.Time, credentialRevoked bool, now time.Time, th Thresholds) string {
	if credentialRevoked {
		return Disconnected
	}
	return Compute(lastSeen, now, th)
}
