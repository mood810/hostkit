// Package operations defines the operation/job model shared by the API and
// the agent protocol: lifecycle statuses and their allowed transitions, the
// server-side allowlist of operation types with parameter validation, and the
// versioned wire format used between the API and agents.
//
// Agents never receive arbitrary commands. Every operation is a named type
// from this allowlist, validated here and validated again by the agent, which
// only executes types it advertises in its capabilities.
package operations

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// ProtocolVersion is the operations protocol spoken by this API.
// MinProtocolVersion is the oldest agent protocol still accepted.
const (
	ProtocolVersion    = 1
	MinProtocolVersion = 1
)

// Limits on agent-supplied data. The agent enforces the same limits before
// sending; the API rejects anything larger.
const (
	MaxMessage       = 2 << 10   // progress/status message
	MaxError         = 4 << 10   // error details
	MaxOutputSummary = 64 << 10  // human-readable output summary
	MaxResult        = 128 << 10 // structured JSON result
	MaxParams        = 96 << 10  // operation parameters (fits a 64 KiB base64 file chunk)
	MaxReportBody    = 256 << 10 // whole report request body
	MaxPollBody      = 64 << 10  // whole poll request body
)

// Status is an operation lifecycle state.
type Status string

const (
	// Queued: created, waiting for the agent to pick it up.
	Queued Status = "queued"
	// Pending: delivered to the agent, not yet started.
	Pending Status = "pending"
	// Running: the agent reported that execution started.
	Running Status = "running"
	// Succeeded, Failed, Cancelled and TimedOut are terminal.
	Succeeded Status = "succeeded"
	Failed    Status = "failed"
	Cancelled Status = "cancelled"
	TimedOut  Status = "timed_out"
)

// AllStatuses lists every status in lifecycle order.
var AllStatuses = []Status{Queued, Pending, Running, Succeeded, Failed, Cancelled, TimedOut}

// ActiveStatuses are the non-terminal statuses.
var ActiveStatuses = []Status{Queued, Pending, Running}

// ParseStatus validates a status string.
func ParseStatus(s string) (Status, bool) {
	for _, st := range AllStatuses {
		if string(st) == s {
			return st, true
		}
	}
	return "", false
}

// Terminal reports whether no further transitions are possible.
func (s Status) Terminal() bool {
	switch s {
	case Succeeded, Failed, Cancelled, TimedOut:
		return true
	}
	return false
}

// Active reports whether the operation is still in flight.
func (s Status) Active() bool {
	switch s {
	case Queued, Pending, Running:
		return true
	}
	return false
}

// AgentReportable reports whether an agent may report this status.
// Queued and Pending are owned by the API.
func (s Status) AgentReportable() bool {
	switch s {
	case Running, Succeeded, Failed, Cancelled, TimedOut:
		return true
	}
	return false
}

// CanTransition reports whether an operation may move from one status to
// another. Running -> Running is allowed so the agent can report progress.
func CanTransition(from, to Status) bool {
	switch from {
	case Queued:
		// Dispatch, cancellation before delivery, or expiry in the queue.
		return to == Pending || to == Cancelled || to == TimedOut || to == Failed
	case Pending:
		return to == Running || to.Terminal()
	case Running:
		return to == Running || to.Terminal()
	}
	return false
}

// Definition describes an allowlisted operation type.
type Definition struct {
	Type        string `json:"type"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// DefaultTimeout applies when the requester does not choose one;
	// MaxTimeout caps any requested value.
	DefaultTimeout time.Duration `json:"-"`
	MaxTimeout     time.Duration `json:"-"`
	// Destructive operations are never retried automatically and require an
	// explicit confirmation to retry or run.
	Destructive bool `json:"destructive"`
	// Privileged operations need the agent's privileged helper capability.
	// Unprivileged telemetry and privileged actions stay separated.
	Privileged bool `json:"privileged"`
	// ReadOnly operations never change the server; viewer accounts may run
	// only these.
	ReadOnly bool `json:"read_only"`
	// validate normalises params; nil means "no parameters accepted".
	validate func(json.RawMessage) (json.RawMessage, error)
}

// DefinitionJSON is the public description of a definition.
type DefinitionJSON struct {
	Type                  string `json:"type"`
	Title                 string `json:"title"`
	Description           string `json:"description"`
	DefaultTimeoutSeconds int    `json:"default_timeout_seconds"`
	MaxTimeoutSeconds     int    `json:"max_timeout_seconds"`
	Destructive           bool   `json:"destructive"`
	Privileged            bool   `json:"privileged"`
	ReadOnly              bool   `json:"read_only"`
}

// JSON renders the definition for API responses.
func (d Definition) JSON() DefinitionJSON {
	return DefinitionJSON{
		Type: d.Type, Title: d.Title, Description: d.Description,
		DefaultTimeoutSeconds: int(d.DefaultTimeout / time.Second),
		MaxTimeoutSeconds:     int(d.MaxTimeout / time.Second),
		Destructive:           d.Destructive, Privileged: d.Privileged, ReadOnly: d.ReadOnly,
	}
}

// Validation errors.
var (
	ErrUnknownType = errors.New("unknown operation type")
	ErrParams      = errors.New("invalid operation parameters")
)

// registry is the server-side allowlist. Later phases add file, service,
// process, package and backup operations here, each with its own validator.
var registry = map[string]Definition{
	"agent.ping": {
		Type:           "agent.ping",
		Title:          "Ping agent",
		Description:    "Round-trip check through the operations channel. Returns agent version, clock and uptime.",
		DefaultTimeout: 30 * time.Second,
		MaxTimeout:     2 * time.Minute,
		ReadOnly:       true,
		validate:       validatePing,
	},
	"system.inventory": {
		Type:           "system.inventory",
		Title:          "Refresh system inventory",
		Description:    "Re-detects OS release, init system, package managers, firewalls, container runtimes and administrative tools.",
		DefaultTimeout: 60 * time.Second,
		MaxTimeout:     5 * time.Minute,
		validate:       noParams,
	},
}

// Lookup returns the definition for an operation type.
func Lookup(t string) (Definition, bool) {
	d, ok := registry[t]
	return d, ok
}

// Definitions returns all definitions sorted by type.
func Definitions() []Definition {
	out := make([]Definition, 0, len(registry))
	for _, d := range registry {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

// Request is a validated request to run an operation.
type Request struct {
	Type    string
	Params  json.RawMessage
	Timeout time.Duration
}

// Validate checks the operation type, normalises parameters and resolves the
// timeout (0 selects the default; values above the maximum are rejected).
func Validate(opType string, params json.RawMessage, timeoutSeconds int) (Request, Definition, error) {
	d, ok := Lookup(opType)
	if !ok {
		return Request{}, d, fmt.Errorf("%w %q", ErrUnknownType, opType)
	}
	if len(params) > MaxParams {
		return Request{}, d, fmt.Errorf("%w: parameters exceed %d bytes", ErrParams, MaxParams)
	}
	norm, err := d.validate(params)
	if err != nil {
		return Request{}, d, fmt.Errorf("%w: %v", ErrParams, err)
	}
	timeout := d.DefaultTimeout
	if timeoutSeconds < 0 {
		return Request{}, d, fmt.Errorf("%w: timeout_seconds must be positive", ErrParams)
	}
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
		if timeout > d.MaxTimeout {
			return Request{}, d, fmt.Errorf("%w: timeout_seconds exceeds maximum of %d", ErrParams, int(d.MaxTimeout/time.Second))
		}
		if timeout < 5*time.Second {
			return Request{}, d, fmt.Errorf("%w: timeout_seconds must be at least 5", ErrParams)
		}
	}
	return Request{Type: opType, Params: norm, Timeout: timeout}, d, nil
}

// isEmpty treats absent, null and {} as "no parameters".
func isEmpty(p json.RawMessage) bool {
	t := bytes.TrimSpace(p)
	return len(t) == 0 || bytes.Equal(t, []byte("null")) || bytes.Equal(t, []byte("{}"))
}

func noParams(p json.RawMessage) (json.RawMessage, error) {
	if !isEmpty(p) {
		return nil, errors.New("this operation takes no parameters")
	}
	return json.RawMessage(`{}`), nil
}

// decodeStrict decodes a JSON object rejecting unknown fields and trailing data.
func decodeStrict(p json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing data")
	}
	return nil
}

// PingParams are the optional agent.ping parameters.
type PingParams struct {
	// Message is echoed back by the agent (max 64 printable characters).
	Message string `json:"message,omitempty"`
}

func validatePing(p json.RawMessage) (json.RawMessage, error) {
	if isEmpty(p) {
		return json.RawMessage(`{}`), nil
	}
	var pp PingParams
	if err := decodeStrict(p, &pp); err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(pp.Message) > 64 || !printable(pp.Message) {
		return nil, errors.New("message must be at most 64 printable characters")
	}
	b, _ := json.Marshal(pp)
	return b, nil
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return utf8.ValidString(s)
}

// ---------------------------------------------------------------------------
// Agent capabilities

var opTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)

// HostFacts are detected properties of the managed host used by later phases
// to decide which modules apply (systemd services, apt vs dnf, ufw, Docker...).
type HostFacts struct {
	OSID              string   `json:"os_id,omitempty"`
	OSVersionID       string   `json:"os_version_id,omitempty"`
	OSPrettyName      string   `json:"os_pretty_name,omitempty"`
	OSFamily          string   `json:"os_family,omitempty"`
	Kernel            string   `json:"kernel,omitempty"`
	Arch              string   `json:"arch,omitempty"`
	InitSystem        string   `json:"init_system,omitempty"`
	PackageManagers   []string `json:"package_managers"`
	Firewalls         []string `json:"firewalls"`
	ContainerRuntimes []string `json:"container_runtimes"`
	Tools             []string `json:"tools"`
	InContainer       bool     `json:"in_container"`
}

// Capabilities are reported by the agent on every operations poll.
type Capabilities struct {
	ProtocolVersion int      `json:"protocol_version"`
	AgentVersion    string   `json:"agent_version"`
	Operations      []string `json:"operations"`
	// RunningAsRoot is informational. Privileged operations additionally
	// require PrivilegedHelper (a narrowly scoped helper, see docs/OPERATIONS.md).
	RunningAsRoot    bool      `json:"running_as_root"`
	PrivilegedHelper bool      `json:"privileged_helper"`
	MaxConcurrent    int       `json:"max_concurrent"`
	Host             HostFacts `json:"host"`
	DetectedAt       time.Time `json:"detected_at"`
}

// Supports reports whether the agent advertises an operation type.
func (c Capabilities) Supports(t string) bool {
	for _, o := range c.Operations {
		if o == t {
			return true
		}
	}
	return false
}

// Normalize validates agent-supplied capabilities and drops anything unsafe
// or oversized. Unknown operation names are kept (a newer agent may support
// operations this API does not know) but are never dispatched.
func (c *Capabilities) Normalize() error {
	if c.ProtocolVersion < MinProtocolVersion || c.ProtocolVersion > ProtocolVersion {
		return fmt.Errorf("unsupported protocol_version %d (supported %d-%d)", c.ProtocolVersion, MinProtocolVersion, ProtocolVersion)
	}
	if len(c.Operations) > 128 {
		return errors.New("too many operations advertised")
	}
	seen := map[string]bool{}
	ops := make([]string, 0, len(c.Operations))
	for _, o := range c.Operations {
		if len(o) > 64 || !opTypePattern.MatchString(o) {
			return fmt.Errorf("invalid operation name %q", trunc(o, 64))
		}
		if !seen[o] {
			seen[o] = true
			ops = append(ops, o)
		}
	}
	sort.Strings(ops)
	c.Operations = ops
	if c.MaxConcurrent < 0 || c.MaxConcurrent > 64 {
		return errors.New("max_concurrent out of range")
	}
	c.AgentVersion = clean(c.AgentVersion, 64)
	h := &c.Host
	h.OSID, h.OSVersionID = clean(h.OSID, 64), clean(h.OSVersionID, 64)
	h.OSPrettyName, h.OSFamily = clean(h.OSPrettyName, 128), clean(h.OSFamily, 32)
	h.Kernel, h.Arch, h.InitSystem = clean(h.Kernel, 128), clean(h.Arch, 32), clean(h.InitSystem, 32)
	var err error
	for _, l := range []*[]string{&h.PackageManagers, &h.Firewalls, &h.ContainerRuntimes, &h.Tools} {
		if *l, err = cleanList(*l); err != nil {
			return err
		}
	}
	return nil
}

func cleanList(l []string) ([]string, error) {
	if len(l) > 64 {
		return nil, errors.New("capability list too long")
	}
	out := make([]string, 0, len(l))
	for _, s := range l {
		if s = clean(s, 64); s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return trunc(strings.TrimSpace(s), max)
}

func trunc(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// ---------------------------------------------------------------------------
// Wire format

// PollRequest is sent by the agent to fetch work. Held lists the operation
// IDs the agent is executing or still trying to report, so the API can detect
// operations lost to an agent restart.
type PollRequest struct {
	ProtocolVersion int          `json:"protocol_version"`
	Capabilities    Capabilities `json:"capabilities"`
	Held            []string     `json:"held"`
	// WaitSeconds enables long polling (0-20).
	WaitSeconds int `json:"wait_seconds"`
	// MaxOperations bounds how many operations are delivered (1-16).
	MaxOperations int `json:"max_operations"`
}

// Assignment is an operation delivered to an agent.
type Assignment struct {
	ID             string          `json:"id"`
	Type           string          `json:"type"`
	Params         json.RawMessage `json:"params"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	DeadlineAt     time.Time       `json:"deadline_at"`
	Attempt        int             `json:"attempt"`
}

// PollResponse carries new work and cancellation requests.
type PollResponse struct {
	ProtocolVersion  int          `json:"protocol_version"`
	Operations       []Assignment `json:"operations"`
	Cancel           []string     `json:"cancel"`
	PollAfterSeconds int          `json:"poll_after_seconds"`
}

// Report is an agent status update for one operation.
type Report struct {
	Status   Status          `json:"status"`
	Progress *int            `json:"progress,omitempty"`
	Message  string          `json:"message,omitempty"`
	Output   string          `json:"output,omitempty"`
	Result   json.RawMessage `json:"result,omitempty"`
	Error    string          `json:"error,omitempty"`
}

// ReportResponse tells the agent whether cancellation was requested.
type ReportResponse struct {
	Status          Status `json:"status"`
	CancelRequested bool   `json:"cancel_requested"`
}

// Validate checks an agent report.
func (r *Report) Validate() error {
	if !r.Status.AgentReportable() {
		return fmt.Errorf("status %q cannot be reported by an agent", r.Status)
	}
	if r.Progress != nil && (*r.Progress < 0 || *r.Progress > 100) {
		return errors.New("progress must be between 0 and 100")
	}
	if len(r.Message) > MaxMessage {
		return fmt.Errorf("message exceeds %d bytes", MaxMessage)
	}
	if len(r.Error) > MaxError {
		return fmt.Errorf("error exceeds %d bytes", MaxError)
	}
	if len(r.Output) > MaxOutputSummary {
		return fmt.Errorf("output exceeds %d bytes", MaxOutputSummary)
	}
	if len(r.Result) > MaxResult {
		return fmt.Errorf("result exceeds %d bytes", MaxResult)
	}
	if len(r.Result) > 0 {
		t := bytes.TrimSpace(r.Result)
		if bytes.Equal(t, []byte("null")) {
			r.Result = nil
		} else if len(t) == 0 || t[0] != '{' || !json.Valid(t) {
			return errors.New("result must be a JSON object")
		}
	}
	if (r.Status == Failed || r.Status == TimedOut) && strings.TrimSpace(r.Error) == "" {
		return errors.New("error is required for failed operations")
	}
	r.Message = strings.ToValidUTF8(r.Message, "")
	r.Error = strings.ToValidUTF8(r.Error, "")
	r.Output = strings.ToValidUTF8(r.Output, "")
	return nil
}
