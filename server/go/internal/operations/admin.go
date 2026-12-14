package operations

// Phase 4: processes, services, Docker, logs and networking administration.
//
// Every operation is a named, allowlisted type with strictly validated
// parameters. The agent re-validates everything and executes fixed code
// paths only (procfs reads, signals, fixed systemctl/journalctl argument
// lists, Docker Engine API calls over the local socket). The API never
// talks to the Docker socket and never builds shell commands.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// Phase 4 limits.
const (
	MaxLogLines     = 2000
	DefaultLogLines = 200
	MaxGrepLen      = 200
	MaxSinceHours   = 24 * 31
)

var (
	unitPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:\\-]{0,199}$`)
	unitSuffixes     = []string{".service", ".socket", ".timer", ".target", ".mount", ".path"}
	containerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	imagePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
	hostPattern      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
)

// Signals accepted by process.signal.
var ProcessSignals = map[string]bool{"TERM": true, "KILL": true, "HUP": true, "INT": true}

// Service actions accepted by service.action.
var ServiceActions = map[string]bool{"start": true, "stop": true, "restart": true, "reload": true, "enable": true, "disable": true}

// Container actions accepted by docker.action.
var ContainerActions = map[string]bool{"start": true, "stop": true, "restart": true, "pause": true, "unpause": true}

// Journal priorities accepted by log.query.
var LogPriorities = map[string]bool{"emerg": true, "alert": true, "crit": true, "err": true, "warning": true, "notice": true, "info": true, "debug": true}

type ProcessSignalParams struct {
	PID    int    `json:"pid"`
	Signal string `json:"signal"`
}

type ServiceUnitParams struct {
	Unit string `json:"unit"`
}

type ServiceActionParams struct {
	Unit   string `json:"unit"`
	Action string `json:"action"`
}

type ServiceLogsParams struct {
	Unit  string `json:"unit"`
	Lines int    `json:"lines,omitempty"`
}

type DockerListParams struct {
	All bool `json:"all,omitempty"`
}

type DockerIDParams struct {
	ID string `json:"id"`
}

type DockerLogsParams struct {
	ID    string `json:"id"`
	Lines int    `json:"lines,omitempty"`
}

type DockerActionParams struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

type DockerImageParams struct {
	Image string `json:"image"`
}

type DockerImageRemoveParams struct {
	ID    string `json:"id"`
	Force bool   `json:"force,omitempty"`
}

type DockerEventsParams struct {
	SinceMinutes int `json:"since_minutes,omitempty"`
}

// LogQueryParams reads the systemd journal or a file under /var/log.
type LogQueryParams struct {
	Source     string `json:"source"` // "journal" or "file"
	Unit       string `json:"unit,omitempty"`
	Path       string `json:"path,omitempty"`
	Lines      int    `json:"lines,omitempty"`
	Grep       string `json:"grep,omitempty"`
	Priority   string `json:"priority,omitempty"`
	SinceHours int    `json:"since_hours,omitempty"`
}

// NetCheckParams runs a DNS lookup and an optional TCP connect test.
type NetCheckParams struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

func init() {
	ro := func(t, title, desc string, v func(json.RawMessage) (json.RawMessage, error)) Definition {
		return Definition{Type: t, Title: title, Description: desc, ReadOnly: true,
			DefaultTimeout: 30 * time.Second, MaxTimeout: 2 * time.Minute, validate: v}
	}
	for _, d := range []Definition{
		ro("process.list", "List processes", "Lists running processes with CPU, memory, user and redacted command line.", noParams),
		{Type: "process.signal", Title: "Signal process", Description: "Sends TERM, INT, HUP or KILL to a process. PID 1 and the agent itself are refused.",
			Destructive: true, DefaultTimeout: 30 * time.Second, MaxTimeout: time.Minute, validate: validateProcessSignal},

		ro("service.list", "List services", "Discovers systemd services with active and boot states.", noParams),
		ro("service.status", "Service status", "Shows state, uptime, main PID and resource usage of a systemd unit.", validateServiceUnit),
		ro("service.config", "Service configuration", "Shows the unit file and drop-ins of a systemd unit.", validateServiceUnit),
		ro("service.logs", "Service logs", "Reads recent journal entries of a systemd unit.", validateServiceLogs),
		{Type: "service.action", Title: "Control service", Description: "Starts, stops, restarts, reloads, enables or disables a systemd unit.",
			Destructive: true, DefaultTimeout: 90 * time.Second, MaxTimeout: 5 * time.Minute, validate: validateServiceAction},

		ro("docker.info", "Docker status", "Docker daemon status, version and disk usage.", noParams),
		ro("docker.containers", "List containers", "Lists containers with state and image.", validateDockerList),
		ro("docker.inspect", "Inspect container", "Returns a container's configuration and state (environment values redacted).", validateDockerID),
		ro("docker.stats", "Container stats", "One-shot CPU, memory, network and block I/O usage of a container.", validateDockerID),
		ro("docker.logs", "Container logs", "Reads recent stdout/stderr of a container.", validateDockerLogs),
		ro("docker.images", "List images", "Lists local Docker images.", noParams),
		ro("docker.volumes", "List volumes", "Lists Docker volumes.", noParams),
		ro("docker.networks", "List networks", "Lists Docker networks.", noParams),
		ro("docker.events", "Docker events", "Returns Docker events from a recent time window.", validateDockerEvents),
		{Type: "docker.action", Title: "Control container", Description: "Starts, stops, restarts, pauses or unpauses a container.",
			Destructive: true, DefaultTimeout: 90 * time.Second, MaxTimeout: 5 * time.Minute, validate: validateDockerAction},
		{Type: "docker.image_pull", Title: "Pull image", Description: "Pulls an image from its registry.",
			DefaultTimeout: 10 * time.Minute, MaxTimeout: 30 * time.Minute, validate: validateDockerImage},
		{Type: "docker.image_remove", Title: "Remove image", Description: "Removes a local image.",
			Destructive: true, DefaultTimeout: 2 * time.Minute, MaxTimeout: 10 * time.Minute, validate: validateDockerImageRemove},

		ro("log.sources", "List log sources", "Lists journal availability and readable files under /var/log.", noParams),
		ro("log.query", "Read logs", "Reads the systemd journal or a file under /var/log with optional filters.", validateLogQuery),

		ro("net.info", "Network details", "Interfaces, addresses, routes, DNS and listening ports with owning processes.", noParams),
		ro("net.check", "Connectivity check", "Resolves a host name and optionally tests a TCP connection from the server.", validateNetCheck),
	} {
		registry[d.Type] = d
	}
}


func validateProcessSignal(p json.RawMessage) (json.RawMessage, error) {
	var v ProcessSignalParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if v.PID <= 1 || v.PID > 1<<22 {
		return nil, errors.New("pid must be a process ID greater than 1")
	}
	v.Signal = strings.ToUpper(strings.TrimPrefix(strings.ToUpper(v.Signal), "SIG"))
	if v.Signal == "" {
		v.Signal = "TERM"
	}
	if !ProcessSignals[v.Signal] {
		return nil, errors.New("signal must be TERM, INT, HUP or KILL")
	}
	return marshal(v)
}

// CleanUnit validates a systemd unit name, defaulting to ".service".
func CleanUnit(u string) (string, error) {
	u = strings.TrimSpace(u)
	if !unitPattern.MatchString(u) {
		return "", errors.New("invalid unit name")
	}
	for _, s := range unitSuffixes {
		if strings.HasSuffix(u, s) {
			return u, nil
		}
	}
	if strings.Contains(u, ".") && !strings.Contains(u, "@") {
		// Something like "foo.bar" without a known suffix is ambiguous.
		return "", errors.New("unsupported unit type")
	}
	return u + ".service", nil
}

func validateServiceUnit(p json.RawMessage) (json.RawMessage, error) {
	var v ServiceUnitParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	u, err := CleanUnit(v.Unit)
	if err != nil {
		return nil, err
	}
	v.Unit = u
	return marshal(v)
}

func cleanLines(n int) (int, error) {
	if n == 0 {
		return DefaultLogLines, nil
	}
	if n < 1 || n > MaxLogLines {
		return 0, fmt.Errorf("lines must be between 1 and %d", MaxLogLines)
	}
	return n, nil
}

func validateServiceLogs(p json.RawMessage) (json.RawMessage, error) {
	var v ServiceLogsParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Unit, err = CleanUnit(v.Unit); err != nil {
		return nil, err
	}
	if v.Lines, err = cleanLines(v.Lines); err != nil {
		return nil, err
	}
	return marshal(v)
}

func validateServiceAction(p json.RawMessage) (json.RawMessage, error) {
	var v ServiceActionParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Unit, err = CleanUnit(v.Unit); err != nil {
		return nil, err
	}
	if !ServiceActions[v.Action] {
		return nil, errors.New("action must be start, stop, restart, reload, enable or disable")
	}
	return marshal(v)
}

func validateDockerList(p json.RawMessage) (json.RawMessage, error) {
	if isEmpty(p) {
		return json.RawMessage(`{}`), nil
	}
	var v DockerListParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	return marshal(v)
}

func cleanContainer(id string) (string, error) {
	if !containerPattern.MatchString(id) {
		return "", errors.New("invalid container or image ID")
	}
	return id, nil
}

func validateDockerID(p json.RawMessage) (json.RawMessage, error) {
	var v DockerIDParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if _, err := cleanContainer(v.ID); err != nil {
		return nil, err
	}
	return marshal(v)
}

func validateDockerLogs(p json.RawMessage) (json.RawMessage, error) {
	var v DockerLogsParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if _, err = cleanContainer(v.ID); err != nil {
		return nil, err
	}
	if v.Lines, err = cleanLines(v.Lines); err != nil {
		return nil, err
	}
	return marshal(v)
}

func validateDockerAction(p json.RawMessage) (json.RawMessage, error) {
	var v DockerActionParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if _, err := cleanContainer(v.ID); err != nil {
		return nil, err
	}
	if !ContainerActions[v.Action] {
		return nil, errors.New("action must be start, stop, restart, pause or unpause")
	}
	return marshal(v)
}

func validateDockerImage(p json.RawMessage) (json.RawMessage, error) {
	var v DockerImageParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	v.Image = strings.TrimSpace(v.Image)
	if !imagePattern.MatchString(v.Image) || strings.Contains(v.Image, "..") {
		return nil, errors.New("invalid image reference")
	}
	return marshal(v)
}

func validateDockerImageRemove(p json.RawMessage) (json.RawMessage, error) {
	var v DockerImageRemoveParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	if !imagePattern.MatchString(v.ID) || strings.Contains(v.ID, "..") {
		return nil, errors.New("invalid image ID")
	}
	return marshal(v)
}

func validateDockerEvents(p json.RawMessage) (json.RawMessage, error) {
	v := DockerEventsParams{}
	if !isEmpty(p) {
		if err := decodeStrict(p, &v); err != nil {
			return nil, err
		}
	}
	if v.SinceMinutes == 0 {
		v.SinceMinutes = 60
	}
	if v.SinceMinutes < 1 || v.SinceMinutes > 24*60 {
		return nil, errors.New("since_minutes must be between 1 and 1440")
	}
	return marshal(v)
}

func validateLogQuery(p json.RawMessage) (json.RawMessage, error) {
	var v LogQueryParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	var err error
	if v.Lines, err = cleanLines(v.Lines); err != nil {
		return nil, err
	}
	if len(v.Grep) > MaxGrepLen || !printable(v.Grep) {
		return nil, fmt.Errorf("filter must be at most %d printable characters", MaxGrepLen)
	}
	if v.SinceHours < 0 || v.SinceHours > MaxSinceHours {
		return nil, fmt.Errorf("since_hours must be between 0 and %d", MaxSinceHours)
	}
	switch v.Source {
	case "journal":
		if v.Path != "" {
			return nil, errors.New("path is not used with the journal source")
		}
		if v.Unit != "" {
			if v.Unit, err = CleanUnit(v.Unit); err != nil {
				return nil, err
			}
		}
		if v.Priority != "" && !LogPriorities[v.Priority] {
			return nil, errors.New("invalid priority")
		}
	case "file":
		if v.Unit != "" || v.Priority != "" {
			return nil, errors.New("unit and priority apply to the journal source only")
		}
		clean, err := CleanFilePath(v.Path)
		if err != nil {
			return nil, err
		}
		if clean != "/var/log" && !strings.HasPrefix(clean, "/var/log/") {
			return nil, errors.New("log files must be under /var/log")
		}
		v.Path = clean
	default:
		return nil, errors.New(`source must be "journal" or "file"`)
	}
	return marshal(v)
}

func validateNetCheck(p json.RawMessage) (json.RawMessage, error) {
	var v NetCheckParams
	if err := decodeStrict(p, &v); err != nil {
		return nil, err
	}
	v.Host = strings.TrimSpace(v.Host)
	if net.ParseIP(v.Host) == nil && !hostPattern.MatchString(v.Host) {
		return nil, errors.New("host must be a host name or IP address")
	}
	if v.Port < 0 || v.Port > 65535 {
		return nil, errors.New("port must be between 1 and 65535")
	}
	return marshal(v)
}
