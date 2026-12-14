package main

// Phase 3: SSH broker and interactive web terminal.
//
// Dashboard routes (admin token or user session):
//
//	GET    /api/v1/servers/{id}/ssh                     SSH target (no secret)
//	PUT    /api/v1/servers/{id}/ssh                     create/update target (admin)
//	DELETE /api/v1/servers/{id}/ssh                     remove target (admin)
//	POST   /api/v1/servers/{id}/ssh/scan                read host key (no credentials sent)
//	POST   /api/v1/servers/{id}/ssh/trust               pin a scanned fingerprint (admin)
//	DELETE /api/v1/servers/{id}/ssh/trust               revoke host-key trust (admin)
//	POST   /api/v1/servers/{id}/ssh/test                authenticate and close
//	GET    /api/v1/servers/{id}/terminal/status         agent + SSH status, limits
//	POST   /api/v1/servers/{id}/terminal/tickets        single-use WebSocket ticket
//	GET    /api/v1/servers/{id}/terminal/sessions       recent sessions (metadata)
//	POST   /api/v1/servers/{id}/terminal/sessions/{sid}/terminate
//
// WebSocket (authenticated by ticket only, never by a long-lived token):
//
//	GET /api/v1/servers/{id}/terminal/ws?ticket=...
//
// WebSocket protocol: binary frames carry raw terminal bytes in both
// directions. Text frames carry JSON control messages:
//
//	client → {"type":"resize","cols":120,"rows":40} | {"type":"ping"}
//	server → {"type":"ready","session_id":..,"user":..,"host":..}
//	         {"type":"exit","reason":..} | {"type":"error","message":..} | {"type":"pong"}

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/ratelimit"
	"github.com/mood810/hostkit/server/go/internal/sshbroker"
	"github.com/mood810/hostkit/server/go/internal/store"
)

const (
	ticketTTL          = 30 * time.Second
	sshDialTimeout     = 10 * time.Second
	wsReadLimit        = 64 << 10
	inputBytesPerSec   = 64 << 10
	inputBurstBytes    = 256 << 10
	outputChunk        = 32 << 10
	sessionListLimit   = 50
	keepaliveInterval  = 30 * time.Second
	maxCredentialBytes = 16 << 10
)

// terminalLimits are configurable via environment variables.
type terminalLimits struct {
	PerUser     int           `json:"max_sessions_per_user"`
	PerServer   int           `json:"max_sessions_per_server"`
	Idle        time.Duration `json:"-"`
	MaxDuration time.Duration `json:"-"`
	MaxOutput   int64         `json:"max_output_bytes"`
	IdleSeconds int64         `json:"idle_timeout_seconds"`
	MaxSeconds  int64         `json:"max_duration_seconds"`
}

func terminalLimitsFromEnv() terminalLimits {
	l := terminalLimits{PerUser: 4, PerServer: 8, Idle: 15 * time.Minute, MaxDuration: 8 * time.Hour, MaxOutput: 512 << 20}
	if n, err := strconv.Atoi(os.Getenv("TERMINAL_MAX_SESSIONS_PER_USER")); err == nil && n > 0 {
		l.PerUser = n
	}
	if n, err := strconv.Atoi(os.Getenv("TERMINAL_MAX_SESSIONS_PER_SERVER")); err == nil && n > 0 {
		l.PerServer = n
	}
	if d, err := time.ParseDuration(os.Getenv("TERMINAL_IDLE_TIMEOUT")); err == nil && d > 0 {
		l.Idle = d
	}
	if d, err := time.ParseDuration(os.Getenv("TERMINAL_MAX_DURATION")); err == nil && d > 0 {
		l.MaxDuration = d
	}
	if n, err := strconv.ParseInt(os.Getenv("TERMINAL_MAX_OUTPUT_BYTES"), 10, 64); err == nil && n > 0 {
		l.MaxOutput = n
	}
	l.IdleSeconds, l.MaxSeconds = int64(l.Idle/time.Second), int64(l.MaxDuration/time.Second)
	return l
}

// liveSession is an in-process terminal session.
type liveSession struct {
	id, serverID, actor string
	started             time.Time
	cancel              context.CancelCauseFunc
}

// termManager tracks live sessions for limits and termination.
type termManager struct {
	mu       sync.Mutex
	sessions map[string]*liveSession
}

func newTermManager() *termManager { return &termManager{sessions: map[string]*liveSession{}} }

// reserve registers a session if limits allow.
func (m *termManager) reserve(s *liveSession, l terminalLimits) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var byUser, byServer int
	for _, x := range m.sessions {
		if x.actor == s.actor {
			byUser++
		}
		if x.serverID == s.serverID {
			byServer++
		}
	}
	if byUser >= l.PerUser {
		return errors.New("maximum concurrent terminal sessions reached for your account")
	}
	if byServer >= l.PerServer {
		return errors.New("maximum concurrent terminal sessions reached for this server")
	}
	m.sessions[s.id] = s
	return nil
}

func (m *termManager) release(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *termManager) get(id string) *liveSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

func (m *termManager) countServer(serverID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, x := range m.sessions {
		if x.serverID == serverID {
			n++
		}
	}
	return n
}

func (m *termManager) isLive(id string) bool { return m.get(id) != nil }

// byteBucket is a token bucket measured in bytes.
type byteBucket struct {
	rate, burst, tokens float64
	last                time.Time
}

func newByteBucket(rate, burst int) *byteBucket {
	return &byteBucket{rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: time.Now()}
}

// take consumes n bytes, reporting false when the budget is exhausted.
func (b *byteBucket) take(n int, now time.Time) bool {
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.last = now
	if float64(n) > b.tokens {
		return false
	}
	b.tokens -= float64(n)
	return true
}

func (a *API) terminalRoutes(r chi.Router) {
	r.Get("/servers/{id}/ssh", a.getSSHConfig)
	r.Put("/servers/{id}/ssh", a.putSSHConfig)
	r.Delete("/servers/{id}/ssh", a.deleteSSHConfig)
	r.Post("/servers/{id}/ssh/scan", a.scanSSHHostKey)
	r.Post("/servers/{id}/ssh/trust", a.trustSSHHostKey)
	r.Delete("/servers/{id}/ssh/trust", a.untrustSSHHostKey)
	r.Post("/servers/{id}/ssh/test", a.testSSH)
	r.Get("/servers/{id}/terminal/status", a.terminalStatus)
	r.Post("/servers/{id}/terminal/tickets", a.createTerminalTicket)
	r.Get("/servers/{id}/terminal/sessions", a.listTerminalSessions)
	r.Post("/servers/{id}/terminal/sessions/{sid}/terminate", a.terminateTerminalSession)
}

// callerRole returns the role of the caller. Static ADMIN_API_TOKEN and
// bootstrap (no users yet) callers are administrators.
func callerRole(r *http.Request) string {
	if u := userFromContext(r.Context()); u != nil {
		return u.Role
	}
	return "admin"
}

// mayManageSSH: only administrators change credentials or host-key trust.
func mayManageSSH(role string) bool { return role == "admin" || role == "super_admin" }

// mayOpenTerminal: administrators and operators may open shells.
func mayOpenTerminal(role string) bool { return role == "admin" || role == "operator" || role == "super_admin" }

func (a *API) requireRole(w http.ResponseWriter, r *http.Request, ok func(string) bool) bool {
	if !ok(callerRole(r)) {
		writeError(w, http.StatusForbidden, "your role does not permit this action")
		return false
	}
	return true
}

func (a *API) sealerOrError(w http.ResponseWriter) *sshbroker.Sealer {
	if a.sealer == nil {
		msg := "SSH_CREDENTIAL_KEY is not configured on the API"
		if a.sealerErr != nil {
			msg = a.sealerErr.Error()
		}
		writeError(w, http.StatusServiceUnavailable, msg)
		return nil
	}
	return a.sealer
}

func (a *API) getSSHConfig(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	c, err := a.store.GetSSHConfig(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, 200, map[string]any{"configured": false, "credential_key_configured": a.sealer != nil})
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"configured": true, "config": c, "credential_key_configured": a.sealer != nil})
}

type sshConfigInput struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	AuthMethod string `json:"auth_method"`
	// Secret is a password or PEM private key. Empty keeps the stored one.
	Secret string `json:"secret"`
}

// validateSSHInput normalises and checks an SSH target.
func validateSSHInput(in *sshConfigInput) error {
	in.Host = strings.TrimSpace(in.Host)
	in.Username = strings.TrimSpace(in.Username)
	if in.Port == 0 {
		in.Port = 22
	}
	if in.Host == "" || len(in.Host) > 253 || strings.ContainsAny(in.Host, " /\\@\t\r\n") {
		return errors.New("a valid host name or IP address is required")
	}
	if in.Port < 1 || in.Port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if in.Username == "" || len(in.Username) > 64 || strings.ContainsAny(in.Username, " :@/\\\t\r\n") {
		return errors.New("a valid SSH username is required")
	}
	if in.AuthMethod != "password" && in.AuthMethod != "private_key" {
		return errors.New("auth_method must be password or private_key")
	}
	if len(in.Secret) > maxCredentialBytes {
		return errors.New("credential too large")
	}
	return nil
}

func (a *API) putSSHConfig(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageSSH) {
		return
	}
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	sealer := a.sealerOrError(w)
	if sealer == nil {
		return
	}
	var in sshConfigInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, 400, "invalid request body")
		return
	}
	if err := validateSSHInput(&in); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	existing, err := a.store.GetSSHConfig(r.Context(), id)
	hasExisting := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, 500, "database error")
		return
	}
	var sealed []byte
	switch {
	case in.Secret != "":
		if in.AuthMethod == "private_key" {
			in.Secret = string(sshbroker.NormalizePrivateKey([]byte(in.Secret)))
		}
		if err := sshbroker.ValidateSecret(in.AuthMethod, []byte(in.Secret)); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if sealed, err = sealer.Seal([]byte(in.Secret), id); err != nil {
			writeError(w, 500, "could not encrypt credential")
			return
		}
	case !hasExisting:
		writeError(w, 400, "a password or private key is required")
		return
	case existing.AuthMethod != in.AuthMethod:
		writeError(w, 400, "changing the authentication method requires a new credential")
		return
	}
	in.Secret = ""
	c, err := a.store.UpsertSSHConfig(r.Context(), store.SSHConfig{ServerID: id, Host: in.Host, Port: in.Port, Username: in.Username, AuthMethod: in.AuthMethod}, sealed, a.actor(r))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "ssh.config.update", id, map[string]any{"host": c.Host, "port": c.Port, "username": c.Username, "auth_method": c.AuthMethod, "credential_rotated": sealed != nil, "host_key_reset": hasExisting && c.HostKeyFingerprint == "" && existing.HostKeyFingerprint != ""})
	writeJSON(w, 200, map[string]any{"configured": true, "config": c, "credential_key_configured": true})
}

func (a *API) deleteSSHConfig(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageSSH) {
		return
	}
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	if err := a.store.DeleteSSHConfig(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, 404, "SSH is not configured")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "ssh.config.delete", id, nil)
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (a *API) scanSSHHostKey(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	c, err := a.store.GetSSHConfig(r.Context(), id)
	if err != nil {
		writeError(w, 404, "SSH is not configured")
		return
	}
	hk, err := sshbroker.Scan(r.Context(), c.Host, c.Port, sshDialTimeout)
	if err != nil {
		writeError(w, 502, "host key scan failed: "+err.Error())
		return
	}
	a.audit(r, "ssh.hostkey.scan", id, map[string]any{"fingerprint": hk.Fingerprint, "algorithm": hk.Algorithm})
	writeJSON(w, 200, map[string]any{"host_key": hk, "pinned": c.HostKeyFingerprint, "matches_pinned": c.HostKeyFingerprint != "" && c.HostKeyFingerprint == hk.Fingerprint})
}

// trustSSHHostKey pins a fingerprint the operator has verified out of band.
// The fingerprint must match what the server presents right now.
func (a *API) trustSSHHostKey(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageSSH) {
		return
	}
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil || !strings.HasPrefix(in.Fingerprint, "SHA256:") {
		writeError(w, 400, "fingerprint (SHA256:...) is required")
		return
	}
	c, err := a.store.GetSSHConfig(r.Context(), id)
	if err != nil {
		writeError(w, 404, "SSH is not configured")
		return
	}
	hk, err := sshbroker.Scan(r.Context(), c.Host, c.Port, sshDialTimeout)
	if err != nil {
		writeError(w, 502, "host key scan failed: "+err.Error())
		return
	}
	if hk.Fingerprint != in.Fingerprint {
		a.audit(r, "ssh.hostkey.trust_rejected", id, map[string]any{"submitted": in.Fingerprint, "presented": hk.Fingerprint})
		writeError(w, 409, "the server now presents a different host key; re-scan and verify before trusting")
		return
	}
	c, err = a.store.PinHostKey(r.Context(), id, hk.Algorithm, hk.Fingerprint, a.actor(r))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	a.audit(r, "ssh.hostkey.trust", id, map[string]any{"fingerprint": hk.Fingerprint, "algorithm": hk.Algorithm})
	writeJSON(w, 200, map[string]any{"configured": true, "config": c, "credential_key_configured": a.sealer != nil})
}

func (a *API) untrustSSHHostKey(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageSSH) {
		return
	}
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	c, err := a.store.PinHostKey(r.Context(), id, "", "", "")
	if err != nil {
		writeError(w, 404, "SSH is not configured")
		return
	}
	a.audit(r, "ssh.hostkey.revoke", id, nil)
	writeJSON(w, 200, map[string]any{"configured": true, "config": c, "credential_key_configured": a.sealer != nil})
}

// sshTarget loads and decrypts a server's SSH target.
func (a *API) sshTarget(ctx context.Context, serverID string) (sshbroker.Target, store.SSHConfig, error) {
	if a.sealer == nil {
		return sshbroker.Target{}, store.SSHConfig{}, errors.New("SSH_CREDENTIAL_KEY is not configured on the API")
	}
	c, sealed, err := a.store.SSHConfigSecret(ctx, serverID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return sshbroker.Target{}, c, errors.New("SSH is not configured for this server")
		}
		return sshbroker.Target{}, c, err
	}
	secret, err := a.sealer.Open(sealed, serverID)
	if err != nil {
		return sshbroker.Target{}, c, errors.New("stored credential cannot be decrypted (was SSH_CREDENTIAL_KEY rotated?)")
	}
	return sshbroker.Target{Host: c.Host, Port: c.Port, Username: c.Username, AuthMethod: c.AuthMethod, Secret: secret, Fingerprint: c.HostKeyFingerprint}, c, nil
}

func sshErrorMessage(err error) string {
	var mm *sshbroker.HostKeyMismatchError
	switch {
	case errors.As(err, &mm):
		return "HOST KEY MISMATCH: " + mm.Error() + ". Connection refused; verify the server before re-pinning."
	case errors.Is(err, sshbroker.ErrHostKeyNotTrusted):
		return err.Error()
	case strings.Contains(err.Error(), "unable to authenticate"):
		return "SSH authentication failed for the configured user"
	}
	return "SSH connection failed: " + err.Error()
}

func (a *API) testSSH(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayOpenTerminal) {
		return
	}
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	t, _, err := a.sshTarget(r.Context(), id)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	start := time.Now()
	client, err := sshbroker.Dial(r.Context(), t, sshDialTimeout)
	clear(t.Secret)
	if err != nil {
		a.audit(r, "ssh.test", id, map[string]any{"ok": false, "error": sshErrorMessage(err)})
		writeJSON(w, 200, map[string]any{"ok": false, "error": sshErrorMessage(err)})
		return
	}
	sv := string(client.ServerVersion())
	client.Close()
	a.audit(r, "ssh.test", id, map[string]any{"ok": true})
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": time.Since(start).Milliseconds(), "server_version": sv})
}

// tcpReachable probes the SSH port without speaking SSH.
func tcpReachable(ctx context.Context, host string, port int) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// terminalStatus reports agent and SSH availability separately so a server
// is never shown as fully offline just because its agent is disconnected.
func (a *API) terminalStatus(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	srv, err := a.scanServer(a.db.QueryRowContext(r.Context(), `SELECT `+serverCols+` FROM servers WHERE id=$1`, id))
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	ssh := map[string]any{"configured": false}
	if c, err := a.store.GetSSHConfig(r.Context(), id); err == nil {
		ssh = map[string]any{
			"configured": true, "host": c.Host, "port": c.Port, "username": c.Username,
			"host_key_trusted": c.HostKeyFingerprint != "", "fingerprint": c.HostKeyFingerprint,
			"reachable": tcpReachable(r.Context(), c.Host, c.Port),
		}
	}
	role := callerRole(r)
	writeJSON(w, 200, map[string]any{
		"server":                    map[string]any{"id": srv.ID, "name": srv.Name, "host": srv.Host},
		"agent":                     map[string]any{"status": srv.Status, "last_seen": srv.LastSeen, "version": srv.AgentVersion},
		"ssh":                       ssh,
		"credential_key_configured": a.sealer != nil,
		"active_sessions":           a.terms.countServer(id),
		"limits":                    a.termLimits,
		"can_open":                  mayOpenTerminal(role),
		"can_manage":                mayManageSSH(role),
		"actor":                     a.actor(r),
	})
}

func newTicket() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *API) createTerminalTicket(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayOpenTerminal) {
		return
	}
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	if ok, wait := a.ticketLimit.Allow(a.actor(r)); !ok {
		tooMany(w, wait, "too many terminal sessions requested; slow down")
		return
	}
	if _, err := a.store.GetSSHConfig(r.Context(), id); err != nil {
		writeError(w, 400, "SSH is not configured for this server")
		return
	}
	t, err := newTicket()
	if err != nil {
		writeError(w, 500, "could not create ticket")
		return
	}
	exp := time.Now().Add(ticketTTL)
	if err := a.store.CreateTerminalTicket(r.Context(), a.hashToken(t), id, a.actor(r), exp); err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 201, map[string]any{"ticket": t, "expires_at": exp, "path": "/api/v1/servers/" + id + "/terminal/ws"})
}

func (a *API) listTerminalSessions(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	s, err := a.store.ListTerminalSessions(r.Context(), id, sessionListLimit)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	type view struct {
		store.TerminalSession
		Live bool `json:"live"`
	}
	out := make([]view, 0, len(s))
	for _, x := range s {
		out = append(out, view{x, x.EndedAt == nil && a.terms.isLive(x.ID)})
	}
	writeJSON(w, 200, map[string]any{"sessions": out})
}

func (a *API) terminateTerminalSession(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	sid := chi.URLParam(r, "sid")
	s := a.terms.get(sid)
	if s == nil || s.serverID != id {
		writeError(w, 404, "session is not active on this API instance")
		return
	}
	if s.actor != a.actor(r) && callerRole(r) != "admin" {
		writeError(w, 403, "only the session owner or an administrator can terminate it")
		return
	}
	s.cancel(errors.New("terminated by " + a.actor(r)))
	a.audit(r, "terminal.session.terminate", id, map[string]any{"session_id": sid, "owner": s.actor})
	writeJSON(w, 200, map[string]any{"terminated": true})
}

// wsOriginPatterns derives allowed WebSocket origins from CORS_ORIGINS.
func wsOriginPatterns() []string {
	var out []string
	for _, o := range strings.Split(os.Getenv("CORS_ORIGINS"), ",") {
		o = strings.TrimSpace(o)
		o = strings.Trim(o, `"'`)
		if o == "" {
			continue
		}
		if o == "*" {
			// Never allow every origin for an interactive shell.
			continue
		}
		if u, err := url.Parse(o); err == nil && u.Host != "" {
			out = append(out, u.Host)
		}
	}
	if len(out) == 0 {
		out = []string{"localhost:*", "127.0.0.1:*"}
	}
	return out
}

func terminalWSOriginPatterns() []string {
	patterns := wsOriginPatterns()
	for _, host := range []string{"your-domain.com", "admin-your-domain.com"} {
		if !slices.Contains(patterns, host) {
			patterns = append(patterns, host)
		}
	}
	return patterns
}

type wsControl struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

// terminalWS upgrades to a WebSocket and bridges it to an SSH PTY.
func (a *API) terminalWS(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	ticket := r.URL.Query().Get("ticket")
	if len(ticket) != 64 {
		writeError(w, 401, "ticket required")
		return
	}
	actor, err := a.store.ConsumeTerminalTicket(r.Context(), a.hashToken(ticket), id)
	if err != nil {
		writeError(w, 401, "ticket invalid, expired or already used")
		return
	}
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	sess := &liveSession{id: uuid.NewString(), serverID: id, actor: actor, started: time.Now(), cancel: cancel}
	if err := a.terms.reserve(sess, a.termLimits); err != nil {
		writeError(w, 429, err.Error())
		return
	}
	defer a.terms.release(sess.id)

	// Long-lived connection: lift the server's read/write deadlines.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: terminalWSOriginPatterns()})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(wsReadLimit)
	send := func(v any) {
		b, _ := json.Marshal(v)
		wctx, wc := context.WithTimeout(ctx, 10*time.Second)
		_ = c.Write(wctx, websocket.MessageText, b)
		wc()
	}
	auditMeta := func(extra map[string]any) map[string]any {
		m := map[string]any{"session_id": sess.id, "remote_addr": r.RemoteAddr}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}

	t, cfg, err := a.sshTarget(ctx, id)
	if err != nil {
		send(map[string]any{"type": "error", "message": err.Error()})
		c.Close(websocket.StatusPolicyViolation, "ssh unavailable")
		return
	}
	client, err := sshbroker.Dial(ctx, t, sshDialTimeout)
	clear(t.Secret)
	if err != nil {
		msg := sshErrorMessage(err)
		var mm *sshbroker.HostKeyMismatchError
		action := "terminal.session.failed"
		if errors.As(err, &mm) {
			action = "ssh.hostkey.mismatch"
		}
		_ = a.store.Audit(ctx, actor, action, id, auditMeta(map[string]any{"error": msg}))
		send(map[string]any{"type": "error", "message": msg})
		c.Close(websocket.StatusPolicyViolation, "ssh connect failed")
		return
	}
	shell, err := sshbroker.OpenShell(client, cols, rows)
	if err != nil {
		client.Close()
		send(map[string]any{"type": "error", "message": "could not open shell: " + err.Error()})
		c.Close(websocket.StatusInternalError, "shell failed")
		return
	}
	defer shell.Close()

	if err := a.store.StartTerminalSession(ctx, sess.id, id, actor, r.RemoteAddr); err != nil {
		log.Printf("terminal session start record: %v", err)
	}
	_ = a.store.Audit(ctx, actor, "terminal.session.start", id, auditMeta(map[string]any{"ssh_user": cfg.Username, "host": cfg.Host, "transport": "ssh"}))
	send(map[string]any{"type": "ready", "session_id": sess.id, "user": cfg.Username, "host": cfg.Host, "port": cfg.Port, "transport": "ssh",
		"idle_timeout_seconds": a.termLimits.IdleSeconds, "max_duration_seconds": a.termLimits.MaxSeconds})

	var bytesIn, bytesOut atomic.Int64
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	// SSH → browser.
	go func() {
		buf := make([]byte, outputChunk)
		for {
			n, err := shell.Stdout.Read(buf)
			if n > 0 {
				if bytesOut.Add(int64(n)) > a.termLimits.MaxOutput {
					cancel(errors.New("output limit exceeded"))
					return
				}
				wctx, wc := context.WithTimeout(ctx, 30*time.Second)
				werr := c.Write(wctx, websocket.MessageBinary, buf[:n])
				wc()
				if werr != nil {
					cancel(errors.New("client disconnected"))
					return
				}
			}
			if err != nil {
				cancel(errors.New("shell exited"))
				return
			}
		}
	}()

	// Browser → SSH.
	go func() {
		bucket := newByteBucket(inputBytesPerSec, inputBurstBytes)
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				cancel(errors.New("client disconnected"))
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			if typ == websocket.MessageText {
				var m wsControl
				if json.Unmarshal(data, &m) != nil {
					continue
				}
				switch m.Type {
				case "resize":
					_ = shell.Resize(m.Cols, m.Rows)
				case "ping":
					send(map[string]any{"type": "pong"})
				}
				continue
			}
			if !bucket.take(len(data), time.Now()) {
				send(map[string]any{"type": "error", "message": "input rate limit exceeded; input dropped"})
				continue
			}
			bytesIn.Add(int64(len(data)))
			if _, err := shell.Stdin.Write(data); err != nil {
				cancel(errors.New("shell closed"))
				return
			}
		}
	}()

	// Timeouts and keepalive.
	go func() {
		tick := time.NewTicker(keepaliveInterval)
		defer tick.Stop()
		deadline := time.NewTimer(a.termLimits.MaxDuration)
		defer deadline.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-deadline.C:
				cancel(errors.New("maximum session duration reached"))
				return
			case <-tick.C:
				if time.Since(time.Unix(0, lastActivity.Load())) > a.termLimits.Idle {
					cancel(errors.New("idle timeout"))
					return
				}
				pctx, pc := context.WithTimeout(ctx, 10*time.Second)
				_ = c.Ping(pctx)
				pc()
			}
		}
	}()

	<-ctx.Done()
	reason := "closed"
	if cause := context.Cause(ctx); cause != nil {
		reason = cause.Error()
	}
	shell.Close()
	// Use a fresh context: the session context is already cancelled.
	ectx, ec := context.WithTimeout(context.Background(), 5*time.Second)
	defer ec()
	_ = c.Write(ectx, websocket.MessageText, mustJSON(map[string]any{"type": "exit", "reason": reason}))
	c.Close(websocket.StatusNormalClosure, truncate(reason, 100))
	if err := a.store.EndTerminalSession(ectx, sess.id, reason, bytesIn.Load(), bytesOut.Load()); err != nil {
		log.Printf("terminal session end record: %v", err)
	}
	_ = a.store.Audit(ectx, actor, "terminal.session.end", id, auditMeta(map[string]any{"reason": reason, "bytes_in": bytesIn.Load(), "bytes_out": bytesOut.Load(), "duration_seconds": int64(time.Since(sess.started) / time.Second)}))
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// initTerminal configures the SSH broker from the environment. It is safe to
// call on an API without a database (tests).
func (a *API) initTerminal() {
	a.terms = newTermManager()
	a.termLimits = terminalLimitsFromEnv()
	a.ticketLimit = ratelimit.New(0.5, 10)
	a.sealer, a.sealerErr = sshbroker.NewSealer(os.Getenv("SSH_CREDENTIAL_KEY"))
}
