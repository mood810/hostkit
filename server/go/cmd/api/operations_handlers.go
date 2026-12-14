package main

// HTTP surface of the operations channel.
//
// Dashboard routes (admin token or user session):
//
//	GET  /api/v1/operations/types
//	GET  /api/v1/servers/{id}/capabilities
//	GET  /api/v1/servers/{id}/operations
//	POST /api/v1/servers/{id}/operations
//	GET  /api/v1/servers/{id}/operations/{opId}
//	POST /api/v1/servers/{id}/operations/{opId}/cancel
//	POST /api/v1/servers/{id}/operations/{opId}/retry
//	GET  /api/v1/servers/{id}/audit
//	GET  /api/v1/audit
//
// Agent routes (agent credential + X-Server-ID):
//
//	POST /api/v1/agents/operations/poll
//	POST /api/v1/agents/operations/{opId}/report

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/operations"
	"github.com/mood810/hostkit/server/go/internal/store"
)

const (
	// maxActiveOperations bounds in-flight operations per server.
	maxActiveOperations = 32
	// queueTTL bounds how long an operation waits for the agent to poll.
	queueTTL = 10 * time.Minute
	// resultGrace is added to the execution timeout for result delivery.
	resultGrace = 30 * time.Second
	// pollInterval is the suggested idle poll interval for agents.
	pollInterval = 5
	// maxLongPoll caps agent long-poll waits (below the HTTP write timeout).
	maxLongPoll = 20
)

func (a *API) operationRoutes(r chi.Router) {
	r.Get("/operations/types", a.operationTypes)
	r.Get("/servers/{id}/capabilities", a.serverCapabilities)
	r.Get("/servers/{id}/operations", a.listOperations)
	r.Post("/servers/{id}/operations", a.createOperation)
	r.Get("/servers/{id}/operations/{opId}", a.getOperation)
	r.Post("/servers/{id}/operations/{opId}/cancel", a.cancelOperation)
	r.Post("/servers/{id}/operations/{opId}/retry", a.retryOperation)
	r.Get("/servers/{id}/audit", a.serverAudit)
	r.Get("/audit", a.globalAudit)
}

func (a *API) operationTypes(w http.ResponseWriter, r *http.Request) {
	defs := operations.Definitions()
	out := make([]operations.DefinitionJSON, 0, len(defs))
	for _, d := range defs {
		out = append(out, d.JSON())
	}
	writeJSON(w, 200, map[string]any{"protocol_version": operations.ProtocolVersion, "types": out})
}

// capabilityView pairs the agent's capabilities with what the API can run.
type capabilityView struct {
	store.AgentOperationsState
	// Available lists allowlisted types this agent can run now.
	Available []operations.DefinitionJSON `json:"available"`
	// Unavailable explains why other allowlisted types cannot run.
	Unavailable []unavailableType `json:"unavailable"`
}

type unavailableType struct {
	operations.DefinitionJSON
	Reason string `json:"reason"`
}

func unavailableReason(st store.AgentOperationsState, d operations.Definition) string {
	switch {
	case st.Revoked:
		return "the agent credential has been revoked"
	case st.Capabilities == nil:
		return "the agent has not connected to the operations channel yet (agent 0.5 or newer is required)"
	case !st.Capabilities.Supports(d.Type):
		return "the agent does not support this operation"
	case d.Privileged && !st.Capabilities.PrivilegedHelper:
		return "the agent's privileged helper is not installed"
	}
	return ""
}

func (a *API) serverCapabilities(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	st, err := a.store.AgentOperations(r.Context(), id)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	v := capabilityView{AgentOperationsState: st, Available: []operations.DefinitionJSON{}, Unavailable: []unavailableType{}}
	for _, d := range operations.Definitions() {
		if reason := unavailableReason(st, d); reason != "" {
			v.Unavailable = append(v.Unavailable, unavailableType{d.JSON(), reason})
		} else {
			v.Available = append(v.Available, d.JSON())
		}
	}
	writeJSON(w, 200, v)
}

func (a *API) listOperations(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.OperationFilter{Type: q.Get("type"), Before: q.Get("before"), Active: q.Get("active") == "true"}
	if s := q.Get("status"); s != "" {
		if _, ok := operations.ParseStatus(s); !ok {
			writeError(w, 400, "invalid status filter")
			return
		}
		f.Status = s
	}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 200 {
			writeError(w, 400, "limit must be between 1 and 200")
			return
		}
		f.Limit = n
	}
	ops, err := a.store.ListOperations(r.Context(), id, f)
	if err != nil {
		if err.Error() == "invalid cursor" {
			writeError(w, 400, "invalid cursor")
			return
		}
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"operations": ops})
}

type createOperationInput struct {
	Type           string          `json:"type"`
	Params         json.RawMessage `json:"params"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	// Confirm is required for destructive operations.
	Confirm bool `json:"confirm"`
}

// enqueue validates and queues an operation. retryOf/attempt are set for retries.
func (a *API) enqueue(w http.ResponseWriter, r *http.Request, serverID string, in createOperationInput, retryOf string, attempt int) {
	op, code, err := a.enqueueOp(r, serverID, in, retryOf, attempt)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, code, op)
}

// enqueueOp validates and queues an operation and returns it with the HTTP
// status to report. On error, code is the HTTP status for the error.
func (a *API) enqueueOp(r *http.Request, serverID string, in createOperationInput, retryOf string, attempt int) (store.Operation, int, error) {
	fail := func(code int, msg string) (store.Operation, int, error) { return store.Operation{}, code, errors.New(msg) }
	req, def, err := operations.Validate(in.Type, in.Params, in.TimeoutSeconds)
	if err != nil {
		code := 422
		if errors.Is(err, operations.ErrUnknownType) {
			code = 400
		}
		return fail(code, err.Error())
	}
	// Operation-level permissions are enforced here, independently of what
	// the dashboard shows: viewer accounts may only run read-only operations.
	if u := userFromContext(r.Context()); u != nil && !roleMayRun(u.Role, def) {
		return fail(403, "your role does not allow "+def.Type)
	}
	if def.Destructive && !in.Confirm {
		return fail(428, "this operation is destructive; resend with \"confirm\": true")
	}
	if prof, err := a.store.GetServerSettings(r.Context(), serverID); err == nil {
		if rule := blockedByRestriction(def.Type, prof.Restrictions); rule != "" {
			return fail(409, "cannot run "+def.Type+": blocked by the server restriction "+rule)
		}
	}
	st, err := a.store.AgentOperations(r.Context(), serverID)
	if err != nil {
		return fail(500, "database error")
	}
	if reason := unavailableReason(st, def); reason != "" {
		return fail(409, "cannot run "+def.Type+": "+reason)
	}
	n, err := a.store.ActiveOperationCount(r.Context(), serverID)
	if err != nil {
		return fail(500, "database error")
	}
	if n >= maxActiveOperations {
		return fail(429, "too many operations in flight for this server")
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(key) > 128 {
		return fail(400, "Idempotency-Key must be at most 128 characters")
	}
	nop := store.NewOperation{
		ServerID: serverID, Type: req.Type, Params: req.Params, Timeout: req.Timeout,
		RequestedBy: a.actor(r), IdempotencyKey: key, RetryOf: retryOf, Attempt: attempt,
		QueueTTL: queueTTL, AuditMeta: map[string]any{"remote_addr": r.RemoteAddr},
	}
	if u := userFromContext(r.Context()); u != nil {
		if _, err := uuid.Parse(u.ID); err == nil {
			nop.UserID = u.ID
		}
	}
	op, created, err := a.store.CreateOperation(r.Context(), nop, time.Now().UTC())
	if err != nil {
		log.Printf("create operation %s: %v", serverID, err)
		return fail(500, "could not create operation")
	}
	code := 201
	if !created {
		code = 200
	}
	return op, code, nil
}

func (a *API) createOperation(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	var in createOperationInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, operations.MaxParams+4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	a.enqueue(w, r, id, in, "", 1)
}

func (a *API) getOperation(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	op, err := a.store.GetOperation(r.Context(), id, chi.URLParam(r, "opId"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "operation not found")
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	events, err := a.store.OperationEvents(r.Context(), op.ID)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	writeJSON(w, 200, map[string]any{"operation": op, "events": events})
}

func (a *API) cancelOperation(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	op, err := a.store.RequestCancel(r.Context(), id, chi.URLParam(r, "opId"), a.actor(r), map[string]any{"remote_addr": r.RemoteAddr}, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "operation not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, 409, "operation already finished with status "+op.Status)
	case err != nil:
		writeError(w, 500, "database error")
	default:
		writeJSON(w, 200, op)
	}
}

func (a *API) retryOperation(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body)
	prev, err := a.store.GetOperation(r.Context(), id, chi.URLParam(r, "opId"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, 404, "operation not found")
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	st := operations.Status(prev.Status)
	if !st.Terminal() || st == operations.Succeeded {
		writeError(w, 409, "only failed, cancelled or timed out operations can be retried")
		return
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(prev.Params, &probe) == nil {
		if _, scrubbed := probe[operations.ScrubbedContentKey]; scrubbed {
			writeError(w, 409, "the file content of this operation is no longer stored; upload or save the file again")
			return
		}
	}
	in := createOperationInput{Type: prev.Type, Params: prev.Params, TimeoutSeconds: prev.TimeoutSeconds, Confirm: body.Confirm}
	a.enqueue(w, r, id, in, prev.ID, prev.Attempt+1)
}

// parseAuditFilter reads the shared audit query parameters:
// operation_id, action_prefix, limit (1-200) and before (positive id cursor).
func parseAuditFilter(q url.Values) (store.AuditFilter, error) {
	f := store.AuditFilter{OperationID: strings.TrimSpace(q.Get("operation_id")), ActionPrefix: strings.TrimSpace(q.Get("action_prefix"))}
	if len(f.ActionPrefix) > 64 {
		return f, errors.New("action_prefix must be at most 64 characters")
	}
	if f.OperationID != "" {
		if _, err := uuid.Parse(f.OperationID); err != nil {
			return f, errors.New("operation_id must be a UUID")
		}
	}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 200 {
			return f, errors.New("limit must be between 1 and 200")
		}
		f.Limit = n
	}
	if b := q.Get("before"); b != "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n < 1 {
			return f, errors.New("invalid cursor")
		}
		f.BeforeID = n
	}
	return f, nil
}

func (a *API) writeAudit(w http.ResponseWriter, r *http.Request, f store.AuditFilter) {
	ev, err := a.store.ListAudit(r.Context(), f)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	resp := map[string]any{"events": ev}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if len(ev) == limit {
		resp["next_before"] = ev[len(ev)-1].ID
	}
	writeJSON(w, 200, resp)
}

func (a *API) serverAudit(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	f, err := parseAuditFilter(r.URL.Query())
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	f.ServerID = id
	a.writeAudit(w, r, f)
}

// globalAudit lists audit records across all servers, optionally narrowed
// to one server with ?server_id=.
func (a *API) globalAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := parseAuditFilter(q)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if sid := strings.TrimSpace(q.Get("server_id")); sid != "" {
		if _, err := uuid.Parse(sid); err != nil {
			writeError(w, 400, "server_id must be a UUID")
			return
		}
		f.ServerID = sid
	}
	a.writeAudit(w, r, f)
}

// ---------------------------------------------------------------------------
// Agent side

// agentAuth authenticates an agent request that carries X-Server-ID.
func (a *API) agentAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	ip := clientKey(r)
	if ok, wait := a.authFailLimit.Allow(ip); !ok {
		tooMany(w, wait, "too many failed authentication attempts")
		return "", false
	}
	id, ok := a.authenticateAgent(r, "")
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid agent credentials")
		return "", false
	}
	a.authFailLimit.Refund(ip)
	return id, true
}

func (a *API) agentPoll(w http.ResponseWriter, r *http.Request) {
	serverID, ok := a.agentAuth(w, r)
	if !ok {
		return
	}
	var in operations.PollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, operations.MaxPollBody)).Decode(&in); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	if in.ProtocolVersion < operations.MinProtocolVersion || in.ProtocolVersion > operations.ProtocolVersion {
		writeJSON(w, 426, map[string]any{"error": "unsupported operations protocol", "min_protocol_version": operations.MinProtocolVersion, "protocol_version": operations.ProtocolVersion})
		return
	}
	in.Capabilities.ProtocolVersion = in.ProtocolVersion
	if err := in.Capabilities.Normalize(); err != nil {
		writeError(w, 422, "invalid capabilities: "+err.Error())
		return
	}
	if len(in.Held) > 256 {
		writeError(w, 422, "too many held operations")
		return
	}
	if in.MaxOperations < 1 || in.MaxOperations > 16 {
		in.MaxOperations = 4
	}
	if in.WaitSeconds < 0 || in.WaitSeconds > maxLongPoll {
		in.WaitSeconds = maxLongPoll
	}
	ctx := r.Context()
	now := time.Now().UTC()
	if err := a.store.RecordAgentPoll(ctx, serverID, in.Capabilities, now); err != nil {
		log.Printf("record poll %s: %v", serverID, err)
		writeError(w, 500, "database error")
		return
	}
	if _, err := a.store.ReconcileHeld(ctx, serverID, in.Held, now); err != nil {
		log.Printf("reconcile %s: %v", serverID, err)
	}
	// Only dispatch allowlisted types the agent supports (and, for privileged
	// types, only with the privileged helper).
	types := []string{}
	for _, d := range operations.Definitions() {
		if in.Capabilities.Supports(d.Type) && (!d.Privileged || in.Capabilities.PrivilegedHelper) {
			types = append(types, d.Type)
		}
	}
	limit := in.MaxOperations
	if in.Capabilities.MaxConcurrent > 0 {
		free := in.Capabilities.MaxConcurrent - len(in.Held)
		if free < limit {
			limit = free
		}
	}
	resp := operations.PollResponse{ProtocolVersion: operations.ProtocolVersion, Operations: []operations.Assignment{}, Cancel: []string{}, PollAfterSeconds: pollInterval}
	deadline := now.Add(time.Duration(in.WaitSeconds) * time.Second)
	for {
		var err error
		if resp.Cancel, err = a.store.CancelRequestedAmong(ctx, serverID, in.Held); err != nil {
			writeError(w, 500, "database error")
			return
		}
		if limit > 0 {
			if resp.Operations, err = a.store.ClaimOperations(ctx, serverID, types, limit, resultGrace, time.Now().UTC()); err != nil {
				log.Printf("claim %s: %v", serverID, err)
				writeError(w, 500, "database error")
				return
			}
		}
		if resp.Operations == nil {
			resp.Operations = []operations.Assignment{}
		}
		if len(resp.Operations) > 0 || len(resp.Cancel) > 0 || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	if len(resp.Operations) > 0 || len(resp.Cancel) > 0 {
		resp.PollAfterSeconds = 0
	}
	writeJSON(w, 200, resp)
}

func (a *API) agentReport(w http.ResponseWriter, r *http.Request) {
	serverID, ok := a.agentAuth(w, r)
	if !ok {
		return
	}
	var rep operations.Report
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, operations.MaxReportBody)).Decode(&rep); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, 413, "report too large")
			return
		}
		writeError(w, 400, "invalid JSON body")
		return
	}
	if err := rep.Validate(); err != nil {
		writeError(w, 422, err.Error())
		return
	}
	op, cancelReq, err := a.store.ReportOperation(r.Context(), serverID, chi.URLParam(r, "opId"), rep, time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "operation not found")
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, 409, map[string]any{"error": "invalid status transition", "status": op.Status})
	case err != nil:
		log.Printf("report %s: %v", serverID, err)
		writeError(w, 500, "database error")
	default:
		writeJSON(w, 200, operations.ReportResponse{Status: operations.Status(op.Status), CancelRequested: cancelReq})
	}
}

// expireOperationsLoop times out operations whose deadline passed.
func (a *API) expireOperationsLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		if n, err := a.store.ExpireOperations(c, time.Now().UTC()); err != nil {
			log.Printf("expire operations: %v", err)
		} else if n > 0 {
			log.Printf("expired %d operations", n)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// roleMayRun reports whether a user role may enqueue an operation. Admins and
// operators may run anything; viewers only read-only operations. Unknown
// roles are treated as viewers (fail closed).
func roleMayRun(role string, d operations.Definition) bool {
	switch role {
	case "admin", "operator", "super_admin":
		return true
	}
	return d.ReadOnly
}
