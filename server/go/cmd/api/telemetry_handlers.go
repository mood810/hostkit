package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/netaddr"
	"github.com/mood810/hostkit/server/go/internal/status"
	"github.com/mood810/hostkit/server/go/internal/store"
	"github.com/mood810/hostkit/server/go/internal/telemetry"
)

// maxHeartbeatBody bounds agent payloads (many mounts/interfaces still fit).
const maxHeartbeatBody = 1 << 20

// authenticateAgent verifies the agent credential and that it belongs to the
// claimed server (ownership). Every failure returns the same 401 so callers
// cannot probe which server IDs exist.
func (a *API) authenticateAgent(r *http.Request, bodyServerID string) (string, bool) {
	token := strings.TrimSpace(r.Header.Get("X-Agent-Token"))
	if token == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		}
	}
	headerID := strings.TrimSpace(r.Header.Get("X-Server-ID"))
	serverID := bodyServerID
	if serverID == "" {
		serverID = headerID
	}
	// A header that disagrees with the body is a credential/ownership mismatch.
	if headerID != "" && bodyServerID != "" && headerID != bodyServerID {
		return "", false
	}
	if token == "" {
		return "", false
	}
	if _, err := uuid.Parse(serverID); err != nil {
		return "", false
	}
	stored, err := a.store.AgentTokenHash(r.Context(), serverID)
	if err != nil || !constantEqual(stored, a.hashToken(token)) {
		return "", false
	}
	return serverID, true
}

func (a *API) heartbeat(w http.ResponseWriter, r *http.Request) {
	// Slow down credential guessing before doing any work for the caller.
	ip := clientKey(r)
	if ok, wait := a.authFailLimit.Allow(ip); !ok {
		tooMany(w, wait, "too many failed authentication attempts")
		return
	}
	// Agents >= 0.3 send X-Server-ID, so the credential can be checked before
	// the body is parsed; unauthenticated callers never get the JSON decoder.
	preAuthID := ""
	if strings.TrimSpace(r.Header.Get("X-Server-ID")) != "" {
		id, ok := a.authenticateAgent(r, "")
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid agent credentials")
			return
		}
		preAuthID = id
	}
	var hb telemetry.Heartbeat
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHeartbeatBody))
	if err := dec.Decode(&hb); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	serverID := preAuthID
	if preAuthID == "" {
		id, ok := a.authenticateAgent(r, hb.ServerID)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid agent credentials")
			return
		}
		serverID = id
	} else if hb.ServerID != "" && hb.ServerID != preAuthID {
		// The credential is valid for the header's server but the payload
		// claims another one: an ownership violation.
		writeError(w, http.StatusUnauthorized, "invalid agent credentials")
		return
	}
	a.authFailLimit.Refund(ip)
	if ok, wait := a.ingestLimit.Allow(serverID); !ok {
		tooMany(w, wait, "heartbeat rate limit exceeded")
		return
	}
	hb.ServerID = serverID
	now := time.Now().UTC()
	snap, err := telemetry.Normalize(&hb, now)
	if err != nil {
		var ve *telemetry.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "invalid telemetry", "problems": ve.Problems})
			return
		}
		writeError(w, http.StatusBadRequest, "invalid telemetry")
		return
	}
	inserted, err := a.store.Ingest(r.Context(), serverID, hb.AgentVersion, snap, now)
	if err != nil {
		log.Printf("ingest %s: %v", serverID, err)
		writeError(w, http.StatusInternalServerError, "could not store telemetry")
		return
	}
	if inserted {
		a.events().publish(serverID)
		a.notifyReplicas(r.Context(), serverID)
	}
	ack := map[string]any{
		"status":       "accepted",
		"duplicate":    !inserted,
		"collected_at": snap.CollectedAt,
		"received_at":  now,
	}
	if interval, level, err := a.store.AgentSettings(r.Context(), serverID); err == nil {
		ack["agent_settings"] = map[string]any{"telemetry_interval_seconds": interval, "log_level": level}
	}
	writeJSON(w, http.StatusAccepted, ack)
}

// latestResponse keeps the legacy flat fields used by older dashboards next
// to the structured snapshot.
type latestResponse struct {
	store.Latest
	Status           string  `json:"status"`
	Stale            bool    `json:"stale"`
	AgeSeconds       int64   `json:"age_seconds"`
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryTotalBytes uint64  `json:"memory_total_bytes"`
	MemoryUsedBytes  uint64  `json:"memory_used_bytes"`
	DiskTotalBytes   uint64  `json:"disk_total_bytes"`
	DiskUsedBytes    uint64  `json:"disk_used_bytes"`
	Load1            float64 `json:"load1"`
	// IPAddresses classifies interface addresses into public/private sets.
	IPAddresses netaddr.Addresses `json:"ip_addresses"`
}

// serverState is the heartbeat and credential state used to derive status.
type serverState struct {
	LastSeen *time.Time
	Revoked  bool
}

func (a *API) serverExists(ctx context.Context, id string) (bool, serverState, error) {
	var st serverState
	err := a.db.QueryRowContext(ctx, `SELECT last_seen, (agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL) FROM servers WHERE id=$1`, id).Scan(&st.LastSeen, &st.Revoked)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, st, nil
		}
		return false, st, err
	}
	return true, st, nil
}

func (a *API) serverParam(w http.ResponseWriter, r *http.Request) (string, serverState, bool) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "server not found")
		return "", serverState{}, false
	}
	ok, st, err := a.serverExists(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return "", serverState{}, false
	}
	if !ok {
		writeError(w, http.StatusNotFound, "server not found")
		return "", serverState{}, false
	}
	return id, st, true
}

func (a *API) latestMetrics(w http.ResponseWriter, r *http.Request) {
	id, ss, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	resp, err := a.buildLatest(r.Context(), id, ss, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no metrics yet")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseTimeParam(v string) (*time.Time, error) {
	if v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (a *API) historyMetrics(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	from, err := parseTimeParam(q.Get("from"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "from must be RFC3339")
		return
	}
	to, err := parseTimeParam(q.Get("to"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "to must be RFC3339")
		return
	}
	if to != nil && from == nil {
		writeError(w, http.StatusBadRequest, "to requires from")
		return
	}
	plan, err := store.PlanHistory(q.Get("range"), from, to, time.Now(), a.cfg.RawRetention)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h, err := a.store.HistoryMetrics(r.Context(), id, plan)
	if err != nil {
		log.Printf("history %s: %v", id, err)
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, h)
}

func (a *API) serverStatus(w http.ResponseWriter, r *http.Request) {
	id, ss, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	lastSeen := ss.LastSeen
	now := time.Now()
	th := a.thresholds()
	out := map[string]any{
		"server_id":             id,
		"status":                status.Resolve(lastSeen, ss.Revoked, now, th),
		"agent_disconnected":    ss.Revoked,
		"last_seen":             lastSeen,
		"online_window_seconds": int64(th.OnlineWindow / time.Second),
		"offline_after_seconds": int64(th.OfflineAfter / time.Second),
		"checked_at":            now.UTC(),
	}
	if lastSeen != nil {
		out["heartbeat_age_seconds"] = int64(now.Sub(*lastSeen) / time.Second)
	}
	writeJSON(w, http.StatusOK, out)
}

// maintenanceLoop runs rollups, retention and status refresh periodically.
func (a *API) maintenanceLoop(ctx context.Context) {
	run := func() {
		c, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		res, err := a.store.RunMaintenance(c, a.cfg, time.Now())
		if err != nil {
			log.Printf("maintenance: %v", err)
			return
		}
		if !res.Skipped && (res.StatusUpdated > 0 || sum(res.Deleted) > 0) {
			log.Printf("maintenance: rollup_rows=%d status_updates=%d deleted=%v", res.RollupBuckets, res.StatusUpdated, res.Deleted)
		}
	}
	run()
	t := time.NewTicker(a.cfg.MaintenanceInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

func sum(m map[string]int64) (n int64) {
	for _, v := range m {
		n += v
	}
	return n
}
