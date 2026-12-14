package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/mood810/hostkit/server/go/internal/netaddr"
	"github.com/mood810/hostkit/server/go/internal/status"
	"github.com/mood810/hostkit/server/go/internal/store"
)

// hub fans out "new telemetry for server X" notifications to SSE subscribers.
// Across API replicas, events arrive via PostgreSQL LISTEN/NOTIFY (replicas.go);
// the periodic status tick in streamMetrics remains a fallback.
type hub struct {
	mu   sync.Mutex
	subs map[string]map[chan struct{}]struct{}
}

func newHub() *hub { return &hub{subs: map[string]map[chan struct{}]struct{}{}} }

func (h *hub) subscribe(serverID string) (chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.subs[serverID] == nil {
		h.subs[serverID] = map[chan struct{}]struct{}{}
	}
	h.subs[serverID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs[serverID], ch)
		if len(h.subs[serverID]) == 0 {
			delete(h.subs, serverID)
		}
		h.mu.Unlock()
	}
}

// publish never blocks: a pending notification already covers this one.
func (h *hub) publish(serverID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[serverID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (h *hub) count(serverID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs[serverID])
}

func (a *API) events() *hub {
	a.hubOnce.Do(func() {
		if a.hub == nil {
			a.hub = newHub()
		}
	})
	return a.hub
}

// buildLatest assembles the /metrics/latest payload for one server.
func (a *API) buildLatest(ctx context.Context, id string, ss serverState, now time.Time) (latestResponse, error) {
	l, err := a.store.LatestMetrics(ctx, id)
	if err != nil {
		return latestResponse{}, err
	}
	st := status.Resolve(ss.LastSeen, ss.Revoked, now, a.thresholds())
	resp := latestResponse{
		Latest:           l,
		Status:           st,
		Stale:            st != status.Online,
		AgeSeconds:       int64(now.Sub(l.CollectedAt) / time.Second),
		CPUPercent:       l.Snapshot.CPU.UsagePercent,
		MemoryTotalBytes: l.Snapshot.Memory.TotalBytes,
		MemoryUsedBytes:  l.Snapshot.Memory.UsedBytes,
		Load1:            l.Snapshot.System.Load1,
	}
	for _, d := range l.Snapshot.Disks {
		if d.MountPoint == "/" {
			resp.DiskTotalBytes, resp.DiskUsedBytes = d.TotalBytes, d.UsedBytes
		}
	}
	var addrs []string
	for _, it := range l.Snapshot.Network.Interfaces {
		addrs = append(addrs, it.Addresses...)
	}
	resp.IPAddresses = netaddr.Summarize(addrs)
	return resp, nil
}

const (
	sseKeepAlive  = 15 * time.Second
	sseStatusTick = 5 * time.Second
)

// streamMetrics serves Server-Sent Events:
//
//	event: metrics  data: <latest payload>   on new telemetry and every 5s
//	event: status   data: {"status":...}     when no metrics exist yet
//	: keep-alive                             every 15s
//
// The periodic tick keeps status/age fresh (online -> stale -> offline) even
// when the agent stops reporting, and covers multi-replica deployments.
func (a *API) streamMetrics(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	rc := http.NewResponseController(w)
	// The server-wide WriteTimeout would cut long-lived streams.
	_ = rc.SetWriteDeadline(time.Time{})

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // disable nginx buffering
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, "retry: 5000\n\n"); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		log.Printf("stream %s: flush unsupported: %v", id, err)
		return
	}

	updates, unsubscribe := a.events().subscribe(id)
	defer unsubscribe()

	send := func() error {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		_, ss, err := a.serverExists(ctx, id)
		if err != nil {
			return err
		}
		now := time.Now()
		resp, err := a.buildLatest(ctx, id, ss, now)
		var payload []byte
		event := "metrics"
		switch {
		case errors.Is(err, store.ErrNotFound):
			event = "status"
			payload, _ = json.Marshal(map[string]any{"server_id": id, "status": status.Resolve(ss.LastSeen, ss.Revoked, now, a.thresholds()), "metrics": nil})
		case err != nil:
			return err
		default:
			payload, _ = json.Marshal(resp)
		}
		if _, err := fmt.Fprintf(w, "event: %s\nid: %d\ndata: %s\n\n", event, now.UnixMilli(), payload); err != nil {
			return err
		}
		return rc.Flush()
	}

	if err := send(); err != nil {
		return
	}
	tick := time.NewTicker(sseStatusTick)
	defer tick.Stop()
	keep := time.NewTicker(sseKeepAlive)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-updates:
			if err := send(); err != nil {
				return
			}
		case <-tick.C:
			if err := send(); err != nil {
				return
			}
		case <-keep.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}

// fleetItem is one row of the fleet-wide latest telemetry summary.
type fleetItem struct {
	Server  Server          `json:"server"`
	Metrics *latestResponse `json:"metrics"`
}

// fleetLatest returns every server with its latest telemetry in one call,
// powering the fleet monitoring page without N separate requests.
func (a *API) fleetLatest(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT `+serverCols+` FROM servers ORDER BY created_at DESC`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	var servers []Server
	for rows.Next() {
		s, err := a.scanServer(rows)
		if err != nil {
			rows.Close()
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		servers = append(servers, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	now := time.Now()
	items := make([]fleetItem, 0, len(servers))
	counts := map[string]int{}
	for _, s := range servers {
		counts[s.Status]++
		item := fleetItem{Server: s}
		resp, err := a.buildLatest(r.Context(), s.ID, serverState{LastSeen: s.LastSeen, Revoked: s.AgentDisconnected}, now)
		switch {
		case err == nil:
			item.Metrics = &resp
		case !errors.Is(err, store.ErrNotFound):
			log.Printf("fleet latest %s: %v", s.ID, err)
			writeError(w, http.StatusInternalServerError, "database error")
			return
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":      items,
		"total":        len(items),
		"status_count": counts,
		"generated_at": now.UTC(),
	})
}
