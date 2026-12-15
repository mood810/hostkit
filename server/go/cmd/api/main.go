package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/config"
	"github.com/mood810/hostkit/server/go/internal/ratelimit"
	"github.com/mood810/hostkit/server/go/internal/sshbroker"
	"github.com/mood810/hostkit/server/go/internal/status"
	"github.com/mood810/hostkit/server/go/internal/store"
	"github.com/mood810/hostkit/server/go/internal/version"
	"github.com/mood810/hostkit/server/go/migrations"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type Server struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Kind      string     `json:"kind"`
	Host      string     `json:"host"`
	OS        string     `json:"os"`
	Status    string     `json:"status"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	CreatedAt time.Time  `json:"created_at"`

	Hostname         string     `json:"hostname"`
	Kernel           string     `json:"kernel"`
	Arch             string     `json:"arch"`
	CPUModel         string     `json:"cpu_model"`
	LogicalCores     int        `json:"logical_cores"`
	MemoryTotalBytes int64      `json:"memory_total_bytes"`
	BootTime         *time.Time `json:"boot_time,omitempty"`
	AgentVersion     string     `json:"agent_version"`
	LastCollectedAt  *time.Time `json:"last_collected_at,omitempty"`
	// HeartbeatAgeSeconds is computed by the API from last_seen.
	HeartbeatAgeSeconds *int64 `json:"heartbeat_age_seconds,omitempty"`
	// AgentDisconnected is true when the agent credential has been revoked.
	AgentDisconnected bool `json:"agent_disconnected"`
	// InMaintenance is true while an alert-suppressing maintenance run covers this server.
	InMaintenance bool `json:"in_maintenance"`
}

// markMaintenance flags servers covered by an active maintenance run. Failures are non-fatal.
func (a *API) markMaintenance(r *http.Request, servers []Server) {
	if a.store == nil || len(servers) == 0 {
		return
	}
	m, err := a.store.ServersInMaintenance(r.Context())
	if err != nil {
		return
	}
	for i := range servers {
		servers[i].InMaintenance = m[servers[i].ID]
	}
}

const serverCols = `id,name,kind,host,os,last_seen,created_at,hostname,kernel,arch,cpu_model,logical_cores,memory_total_bytes,boot_time,agent_version,last_collected_at,(agent_token_hash IS NULL AND agent_token_revoked_at IS NOT NULL)`

type rowScanner interface{ Scan(...any) error }

func (a *API) scanServer(row rowScanner) (Server, error) {
	var s Server
	err := row.Scan(&s.ID, &s.Name, &s.Kind, &s.Host, &s.OS, &s.LastSeen, &s.CreatedAt, &s.Hostname, &s.Kernel, &s.Arch, &s.CPUModel, &s.LogicalCores, &s.MemoryTotalBytes, &s.BootTime, &s.AgentVersion, &s.LastCollectedAt, &s.AgentDisconnected)
	if err != nil {
		return s, err
	}
	now := time.Now()
	// Status is always derived from heartbeat freshness, never trusted from storage or the agent.
	s.Status = status.Resolve(s.LastSeen, s.AgentDisconnected, now, a.thresholds())
	if s.LastSeen != nil {
		age := int64(now.Sub(*s.LastSeen) / time.Second)
		s.HeartbeatAgeSeconds = &age
	}
	return s, nil
}

type API struct {
	db            *sql.DB
	pepper        string
	store         *store.Store
	cfg           config.Monitoring
	startedAt     time.Time
	// adminToken guards dashboard routes when set (ADMIN_API_TOKEN). Only its
	// peppered hash is compared, in constant time.
	adminToken     string
	adminTokenHash string
	ingestLimit    *ratelimit.Limiter
	authFailLimit  *ratelimit.Limiter
	// hub notifies SSE subscribers of new telemetry (lazily created).
	hubOnce sync.Once
	hub     *hub
	// crossReplica enables pg_notify fan-out so every API replica's SSE
	// subscribers get immediate telemetry updates.
	crossReplica bool
	// Phase 3 terminal: credential sealer (nil when SSH_CREDENTIAL_KEY is
	// unset), live session registry, limits and ticket rate limiter.
	sealer      *sshbroker.Sealer
	sealerErr   error
	terms       *termManager
	termLimits  terminalLimits
	ticketLimit *ratelimit.Limiter
}

func (a *API) thresholds() status.Thresholds {
	return status.Thresholds{OnlineWindow: a.cfg.OnlineWindow, OfflineAfter: a.cfg.OfflineAfter}
}

func main() {
	loaded, found, err := config.LoadDotEnv()
	if err != nil {
		log.Fatalf("load .env: %v", err)
	}
	if found {
		log.Printf("loaded %d variables from .env", loaded)
	} else {
		log.Printf(".env not found; loaded 0 variables")
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		log.Fatal(err)
	}

	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		applied, err := migrations.Apply(ctx, db)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("applied migrations: %v", applied)
		return
	}

	cfg, err := config.FromEnv(nil)
	if err != nil {
		log.Fatal(err)
	}
	api := &API{
		db:        db,
		pepper:    os.Getenv("AGENT_TOKEN_PEPPER"),
		store:     &store.Store{DB: db},
		cfg:       cfg,
		startedAt: time.Now().UTC(),
	}
	if api.pepper == "" {
		log.Fatal("AGENT_TOKEN_PEPPER is required")
	}
	api.ingestLimit = ratelimit.New(cfg.IngestRatePerSec, cfg.IngestBurst)
	api.authFailLimit = ratelimit.New(cfg.AuthFailuresPerMin/60, cfg.AuthFailureBurst)
	api.initTerminal()
	if api.sealer == nil {
		log.Printf("WARNING: SSH terminal disabled: %v", api.sealerErr)
	}
	_ = api.store.CloseOrphanTerminalSessions(ctx, 0)
	if t := os.Getenv("ADMIN_API_TOKEN"); t != "" {
		if len(t) < 32 {
			log.Fatal("ADMIN_API_TOKEN must be at least 32 characters")
		}
		api.adminToken, api.adminTokenHash = t, api.hashToken(t)
	} else {
		log.Printf("INFO: ADMIN_API_TOKEN is not set; dashboard API routes require user email/password session authentication.")
	}
	// Ensure migrations are applied on start
	applied, err := migrations.Apply(ctx, db)
	if err != nil {
		log.Printf("warning: migrations apply: %v", err)
	} else if len(applied) > 0 {
		log.Printf("applied migrations: %v", applied)
	}
	if err := api.seedInitialAdmin(ctx); err != nil {
		log.Printf("warning: initial admin seed: %v", err)
	}
	_ = api.store.PruneExpiredSessions(ctx)

	// In-process maintenance (rollups, retention, status refresh). Disable with
	// RUN_MAINTENANCE=false when the dedicated worker is deployed; both are safe
	// together because maintenance takes a database advisory lock.
	if !strings.EqualFold(os.Getenv("RUN_MAINTENANCE"), "false") {
		go api.maintenanceLoop(context.Background())
		go api.expireOperationsLoop(context.Background())
		go api.trackReboots(context.Background())
		go api.maintenanceEngine(context.Background())
	}
	// The backup engine has its own switch so it keeps running when
	// RUN_MAINTENANCE=false hands maintenance to the worker. Set
	// RUN_BACKUP_ENGINE=false only when the worker runs it instead
	// (worker: RUN_BACKUP_ENGINE=true). Ticks take an advisory lock, so
	// running it in several processes is safe.
	if !strings.EqualFold(os.Getenv("RUN_BACKUP_ENGINE"), "false") {
		go api.backupEngine(context.Background())
		go api.restoreEngine(context.Background())
	}

	// Phase 9 alert engine: evaluates alert rules against latest telemetry,
	// raises and auto-resolves alerts, and dispatches notifications. Same
	// advisory-lock-safe pattern as the other engines; disable with
	// RUN_ALERT_ENGINE=false when the dedicated worker runs it instead.
	if !strings.EqualFold(os.Getenv("RUN_ALERT_ENGINE"), "false") {
		go api.startAlertEvaluator(context.Background())
	}

	// Cross-replica live updates via PostgreSQL LISTEN/NOTIFY. Disable with
	// SSE_CROSS_REPLICA=false for single-instance deployments.
	if !strings.EqualFold(os.Getenv("SSE_CROSS_REPLICA"), "false") {
		api.crossReplica = true
		go api.listenReplicas(context.Background(), dsn)
	}

	r := api.routes()
	addr := os.Getenv("HTTP_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{Addr: addr, Handler: r, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("hostkit API %s listening on %s", version.String(), addr)
	log.Fatal(srv.ListenAndServe())
}

// routes builds the HTTP handler.
func (a *API) routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID, middleware.RealIP, middleware.Recoverer)
	r.Use(a.cors)
	// Long-lived streams must not inherit the request timeout.
	timeout := middleware.Timeout(30 * time.Second)
	r.With(timeout).Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "version": version.Version})
	})
	r.Route("/api/v1", func(r chi.Router) {
		// Public build information (no secrets): release, commit, build time.
		r.With(timeout).Get("/version", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, version.Get()) })
		// Agent routes: authenticated per request by the server's agent credential.
		r.With(timeout).Post("/agents/enroll", a.enrollAgent)
		r.With(timeout).Post("/agent/enroll", a.enrollAgentOneTime)
		r.With(timeout).Post("/agents/heartbeat", a.heartbeat)
		// Operations channel. Poll may long-poll up to maxLongPoll seconds.
		r.With(middleware.Timeout(time.Duration(maxLongPoll+5)*time.Second)).Post("/agents/operations/poll", a.agentPoll)
		r.With(timeout).Post("/agents/operations/{opId}/report", a.agentReport)
		// Phase 7: backup credentials, released only during a running backup operation.
		r.With(timeout).Post("/agents/backups/credentials", a.agentBackupCredentials)
		// Agent self-update: release binaries proxied from GitHub to authenticated agents.
		r.With(middleware.Timeout(10*time.Minute)).Get("/agents/releases/{tag}/{asset}", a.agentDownloadRelease)

		// Prometheus HTTP service discovery (scrape token or admin).
		r.With(timeout).Get("/observability/prometheus/targets", a.prometheusSD)

		// Public authentication & first-run setup routes (email + password)
		r.With(timeout).Get("/auth/setup", a.authSetupStatus)
		r.With(timeout).Post("/auth/setup", a.authSetup)
		r.With(timeout).Post("/auth/login", a.login)

		// Authenticated session & user management routes
		r.Group(func(r chi.Router) {
			r.Use(timeout, a.requireAdmin)
			r.Get("/auth/me", a.authMe)
			r.Post("/auth/logout", a.logout)
			r.Post("/auth/change-password", a.changePassword)
			r.Post("/auth/update-password", a.changePassword)
			r.Get("/users", a.listUsers)
			r.Post("/users", a.createUser)
			r.Get("/users/{id}", a.getUser)
			r.Put("/users/{id}", a.updateUser)
			r.Patch("/users/{id}", a.updateUser)
			r.Delete("/users/{id}", a.deleteUser)
		})

		// Dashboard routes: ADMIN_API_TOKEN or user session.
		r.Group(func(r chi.Router) {
			r.Use(a.requireAdmin)
			// Server-Sent Events: no request timeout.
			r.Get("/servers/{id}/metrics/stream", a.streamMetrics)
		})
		// Terminal WebSocket: authenticated by a single-use ticket issued to an
		// authorised dashboard caller; no request timeout.
		r.Get("/servers/{id}/terminal/ws", a.terminalWS)
		r.Group(func(r chi.Router) {
			r.Use(timeout, a.requireAdmin)
			r.Get("/metrics/latest", a.fleetLatest)
			r.Get("/servers", a.listServers)
			r.Post("/servers", a.createServer)
			r.Get("/servers/{id}", a.getServer)
			r.Post("/servers/{id}/enrollment-tokens", a.createEnrollmentToken)
			r.Post("/servers/{id}/one-time-tokens", a.createOneTimeEnrollmentToken)
			r.Get("/servers/{id}/agent-token", a.agentCredential)
			r.Delete("/servers/{id}/agent-token", a.revokeAgentToken)
			r.Get("/servers/{id}/metrics/latest", a.latestMetrics)
			r.Get("/servers/{id}/metrics/history", a.historyMetrics)
			r.Get("/servers/{id}/status", a.serverStatus)
			a.operationRoutes(r)
			a.agentUpdateRoutes(r)
			a.settingsRoutes(r)
			a.terminalRoutes(r)
			a.maintenanceRoutes(r)
			a.backupRoutes(r)
			a.restoreRoutes(r)
			a.snapshotRoutes(r)
			a.disasterRecoveryRoutes(r)
			// Phase 9: global settings, alerts and observability.
			a.globalSettingsRoutes(r)
			a.alertRoutes(r)
			a.observabilityRoutes(r)
			a.phase9BalanceRoutes(r)
		})
	})
	return r
}

func isAllowedOrigin(origin, rawCORSOrigins string) bool {
	cleanOrigin := strings.TrimRight(strings.TrimSpace(origin), "/")
	if cleanOrigin == "" || origin != cleanOrigin {
		return false
	}
	if cleanOrigin == "https://your-domain.com" || cleanOrigin == "https://hostkit.your-domain.com" {
		return true
	}
	trimmedEnv := strings.TrimSpace(rawCORSOrigins)
	if trimmedEnv == "" {
		return strings.HasPrefix(cleanOrigin, "http://localhost:") ||
			strings.HasPrefix(cleanOrigin, "http://127.0.0.1:") ||
			strings.HasPrefix(cleanOrigin, "http://[::1]:")
	}
	for _, candidate := range strings.Split(trimmedEnv, ",") {
		c := strings.TrimSpace(candidate)
		c = strings.Trim(c, `"'`)
		c = strings.TrimRight(c, "/")
		if c == "" || c == "*" {
			continue
		}
		if cleanOrigin == c {
			return true
		}
	}
	return false
}

func (a *API) cors(next http.Handler) http.Handler {
	rawOrigins := os.Getenv("CORS_ORIGINS")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allow := origin != "" && isAllowedOrigin(origin, rawOrigins)
		if allow {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type, X-Agent-Token, X-Server-ID, X-Auth-Token, Idempotency-Key")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) listServers(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), `SELECT `+serverCols+` FROM servers ORDER BY created_at DESC`)
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	defer rows.Close()
	out := []Server{}
	for rows.Next() {
		s, err := a.scanServer(rows)
		if err != nil {
			writeError(w, 500, "database error")
			return
		}
		out = append(out, s)
	}
	a.markMaintenance(r, out)
	writeJSON(w, 200, out)
}

func (a *API) createServer(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
		Host string `json:"host"`
		OS   string `json:"os"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil || strings.TrimSpace(in.Name) == "" {
		writeError(w, 400, "name is required")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.Kind = strings.TrimSpace(in.Kind)
	if in.Kind == "" {
		in.Kind = "vps"
	}
	in.Host = strings.TrimSpace(in.Host)
	id := uuid.New()
	s, err := a.scanServer(a.db.QueryRowContext(r.Context(), `INSERT INTO servers(id,name,kind,host,os) VALUES($1,$2,$3,$4,$5) RETURNING `+serverCols,
		id, in.Name, in.Kind, in.Host, in.OS))
	if err != nil {
		writeError(w, 500, "could not create server")
		return
	}
	writeJSON(w, 201, s)
}

func (a *API) getServer(w http.ResponseWriter, r *http.Request) {
	if _, err := uuid.Parse(chi.URLParam(r, "id")); err != nil {
		writeError(w, 404, "server not found")
		return
	}
	s, err := a.scanServer(a.db.QueryRowContext(r.Context(), `SELECT `+serverCols+` FROM servers WHERE id=$1`, chi.URLParam(r, "id")))
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, 404, "server not found")
		return
	}
	if err != nil {
		writeError(w, 500, "database error")
		return
	}
	one := []Server{s}
	a.markMaintenance(r, one)
	s = one[0]
	writeJSON(w, 200, s)
}

func (a *API) enrollAgent(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ServerID string `json:"server_id"`
		Token    string `json:"token"`
		Hostname string `json:"hostname"`
		OS       string `json:"os"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil {
		writeError(w, 400, "invalid request")
		return
	}
	if _, err := uuid.Parse(in.ServerID); err != nil || in.Token == "" {
		writeError(w, 401, "invalid enrollment credentials")
		return
	}
	if ok, wait := a.authFailLimit.Allow(clientKey(r)); !ok {
		tooMany(w, wait, "too many failed authentication attempts")
		return
	}
	stored, err := a.store.AgentTokenHash(r.Context(), in.ServerID)
	if err != nil || !constantEqual(stored, a.hashToken(in.Token)) {
		writeError(w, 401, "invalid enrollment credentials")
		return
	}
	a.authFailLimit.Refund(clientKey(r))
	_, err = a.db.ExecContext(r.Context(), `UPDATE servers SET os=COALESCE(NULLIF($1,''),os),last_seen=now() WHERE id=$2`, in.OS, in.ServerID)
	if err != nil {
		writeError(w, 500, "enrollment failed")
		return
	}
	writeJSON(w, 200, map[string]string{"status": "enrolled", "server_id": in.ServerID})
}

func (a *API) hashToken(token string) string {
	sum := sha256.Sum256([]byte(a.pepper + token))
	return hex.EncodeToString(sum[:])
}
func constantEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
