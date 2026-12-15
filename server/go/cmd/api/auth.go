package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/mood810/hostkit/server/go/internal/store"
)

const sessionCookieName = "hostkit_token"

// bearer extracts a bearer token from the Authorization header.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// extractToken retrieves the session or admin token from Authorization header,
// X-Auth-Token header, or session cookie.
func extractToken(r *http.Request) string {
	if t := bearer(r); t != "" {
		return t
	}
	if t := strings.TrimSpace(r.Header.Get("X-Auth-Token")); t != "" {
		return t
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

// requireAdmin protects dashboard/management routes with user sessions or ADMIN_API_TOKEN.
func (a *API) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t := extractToken(r)
		if t != "" {
			tokenHash := a.hashToken(t)
			if a.store != nil {
				sess, user, err := a.store.GetSessionAndUser(r.Context(), tokenHash)
				if err == nil && sess != nil && user != nil {
					ctx := context.WithValue(r.Context(), userContextKey, user)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
			if a.adminToken != "" && constantEqual(tokenHash, a.adminTokenHash) {
				next.ServeHTTP(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		writeError(w, http.StatusUnauthorized, "authentication required")
	})
}

// actor names the caller for audit records. Prefers the authenticated user's email from context.
func (a *API) actor(r *http.Request) string {
	if u := userFromContext(r.Context()); u != nil {
		if u.Email != "" {
			return u.Email
		}
		return u.Username
	}
	for _, h := range []string{"X-Forwarded-Email", "X-Forwarded-User", "X-Auth-Request-Email"} {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" && len(v) <= 255 {
			return v
		}
	}
	return "admin"
}

func (a *API) audit(r *http.Request, action, serverID string, meta map[string]any) {
	if a.store == nil {
		return
	}
	if meta == nil {
		meta = map[string]any{}
	}
	meta["remote_addr"] = r.RemoteAddr
	if err := a.store.Audit(r.Context(), a.actor(r), action, serverID, meta); err != nil {
		log.Printf("audit %s %s: %v", action, serverID, err)
	}
}

// clientKey identifies the client for rate limiting.
func clientKey(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// tooMany writes a 429 with Retry-After.
func tooMany(w http.ResponseWriter, wait time.Duration, msg string) {
	secs := int(wait/time.Second) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, msg)
}

// createEnrollmentToken issues a new agent credential for a server.
func (a *API) createEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	token := uuid.NewString() + "." + uuid.NewString()
	err := a.store.SetAgentToken(r.Context(), id, a.hashToken(token), time.Now().UTC())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	a.audit(r, "agent_token.issued", id, nil)
	writeJSON(w, http.StatusCreated, map[string]string{"token": token, "warning": "Copy this token now. It is not stored in plaintext."})
}

// revokeAgentToken disables the server's agent credential immediately.
func (a *API) revokeAgentToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	err := a.store.RevokeAgentToken(r.Context(), id, time.Now().UTC())
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	a.audit(r, "agent_token.revoked", id, nil)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "server_id": id})
}

// agentCredential reports whether the server has an active agent credential.
func (a *API) agentCredential(w http.ResponseWriter, r *http.Request) {
	id, _, ok := a.serverParam(w, r)
	if !ok {
		return
	}
	c, err := a.store.AgentCredentialState(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

const oneTimeEnrollmentTTL = 15 * time.Minute

// createOneTimeEnrollmentToken issues a 15-minute single-use enrollment token
// that an agent exchanges once at POST /api/v1/agent/enroll for a per-device credential.
func (a *API) createOneTimeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	rawToken := "hk_ott_" + uuid.NewString() + "." + uuid.NewString()
	now := time.Now().UTC()
	expiresAt := now.Add(oneTimeEnrollmentTTL)
	err := a.store.CreateOneTimeEnrollmentToken(r.Context(), uuid.NewString(), id, a.hashToken(rawToken), expiresAt, now)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	a.audit(r, "enrollment_token.issued", id, map[string]any{"expires_at": expiresAt})
	writeJSON(w, http.StatusCreated, map[string]any{
		"server_id":  id,
		"token":      rawToken,
		"expires_at": expiresAt.Format(time.RFC3339),
		"warning":    "Copy this one-time token now. It expires in 15 minutes and is valid for a single enrollment.",
	})
}

// enrollAgentOneTime exchanges a 15-minute single-use enrollment token and host
// facts for a freshly minted per-device agent credential.
func (a *API) enrollAgentOneTime(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token        string   `json:"token"`
		Hostname     string   `json:"hostname"`
		OS           string   `json:"os"`
		Arch         string   `json:"arch"`
		MachineID    string   `json:"machine_id"`
		MACAddresses []string `json:"mac_addresses"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	rawToken := strings.TrimSpace(in.Token)
	if rawToken == "" {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	client := clientKey(r)
	if a.authFailLimit != nil {
		if ok, wait := a.authFailLimit.Allow(client); !ok {
			tooMany(w, wait, "too many failed enrollment attempts")
			return
		}
	}
	newAgentToken := uuid.NewString() + "." + uuid.NewString()
	now := time.Now().UTC()
	serverID, err := a.store.ConsumeOneTimeEnrollmentToken(r.Context(), a.hashToken(rawToken), a.hashToken(newAgentToken), now)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "enrollment token invalid or expired")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	if a.authFailLimit != nil {
		a.authFailLimit.Refund(client)
	}
	_, err = a.db.ExecContext(r.Context(), `
		UPDATE servers
		SET hostname = COALESCE(NULLIF($1,''), hostname),
		    host = COALESCE(NULLIF(host,''), NULLIF($1,'')),
		    os = COALESCE(NULLIF($2,''), os),
		    arch = COALESCE(NULLIF($3,''), arch),
		    last_seen = $4
		WHERE id = $5
	`, strings.TrimSpace(in.Hostname), strings.TrimSpace(in.OS), strings.TrimSpace(in.Arch), now, serverID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	a.audit(r, "agent.enrolled", serverID, map[string]any{
		"hostname":   strings.TrimSpace(in.Hostname),
		"os":         strings.TrimSpace(in.OS),
		"arch":       strings.TrimSpace(in.Arch),
		"machine_id": strings.TrimSpace(in.MachineID),
	})
	writeJSON(w, http.StatusOK, map[string]string{
		"status":      "enrolled",
		"server_id":   serverID,
		"agent_token": newAgentToken,
	})
}
