package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/mood810/hostkit/server/go/internal/store"
)

type contextKey string

const userContextKey contextKey = "auth_user"

// AuthUser aliases store.User for request context typing.
type AuthUser = store.User

const sessionTTL = 24 * time.Hour

func userFromContext(ctx context.Context) *store.User {
	if u, ok := ctx.Value(userContextKey).(*store.User); ok {
		return u
	}
	return nil
}

func mayManageUsers(role string) bool {
	return role == "super_admin" || role == "admin"
}

func isValidEmail(email string) bool {
	at := strings.IndexByte(email, '@')
	return at > 0 && at < len(email)-3 && strings.Contains(email[at+1:], ".") && !strings.ContainsAny(email, " \t\r\n")
}

func deriveUsername(email, requested string) string {
	if clean := strings.ToLower(strings.TrimSpace(requested)); clean != "" {
		return clean
	}
	return strings.ToLower(strings.TrimSpace(email))
}

func buildDisplayName(displayName, givenName, surname, email string) string {
	if d := strings.TrimSpace(displayName); d != "" {
		return d
	}
	if full := strings.TrimSpace(strings.TrimSpace(givenName) + " " + strings.TrimSpace(surname)); full != "" {
		return full
	}
	if at := strings.IndexByte(email, '@'); at > 0 {
		return email[:at]
	}
	return email
}

func publicUserMap(u *store.User) map[string]any {
	return map[string]any{
		"id":                   u.ID,
		"username":             u.Username,
		"email":                u.Email,
		"display_name":         u.DisplayName,
		"given_name":           u.GivenName,
		"surname":              u.Surname,
		"role":                 u.Role,
		"active":               u.Active,
		"must_change_password": u.MustChangePassword,
	}
}

func (a *API) issueSession(ctx context.Context, r *http.Request, u *store.User) (string, time.Time, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", time.Time{}, err
	}
	token := hex.EncodeToString(tokenBytes)
	now := time.Now().UTC()
	expiresAt := now.Add(sessionTTL)
	sess := &store.Session{
		ID:        uuid.NewString(),
		TokenHash: a.hashToken(token),
		UserID:    u.ID,
		ExpiresAt: expiresAt,
		CreatedAt: now,
		IPAddress: clientKey(r),
		UserAgent: r.UserAgent(),
	}
	if err := a.store.CreateSession(ctx, sess); err != nil {
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
}

// seedInitialAdmin optionally seeds the first super_admin if INITIAL_ADMIN_EMAIL
// and INITIAL_ADMIN_PASSWORD are set and no users exist yet.
func (a *API) seedInitialAdmin(ctx context.Context) error {
	email := strings.ToLower(strings.TrimSpace(os.Getenv("INITIAL_ADMIN_EMAIL")))
	password := os.Getenv("INITIAL_ADMIN_PASSWORD")
	if email == "" || password == "" {
		return nil
	}
	exists, err := a.store.AnyUserExists(ctx)
	if err != nil {
		return fmt.Errorf("checking user existence: %w", err)
	}
	if exists {
		return nil
	}
	if !isValidEmail(email) {
		return fmt.Errorf("INITIAL_ADMIN_EMAIL must be a valid email address")
	}
	if len(password) < 8 {
		return fmt.Errorf("INITIAL_ADMIN_PASSWORD must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hashing initial admin password: %w", err)
	}
	now := time.Now().UTC()
	u := &store.User{
		ID:                 uuid.NewString(),
		Username:           email,
		Email:              email,
		PasswordHash:       string(hash),
		DisplayName:        buildDisplayName("", "", "", email),
		Role:               "super_admin",
		Active:             true,
		MustChangePassword: false,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := a.store.CreateUser(ctx, u); err != nil {
		return fmt.Errorf("seeding initial admin: %w", err)
	}
	log.Printf("Seeded initial super_admin user: %s", u.Email)
	return nil
}

// authSetupStatus reports whether initial admin setup is still required.
func (a *API) authSetupStatus(w http.ResponseWriter, r *http.Request) {
	exists, err := a.store.AnyUserExists(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup": !exists,
	})
}

// authSetup creates the very first super_admin user with email and password.
func (a *API) authSetup(w http.ResponseWriter, r *http.Request) {
	exists, err := a.store.AnyUserExists(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	if exists {
		writeError(w, http.StatusForbidden, "initial setup has already been completed")
		return
	}
	var in struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		GivenName   string `json:"given_name"`
		Surname     string `json:"surname"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if !isValidEmail(email) {
		writeError(w, http.StatusBadRequest, "a valid email is required")
		return
	}
	if len(in.Password) < 8 {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	now := time.Now().UTC()
	u := &store.User{
		ID:                 uuid.NewString(),
		Username:           deriveUsername(email, in.Username),
		Email:              email,
		PasswordHash:       string(hash),
		DisplayName:        buildDisplayName(in.DisplayName, in.GivenName, in.Surname, email),
		GivenName:          strings.TrimSpace(in.GivenName),
		Surname:            strings.TrimSpace(in.Surname),
		Role:               "super_admin",
		Active:             true,
		MustChangePassword: false,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := a.store.CreateUser(r.Context(), u); err != nil {
		writeError(w, http.StatusConflict, "setup could not be completed")
		return
	}
	token, expiresAt, err := a.issueSession(r.Context(), r, u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	setSessionCookie(w, r, token, expiresAt)
	a.audit(r, "user.setup", "", map[string]any{
		"user_id": u.ID,
		"email":   u.Email,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":              token,
		"expires_at":         expiresAt.Format(time.RFC3339),
		"expires_in_seconds": int(sessionTTL.Seconds()),
		"user":               publicUserMap(u),
	})
}

// login handles user authentication with email and password.
func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if email == "" || in.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password are required")
		return
	}
	client := clientKey(r)
	if a.authFailLimit != nil {
		if ok, wait := a.authFailLimit.Allow(client); !ok {
			tooMany(w, wait, "too many failed login attempts, please try again later")
			return
		}
	}
	u, err := a.store.GetUserByEmail(r.Context(), email)
	if err != nil || !u.Active || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(in.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	if a.authFailLimit != nil {
		a.authFailLimit.Refund(client)
	}
	token, expiresAt, err := a.issueSession(r.Context(), r, u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to persist session")
		return
	}
	setSessionCookie(w, r, token, expiresAt)
	a.audit(r, "user.login", "", map[string]any{
		"user_id":              u.ID,
		"email":                u.Email,
		"must_change_password": u.MustChangePassword,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":              token,
		"expires_at":         expiresAt.Format(time.RFC3339),
		"expires_in_seconds": int(sessionTTL.Seconds()),
		"user":               publicUserMap(u),
	})
}

// authMe returns the currently authenticated user profile.
func (a *API) authMe(w http.ResponseWriter, r *http.Request) {
	u := userFromContext(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": publicUserMap(u),
	})
}

// changePassword updates the authenticated user's password and clears must_change_password.
func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	u := userFromContext(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if in.CurrentPassword == "" || in.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "current password and new password are required")
		return
	}
	if len(in.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "new password must be at least 8 characters long")
		return
	}
	freshUser, err := a.store.GetUserByID(r.Context(), u.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(freshUser.PasswordHash), []byte(in.CurrentPassword)); err != nil {
		writeError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(in.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	if err := a.store.UpdatePassword(r.Context(), u.ID, string(newHash), false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update password")
		return
	}
	a.audit(r, "user.password_changed", "", map[string]any{
		"user_id": u.ID,
		"email":   u.Email,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"message": "password updated successfully",
	})
}

// logout invalidates the caller's active session.
func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if token := extractToken(r); token != "" {
		_ = a.store.DeleteSession(r.Context(), a.hashToken(token))
		a.audit(r, "user.logout", "", nil)
	}
	clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"message": "logged out",
	})
}

// listUsers returns all user accounts (excluding password hashes).
func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageUsers) {
		return
	}
	users, err := a.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, users)
}

type createUserRequest struct {
	Email              string `json:"email"`
	Password           string `json:"password"`
	Username           string `json:"username"`
	DisplayName        string `json:"display_name"`
	GivenName          string `json:"given_name"`
	Surname            string `json:"surname"`
	Role               string `json:"role"`
	Active             *bool  `json:"active"`
	MustChangePassword *bool  `json:"must_change_password"`
}

// createUser provisions a new email/password account.
func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageUsers) {
		return
	}
	var in createUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	cleanEmail := strings.ToLower(strings.TrimSpace(in.Email))
	if !isValidEmail(cleanEmail) {
		writeError(w, http.StatusBadRequest, "a valid email is required")
		return
	}
	if len(in.Password) < 8 {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	role := strings.ToLower(strings.TrimSpace(in.Role))
	if role != "super_admin" && role != "admin" && role != "operator" && role != "viewer" {
		role = "admin"
	}
	caller := userFromContext(r.Context())
	if role == "super_admin" && caller != nil && caller.Role != "super_admin" {
		writeError(w, http.StatusForbidden, "only super administrators may create super administrators")
		return
	}
	if _, err := a.store.GetUserByEmail(r.Context(), cleanEmail); err == nil {
		writeError(w, http.StatusConflict, "a user with this email already exists")
		return
	}
	cleanUsername := deriveUsername(cleanEmail, in.Username)
	if _, err := a.store.GetUserByUsername(r.Context(), cleanUsername); err == nil {
		writeError(w, http.StatusConflict, "a user with this username already exists")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	active := true
	if in.Active != nil {
		active = *in.Active
	}
	mustChange := false
	if in.MustChangePassword != nil {
		mustChange = *in.MustChangePassword
	}
	now := time.Now().UTC()
	newUser := &store.User{
		ID:                 uuid.NewString(),
		Username:           cleanUsername,
		Email:              cleanEmail,
		PasswordHash:       string(hash),
		DisplayName:        buildDisplayName(in.DisplayName, in.GivenName, in.Surname, cleanEmail),
		GivenName:          strings.TrimSpace(in.GivenName),
		Surname:            strings.TrimSpace(in.Surname),
		Role:               role,
		Active:             active,
		MustChangePassword: mustChange,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := a.store.CreateUser(r.Context(), newUser); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "email or username already in use")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create user")
		return
	}
	a.audit(r, "user.created", "", map[string]any{
		"user_id": newUser.ID,
		"email":   newUser.Email,
		"role":    newUser.Role,
	})
	writeJSON(w, http.StatusCreated, newUser)
}

// getUser retrieves a single user by ID.
func (a *API) getUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageUsers) {
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	u, err := a.store.GetUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	writeJSON(w, http.StatusOK, u)
}

type updateUserRequest struct {
	Email              *string `json:"email"`
	Username           *string `json:"username"`
	DisplayName        *string `json:"display_name"`
	GivenName          *string `json:"given_name"`
	Surname            *string `json:"surname"`
	Role               *string `json:"role"`
	Active             *bool   `json:"active"`
	Password           *string `json:"password"`
	MustChangePassword *bool   `json:"must_change_password"`
}

// updateUser modifies an existing user account.
func (a *API) updateUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageUsers) {
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	var in updateUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	target, err := a.store.GetUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	caller := userFromContext(r.Context())
	if caller != nil && target.Role == "super_admin" && caller.Role != "super_admin" && caller.ID != target.ID {
		writeError(w, http.StatusForbidden, "only super administrators may edit a super administrator")
		return
	}
	if in.Email != nil {
		cleanEmail := strings.ToLower(strings.TrimSpace(*in.Email))
		if !isValidEmail(cleanEmail) {
			writeError(w, http.StatusBadRequest, "a valid email is required")
			return
		}
		if cleanEmail != strings.ToLower(target.Email) {
			if existing, err := a.store.GetUserByEmail(r.Context(), cleanEmail); err == nil && existing != nil && existing.ID != target.ID {
				writeError(w, http.StatusConflict, "a user with this email already exists")
				return
			}
			target.Email = cleanEmail
			if in.Username == nil {
				target.Username = cleanEmail
			}
		}
	}
	if in.Username != nil {
		cleanUsername := strings.ToLower(strings.TrimSpace(*in.Username))
		if cleanUsername == "" {
			writeError(w, http.StatusBadRequest, "username cannot be empty")
			return
		}
		target.Username = cleanUsername
	}
	if in.DisplayName != nil {
		target.DisplayName = strings.TrimSpace(*in.DisplayName)
	}
	if in.GivenName != nil {
		target.GivenName = strings.TrimSpace(*in.GivenName)
	}
	if in.Surname != nil {
		target.Surname = strings.TrimSpace(*in.Surname)
	}
	if in.Role != nil {
		role := strings.ToLower(strings.TrimSpace(*in.Role))
		if role != "super_admin" && role != "admin" && role != "operator" && role != "viewer" {
			role = "admin"
		}
		if role == "super_admin" && caller != nil && caller.Role != "super_admin" {
			writeError(w, http.StatusForbidden, "only super administrators may grant super administrator role")
			return
		}
		if target.Role == "super_admin" && role != "super_admin" {
			if n, err := a.store.CountActiveSuperAdmins(r.Context()); err == nil && n <= 1 && target.Active {
				writeError(w, http.StatusBadRequest, "cannot demote the last active super administrator")
				return
			}
		}
		target.Role = role
	}
	if in.Active != nil {
		if caller != nil && caller.ID == target.ID && !*in.Active {
			writeError(w, http.StatusBadRequest, "cannot disable your own account")
			return
		}
		if !*in.Active && target.Role == "super_admin" && target.Active {
			if n, err := a.store.CountActiveSuperAdmins(r.Context()); err == nil && n <= 1 {
				writeError(w, http.StatusBadRequest, "cannot disable the last active super administrator")
				return
			}
		}
		target.Active = *in.Active
	}
	passwordUpdated := false
	if in.Password != nil && strings.TrimSpace(*in.Password) != "" {
		if len(*in.Password) < 8 {
			writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
			return
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(*in.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
		target.PasswordHash = string(hash)
		passwordUpdated = true
	}
	if in.MustChangePassword != nil {
		target.MustChangePassword = *in.MustChangePassword
	}
	if target.DisplayName == "" {
		target.DisplayName = buildDisplayName("", target.GivenName, target.Surname, target.Email)
	}
	target.UpdatedAt = time.Now().UTC()
	if err := a.store.UpdateUser(r.Context(), target); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "email or username already in use")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update user")
		return
	}
	if !target.Active || passwordUpdated {
		_ = a.store.DeleteUserSessions(r.Context(), target.ID)
	}
	a.audit(r, "user.updated", "", map[string]any{
		"user_id": target.ID,
		"email":   target.Email,
		"role":    target.Role,
		"active":  target.Active,
	})
	writeJSON(w, http.StatusOK, target)
}

// deleteUser removes a user account and invalidates their active sessions.
func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !a.requireRole(w, r, mayManageUsers) {
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	target, err := a.store.GetUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	}
	caller := userFromContext(r.Context())
	if caller != nil {
		if caller.ID == id {
			writeError(w, http.StatusBadRequest, "cannot delete your own account")
			return
		}
		if target.Role == "super_admin" && caller.Role != "super_admin" {
			writeError(w, http.StatusForbidden, "only super administrators may delete a super administrator")
			return
		}
	}
	if target.Role == "super_admin" && target.Active {
		if n, err := a.store.CountActiveSuperAdmins(r.Context()); err == nil && n <= 1 {
			writeError(w, http.StatusBadRequest, "cannot delete the last active super administrator")
			return
		}
	}
	_ = a.store.DeleteUserSessions(r.Context(), id)
	if err := a.store.DeleteUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete user")
		return
	}
	a.audit(r, "user.deleted", "", map[string]any{
		"user_id": id,
		"email":   target.Email,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"message": "user deleted",
	})
}
