package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCORSAllowedOrigins(t *testing.T) {
	h := (&API{}).routes()

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Origin", "https://hostkit.your-domain.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://hostkit.your-domain.com" {
		t.Fatalf("expected allowed origin header, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	for _, evil := range []string{"https://evil.example.com", "https://hostkit.your-domain.com.evil.example.com"} {
		req2 := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req2.Header.Set("Origin", evil)
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("unexpected CORS allow origin for %s: %q", evil, got)
		}
	}
}

func TestIsAllowedOrigin(t *testing.T) {
	for _, envVal := range []string{"", "https://your-domain.com/", "*"} {
		for _, allowed := range []string{"https://your-domain.com", "https://hostkit.your-domain.com"} {
			if !isAllowedOrigin(allowed, envVal) {
				t.Fatalf("expected %s to be allowed with CORS_ORIGINS=%q", allowed, envVal)
			}
		}
	}
	if isAllowedOrigin("https://evil.example.com", "*") {
		t.Fatal("wildcard must not permit arbitrary origins")
	}
}

func TestRequireAdminRejectsUnauthenticated(t *testing.T) {
	h := (&API{}).routes()
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/auth/me"},
		{http.MethodGet, "/api/v1/users"},
		{http.MethodGet, "/api/v1/servers"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s: expected 401, got %d", tc.method, tc.path, rec.Code)
		}
	}
}

func TestLoginRejectsMissingFields(t *testing.T) {
	h := (&API{}).routes()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"","password":""}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty login fields, got %d", rec.Code)
	}
}
