package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func assertBaselineSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want %q", got, "no-referrer")
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want %q", got, "DENY")
	}
}

func TestSecurityHeadersOnMetricsAndErrors(t *testing.T) {
	metrics := &Metrics{}
	var logs bytes.Buffer
	mux := NewMuxWithMetrics(metrics, "")
	handler := WrapWithMiddlewareOptions(mux, NewRateLimiter(1), metrics, &logs, nil)

	// /metrics must include all baseline security headers.
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", rec.Code)
	}
	assertBaselineSecurityHeaders(t, rec)

	// 404 / error responses must include all baseline security headers.
	req404 := httptest.NewRequest(http.MethodGet, "/does-not-exist", nil)
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("/does-not-exist status = %d, want 404", rec404.Code)
	}
	assertBaselineSecurityHeaders(t, rec404)

	// 429 rate-limited response must include all baseline security headers.
	req429 := httptest.NewRequest(http.MethodGet, "/v1/schemes", nil)
	rec429 := httptest.NewRecorder()
	handler.ServeHTTP(rec429, req429)
	if rec429.Code != http.StatusTooManyRequests {
		t.Fatalf("second request status = %d, want 429", rec429.Code)
	}
	assertBaselineSecurityHeaders(t, rec429)
}

func TestParseCORSAllowedOrigins(t *testing.T) {
	got, err := ParseCORSAllowedOrigins("")
	if err != nil || len(got) != 0 {
		t.Fatalf("empty input = (%v, %v), want (nil, nil)", got, err)
	}

	got, err = ParseCORSAllowedOrigins(" https://app.kenri.org , http://localhost:3000, https://app.kenri.org ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 || got[0] != "https://app.kenri.org" || got[1] != "http://localhost:3000" {
		t.Fatalf("got %v, want [https://app.kenri.org http://localhost:3000]", got)
	}

	for _, bad := range []string{"*", "https://app.kenri.org,*", "ftp://example.com", "https://example.com/path", "not-a-url"} {
		if _, err := ParseCORSAllowedOrigins(bad); err == nil {
			t.Errorf("ParseCORSAllowedOrigins(%q) expected error, got nil", bad)
		}
	}
}

func TestWithCORSPreflightAndOrigins(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	})
	handler := WithCORS(inner, []string{"https://app.kenri.org", "*"})

	// Allowed preflight OPTIONS -> 204 with exact origin and security headers.
	preAllow := httptest.NewRequest(http.MethodOptions, "/v1/evaluate", nil)
	preAllow.Header.Set("Origin", "https://app.kenri.org")
	preAllow.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, preAllow)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.kenri.org" {
		t.Fatalf("ACAO = %q, want https://app.kenri.org", got)
	}
	assertBaselineSecurityHeaders(t, rec)

	// Rejected preflight OPTIONS -> 403 and no ACAO header.
	preDeny := httptest.NewRequest(http.MethodOptions, "/v1/evaluate", nil)
	preDeny.Header.Set("Origin", "https://evil.example")
	preDeny.Header.Set("Access-Control-Request-Method", "POST")
	recDeny := httptest.NewRecorder()
	handler.ServeHTTP(recDeny, preDeny)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("rejected preflight status = %d, want 403", recDeny.Code)
	}
	if got := recDeny.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("rejected preflight ACAO = %q, want empty", got)
	}
	assertBaselineSecurityHeaders(t, recDeny)

	// Allowed GET request -> 200 with exact origin.
	getAllow := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	getAllow.Header.Set("Origin", "https://app.kenri.org")
	recGetAllow := httptest.NewRecorder()
	handler.ServeHTTP(recGetAllow, getAllow)
	if recGetAllow.Code != http.StatusOK {
		t.Fatalf("allowed GET status = %d, want 200", recGetAllow.Code)
	}
	if got := recGetAllow.Header().Get("Access-Control-Allow-Origin"); got != "https://app.kenri.org" {
		t.Fatalf("allowed GET ACAO = %q, want https://app.kenri.org", got)
	}

	// Rejected GET request -> no ACAO header (wildcard '*' in slice was ignored).
	getDeny := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	getDeny.Header.Set("Origin", "https://evil.example")
	recGetDeny := httptest.NewRecorder()
	handler.ServeHTTP(recGetDeny, getDeny)
	if got := recGetDeny.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("rejected GET ACAO = %q, want empty", got)
	}

	// Default empty allowlist -> no ACAO header emitted.
	defaultHandler := WithCORS(inner, nil)
	recDefault := httptest.NewRecorder()
	defaultHandler.ServeHTTP(recDefault, getAllow)
	if got := recDefault.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("default empty CORS ACAO = %q, want empty", got)
	}
	assertBaselineSecurityHeaders(t, recDefault)
}
