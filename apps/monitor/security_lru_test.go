package monitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFetchLiveProgramsRejectsCrossOriginAndNonHTTPSRedirects(t *testing.T) {
	t.Run("rejects cross-origin HTTPS redirect", func(t *testing.T) {
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		}))
		defer target.Close()

		src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/rest/v1/workspace_live_programs", http.StatusFound)
		}))
		defer src.Close()

		_, err := FetchLivePrograms(context.Background(), src.Client(), src.URL, "sb_test_key")
		if err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
			t.Fatalf("expected cross-origin redirect error, got %v", err)
		}
	})

	t.Run("rejects non-HTTPS redirect", func(t *testing.T) {
		httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		}))
		defer httpTarget.Close()

		src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpTarget.URL+"/rest/v1/workspace_live_programs", http.StatusFound)
		}))
		defer src.Close()

		_, err := FetchLivePrograms(context.Background(), src.Client(), src.URL, "sb_test_key")
		if err == nil || !strings.Contains(err.Error(), "non-HTTPS redirect") {
			t.Fatalf("expected non-HTTPS redirect error, got %v", err)
		}
	})

	t.Run("allows same-origin HTTPS redirect", func(t *testing.T) {
		src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rest/v1/workspace_live_programs" {
				http.Redirect(w, r, "/rest/v1/final", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		}))
		defer src.Close()

		programs, err := FetchLivePrograms(context.Background(), src.Client(), src.URL, "sb_test_key")
		if err != nil {
			t.Fatalf("expected same-origin HTTPS redirect to succeed, got %v", err)
		}
		if len(programs) != 0 {
			t.Fatalf("expected 0 programs, got %d", len(programs))
		}
	})
}

func TestRetryAfterDelayWithJitter(t *testing.T) {
	base := 100 * time.Millisecond
	maxDelay := 1 * time.Second

	// Attempt 1 base exponential backoff is 200ms.
	if got := retryAfterDelayWithJitter("", 1, base, maxDelay, func() float64 { return 0.0 }); got != 200*time.Millisecond {
		t.Fatalf("r=0.0 got %v, want 200ms", got)
	}
	if got := retryAfterDelayWithJitter("", 1, base, maxDelay, func() float64 { return 1.0 }); got != 150*time.Millisecond {
		t.Fatalf("r=1.0 got %v, want 150ms", got)
	}
	if got := retryAfterDelayWithJitter("", 1, base, maxDelay, func() float64 { return 0.5 }); got != 175*time.Millisecond {
		t.Fatalf("r=0.5 got %v, want 175ms", got)
	}
	// Never exceeds maxDelay even on high attempt counts.
	if got := retryAfterDelayWithJitter("", 10, base, maxDelay, func() float64 { return 0.5 }); got != 875*time.Millisecond {
		t.Fatalf("capped jitter got %v, want 875ms", got)
	}
}

func TestEvictOldestUsesLRUForValidatorsAndRobots(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

	// "a" is lexicographically smallest, but "b" has the oldest lastUsed timestamp -> "b" must be evicted.
	validators := map[string]validatorEntry{
		"a": {etag: "1", digest: "d1", lastUsed: t0.Add(3 * time.Minute)},
		"b": {etag: "2", digest: "d2", lastUsed: t0.Add(1 * time.Minute)},
		"c": {etag: "3", digest: "d3", lastUsed: t0.Add(2 * time.Minute)},
	}
	evictOldest(validators, 3, func(v validatorEntry) time.Time { return v.lastUsed })
	if _, exists := validators["b"]; exists {
		t.Fatalf("expected least-recently-used validator 'b' to be evicted; remaining=%v", validators)
	}
	if _, exists := validators["a"]; !exists {
		t.Fatalf("expected recently-used validator 'a' to remain")
	}

	robots := map[string]robotsEntry{
		"https://a.example": {allowAll: true, fetchedAt: t0, lastUsed: t0.Add(5 * time.Minute)},
		"https://m.example": {allowAll: true, fetchedAt: t0, lastUsed: t0.Add(1 * time.Minute)},
		"https://z.example": {allowAll: true, fetchedAt: t0, lastUsed: t0.Add(3 * time.Minute)},
	}
	evictOldest(robots, 3, func(r robotsEntry) time.Time { return r.lastUsed })
	if _, exists := robots["https://m.example"]; exists {
		t.Fatalf("expected least-recently-used robots entry 'https://m.example' to be evicted")
	}
	if _, exists := robots["https://a.example"]; !exists {
		t.Fatalf("expected recently-used robots entry 'https://a.example' to remain")
	}
}
