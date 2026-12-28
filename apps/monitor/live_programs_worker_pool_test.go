package monitor

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recordingConcurrencyFetcher struct {
	mu          sync.Mutex
	delays      map[string]time.Duration
	digests     map[string]string
	calls       map[string]int
	timestamps  map[string][]time.Time
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
}

func (f *recordingConcurrencyFetcher) FetchDigest(ctx context.Context, rawURL string) (string, error) {
	cur := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		prev := f.maxInFlight.Load()
		if cur <= prev || f.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}

	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	if f.timestamps == nil {
		f.timestamps = map[string][]time.Time{}
	}
	f.calls[rawURL]++
	f.timestamps[rawURL] = append(f.timestamps[rawURL], time.Now())
	delay := f.delays[rawURL]
	digest, ok := f.digests[rawURL]
	f.mu.Unlock()

	if delay > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(delay):
		}
	}
	if !ok {
		return "", fmt.Errorf("missing digest for %s", rawURL)
	}
	return digest, nil
}

func TestCheckLiveProgramsWithOptionsBoundedConcurrencyAndOrder(t *testing.T) {
	now := time.Date(2026, time.December, 28, 0, 0, 0, 0, time.UTC)
	d1 := NormalizeAndHash("<p>program-1</p>")
	d2 := NormalizeAndHash("<p>program-2</p>")
	d3 := NormalizeAndHash("<p>program-3</p>")
	d4 := NormalizeAndHash("<p>program-4</p>")

	programs := []LiveProgram{
		{ID: "p1", Slug: "p1", Title: "P1", Source: "https://host1.example/a", SnapshotHash: d1},
		{ID: "p2", Slug: "p2", Title: "P2", Source: "https://host2.example/b", SnapshotHash: d2},
		{ID: "p3", Slug: "p3", Title: "P3", Source: "https://host3.example/c", SnapshotHash: d3},
		{ID: "p4", Slug: "p4", Title: "P4", Source: "https://host4.example/d", SnapshotHash: d4},
		// Duplicate URL should be deduplicated by CheckURLs and fetched only once.
		{ID: "p5", Slug: "p5", Title: "P5", Source: "https://host2.example/b", SnapshotHash: d2},
	}

	fetcher := &recordingConcurrencyFetcher{
		delays: map[string]time.Duration{
			"https://host1.example/a": 60 * time.Millisecond,
			"https://host2.example/b": 10 * time.Millisecond,
			"https://host3.example/c": 40 * time.Millisecond,
			"https://host4.example/d": 5 * time.Millisecond,
		},
		digests: map[string]string{
			"https://host1.example/a": d1,
			"https://host2.example/b": d2,
			"https://host3.example/c": d3,
			"https://host4.example/d": d4,
		},
	}

	report := CheckLiveProgramsWithOptions(context.Background(), programs, now, fetcher, LiveProgramCheckOptions{
		Workers:      2,
		PerHostDelay: 0,
	})

	if report.Total != len(programs) {
		t.Fatalf("total = %d, want %d", report.Total, len(programs))
	}
	if report.Errors != 0 {
		t.Fatalf("errors = %d, want 0", report.Errors)
	}
	if max := fetcher.maxInFlight.Load(); max > 2 {
		t.Fatalf("max in-flight = %d, want <= 2", max)
	} else if max < 2 {
		t.Fatalf("max in-flight = %d, expected concurrent execution across distinct hosts", max)
	}
	if got := fetcher.calls["https://host2.example/b"]; got != 1 {
		t.Fatalf("duplicate URL fetch count = %d, want 1", got)
	}

	// Deterministic input ordering must be preserved regardless of fetch finish order.
	wantIDs := []string{"p1", "p2", "p3", "p4", "p5"}
	for i, want := range wantIDs {
		if report.Findings[i].ProgramID != want {
			t.Fatalf("findings[%d].ProgramID = %q, want %q", i, report.Findings[i].ProgramID, want)
		}
	}
}

func TestCheckLiveProgramsWithOptionsPerHostDelay(t *testing.T) {
	now := time.Date(2026, time.December, 28, 0, 0, 0, 0, time.UTC)
	d := NormalizeAndHash("<p>same-host</p>")

	programs := []LiveProgram{
		{ID: "s1", Slug: "s1", Title: "S1", Source: "https://gov.example/one", SnapshotHash: d},
		{ID: "s2", Slug: "s2", Title: "S2", Source: "https://gov.example/two", SnapshotHash: d},
		{ID: "s3", Slug: "s3", Title: "S3", Source: "https://gov.example/three", SnapshotHash: d},
	}

	fetcher := &recordingConcurrencyFetcher{
		digests: map[string]string{
			"https://gov.example/one":   d,
			"https://gov.example/two":   d,
			"https://gov.example/three": d,
		},
	}

	perHost := 30 * time.Millisecond
	start := time.Now()
	report := CheckLiveProgramsWithOptions(context.Background(), programs, now, fetcher, LiveProgramCheckOptions{
		Workers:      4,
		PerHostDelay: perHost,
	})
	elapsed := time.Since(start)

	if report.Errors != 0 {
		t.Fatalf("errors = %d, want 0", report.Errors)
	}
	// 3 requests to the same host must span at least 2 * perHostDelay (with small timer slack).
	if elapsed < 50*time.Millisecond {
		t.Fatalf("elapsed = %v, expected >= 50ms for 3 same-host requests with perHostDelay=%v", elapsed, perHost)
	}
}
