package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SynthReaper/Kenri/apps/monitor"
)

type cliTestFetcher struct {
	digest      string
	delay       time.Duration
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
}

func (f *cliTestFetcher) FetchDigest(ctx context.Context, rawURL string) (string, error) {
	cur := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		prev := f.maxInFlight.Load()
		if cur <= prev || f.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	if f.delay > 0 {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(f.delay):
		}
	}
	return f.digest, nil
}

func TestRunPassesWorkersAndPerHostDelayToLivePrograms(t *testing.T) {
	digest := monitor.NormalizeAndHash("<p>ok</p>")
	programs := []monitor.LiveProgram{
		{ID: "p1", Slug: "p1", Title: "P1", Source: "https://a.example/1", SnapshotHash: digest},
		{ID: "p2", Slug: "p2", Title: "P2", Source: "https://b.example/2", SnapshotHash: digest},
		{ID: "p3", Slug: "p3", Title: "P3", Source: "https://a.example/3", SnapshotHash: digest},
	}

	tmpDir := t.TempDir()
	inputPath := filepath.Join(tmpDir, "programs.json")
	raw, err := json.Marshal(programs)
	if err != nil {
		t.Fatalf("marshal programs: %v", err)
	}
	if err := os.WriteFile(inputPath, raw, 0o600); err != nil {
		t.Fatalf("write programs: %v", err)
	}

	fetcher := &cliTestFetcher{
		digest: digest,
		delay:  20 * time.Millisecond,
	}
	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := run(
		[]string{
			"--input", inputPath,
			"--live",
			"--json",
			"--workers", "2",
			"--per-host-delay", "35ms",
		},
		&stdout,
		&stderr,
		fetcher,
	)
	elapsed := time.Since(start)

	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if max := fetcher.maxInFlight.Load(); max > 2 {
		t.Fatalf("max in-flight = %d, want <= 2", max)
	}
	if elapsed < 30*time.Millisecond {
		t.Fatalf("elapsed = %v, expected per-host-delay spacing on a.example", elapsed)
	}

	var report monitor.MonitorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if len(report.Findings) != 3 ||
		report.Findings[0].ProgramID != "p1" ||
		report.Findings[1].ProgramID != "p2" ||
		report.Findings[2].ProgramID != "p3" {
		t.Fatalf("unexpected findings order: %+v", report.Findings)
	}
}
