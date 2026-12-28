package cmd

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestHelperChild is the child process of TestRunIsolated, not a test.
func TestHelperChild(_ *testing.T) {
	switch os.Getenv("RELSCANNER_TEST_CHILD") {
	case "hang":
		time.Sleep(time.Minute)
	case "panic":
		panic("boom")
	case "ok":
		os.Exit(0)
	}
}

func TestRunIsolated(t *testing.T) {
	for mode, want := range map[string]string{"ok": "", "panic": "exit status", "hang": "took longer than"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("RELSCANNER_TEST_CHILD", mode)
			timeout := 30 * time.Second
			if mode == "hang" {
				timeout = 2 * time.Second
			}
			err := runIsolated(context.Background(), timeout, nil, os.Args[0], "-test.run=^TestHelperChild$")
			if (err == nil) != (want == "") || (err != nil && !strings.Contains(err.Error(), want)) {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

func TestDecideScan(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	for name, c := range map[string]struct {
		previous *scanStatus
		want     scanAction
	}{
		"never failed":     {nil, actionScan},
		"running now":      {&scanStatus{Status: statusRunning, StartedAt: ago(time.Minute)}, actionSkip},
		"left running":     {&scanStatus{Status: statusRunning, StartedAt: ago(time.Hour)}, actionMarkDead},
		"failed recently":  {&scanStatus{Status: statusFailed, FailedAt: ago(time.Hour)}, actionSkip},
		"failed yesterday": {&scanStatus{Status: statusFailed, FailedAt: ago(25 * time.Hour)}, actionScan},
	} {
		if got := decideScan(c.previous, now, 30*time.Minute, 24*time.Hour); got != c.want {
			t.Errorf("%s: got %d, want %d", name, got, c.want)
		}
	}
}
