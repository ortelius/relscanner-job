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

func TestScanLimit(t *testing.T) {
	for _, c := range []struct {
		remaining, want time.Duration
		ok              bool
	}{
		{10 * time.Minute, 8 * time.Minute, true},
		{3 * time.Minute, 3 * time.Minute, true},
		{30 * time.Second, 0, false},
		{-time.Minute, 0, false},
	} {
		if got, ok := scanLimit(c.remaining, 8*time.Minute); got != c.want || ok != c.ok {
			t.Errorf("%s: got %s %v", c.remaining, got, ok)
		}
	}
}

func TestSortByWait(t *testing.T) {
	queue := []scanRequest{{Provider: "github", Owner: "a", Name: "recent"}, {Provider: "github", Owner: "a", Name: "new"}, {Provider: "github", Owner: "a", Name: "old"}}
	sortByWait(queue, map[string]string{
		scanStatusKey("github", "a", "recent"): "2026-01-02T00:00:00Z",
		scanStatusKey("github", "a", "old"):    "2026-01-01T00:00:00Z",
	})
	if got := queue[0].Name + " " + queue[1].Name + " " + queue[2].Name; got != "new old recent" {
		t.Fatalf("got %s", got)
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
		"left running":     {&scanStatus{Status: statusRunning, StartedAt: ago(time.Hour)}, actionScan},
		"left twice":       {&scanStatus{Status: statusRunning, StartedAt: ago(time.Hour), Interrupted: true}, actionMarkDead},
		"failed recently":  {&scanStatus{Status: statusFailed, FailedAt: ago(time.Hour)}, actionSkip},
		"failed yesterday": {&scanStatus{Status: statusFailed, FailedAt: ago(25 * time.Hour)}, actionScan},
	} {
		if got := decideScan(c.previous, now, 30*time.Minute, 24*time.Hour); got != c.want {
			t.Errorf("%s: got %d, want %d", name, got, c.want)
		}
	}
}
