package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"
)

func TestProbeRepo(t *testing.T) {
	releases := `[{"id":1,"tag_name":"v1","assets":[{"download_count":1}]}]`
	runs := `{"workflow_runs":[{"id":10,"event":"push"}]}`
	notModified := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := releases
		if r.URL.Path == "/repos/o/r/actions/runs" {
			body = runs
		}
		etag := fmt.Sprintf("%q", digest(body))
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			notModified++
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	defer func(base string) { githubAPIBase = base }(githubAPIBase)
	githubAPIBase = srv.URL

	repo := t.TempDir()
	git := func(args ...string) {
		args = append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v: %s", err, out)
		}
	}
	git("init", "-q")
	git("commit", "-q", "--allow-empty", "-m", "one")
	git("tag", "v1")

	probe := func(previous *repoProbe) repoProbe {
		p, err := probeRepo(context.Background(), "token", repo, "o", "r", previous)
		if err != nil {
			t.Fatal(err)
		}
		p.ScannedAt = time.Now().UTC().Format(time.RFC3339)
		return p
	}
	last := probe(nil)
	check := func(step string, want bool) {
		current := probe(&last)
		if got := unchanged(&last, current, time.Now()); got != want {
			t.Errorf("%s: unchanged = %v, want %v", step, got, want)
		}
		last = current
	}

	check("nothing happened", true)
	if notModified != 2 {
		t.Errorf("304 answers = %d, want 2", notModified)
	}
	releases = `[{"id":1,"tag_name":"v1","assets":[{"download_count":99}]}]`
	check("download count", true)
	runs = `{"workflow_runs":[{"id":11,"event":"pull_request"},{"id":10,"event":"push"}]}`
	check("pull request run", true)
	runs = `{"workflow_runs":[{"id":12,"event":"pull_request"}]}`
	check("only pull request runs", true)
	runs = `{"workflow_runs":[{"id":13,"event":"push"}]}`
	check("push run", false)
	releases = `[{"id":2,"tag_name":"v2"},{"id":1,"tag_name":"v1"}]`
	check("new release", false)
	git("commit", "-q", "--allow-empty", "-m", "two")
	git("tag", "-f", "v1")
	check("moved tag", false)
	git("tag", "v2")
	check("new tag", false)
}

func TestUnchanged(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	previous := &repoProbe{Local: "a", ScannedAt: now.Add(-time.Hour).Format(time.RFC3339)}
	if unchanged(nil, repoProbe{}, now) {
		t.Error("never scanned must be scanned")
	}
	if !unchanged(previous, repoProbe{Local: "a"}, now) {
		t.Error("same state must be skipped")
	}
	if unchanged(previous, repoProbe{Local: "b"}, now) {
		t.Error("a cleared watermark must be scanned")
	}
	if unchanged(previous, repoProbe{Local: "a"}, now.Add(fullScanEvery)) {
		t.Error("an old scan must be repeated")
	}
}
