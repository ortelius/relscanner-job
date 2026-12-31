package cmd

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPlanTags(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	records := map[string]tagRecord{}
	var refs []tagRef
	for i := 8; i > 0; i-- {
		refs = append(refs, tagRef{fmt.Sprint("v", i), "a"})
	}
	due, _ := planTags(records, refs, true, now)
	if len(due) != firstScanTags {
		t.Fatalf("first scan took %d tags", len(due))
	}
	for _, r := range due {
		rec := records[r.Name]
		rec.Done = true
		records[r.Name] = rec
	}
	// A backported patch sorts below newer versions and must still be found.
	refs = append(refs[:4:4], append([]tagRef{{"v4.1", "b"}}, refs[4:]...)...)
	refs[0].SHA = "moved"
	due, _ = planTags(records, refs, false, now)
	if len(due) != 2 || due[0].Name != "v8" || due[1].Name != "v4.1" {
		t.Fatalf("due = %v", due)
	}
}

func TestShouldWait(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-2 * time.Hour).Format(time.RFC3339)
	if !shouldWait(now.Format(time.RFC3339), now, time.Hour, false, false, true, false) {
		t.Error("a new tag without a release waits")
	}
	if !shouldWait(seen, now, time.Hour, true, false, false, true) {
		t.Error("a running build is waited for")
	}
	if shouldWait(seen, now, time.Hour, false, false, false, false) || shouldWait("", now, time.Hour, false, false, false, true) {
		t.Error("old tags do not wait")
	}
	rec := tagRecord{}
	for range 5 {
		rec = rec.failed(5)
	}
	if !rec.Done {
		t.Error("gives up after the limit")
	}
}

func TestResolvePython(t *testing.T) {
	src := t.TempDir()
	toml := "[build-system]\nrequires=[]\n[project]\nname = \"SQLAlchemy\"\nversion = \"2.1.10\"\n"
	if err := os.WriteFile(filepath.Join(src, "pyproject.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	if !pythonProject(src) || pyprojectName(toml) != "SQLAlchemy" {
		t.Fatal("project not recognised")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/9.9.9/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, `{"info":{"project_urls":{"Source":"https://github.com/sqlalchemy/sqlalchemy"}},"urls":[{"upload_time_iso_8601":"2026-12-05T00:00:00Z"}]}`)
	}))
	defer srv.Close()
	defer func(base string) { pypiBase = base }(pypiBase)
	pypiBase = srv.URL

	ctx := context.Background()
	if _, err := resolvePython(ctx, src, t.TempDir(), "sqlalchemy", "sqlalchemy", "9.9.9", "", true); err != errNotOnPyPI {
		t.Fatalf("unpublished version: %v", err)
	}
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("uv not installed")
	}
	// Resolves against the real package index.
	out, err := resolvePython(ctx, src, t.TempDir(), "sqlalchemy", "sqlalchemy", "2.1.10", "", true)
	if err != nil {
		t.Fatal(err)
	}
	resolved, _ := os.ReadFile(out)
	if !strings.Contains(string(resolved), "sqlalchemy==2.1.10") {
		t.Fatalf("resolved: %s", resolved)
	}
	t.Log(string(resolved))
}
