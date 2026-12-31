package cmd

// Cheap change detection. Before a repository is scanned, the parent asks GitHub
// what it would look at: the first page of releases, the latest successful
// workflow runs and every tag. When none of that differs from what the last
// complete scan saw, no child process is started.
//
// This file uses only the standard library.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// fullScanEvery is how long an unchanged repository, lifecycle history or
// scorecard may be left alone. It catches what the fingerprint cannot see, such
// as a release removed from the database.
const fullScanEvery = 24 * time.Hour

var githubAPIBase = "https://api.github.com"

var probeHTTPClient = &http.Client{Timeout: 20 * time.Second}

// repoProbe is what a repository looked like when it was last fully scanned.
type repoProbe struct {
	Key          string `json:"_key"`
	Type         string `json:"type"`
	ReleasesETag string `json:"releases_etag"`
	Releases     string `json:"releases"`
	RunsETag     string `json:"runs_etag"`
	Runs         string `json:"runs"`
	Tags         string `json:"tags"`
	// Local is what the scanner itself holds about the repository: its
	// watermarks and mapping. The backend clears watermarks to ask for a rescan.
	Local     string `json:"local"`
	ScannedAt string `json:"scanned_at"`
}

// unchanged reports whether the scan of current can be skipped.
func unchanged(previous *repoProbe, current repoProbe, now time.Time) bool {
	return previous != nil &&
		!due(previous.ScannedAt, now, fullScanEvery) &&
		previous.Releases == current.Releases &&
		previous.Runs == current.Runs &&
		previous.Tags == current.Tags &&
		previous.Local == current.Local
}

// due reports whether at least every has passed since the RFC3339 time last. A
// missing or unreadable time is due.
func due(last string, now time.Time, every time.Duration) bool {
	t, err := time.Parse(time.RFC3339, last)
	return err != nil || now.Sub(t) >= every
}

func digest(parts ...string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(parts, "\n"))))
}

// conditionalGet fetches url unless it still matches etag. GitHub does not count
// a 304 answer to an authenticated request against the rate limit.
func conditionalGet(ctx context.Context, url, token, etag string) (body []byte, newETag string, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := probeHTTPClient.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil, etag, true, nil
	case http.StatusOK:
		body, err = io.ReadAll(resp.Body)
		return body, resp.Header.Get("ETag"), false, err
	default:
		return nil, "", false, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
}

// releasesFingerprint covers only what makes a release new. The response also
// holds download counts, which change its ETag without anything being released.
func releasesFingerprint(body []byte) (string, error) {
	var releases []struct {
		ID    int64  `json:"id"`
		Tag   string `json:"tag_name"`
		Draft bool   `json:"draft"`
	}
	if err := json.Unmarshal(body, &releases); err != nil {
		return "", err
	}
	var parts []string
	for _, r := range releases {
		if !r.Draft {
			parts = append(parts, fmt.Sprintf("%d %s", r.ID, r.Tag))
		}
	}
	return digest(parts...), nil
}

// runsFingerprint leaves out pull request runs, which the scanner ignores.
func runsFingerprint(body []byte) (string, error) {
	var result struct {
		Runs []struct {
			ID    int64  `json:"id"`
			Event string `json:"event"`
		} `json:"workflow_runs"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", err
	}
	var newest int64
	for _, r := range result.Runs {
		if r.Event != "pull_request" && r.Event != "pull_request_target" && r.ID > newest {
			newest = r.ID
		}
	}
	// A page of nothing but pull request runs says nothing new.
	if newest == 0 {
		return "", nil
	}
	return fmt.Sprint(newest), nil
}

// tagsFingerprint lists tags with git, which returns all of them in one request
// outside the REST rate limit, and notices a tag that was moved.
func tagsFingerprint(ctx context.Context, cloneURL string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "ls-remote", "--tags", cloneURL)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		// The URL holds the token, so it is left out of the error.
		return "", fmt.Errorf("git ls-remote: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	sort.Strings(lines)
	return digest(lines...), nil
}

// probeRepo reads the current state of a GitHub repository. previous, when set,
// supplies the ETags.
func probeRepo(ctx context.Context, token, cloneURL, owner, name string, previous *repoProbe) (repoProbe, error) {
	var current repoProbe
	var old repoProbe
	if previous != nil {
		old = *previous
	}
	repoURL := fmt.Sprintf("%s/repos/%s/%s", githubAPIBase, owner, name)

	body, etag, same, err := conditionalGet(ctx, repoURL+"/releases?per_page=10", token, old.ReleasesETag)
	if err != nil {
		return current, err
	}
	current.ReleasesETag, current.Releases = etag, old.Releases
	if !same {
		if current.Releases, err = releasesFingerprint(body); err != nil {
			return current, err
		}
	}

	body, etag, same, err = conditionalGet(ctx, repoURL+"/actions/runs?status=success&per_page=5", token, old.RunsETag)
	if err != nil {
		return current, err
	}
	current.RunsETag, current.Runs = etag, old.Runs
	if !same {
		newest, err := runsFingerprint(body)
		if err != nil {
			return current, err
		}
		if newest != "" {
			current.Runs = newest
		}
	}

	current.Tags, err = tagsFingerprint(ctx, cloneURL)
	return current, err
}
