package cmd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"
)

// scorecardAPIBase is a variable so tests can point it at a local server.
var scorecardAPIBase = "https://api.securityscorecards.dev/projects"

// scorecardHTTPClient has a timeout so one slow response cannot hang a scan.
var scorecardHTTPClient = &http.Client{Timeout: 20 * time.Second}

// scorecardLookup is one cached result (success or failure) for a repo URL.
type scorecardLookup struct {
	res *model.ScorecardAPIResponse
	err error
}

// scorecardCache holds this run's lookups keyed by git URL, or "gitURL@commit"
// for a commit-specific result. A scorecard belongs to a repo, not a release,
// so every release of the same repo (and every pass of the scanner) shares one
// API call per run. Failures are cached too, so a repo or commit the API does
// not know about is asked for once, not once per release. The scanner is
// single-threaded, so no locking is needed.
var scorecardCache = map[string]scorecardLookup{}

// fullCommitSHA matches the only commit form sent to the API: a full 40-char
// lowercase hex SHA. The API's documentation does not describe the commit
// parameter, and an abbreviated SHA is not known to work, so anything else is
// treated as "no commit".
var fullCommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// scorecardStatusError is returned when the Scorecard API answers with a
// non-200 status, so callers can tell "no result for this" (4xx) from a
// transient failure (timeout, 5xx).
type scorecardStatusError struct {
	URL    string
	Status int
}

func (e *scorecardStatusError) Error() string {
	return fmt.Sprintf("scorecard API %s returned status %d", e.URL, e.Status)
}

// isNoScorecardResult reports whether err is the API saying it has no result
// for what was asked (a 4xx), as opposed to a failure that retrying with
// different parameters cannot fix.
func isNoScorecardResult(err error) bool {
	var statusErr *scorecardStatusError
	return errors.As(err, &statusErr) && statusErr.Status >= 400 && statusErr.Status < 500
}

// cachedScorecard fetches the scorecard for gitURL (at commit, when non-empty)
// at most once per run.
func cachedScorecard(gitURL, commit string) (*model.ScorecardAPIResponse, error) {
	key := gitURL
	if commit != "" {
		key += "@" + commit
	}
	entry, cached := scorecardCache[key]
	if !cached {
		res, _, err := fetchOpenSSFScorecard(gitURL, commit)
		entry = scorecardLookup{res: res, err: err}
		scorecardCache[key] = entry
		switch {
		case err != nil && commit != "":
			log.Printf("      ℹ️  no OpenSSF scorecard for %s at commit %s: %v", gitURL, commit, err)
		case err != nil:
			log.Printf("      ℹ️  no OpenSSF scorecard for %s: %v", gitURL, err)
		}
	}
	return entry.res, entry.err
}

// lookupScorecard returns the OpenSSF Scorecard for gitURL. When commit is a
// full SHA it first asks the API for the result at that exact commit
// (?commit=<sha>), and only if the API has no result for it (a 4xx) falls back
// to the repo's latest result. The returned scorecard carries the commit the
// API actually scored in Repo.Commit, so a fallback result is not mislabelled
// as belonging to the release's commit. The API is case-sensitive about
// owner/repo, so gitURL must use GitHub's canonical casing (e.g.
// DeployHubProject, not deployhubproject).
func lookupScorecard(gitURL, commit string) (*model.ScorecardAPIResponse, float64, error) {
	gitURL = strings.TrimSpace(gitURL)
	commit = strings.ToLower(strings.TrimSpace(commit))

	if fullCommitSHA.MatchString(commit) {
		// If the repo is already known to have no scorecard at all, a
		// commit-specific request cannot succeed; don't spend a call on it.
		if prior, seen := scorecardCache[gitURL]; seen && isNoScorecardResult(prior.err) {
			return nil, 0, prior.err
		}
		res, err := cachedScorecard(gitURL, commit)
		if err == nil {
			result := *res
			return &result, result.Score, nil
		}
		if !isNoScorecardResult(err) {
			// Timeout, 5xx, unreadable response: the same would happen
			// without the commit, so don't double the load.
			return nil, 0, err
		}
	}

	res, err := cachedScorecard(gitURL, "")
	if err != nil {
		return nil, 0, err
	}
	// Copy so callers can't change the cached entry.
	result := *res
	return &result, result.Score, nil
}

// attachScorecard looks up the scorecard for the release's git repo (at the
// release's commit when the API has one, else the latest) and, when one exists,
// attaches it to the release about to be posted. A missing
// scorecard leaves the release untouched (score stays at its -1 default).
func attachScorecard(release *model.ProjectRelease) {
	res, score, err := lookupScorecard(release.GitURL, release.GitCommit)
	if err != nil {
		return
	}
	release.ScorecardResult = res
	release.OpenSSFScorecardScore = score
}

// scorecardFields is the set of release-document fields that carry a scorecard.
func scorecardFields(res *model.ScorecardAPIResponse, score float64) map[string]interface{} {
	return map[string]interface{}{
		"openssf_scorecard_score": score,
		"scorecard_result":        res,
	}
}

// updateReleaseByKey writes fields onto one stored release. The backend ignores
// a re-post of a release that already exists (it matches on name+version+
// contentsha and does not update), and the scanner deliberately skips
// re-posting releases it has already synced, so refreshed data is written to
// the release document directly, as the scanner already does for endpoints
// and sync links. mergeObjects is off so scorecard_result is replaced rather
// than merged field by field with the previous result.
func updateReleaseByKey(ctx context.Context, dbConn database.DBConnection, key string, fields map[string]interface{}) error {
	query := `UPDATE @key WITH @fields IN release OPTIONS { mergeObjects: false }`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"key": key, "fields": fields},
	})
	if err != nil {
		return err
	}
	cursor.Close()
	return nil
}

// findReleaseKeys returns the _key of every stored release with this name and
// version. The backend stores versions with any branch prefix stripped, so the
// version is cleaned the same way releaseVersionExists does.
func findReleaseKeys(ctx context.Context, dbConn database.DBConnection, releaseName, version string) ([]string, error) {
	query := `FOR r IN release FILTER r.name == @name && r.version == @version RETURN { key: r._key }`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": releaseName, "version": util.CleanVersion(version)},
	})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()

	var keys []string
	for cursor.HasMore() {
		var row struct {
			Key string `json:"key"`
		}
		if _, err := cursor.ReadDocument(ctx, &row); err != nil {
			return keys, err
		}
		if row.Key != "" {
			keys = append(keys, row.Key)
		}
	}
	return keys, nil
}

// refreshChartImageRelease updates a Helm-chart image release that already
// exists in the database. It re-derives the image's git repo from its own OCI
// labels (fixing releases created before that was done, which carried the
// parent chart's repo) and re-fetches the scorecard for that repo. If the image
// has no usable repo label nothing is changed here; refreshLatestReleaseScorecards
// still refreshes the scorecard from the repo already stored on the release.
func refreshChartImageRelease(ctx context.Context, dbConn database.DBConnection, imageRef, releaseName, version string) {
	details, err := extractImageLabels(imageRef)
	if err != nil {
		log.Printf("      ⚠️  could not read OCI labels for %s to refresh its git repo/scorecard: %v", imageRef, err)
		return
	}
	gitURL, gitOrg, gitRepo := gitRepoFromImageLabels(details)
	if gitURL == "" {
		return
	}

	fields := map[string]interface{}{
		"giturl":         gitURL,
		"gitorg":         gitOrg,
		"gitrepoproject": gitRepo,
		"gitrepo":        gitRepo,
	}
	if res, score, err := lookupScorecard(gitURL, strings.TrimSpace(details.Revision)); err == nil {
		for k, v := range scorecardFields(res, score) {
			fields[k] = v
		}
	}

	keys, err := findReleaseKeys(ctx, dbConn, releaseName, version)
	if err != nil {
		log.Printf("      ⚠️  could not find stored release %s %s to refresh: %v", releaseName, version, err)
		return
	}
	for _, key := range keys {
		if err := updateReleaseByKey(ctx, dbConn, key, fields); err != nil {
			log.Printf("      ⚠️  failed to refresh git repo/scorecard on release %s %s: %v", releaseName, version, err)
		}
	}
}

// refreshLatestReleaseScorecards re-fetches the OpenSSF Scorecard for the
// latest release of every component that has a git URL and writes it onto the
// release, so scorecards stay current and releases created before a repo was
// scorable, or while the API was unreachable, get filled in. Only the latest
// release per component is refreshed: a scorecard describes the repo today, so
// stamping it on historical releases would misstate what they scored. A repo
// with no scorecard, or a failed lookup, never clears a scorecard a release
// already has. Lookups are shared per repo via scorecardCache.
func refreshLatestReleaseScorecards(ctx context.Context, dbConn database.DBConnection) bool {
	query := `
		FOR r IN release
			FILTER r.is_latest == true AND r.giturl != null AND r.giturl != ""
			RETURN { key: r._key, giturl: r.giturl, gitcommit: r.gitcommit }
	`
	cursor, err := dbConn.Database.Query(ctx, query, nil)
	if err != nil {
		log.Printf("⚠️  [Pass 5] scorecard refresh query failed: %v", err)
		return false
	}

	type latestRelease struct {
		Key       string `json:"key"`
		GitURL    string `json:"giturl"`
		GitCommit string `json:"gitcommit"`
	}
	var releases []latestRelease
	for cursor.HasMore() {
		var rel latestRelease
		if _, err := cursor.ReadDocument(ctx, &rel); err != nil {
			log.Printf("⚠️  [Pass 5] failed reading release row: %v", err)
			break
		}
		releases = append(releases, rel)
	}
	cursor.Close()

	updated, missing := 0, 0
	for _, rel := range releases {
		res, score, err := lookupScorecard(rel.GitURL, rel.GitCommit)
		if err != nil {
			missing++
			continue
		}
		if err := updateReleaseByKey(ctx, dbConn, rel.Key, scorecardFields(res, score)); err != nil {
			log.Printf("⚠️  [Pass 5] failed to store scorecard on release %s: %v", rel.Key, err)
			continue
		}
		updated++
	}
	log.Printf("✅ [Pass 5] Scorecard refresh complete: %d of %d latest releases updated, %d without an available scorecard", updated, len(releases), missing)
	return true
}
