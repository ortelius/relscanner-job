// Package cmd implements the worker command for the Kubernetes Job
// that processes GitHub Action logs and source releases to create releases and SBOMs.
package cmd

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	enry "github.com/go-enry/go-enry/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/go-github/v69/github"

	// OCI and Container Registry logic
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	// ArangoDB v2 Driver
	"github.com/arangodb/go-driver/v2/arangodb"

	// Helm SDK, for in-process chart rendering (helm template equivalent)
	"helm.sh/helm/v4/pkg/action"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	"helm.sh/helm/v4/pkg/cli"
	helmrelease "helm.sh/helm/v4/pkg/release/v1"

	// Import shared packages from the backend
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"

	"github.com/spf13/cobra"
	"golang.org/x/oauth2"

	// Import SQLite driver for Syft's RPM database scanning if needed
	_ "github.com/glebarez/go-sqlite"
)

var (
	serverURL string
	verbose   bool

	// Global App Credentials (Required for generating installation tokens)
	envAppID      = os.Getenv("GITHUB_APP_ID")
	envPrivateKey = os.Getenv("GITHUB_PRIVATE_KEY")
)

// -------------------- DATA STRUCTURES --------------------

// GitDetails represents metadata extracted from OCI image labels
type GitDetails struct {
	Authors  string `json:"authors,omitempty"`
	Licenses string `json:"licenses,omitempty"`
	RefName  string `json:"ref_name,omitempty"`
	Revision string `json:"revision,omitempty"`
	Source   string `json:"source,omitempty"`
	Title    string `json:"title,omitempty"`
	URL      string `json:"url,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Version  string `json:"version,omitempty"`
}

// RepoInfo is a provider-agnostic representation of a repository to scan.
type RepoInfo struct {
	Provider string // "github" | "gitlab"
	Owner    string // github org/user or gitlab group
	Name     string
	Private  bool
	Token    string // resolved at scan time via getTokenForRepo
}

// GitScanMetadata contains release/source metadata collected from the checked-out Git repository.
type GitScanMetadata struct {
	CommitTimestamp      string
	CommitAuthors        string
	CommittersCount      string
	TotalCommittersCount string
	ContribPercentage    string
	LinesAdded           string
	LinesDeleted         string
	LinesTotal           string
	PrevComponentCommit  string
	CommitVerified       string
	SignedOffBy          string
}

// -------------------- CLI COMMANDS --------------------

var rootCmd = &cobra.Command{
	Use:   "relscanner",
	Short: "Worker for processing GitHub Action workflows and source releases via ArangoDB discovery",
}

var workflowCmd = &cobra.Command{
	Use:   "process-workflow",
	Short: "Scan all users in ArangoDB and process GitHub Action logs plus source releases",
	RunE:  runScanner,
}

func init() {
	rootCmd.AddCommand(workflowCmd)
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")
}

// Execute runs the root command
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// -------------------- STATE MANAGEMENT --------------------

type ReleaseScanState struct {
	LastReleaseID   int64  `json:"last_release_id"`
	LastPublishedAt string `json:"last_published_at,omitempty"`
	LastTag         string `json:"last_tag,omitempty"`
	LastVersion     string `json:"last_version,omitempty"`
	LastScannedAt   string `json:"last_scanned_at,omitempty"`
	LastGapCheck    string `json:"last_gap_check,omitempty"`
}

type ScannerState struct {
	Key               string                      `json:"_key,omitempty"`
	ProcessedRepos    map[string]int64            `json:"processed_repos"`
	ProcessedReleases map[string]ReleaseScanState `json:"processed_releases"`
	LastScannedAt     string                      `json:"last_scanned_at,omitempty"`

	// VisitedThisRun is not persisted — used to deduplicate repos that appear
	// in both org tracked_repos (Pass 2) and system_tracked_repos (Pass 3).
	VisitedThisRun map[string]bool `json:"-"`

	// TouchedRepos/TouchedReleases record exactly which ProcessedRepos /
	// ProcessedReleases keys THIS run actually wrote to. saveScannerState
	// uses these to merge only those keys into a freshly-read copy of the
	// persisted document, instead of blindly overwriting the whole
	// processed_repos/processed_releases map with whatever this run loaded
	// at startup. Without this, a long-running scan (hundreds of repos, can
	// take many minutes) that started before an external reset/manual DB
	// edit -- or before a separate concurrent run finished -- would silently
	// stomp that change back out when it finally calls saveScannerState at
	// the end, since its in-memory map still has the old, pre-reset entry.
	TouchedRepos    map[string]bool `json:"-"`
	TouchedReleases map[string]bool `json:"-"`

	// SyncedThisRun records "name@version" release keys already confirmed
	// posted during this run (either just-created, or found to pre-exist
	// via releaseVersionExists). Not persisted -- it exists purely to
	// avoid a redundant sync within a single run when the same name+
	// version recurs across multiple parents (e.g. a Helm chart
	// referencing the same unchanged image tag across several chart
	// releases in a row, as DeployHub-Pro's do). releaseVersionExists
	// hits the DB directly and is the real source of truth, but relying
	// on it alone within a run can race a backend that persists releases
	// asynchronously after the API responds 201 -- a check moments after
	// our own successful post can come back "not found" even though the
	// post already succeeded, triggering a needless full re-scan
	// (git clone, SBOM generation, etc.) of content we just processed.
	SyncedThisRun map[string]bool `json:"-"`

	// SyncedReleaseKeys persists "name@version" release keys this
	// scanner has personally confirmed synced across PAST runs, not just
	// the current one. It exists because releaseVersionExists has been
	// observed to still report "not found" for certain chart-image
	// releases even 15+ minutes after a successful post -- long enough
	// that a simple write-visibility race no longer explains it, and the
	// live DB check can no longer be trusted alone for these. Checking
	// this local memory first (see releaseAlreadySynced) means a key
	// this process has ever confirmed stays skipped forever afterward,
	// regardless of whatever is going on with the DB/API's read path.
	// The live DB check remains the fallback for any key this map hasn't
	// seen before (new process, cold state, or a key synced by some
	// other client entirely).
	//
	// NOTE: unlike ProcessedRepos/ProcessedReleases (one high-water-mark
	// ID per repo), this is an open-ended growing set -- an unmodified
	// image tag can recur unpredictably far in the future, so there's no
	// safe point to stop remembering a key. If this map grows large
	// enough to matter, it will need periodic pruning (e.g. drop entries
	// past some retention window) -- not implemented here.
	SyncedReleaseKeys map[string]bool `json:"synced_release_keys,omitempty"`

	// TouchedSyncedReleaseKeys mirrors TouchedRepos/TouchedReleases: only
	// keys actually confirmed by THIS run get merged into the persisted
	// document in saveScannerState, so a long-running scan never stomps
	// keys recorded by a different run that finished first.
	TouchedSyncedReleaseKeys map[string]bool `json:"-"`
}

func newScannerState() *ScannerState {
	return &ScannerState{
		Key:               "relscanner_state",
		ProcessedRepos:    make(map[string]int64),
		ProcessedReleases: make(map[string]ReleaseScanState),
		TouchedRepos:      make(map[string]bool),
		TouchedReleases:   make(map[string]bool),
		SyncedThisRun:     make(map[string]bool),
		SyncedReleaseKeys: make(map[string]bool),

		TouchedSyncedReleaseKeys: make(map[string]bool),
	}
}

func loadScannerState(ctx context.Context, dbConn *database.DBConnection) (*ScannerState, error) {
	query := `RETURN DOCUMENT("metadata/relscanner_state")`
	cursor, err := dbConn.Database.Query(ctx, query, nil)
	if err != nil {
		log.Printf("      ⚠️  Could not load state (first run?): %v", err)
		return newScannerState(), nil
	}
	defer cursor.Close()

	if cursor.HasMore() {
		var state ScannerState
		if _, err := cursor.ReadDocument(ctx, &state); err != nil {
			return newScannerState(), nil
		}
		if state.ProcessedRepos == nil {
			state.ProcessedRepos = make(map[string]int64)
		}
		if state.ProcessedReleases == nil {
			state.ProcessedReleases = make(map[string]ReleaseScanState)
		}
		if state.SyncedReleaseKeys == nil {
			state.SyncedReleaseKeys = make(map[string]bool)
		}
		state.TouchedRepos = make(map[string]bool)
		state.TouchedReleases = make(map[string]bool)
		state.SyncedThisRun = make(map[string]bool)
		state.TouchedSyncedReleaseKeys = make(map[string]bool)
		return &state, nil
	}
	return newScannerState(), nil
}

func saveScannerState(ctx context.Context, dbConn *database.DBConnection, state *ScannerState) error {
	if state == nil {
		state = newScannerState()
	}
	if state.ProcessedRepos == nil {
		state.ProcessedRepos = make(map[string]int64)
	}
	if state.ProcessedReleases == nil {
		state.ProcessedReleases = make(map[string]ReleaseScanState)
	}

	// Only write back the keys THIS run actually touched. A full scan across
	// every tracked repo can take a long time, so state loaded at the start
	// of the run can be stale by the time we get here -- another concurrent
	// run finishing, or someone manually editing/resetting an entry in
	// metadata/relscanner_state mid-run, would otherwise get silently undone
	// by blindly writing back this run's full in-memory copy. Merging just
	// the touched keys against a freshly-read document (in the same AQL
	// query, so there's no separate read-then-write round trip) means
	// untouched keys -- including ones changed out from under us -- survive.
	repoUpdates := make(map[string]int64, len(state.TouchedRepos))
	for key := range state.TouchedRepos {
		repoUpdates[key] = state.ProcessedRepos[key]
	}
	releaseUpdates := make(map[string]ReleaseScanState, len(state.TouchedReleases))
	for key := range state.TouchedReleases {
		releaseUpdates[key] = state.ProcessedReleases[key]
	}
	syncedKeyUpdates := make(map[string]bool, len(state.TouchedSyncedReleaseKeys))
	for key := range state.TouchedSyncedReleaseKeys {
		syncedKeyUpdates[key] = true
	}

	query := `
		LET current = DOCUMENT("metadata/relscanner_state")
		LET currentRepos = current != null && current.processed_repos != null ? current.processed_repos : {}
		LET currentReleases = current != null && current.processed_releases != null ? current.processed_releases : {}
		LET currentSyncedKeys = current != null && current.synced_release_keys != null ? current.synced_release_keys : {}
		LET mergedRepos = MERGE(currentRepos, @repoUpdates)
		LET mergedReleases = MERGE(currentReleases, @releaseUpdates)
		LET mergedSyncedKeys = MERGE(currentSyncedKeys, @syncedKeyUpdates)
		UPSERT { _key: "relscanner_state" }
		INSERT {
			_key: "relscanner_state",
			processed_repos: mergedRepos,
			processed_releases: mergedReleases,
			synced_release_keys: mergedSyncedKeys,
			last_scanned_at: DATE_ISO8601(DATE_NOW())
		}
		UPDATE {
			processed_repos: mergedRepos,
			processed_releases: mergedReleases,
			synced_release_keys: mergedSyncedKeys,
			last_scanned_at: DATE_ISO8601(DATE_NOW())
		}
		IN metadata
	`
	bindVars := map[string]interface{}{
		"repoUpdates":      repoUpdates,
		"releaseUpdates":   releaseUpdates,
		"syncedKeyUpdates": syncedKeyUpdates,
	}
	_, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{BindVars: bindVars})
	return err
}

// -------------------- WORKER LOGIC --------------------

func runScanner(_ *cobra.Command, _ []string) error {
	serverURL = util.GetEnvOrDefault("API_BASE_URL", "http://localhost:3000")

	githubAppConfigured := envAppID != "" && envPrivateKey != ""
	if !githubAppConfigured {
		log.Printf("⚠️  GITHUB_APP_ID or GITHUB_PRIVATE_KEY not set; skipping GitHub App installation discovery and using tracked repos only")
	}

	log.Println("Connecting to ArangoDB...")
	dbConn := database.InitializeDatabase()
	if dbConn.Database == nil {
		return fmt.Errorf("failed to connect to ArangoDB")
	}

	ctx := context.Background()
	state, err := loadScannerState(ctx, &dbConn)
	if err != nil {
		state = newScannerState()
	}

	// Repositories are scanned in child processes, which save their own state.
	interruptible, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	scanner := newIsolatedScanner(interruptible, dbConn)

	// ----------------------------------------------------------------
	// Pass 1: Process repos from GitHub App installations (existing flow)
	// ----------------------------------------------------------------
	userQuery := `
		FOR u IN users
		FILTER u.github_installation_id != null AND u.github_installation_id != ""
		RETURN u
	`
	if githubAppConfigured {
		userCursor, err := dbConn.Database.Query(ctx, userQuery, nil)
		if err != nil {
			return fmt.Errorf("user query failed: %w", err)
		}
		defer userCursor.Close()

		for userCursor.HasMore() {
			var user model.User
			if _, err := userCursor.ReadDocument(ctx, &user); err == nil {
				processUserInstallation(user, scanner)
			}
		}
	}

	// ----------------------------------------------------------------
	// Pass 2: Process tracked_repos from org documents
	// Each repo is deduplicated by processedRepos — scanned at most once
	// per run regardless of how many orgs track it.
	// ----------------------------------------------------------------
	orgQuery := `
		FOR o IN orgs
		FILTER LENGTH(o.tracked_repos) > 0
		RETURN o
	`
	orgCursor, err := dbConn.Database.Query(ctx, orgQuery, nil)
	if err != nil {
		log.Printf("⚠️  org query failed: %v", err)
	} else {
		defer orgCursor.Close()
		for orgCursor.HasMore() {
			var org model.Org
			if _, err := orgCursor.ReadDocument(ctx, &org); err != nil {
				continue
			}
			for _, trackedRepo := range org.TrackedRepos {
				token, err := getTokenForRepo(trackedRepo, org)
				if err != nil {
					log.Printf("⚠️  skipping %s/%s/%s: %v", trackedRepo.Provider, trackedRepo.Owner, trackedRepo.Name, err)
					continue
				}

				scanner.add(scanRequest{
					Provider: trackedRepo.Provider, Owner: trackedRepo.Owner, Name: trackedRepo.Name,
					Token: token, IsPublic: !trackedRepo.Private, Mapping: trackedRepo.Mapping,
				})
			}
		}
	}

	// ----------------------------------------------------------------
	// Pass 3: Process system_tracked_repos (public repos tracked via UI)
	// These are provider-agnostic and always public — no org credential needed.
	// Deduplicated by the same processedRepos map as Passes 1 & 2.
	// ----------------------------------------------------------------
	systemRepoQuery := `FOR r IN system_tracked_repos RETURN r`
	systemCursor, err := dbConn.Database.Query(ctx, systemRepoQuery, nil)
	if err != nil {
		log.Printf("⚠️  system_tracked_repos query failed: %v", err)
	} else {
		defer systemCursor.Close()
		for systemCursor.HasMore() {
			var repo model.SystemTrackedRepo
			if _, err := systemCursor.ReadDocument(ctx, &repo); err != nil {
				continue
			}

			token := os.Getenv("GITHUB_READONLY_TOKEN")
			if repo.Provider == "gitlab" {
				token = os.Getenv("GITHUB_READONLY_TOKEN")
			}

			log.Printf("   🌐 [Pass 3] Processing public repo %s/%s/%s", repo.Provider, repo.Owner, repo.Name)

			scanner.add(scanRequest{
				Provider: repo.Provider, Owner: repo.Owner, Name: repo.Name,
				Token: token, IsPublic: true,
			})
		}
	}

	// Passes 1 to 3 only queued repositories; scan them now.
	scanner.run()

	saveScannerState(ctx, &dbConn, state)

	// ----------------------------------------------------------------
	// Pass 4: Maintain bounded release-based CVE lifecycle history.
	//
	// Ortelius owns the sentinel policy. The lifecycle package keeps only
	// DefaultSentinelHistoryVersions (currently 4) real release versions per
	// release, uses deterministic sentinel keys to prevent exact duplicates,
	// prunes older versions, and recomputes remediation state inside the
	// retained window.
	//
	// Must run AFTER the release scan passes so release2cve edges are fully
	// populated. It rebuilds every release, so it runs only when releases or
	// their CVEs have changed, and once a day regardless.
	// ----------------------------------------------------------------
	runLifecycleIfNeeded(ctx, dbConn)

	// ----------------------------------------------------------------
	// Pass 5: Re-fetch the OpenSSF Scorecard for the latest release of every
	// component and store it on the release. Scorecards are otherwise only
	// looked up when a release is first created, so releases created before a
	// repo was scorable (or while the API was down) would never get one, and
	// existing scorecards would never be refreshed. Runs after the release
	// scan passes so chart-image releases have already had their git repo
	// corrected from the image labels.
	// ----------------------------------------------------------------
	runScorecardRefreshIfDue(ctx, dbConn)

	return nil
}

// getTokenForRepo resolves the correct token for a tracked repo.
//
// Priority:
//  1. GitHub App installation token (preferred — covers private + public)
//  2. Org GitHub PAT (fallback for private GitHub repos without app)
//  3. Org GitLab PAT (required for all GitLab repos)
//  4. System GITHUB_READONLY_TOKEN (public repos only, for rate limit purposes)
func getTokenForRepo(repo model.TrackedRepo, org model.Org) (string, error) {
	switch repo.Provider {
	case "github":
		if !repo.Private {
			token := os.Getenv("GITHUB_READONLY_TOKEN")
			if token == "" {
				log.Printf("⚠️  GITHUB_READONLY_TOKEN is empty; using unauthenticated GitHub API for public repo %s/%s", repo.Owner, repo.Name)
			}
			return token, nil
		}

		if org.GitHubInstallationID != "" && envAppID != "" && envPrivateKey != "" {
			token, err := getInstallationToken(envAppID, envPrivateKey, org.GitHubInstallationID)
			if err == nil {
				return token, nil
			}
			log.Printf("⚠️  failed to get GitHub App installation token for %s/%s: %v", repo.Owner, repo.Name, err)
		}

		if org.GitHubTokenEnc != "" {
			token, err := util.DecryptToken(org.GitHubTokenEnc)
			if err != nil {
				return "", fmt.Errorf("failed to decrypt github token for org %s: %w", org.Name, err)
			}
			return token, nil
		}

		return "", fmt.Errorf("no credentials available for private GitHub repo %s/%s", repo.Owner, repo.Name)

	case "gitlab":
		if org.GitLabTokenEnc != "" {
			token, err := util.DecryptToken(org.GitLabTokenEnc)
			if err != nil {
				return "", fmt.Errorf("failed to decrypt gitlab token for org %s: %w", org.Name, err)
			}
			return token, nil
		}
		if repo.Private {
			return "", fmt.Errorf("no credentials available for private GitLab repo %s/%s", repo.Owner, repo.Name)
		}
		return "", nil

	default:
		return "", fmt.Errorf("unsupported repo provider %q for %s/%s", repo.Provider, repo.Owner, repo.Name)
	}
}

func newGitHubClient(ctx context.Context, token string) *github.Client {
	if token == "" {
		return github.NewClient(nil)
	}
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})
	tc := oauth2.NewClient(ctx, ts)
	return github.NewClient(tc)
}

// processTrackedGitHubRepo processes a single GitHub repo from an org's tracked_repos list.
func processTrackedGitHubRepo(ctx context.Context, dbConn database.DBConnection, token, owner, repoName string, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	repoKey := fmt.Sprintf("github/%s/%s", owner, repoName)

	if state.VisitedThisRun == nil {
		state.VisitedThisRun = make(map[string]bool)
	}
	if state.VisitedThisRun[repoKey] {
		log.Printf("      ⏭️  %s already processed this run, skipping", repoKey)
		return nil
	}
	state.VisitedThisRun[repoKey] = true

	client := newGitHubClient(ctx, token)

	repo, _, err := client.Repositories.Get(ctx, owner, repoName)
	if err != nil {
		return fmt.Errorf("failed to get repo %s: %w", repoKey, err)
	}
	if repo.GetArchived() {
		log.Printf("      ⏭️  Skipping archived repo: %s", repoKey)
		return nil
	}

	return processRepoReleaseDiscovery(ctx, dbConn, client, token, owner, repoName, repo, isPublic, state, repoMapping)
}

// processUserInstallation walks every repo a GitHub App installation can
// see and processes each one. user.GitHubRepoMappings carries the optional
// artifact-namespace/gitops-endpoint mapping entered per repo on the
// welcome page (keyed by full_name), looked up per repo below so it keeps
// applying to releases discovered on every future scan cycle.
func processUserInstallation(user model.User, scanner *isolatedScanner) error {
	ctx := context.Background()
	token, err := getInstallationToken(envAppID, envPrivateKey, user.GitHubInstallationID)
	if err != nil {
		return err
	}

	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})
	tc := oauth2.NewClient(ctx, ts)
	client := github.NewClient(tc)

	// Only repos the user explicitly onboarded (Welcome page / POST
	// /github/onboard) are scanned. The installation may see many more repos;
	// those are ignored. An empty allow-list scans nothing.
	scanned := make(map[string]bool, len(user.GitHubScannedRepos))
	for _, k := range user.GitHubScannedRepos {
		scanned[strings.ToLower(strings.TrimSpace(k))] = true
	}

	opt := &github.ListOptions{PerPage: 100}
	for {
		repos, resp, err := client.Apps.ListRepos(ctx, opt)
		if err != nil {
			break
		}
		for _, repo := range repos.Repositories {
			if !repo.GetArchived() {
				owner := repo.GetOwner().GetLogin()
				repoName := repo.GetName()
				if !scanned[strings.ToLower(owner+"/"+repoName)] {
					continue
				}
				repoMapping := lookupRepoMapping(user.GitHubRepoMappings, owner, repoName)

				scanner.add(scanRequest{
					Provider: "github", Owner: owner, Name: repoName,
					Token: token, IsPublic: !repo.GetPrivate(), Mapping: repoMapping,
				})
			}
		}
		if resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}
	return nil
}

// lookupRepoMapping finds a repo's saved mapping by "owner/repo". The exact
// key is tried first; otherwise the match is case-insensitive, because the scan
// allow-list is compared case-insensitively and GitHub names are
// case-insensitive, so a mapping saved as "Owner/Repo" must still apply.
func lookupRepoMapping(mappings map[string]model.RepoMapping, owner, repoName string) model.RepoMapping {
	key := fmt.Sprintf("%s/%s", owner, repoName)
	if m, ok := mappings[key]; ok {
		return m
	}
	for k, m := range mappings {
		if strings.EqualFold(k, key) {
			return m
		}
	}
	return model.RepoMapping{}
}

// skipRepos is a scanner-wide denylist of "owner/repo" names (case-insensitive)
// from RELSCANNER_SKIP_REPOS (comma-separated). It is checked at the two scan
// entry points below, so it covers every pass (App installations, org
// tracked_repos and system_tracked_repos) without needing a model change.
var skipRepos = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Split(os.Getenv("RELSCANNER_SKIP_REPOS"), ",") {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			m[k] = true
		}
	}
	return m
}()

func repoSkipped(owner, name string) bool {
	return skipRepos[strings.ToLower(owner+"/"+name)]
}

func processSingleRepo(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName string, isPublic bool, processedRepos map[string]int64, touchedRepos map[string]bool, repoMapping model.RepoMapping) error {
	if repoSkipped(owner, repoName) {
		return nil
	}
	repoKey := fmt.Sprintf("github/%s/%s", owner, repoName)
	lastProcessedID := processedRepos[repoKey]

	targets, highestSeenID, err := findLatestRelevantRuns(ctx, client, owner, repoName, 5, lastProcessedID)

	if err != nil {
		if highestSeenID > processedRepos[repoKey] {
			processedRepos[repoKey] = highestSeenID
			touchedRepos[repoKey] = true
			log.Printf("      ⏭️  No actionable runs for %s/%s; checkpointing at run %d", owner, repoName, highestSeenID)
		}
		return err
	}

	var lastErr error
	processedAny := false

	for _, target := range targets {
		if lastID, exists := processedRepos[repoKey]; exists && target.RunID <= lastID {
			log.Printf("      ⏭️  workflow run %s/%s %d already processed", owner, repoName, target.RunID)
			continue
		}

		if err := processWorkflowScanTarget(ctx, dbConn, client, token, owner, repoName, isPublic, processedRepos, touchedRepos, target, repoMapping); err != nil {
			lastErr = err
			scanIncomplete = true
			log.Printf("      ⚠️  workflow run %s/%s %d failed: %v", owner, repoName, target.RunID, err)
			continue
		}

		processedAny = true
	}

	// Every target that was attempted this cycle fully succeeded, so it's
	// safe to also advance past any permanently-skippable runs above them
	// (e.g. expired logs) that findLatestRelevantRuns already determined
	// are never coming back. If any target failed, leave the watermark
	// where per-target processing put it so that target retries next cycle.
	if lastErr == nil && highestSeenID > processedRepos[repoKey] {
		processedRepos[repoKey] = highestSeenID
		touchedRepos[repoKey] = true
	}

	if !processedAny && lastErr != nil {
		return lastErr
	}

	return nil
}

func processWorkflowScanTarget(
	ctx context.Context,
	dbConn database.DBConnection,
	client *github.Client,
	token string,
	owner string,
	repoName string,
	isPublic bool,
	processedRepos map[string]int64,
	touchedRepos map[string]bool,
	target WorkflowScanTarget,
	repoMapping model.RepoMapping,
) error {
	runID := target.RunID
	commitSHA := target.CommitSHA
	branchName := target.Branch
	analysis := target.Analysis

	if analysis == nil {
		return fmt.Errorf("workflow run %d has no analysis", runID)
	}

	repoKey := fmt.Sprintf("github/%s/%s", owner, repoName)

	var gitDetails *GitDetails
	if analysis.DockerImage != "" {
		gitDetails, _ = extractImageLabels(analysis.DockerImage)
	}

	releaseVersion := "0.0.0-snapshot"
	if analysis.DockerImage != "" {
		parts := strings.Split(analysis.DockerImage, ":")
		if len(parts) > 1 {
			releaseVersion = parts[len(parts)-1]
		}
	} else if analysis.ReleaseVersion != "" {
		releaseVersion = analysis.ReleaseVersion
	}

	// No real docker tag or release version was found for this workflow
	// run -- it's an untagged/ephemeral CI scan, not a real addressable
	// release. Previously these were still ingested under a shared
	// "0.0.0-snapshot" placeholder version, which broke release-ordering
	// logic downstream (e.g. ReconcileSentinelRemediations comparing real
	// releases against an unrelated snapshot SBOM) and piled up duplicate
	// placeholder release documents with no stable identity to upsert
	// against. Skip ingestion entirely instead. The run is still
	// checkpointed so it isn't retried every scan cycle.
	if releaseVersion == "0.0.0-snapshot" {
		log.Printf("      ⏭️  skipping workflow run %s/%s %d: no tagged release/docker tag found (untagged CI scan, not ingested)", owner, repoName, runID)
		processedRepos[repoKey] = runID
		touchedRepos[repoKey] = true
		return nil
	}

	tempDir, _ := os.MkdirTemp("", "relscanner-*")
	defer func() {
		os.RemoveAll(tempDir)
		cleanStereoscopeTemps()
	}()

	cloneURL := githubCloneURL(token, owner, repoName)
	if err := gitCloneCheckout(cloneURL, commitSHA, tempDir); err != nil {
		return err
	}

	originalWd, _ := os.Getwd()
	os.Chdir(tempDir)
	defer os.Chdir(originalWd)

	mapping := util.GetDerivedEnvMapping(make(map[string]string))
	mapping["CompName"] = fmt.Sprintf("%s/%s", owner, repoName)
	mapping["GitRepoProject"] = repoName
	mapping["GitRepo"] = repoName
	mapping["GitOrg"] = owner
	mapping["GitCommit"] = commitSHA
	mapping["GitBranch"] = branchName
	mapping["BuildId"] = fmt.Sprintf("%d", runID)
	mapping["GitUrl"] = fmt.Sprintf("https://github.com/%s/%s", owner, repoName)

	if gitDetails != nil {
		if gitDetails.URL != "" {
			mapping["GitUrl"] = gitDetails.URL
		}
		if gitDetails.Revision != "" {
			mapping["GitCommit"] = gitDetails.Revision
		}
		if gitDetails.Authors != "" {
			mapping["GitCommitAuthors"] = gitDetails.Authors
		}
	}

	if analysis.DockerImage != "" {
		mapping["DockerRepo"] = analysis.DockerImage
		mapping["DockerTag"] = releaseVersion
		mapping["DockerSha"] = resolveDockerImageDigest(analysis.DockerImage)
		mapping["DockerBasename"] = dockerImageBasename(analysis.DockerImage)
		mapping["ProjectType"] = "container"
	} else {
		mapping["GitTag"] = releaseVersion
		mapping["ProjectType"] = "application"
	}

	if repoMapping.ArtifactNamespace != "" {
		// Overrides whatever DockerRepo was derived above with the
		// namespace the user mapped this repo to on the welcome page, e.g.
		// "deployhub" + "DeployHub-Pro" -> "deployhub/DeployHub-Pro".
		mapping["DockerRepo"] = fmt.Sprintf("%s/%s", repoMapping.ArtifactNamespace, repoName)
	}

	if commitForMetadata := mapping["GitCommit"]; commitForMetadata != "" {
		gitMeta := collectGitScanMetadata(tempDir, commitForMetadata)
		applyGitScanMetadata(mapping, gitMeta)
	}

	release := buildRelease(mapping, mapping["ProjectType"], isPublic)
	populateContentSha(release)

	var sbomBytes []byte
	var dockerSHA string

	if analysis.DockerImage != "" {
		log.Printf("      🔍 Checking OCI Referrers for SBOM: %s", analysis.DockerImage)
		extractedSbom, err := extractSBOMFromImage(analysis.DockerImage)
		if err == nil {
			sbomBytes = extractedSbom
			log.Printf("      ✅ Extracted SBOM from OCI Attestation")
		}
	}

	if len(sbomBytes) == 0 && analysis.HasSBOM {
		downloaded, err := downloadSBOMArtifact(ctx, client, owner, repoName, runID)
		if err == nil {
			sbomBytes = downloaded
		}
	}

	if len(sbomBytes) == 0 && analysis.DockerImage != "" {
		sbomBytes, dockerSHA, _ = generateSBOMFromInput(ctx, analysis.DockerImage)
	}

	if len(sbomBytes) == 0 && isCCppRepo(tempDir) {
		generated, err := generateCdxgenSBOM(tempDir)
		if err == nil {
			cleaned, cleanErr := cleanupCycloneDXMainComponent(generated, owner, repoName, releaseVersion)
			if cleanErr == nil {
				sbomBytes = cleaned
			} else {
				sbomBytes = generated
				log.Printf("      ⚠️  cdxgen SBOM generated but metadata.component cleanup failed: %v", cleanErr)
			}
			log.Printf("      ✅ Generated C/C++ SBOM with cdxgen")
		} else {
			log.Printf("      ⚠️  cdxgen C/C++ SBOM generation failed: %v", err)
		}
	}

	if len(sbomBytes) == 0 {
		sbomBytes = minimalCycloneDXSBOM(owner, repoName, releaseVersion)
	}

	if dockerSHA != "" {
		release.DockerSha = dockerSHA
		release.ContentSha = dockerSHA
	}

	attachScorecard(release)

	sbomObj := model.NewSBOM()
	sbomObj.Content = json.RawMessage(sbomBytes)
	req := model.ReleaseWithSBOM{ProjectRelease: *release, SBOM: *sbomObj}

	if err := postRelease(serverURL, req); err != nil {
		return err
	}
	syncGitopsEndpoint(ctx, dbConn, owner, release.Name, release.Version, repoMapping.GitopsEndpoint)

	processedRepos[repoKey] = runID
	touchedRepos[repoKey] = true
	log.Printf("      🚀 Release %s synced (SHA: %s)", releaseVersion, release.ContentSha)

	return nil
}

// -------------------- GITHUB SOURCE RELEASE LOGIC --------------------

// getKnownReleaseVersions returns the set of release versions already present
// in the `release` collection for a repo, normalized the same way GitHub tags
// are (see normalizeComponentVersion) so they can be diffed against GitHub's
// release list directly.
func getKnownReleaseVersions(ctx context.Context, dbConn database.DBConnection, releaseName string) (map[string]bool, error) {
	query := `FOR r IN release FILTER r.name == @name RETURN r.version`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": releaseName},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query known release versions for %s: %w", releaseName, err)
	}
	defer cursor.Close()

	known := make(map[string]bool)
	for cursor.HasMore() {
		var version string
		if _, err := cursor.ReadDocument(ctx, &version); err == nil {
			known[version] = true
		}
	}
	return known, nil
}

// releaseVersionExists is a cheap idempotency guard, meant to be called
// before any of the expensive work (git clone, docker pull, Syft/cdxgen
// scan, cosign/OCI attestation lookups) that goes into building a release.
// It hits the DB directly rather than relying on the in-memory
// ScannerState watermark, because the watermark only gets persisted once,
// at the very end of a whole run (see saveScannerState) -- a crash,
// OOMKill, or manual state reset loses it, but the actual release sitting
// in the DB is the real source of truth for "has this already been done."
// Without this, every one of these interruptions turns into redoing a full
// image/source scan that had already succeeded and was already recorded
// server-side, for no benefit.
func releaseVersionExists(ctx context.Context, dbConn database.DBConnection, releaseName, version string) (bool, error) {
	if releaseName == "" || version == "" {
		return false, nil
	}
	// The backend stores release versions with any branch prefix stripped
	// (e.g. "main-v12.0.20-ged003f" -> "12.0.20-ged003f"), so compare against
	// the cleaned form or this check never matches image-tag versions.
	version = util.CleanVersion(version)
	query := `FOR r IN release FILTER r.name == @name && r.version == @version LIMIT 1 RETURN 1`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": releaseName, "version": version},
	})
	if err != nil {
		return false, fmt.Errorf("failed to check existing release %s %s: %w", releaseName, version, err)
	}
	defer cursor.Close()
	return cursor.HasMore(), nil
}

// syncKey builds the in-run dedup key used by releaseAlreadySynced /
// markReleaseSynced for a given release name+version pair.
func syncKey(releaseName, version string) string {
	return releaseName + "@" + version
}

// releaseAlreadySynced is releaseVersionExists plus an in-run cache
// (state.SyncedThisRun) checked first. The DB query alone is not enough to
// prevent duplicate work within a single run: if the backend persists a
// posted release asynchronously (after the API already returned 201), a
// releaseVersionExists check moments after our own successful post for
// that exact name+version can still come back "not found," causing a full
// redundant re-scan. This is exactly what happens when a Helm chart
// references the same unchanged image tag across several consecutive
// source releases -- see postImageSBOMRelease. The in-run cache sidesteps
// that race entirely for anything we've already confirmed (created or
// found existing) earlier in this same run, while still falling back to
// the authoritative DB check for anything not yet seen this run (e.g.
// releases synced by a previous run).
func releaseAlreadySynced(ctx context.Context, dbConn database.DBConnection, state *ScannerState, releaseName, version string) (bool, error) {
	key := syncKey(releaseName, version)

	if state != nil {
		if state.SyncedThisRun == nil {
			state.SyncedThisRun = make(map[string]bool)
		}
		if state.SyncedThisRun[key] {
			return true, nil
		}
		if state.SyncedReleaseKeys != nil && state.SyncedReleaseKeys[key] {
			// This process has confirmed this exact key in some past run.
			// Trust that local memory over a fresh DB read: the live
			// check has been observed to still report "not found" for
			// certain releases well past any reasonable write-visibility
			// window, so re-querying it here would just reproduce the
			// same false negative and redo the whole scan for nothing.
			state.SyncedThisRun[key] = true
			return true, nil
		}
	}

	exists, err := releaseVersionExists(ctx, dbConn, releaseName, version)
	if err != nil {
		return false, err
	}
	if exists {
		markReleaseSynced(state, releaseName, version)
	}
	return exists, nil
}

// markReleaseSynced records that releaseName@version has been confirmed
// synced (created or already-existing) both for the remainder of this run
// (SyncedThisRun) and persistently across future runs (SyncedReleaseKeys,
// written back to the DB by saveScannerState via TouchedSyncedReleaseKeys).
func markReleaseSynced(state *ScannerState, releaseName, version string) {
	if state == nil {
		return
	}
	key := syncKey(releaseName, version)

	if state.SyncedThisRun == nil {
		state.SyncedThisRun = make(map[string]bool)
	}
	state.SyncedThisRun[key] = true

	if state.SyncedReleaseKeys == nil {
		state.SyncedReleaseKeys = make(map[string]bool)
	}
	state.SyncedReleaseKeys[key] = true

	if state.TouchedSyncedReleaseKeys == nil {
		state.TouchedSyncedReleaseKeys = make(map[string]bool)
	}
	state.TouchedSyncedReleaseKeys[key] = true
}

// findEarliestMissingReleaseID scans a repo's GitHub releases (newest-first,
// GitHub's default order) looking for gaps at or below the current watermark
// — releases that were silently skipped by the old high-water-mark bug.
//
// Two bounds keep this cheap even for repos with hundreds of releases:
//   - Releases with ID > watermark are skipped without a lookup: the normal
//     fetch loop in processGitHubSourceReleases already re-includes anything
//     above the watermark, gap or not, so there's nothing to detect there.
//   - Once maxCheck releases at-or-below the watermark have been inspected,
//     scanning stops. There's no point looking further back than one
//     backfill run (backfillMaxReleases) could ever consume in a single
//     pass — matches "don't worry about going all the way back in history."
//     A gap older than that window just gets caught on a later run, once
//     the watermark has advanced past the closer gaps first.
//
// Returns the smallest ID found missing within the checked window, or 0 if
// none was found.
func findEarliestMissingReleaseID(ctx context.Context, client *github.Client, owner, repoName string, known map[string]bool, watermark int64, maxCheck int) (int64, error) {
	var earliestMissingID int64
	checked := 0

	opt := &github.ListOptions{PerPage: 100}
	for checked < maxCheck {
		releases, resp, err := client.Repositories.ListReleases(ctx, owner, repoName, opt)
		if err != nil {
			return 0, fmt.Errorf("failed to list releases for %s/%s: %w", owner, repoName, err)
		}

		for _, ghRelease := range releases {
			if ghRelease.GetID() > watermark {
				continue // handled by the normal fetch loop regardless of gaps
			}
			if ghRelease.GetDraft() || strings.TrimSpace(ghRelease.GetTagName()) == "" {
				continue
			}

			checked++
			version := releaseVersionFromGitHubRelease(owner, repoName, ghRelease)
			if !known[version] {
				earliestMissingID = ghRelease.GetID() // descending order: last hit = smallest ID
			}
			if checked >= maxCheck {
				break
			}
		}

		if resp == nil || resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}

	return earliestMissingID, nil
}

// resetWatermarkOnGap checks whether this repo's watermark has a gap behind
// it (a release below LastReleaseID that never made it into the `release`
// collection) and, if so, rewinds LastReleaseID to just before the earliest
// missing release so the normal fetch loop below picks it — and everything
// after it — back up. Only runs for repos that already have a watermark;
// brand-new repos (LastReleaseID == 0) intentionally only ever get their
// most recent releases, so there's nothing to backfill for them.
func resetWatermarkOnGap(ctx context.Context, dbConn database.DBConnection, client *github.Client, owner, repoName string, lastState *ReleaseScanState, maxCheck int) error {
	if lastState.LastReleaseID == 0 {
		return nil
	}

	releaseName := fmt.Sprintf("%s/%s", owner, repoName)
	known, err := getKnownReleaseVersions(ctx, dbConn, releaseName)
	if err != nil {
		return err
	}

	firstMissingID, err := findEarliestMissingReleaseID(ctx, client, owner, repoName, known, lastState.LastReleaseID, maxCheck)
	if err != nil {
		return err
	}

	if firstMissingID != 0 && firstMissingID-1 < lastState.LastReleaseID {
		log.Printf("      🔎 watermark gap detected for %s: earliest missing release ID %d, rewinding watermark %d -> %d",
			releaseName, firstMissingID, lastState.LastReleaseID, firstMissingID-1)
		lastState.LastReleaseID = firstMissingID - 1
	}
	return nil
}

func processGitHubSourceReleases(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName string, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	if repoSkipped(owner, repoName) {
		return nil
	}
	// newRepoMaxReleases caps the very first scan of a repo to just its most
	// recent releases — that's the desired steady-state behavior, not a bug.
	// backfillMaxReleases is used once a repo already has a watermark (i.e.
	// LastReleaseID != 0), including a watermark that's just been rewound by
	// resetWatermarkOnGap below. A higher cap here lets a reset watermark
	// catch up in one run instead of trickling in maxSourceReleases-at-a-time
	// across many cron cycles. Duplicate/already-known releases are safely
	// re-affirmed, not re-inserted — see ProcessReleaseIngestion's
	// composite-key dedup and CreateOrUpdateLifecycleRecord's existing-record
	// check.
	// A repo with no watermark is either brand new or had its watermark cleared
	// by the backend when the user imported it or saved its mapping on the
	// Welcome page (resetReleaseWatermarks); both scan the 10 most recent
	// releases and ignore any older watermark. Every other run respects it.
	const newRepoMaxReleases = 10
	const backfillMaxReleases = 10

	if state.ProcessedReleases == nil {
		state.ProcessedReleases = make(map[string]ReleaseScanState)
	}

	repoKey := fmt.Sprintf("github/%s/%s", owner, repoName)
	lastState := state.ProcessedReleases[repoKey]

	// The gap check reads releases and the database, so it runs once a day, or
	// on the next scan after a release failed.
	if due(lastState.LastGapCheck, time.Now(), fullScanEvery) {
		if err := resetWatermarkOnGap(ctx, dbConn, client, owner, repoName, &lastState, backfillMaxReleases); err != nil {
			log.Printf("      ⚠️  watermark gap check failed for %s/%s: %v", owner, repoName, err)
			scanIncomplete = true
		} else if lastState.LastReleaseID != 0 {
			lastState.LastGapCheck = time.Now().UTC().Format(time.RFC3339)
			state.ProcessedReleases[repoKey] = lastState
			state.TouchedReleases[repoKey] = true
		}
	}

	maxSourceReleases := newRepoMaxReleases
	if lastState.LastReleaseID != 0 {
		maxSourceReleases = backfillMaxReleases
	}

	backfill := backfillDependencies()
	if backfill {
		maxSourceReleases = 100
	}

	var pending []*github.RepositoryRelease

	opt := &github.ListOptions{PerPage: maxSourceReleases}
	for len(pending) < maxSourceReleases {
		releases, resp, err := client.Repositories.ListReleases(ctx, owner, repoName, opt)
		if err != nil {
			return fmt.Errorf("failed to list releases for %s/%s: %w", owner, repoName, err)
		}

		newOnPage := false
		for _, ghRelease := range releases {
			if ghRelease.GetDraft() {
				continue
			}
			if ghRelease.GetID() > lastState.LastReleaseID {
				newOnPage = true
			}
			if ghRelease.GetID() <= lastState.LastReleaseID && !backfill {
				continue
			}
			if strings.TrimSpace(ghRelease.GetTagName()) == "" {
				continue
			}
			// A backfill revisits synced releases; it does not ingest older ones.
			if ghRelease.GetID() <= lastState.LastReleaseID {
				version := releaseVersionFromGitHubRelease(owner, repoName, ghRelease)
				if version == "" {
					version = ghRelease.GetTagName()
				}
				exists, err := releaseAlreadySynced(ctx, dbConn, state, fmt.Sprintf("%s/%s", owner, repoName), version)
				if err != nil || !exists {
					continue
				}
			}

			pending = append(pending, ghRelease)
			if len(pending) >= maxSourceReleases {
				break
			}
		}

		// Releases are listed newest first, so a page with nothing new ends it.
		// Without this a repository with no new release is read to its end.
		if resp == nil || resp.NextPage == 0 || (!newOnPage && !backfill) {
			break
		}
		opt.Page = resp.NextPage
	}

	// Newest-first: with a large backfill (or a watermark that just got
	// rewound way back by resetWatermarkOnGap), pending can be bigger than
	// what one run can comfortably get through before it's killed/rate
	// limited. Processing oldest-first risked the newest release -- the one
	// people actually look at -- always being last in line and never
	// getting reached. Processing newest-first guarantees the latest
	// release gets its SBOM synced first; older gaps still get backfilled,
	// just over however many runs it takes.
	sort.Slice(pending, func(i, j int) bool { return pending[i].GetID() > pending[j].GetID() })

	failed := false
	for _, ghRelease := range pending {
		if err := processGitHubSourceRelease(ctx, dbConn, client, token, owner, repoName, ghRelease, isPublic, state, repoMapping); err != nil {
			log.Printf("      ⚠️  source release %s/%s %s failed: %v", owner, repoName, ghRelease.GetTagName(), err)
			failed, scanIncomplete = true, true
			continue
		}

		// Only ever advance the watermark. Now that pending is processed
		// newest-first, a later (older) release succeeding after an
		// earlier (newer) one must not drag LastReleaseID backwards.
		if ghRelease.GetID() <= lastState.LastReleaseID {
			continue
		}

		version := releaseVersionFromGitHubRelease(owner, repoName, ghRelease)
		lastState = ReleaseScanState{
			LastReleaseID:   ghRelease.GetID(),
			LastPublishedAt: githubTimestampToString(ghRelease.GetPublishedAt()),
			LastTag:         ghRelease.GetTagName(),
			LastVersion:     version,
			LastScannedAt:   time.Now().UTC().Format(time.RFC3339),
			LastGapCheck:    lastState.LastGapCheck,
		}
		state.ProcessedReleases[repoKey] = lastState
		state.TouchedReleases[repoKey] = true
	}

	// A newer release may have moved the watermark past one that failed.
	if failed && lastState.LastReleaseID != 0 {
		lastState.LastGapCheck = ""
		state.ProcessedReleases[repoKey] = lastState
		state.TouchedReleases[repoKey] = true
	}

	return nil
}

func processGitHubSourceRelease(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName string, ghRelease *github.RepositoryRelease, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	tagName := ghRelease.GetTagName()
	version := releaseVersionFromGitHubRelease(owner, repoName, ghRelease)
	if version == "" {
		version = tagName
	}

	releaseName := fmt.Sprintf("%s/%s", owner, repoName)
	sourceExists := false
	if exists, err := releaseAlreadySynced(ctx, dbConn, state, releaseName, version); err != nil {
		log.Printf("      ⚠️  failed to check existing release for %s %s: %v", releaseName, version, err)
	} else {
		sourceExists = exists
	}

	var sbomBytes []byte
	var commitSHA string
	var tempDir string

	cleanupTemp := func() {
		if tempDir != "" {
			os.RemoveAll(tempDir)
		}
		cleanStereoscopeTemps()
	}
	defer cleanupTemp()

	ensureTempDir := func(prefix string) (string, error) {
		if tempDir != "" {
			return tempDir, nil
		}
		dir, err := os.MkdirTemp("", prefix)
		if err != nil {
			return "", err
		}
		tempDir = dir
		return tempDir, nil
	}

	ensureCheckout := func() error {
		if tempDir != "" {
			if _, err := os.Stat(filepath.Join(tempDir, ".git")); err == nil {
				return nil
			}
			os.RemoveAll(tempDir)
			tempDir = ""
		}

		dir, err := ensureTempDir("relscanner-release-*")
		if err != nil {
			return err
		}

		cloneURL := githubCloneURL(token, owner, repoName)
		if err := gitCloneCheckoutRef(cloneURL, tagName, dir); err != nil {
			return fmt.Errorf("failed to clone checkout tag %s: %w", tagName, err)
		}

		resolved, err := gitResolveHead(dir)
		if err != nil {
			return fmt.Errorf("failed to resolve release commit for tag %s: %w", tagName, err)
		}
		commitSHA = resolved
		return nil
	}

	resolveCommitViaAPI := func() {
		if commitSHA != "" {
			return
		}
		if resolved, err := resolveGitHubReleaseCommit(ctx, client, owner, repoName, tagName); err == nil {
			commitSHA = resolved
		} else {
			log.Printf("      ⚠️  Failed to resolve release tag %s via GitHub API: %v", tagName, err)
		}
	}

	gitURL := fmt.Sprintf("https://github.com/%s/%s", owner, repoName)

	if sourceExists {
		// Already fully processed and posted in a prior run -- skip the
		// entire SBOM cascade (asset download, Java artifact scan, full git
		// clone + Syft/cdxgen) entirely. Chart images still get checked
		// individually below, since a prior run could have died partway
		// through the image batch even after the source release itself
		// posted successfully.
		log.Printf("      ⏭️  Source release %s/%s %s already exists, skipping SBOM generation", owner, repoName, version)
		resolveCommitViaAPI()
		syncGitopsEndpoint(ctx, dbConn, owner, releaseName, version, repoMapping.GitopsEndpoint)
	} else {
		if downloaded, err := downloadGitHubReleaseSBOMAsset(ctx, client, owner, repoName, ghRelease.GetID()); err == nil && len(downloaded) > 0 {
			if cleaned, cleanErr := cleanupCycloneDXMainComponent(downloaded, owner, repoName, version); cleanErr == nil {
				sbomBytes = cleaned
			} else {
				sbomBytes = downloaded
				log.Printf("      ⚠️  release SBOM asset found but CycloneDX metadata.component cleanup failed: %v", cleanErr)
			}
			log.Printf("      ✅ Found SBOM release asset for %s/%s %s", owner, repoName, tagName)
			resolveCommitViaAPI()
		} else if err != nil {
			log.Printf("      ℹ️  No SBOM release asset for %s/%s %s: %v", owner, repoName, tagName, err)
		}

		if len(sbomBytes) == 0 {
			assetPath, assetName, err := downloadGitHubReleaseJavaArtifactAsset(ctx, client, owner, repoName, ghRelease.GetID(), ensureTempDir)
			if err == nil && assetPath != "" {
				generated, _, genErr := generateSBOMFromInput(ctx, assetPath)
				if genErr != nil {
					log.Printf("      ⚠️  Syft Java artifact SBOM generation failed for %s/%s %s asset %s: %v", owner, repoName, tagName, assetName, genErr)
				} else if cleaned, cleanErr := cleanupCycloneDXMainComponent(generated, owner, repoName, version); cleanErr != nil {
					log.Printf("      ⚠️  Java artifact SBOM generated but metadata.component cleanup failed: %v", cleanErr)
					sbomBytes = generated
				} else {
					sbomBytes = cleaned
					log.Printf("      ✅ Generated Java artifact SBOM with Syft for %s/%s %s from %s", owner, repoName, tagName, assetName)
				}
				resolveCommitViaAPI()
			} else if err != nil {
				log.Printf("      ℹ️  No Java release artifact for %s/%s %s: %v", owner, repoName, tagName, err)
			}
		}

		if len(sbomBytes) == 0 {
			if err := ensureCheckout(); err != nil {
				return err
			}

			generated, skip := generateSourceCheckoutSBOM(ctx, tempDir, owner, repoName, tagName, version)
			if skip {
				return nil
			}
			sbomBytes = generated
		}

		if err := ensureCheckout(); err != nil {
			return err
		}

		if len(sbomBytes) == 0 {
			sbomBytes = minimalCycloneDXSBOM(owner, repoName, version)
		}

		mapping := util.GetDerivedEnvMapping(make(map[string]string))
		mapping["CompName"] = releaseName
		mapping["GitRepoProject"] = repoName
		mapping["GitRepo"] = repoName
		mapping["GitOrg"] = owner
		mapping["GitCommit"] = commitSHA
		mapping["GitBranch"] = ghRelease.GetTargetCommitish()
		mapping["GitTag"] = tagName
		mapping["GitVersion"] = version
		mapping["BuildId"] = fmt.Sprintf("%d", ghRelease.GetID())
		mapping["BuildNumber"] = fmt.Sprintf("%d", ghRelease.GetID())
		mapping["BuildUrl"] = ghRelease.GetHTMLURL()
		mapping["BuildDate"] = githubTimestampToString(ghRelease.GetPublishedAt())
		mapping["GitUrl"] = gitURL
		mapping["ProjectType"] = "application"

		if repoMapping.ArtifactNamespace != "" {
			mapping["DockerRepo"] = fmt.Sprintf("%s/%s", repoMapping.ArtifactNamespace, repoName)
		}

		if commitSHA != "" {
			gitMeta := collectGitScanMetadata(tempDir, commitSHA)
			applyGitScanMetadata(mapping, gitMeta)
		}

		release := buildRelease(mapping, "application", isPublic)
		populateContentSha(release)

		attachScorecard(release)

		sbomObj := model.NewSBOM()
		sbomObj.Content = json.RawMessage(sbomBytes)
		req := model.ReleaseWithSBOM{ProjectRelease: *release, SBOM: *sbomObj}

		if err := postRelease(serverURL, req); err != nil {
			return err
		}
		markReleaseSynced(state, releaseName, version)
		syncGitopsEndpoint(ctx, dbConn, owner, releaseName, version, repoMapping.GitopsEndpoint)

		log.Printf("      🚀 Source release %s/%s %s synced (SHA: %s)", owner, repoName, version, release.ContentSha)
	}

	chartRef := commitSHA
	if chartRef == "" {
		chartRef = tagName
	}
	chartDirs, chartErr := downloadGitHubReleaseHelmChartAssets(ctx, client, owner, repoName, ghRelease.GetID(), chartRef, ensureTempDir)
	if chartErr != nil {
		log.Printf("      ℹ️  No Helm chart release asset for %s/%s %s: %v", owner, repoName, tagName, chartErr)
		return nil
	}

	syncChartImages(ctx, dbConn, state, chartDirs, releaseName, version, owner, repoName, gitURL, commitSHA, isPublic, repoMapping)

	return nil
}

// generateSourceCheckoutSBOM generates the source SBOM for a repository
// checked out at tempDir (cdxgen for C/C++ trees, Syft otherwise). skip is
// true when the tree exceeds the SBOM file gate and the release must not be
// posted. An empty SBOM with skip=false means generation failed.
func generateSourceCheckoutSBOM(ctx context.Context, tempDir, owner, repoName, tagName, version string) (sbomBytes []byte, skip bool) {
	// Too many files to scan safely (isCCppRepo reads every file and
	// cdxgen/Syft hold the tree in memory -- torvalds/linux OOM-kills
	// the 1Gi job and starves every later repo). Skip the release
	// entirely rather than posting an empty SBOM, which the UI would
	// show as "no known vulnerabilities" for a repo never scanned.
	if tooBig, fileCount, gateErr := exceedsSBOMFileGate(tempDir); gateErr != nil {
		log.Printf("      ⚠️  could not count files for %s/%s %s, scanning anyway: %v", owner, repoName, tagName, gateErr)
	} else if tooBig {
		log.Printf("      ⏭️  skipping SBOM for %s/%s %s: %d tracked files exceeds limit of %d (set RELSCANNER_MAX_SBOM_FILES to change)", owner, repoName, tagName, fileCount, maxSBOMFiles())
		return nil, true
	}

	if pythonProject(tempDir) {
		generated, err := generatePythonSBOM(ctx, tempDir, owner, repoName, version)
		if errors.Is(err, errNotOnPyPI) {
			pypiIsPending = true
			return nil, false
		}
		if err == nil {
			return generated, false
		}
		log.Printf("      ⚠️  Python resolution failed for %s/%s %s, scanning the source instead: %v", owner, repoName, tagName, err)
	}

	if isCCppRepo(tempDir) {
		generated, err := generateCdxgenSBOM(tempDir)
		if err != nil {
			log.Printf("      ⚠️  cdxgen C/C++ SBOM generation failed for %s/%s %s: %v", owner, repoName, tagName, err)
		} else if cleaned, cleanErr := cleanupCycloneDXMainComponent(generated, owner, repoName, version); cleanErr != nil {
			log.Printf("      ⚠️  cdxgen SBOM generated but metadata.component cleanup failed: %v", cleanErr)
			sbomBytes = generated
		} else {
			sbomBytes = cleaned
			log.Printf("      ✅ Generated C/C++ SBOM with cdxgen for %s/%s %s", owner, repoName, tagName)
		}
	} else {
		generated, _, err := generateSBOMFromInput(ctx, tempDir)
		if err != nil {
			log.Printf("      ⚠️  Syft source SBOM generation failed for %s/%s %s: %v", owner, repoName, tagName, err)
		} else if cleaned, cleanErr := cleanupCycloneDXMainComponent(generated, owner, repoName, version); cleanErr != nil {
			log.Printf("      ⚠️  Syft SBOM generated but metadata.component cleanup failed: %v", cleanErr)
			sbomBytes = generated
		} else {
			sbomBytes = cleaned
			log.Printf("      ✅ Generated source SBOM with Syft for %s/%s %s", owner, repoName, tagName)
		}
	}

	return sbomBytes, false
}

// generatePythonSBOM scans the resolved requirements of a Python project.
func generatePythonSBOM(ctx context.Context, srcDir, owner, repoName, version string) ([]byte, error) {
	workDir, err := os.MkdirTemp("", "relscanner-py-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(workDir)

	commitTime := gitOutput(srcDir, "log", "-1", "--format=%cI")
	requirements, err := resolvePython(ctx, srcDir, workDir, owner, repoName, version, commitTime, waitForPyPI)
	if err != nil {
		return nil, err
	}
	generated, _, err := generateSBOMFromInput(ctx, requirements)
	if err != nil {
		return nil, err
	}
	return cleanupCycloneDXMainComponent(generated, owner, repoName, version)
}

func isSBOMReleaseAsset(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}

	hasSBOMName := strings.Contains(n, "sbom") ||
		strings.Contains(n, "cyclonedx") ||
		strings.Contains(n, "cdx") ||
		strings.Contains(n, "spdx")

	hasSBOMExt := strings.HasSuffix(n, ".json") ||
		strings.HasSuffix(n, ".xml") ||
		strings.HasSuffix(n, ".spdx") ||
		strings.HasSuffix(n, ".spdx.json") ||
		strings.HasSuffix(n, ".zip")

	return hasSBOMName && hasSBOMExt
}

func downloadGitHubReleaseSBOMAsset(ctx context.Context, client *github.Client, owner, repoName string, releaseID int64) ([]byte, error) {
	assets, _, err := client.Repositories.ListReleaseAssets(ctx, owner, repoName, releaseID, &github.ListOptions{PerPage: 100})
	if err != nil {
		return nil, err
	}

	for _, asset := range assets {
		name := asset.GetName()
		if !isSBOMReleaseAsset(name) {
			continue
		}

		rc, _, err := client.Repositories.DownloadReleaseAsset(ctx, owner, repoName, asset.GetID(), http.DefaultClient)
		if err != nil {
			return nil, fmt.Errorf("failed to download release asset %s: %w", name, err)
		}
		defer rc.Close()

		content, err := io.ReadAll(rc)
		if err != nil {
			return nil, fmt.Errorf("failed to read release asset %s: %w", name, err)
		}

		if strings.HasSuffix(strings.ToLower(name), ".zip") {
			return unzipFirstJSON(content)
		}
		return content, nil
	}

	return nil, fmt.Errorf("no SBOM release asset found")
}

func isJavaReleaseArtifactAsset(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}

	if strings.Contains(n, "-sources.") ||
		strings.Contains(n, "-javadoc.") ||
		strings.Contains(n, "-tests.") ||
		strings.Contains(n, "-test.") ||
		strings.Contains(n, "source") {
		return false
	}

	return strings.HasSuffix(n, ".war") ||
		strings.HasSuffix(n, ".ear") ||
		strings.HasSuffix(n, ".hpi") ||
		strings.HasSuffix(n, ".jpi") ||
		strings.HasSuffix(n, ".jar")
}

func javaReleaseArtifactRank(name string) int {
	n := strings.ToLower(strings.TrimSpace(name))

	switch {
	case strings.HasSuffix(n, ".war"):
		return 0
	case strings.HasSuffix(n, ".ear"):
		return 1
	case strings.HasSuffix(n, ".hpi") || strings.HasSuffix(n, ".jpi"):
		return 2
	case strings.HasSuffix(n, ".jar"):
		return 3
	default:
		return 99
	}
}

func downloadGitHubReleaseJavaArtifactAsset(
	ctx context.Context,
	client *github.Client,
	owner string,
	repoName string,
	releaseID int64,
	ensureTempDir func(prefix string) (string, error),
) (string, string, error) {
	assets, _, err := client.Repositories.ListReleaseAssets(ctx, owner, repoName, releaseID, &github.ListOptions{PerPage: 100})
	if err != nil {
		return "", "", err
	}

	var candidates []*github.ReleaseAsset
	for _, asset := range assets {
		if isJavaReleaseArtifactAsset(asset.GetName()) {
			candidates = append(candidates, asset)
		}
	}

	if len(candidates) == 0 {
		return "", "", fmt.Errorf("no Java artifact release asset found")
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		ri := javaReleaseArtifactRank(candidates[i].GetName())
		rj := javaReleaseArtifactRank(candidates[j].GetName())
		if ri != rj {
			return ri < rj
		}
		return candidates[i].GetSize() > candidates[j].GetSize()
	})

	asset := candidates[0]
	name := asset.GetName()

	rc, _, err := client.Repositories.DownloadReleaseAsset(ctx, owner, repoName, asset.GetID(), http.DefaultClient)
	if err != nil {
		return "", name, fmt.Errorf("failed to download Java release asset %s: %w", name, err)
	}
	defer rc.Close()

	dir, err := ensureTempDir("relscanner-release-asset-*")
	if err != nil {
		return "", name, err
	}

	assetPath := filepath.Join(dir, filepath.Base(name))
	out, err := os.Create(assetPath)
	if err != nil {
		return "", name, fmt.Errorf("failed to create temp Java release asset %s: %w", name, err)
	}
	defer out.Close()

	if _, err := io.Copy(out, rc); err != nil {
		return "", name, fmt.Errorf("failed to write temp Java release asset %s: %w", name, err)
	}

	return assetPath, name, nil
}

func isHelmChartArchiveAsset(assetName string) bool {
	n := strings.ToLower(strings.TrimSpace(assetName))
	return strings.HasSuffix(n, ".tgz") || strings.HasSuffix(n, ".tar.gz")
}

// downloadGitHubReleaseHelmChartAssets downloads every .tgz/.tar.gz asset
// attached to a release, extracts each one, and returns the directory of
// every extracted archive that turns out to actually be a Helm chart (i.e.
// contains a Chart.yaml). Archives that aren't Helm charts (e.g. a generic
// build tarball) are extracted then simply skipped -- cheap to check via
// Chart.yaml, no point guessing from the filename alone.
//
// Nothing is downloaded, and no error returned, when the repository has no
// Chart.yaml at ref (the release's commit or tag).
func downloadGitHubReleaseHelmChartAssets(
	ctx context.Context,
	client *github.Client,
	owner, repoName string,
	releaseID int64,
	ref string,
	ensureTempDir func(prefix string) (string, error),
) ([]string, error) {
	assets, _, err := client.Repositories.ListReleaseAssets(ctx, owner, repoName, releaseID, &github.ListOptions{PerPage: 100})
	if err != nil {
		return nil, err
	}

	var archiveAssets []*github.ReleaseAsset
	for _, asset := range assets {
		if isHelmChartArchiveAsset(asset.GetName()) {
			archiveAssets = append(archiveAssets, asset)
		}
	}
	if len(archiveAssets) == 0 {
		return nil, fmt.Errorf("no .tgz/.tar.gz release asset found")
	}

	inRepo, err := repoMayHaveHelmChart(ctx, client, owner, repoName, ref)
	if err != nil {
		return nil, err
	}
	if !inRepo {
		log.Printf("      ⏭️  no Chart.yaml in %s/%s, skipping %d release archive(s)", owner, repoName, len(archiveAssets))
		return nil, nil
	}

	var chartDirs []string
	failed := 0 // archives that could not be checked for a chart
	for _, asset := range archiveAssets {
		assetName := asset.GetName()

		rc, _, err := client.Repositories.DownloadReleaseAsset(ctx, owner, repoName, asset.GetID(), http.DefaultClient)
		if err != nil {
			log.Printf("      ⚠️  failed to download release asset %s: %v", assetName, err)
			failed++
			continue
		}

		dir, err := ensureTempDir("relscanner-release-asset-*")
		if err != nil {
			rc.Close()
			return chartDirs, err
		}

		archiveBase := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(assetName), ".tgz"), ".tar.gz")
		extractDir := filepath.Join(dir, "helm-chart-"+archiveBase)

		extractErr := extractTarGz(rc, extractDir)
		rc.Close()
		if extractErr != nil {
			log.Printf("      ⚠️  failed to extract release asset %s: %v", assetName, extractErr)
			failed++
			continue
		}

		if chartDir, ok := findHelmChartDir(extractDir); ok {
			chartDirs = append(chartDirs, chartDir)
		}
	}

	// Archives that are not charts are normal. Only report an error, so the
	// release is retried, when one could not be checked.
	if len(chartDirs) == 0 && failed > 0 {
		return nil, fmt.Errorf("no Helm chart found, and %d of %d release archive(s) could not be checked", failed, len(archiveAssets))
	}
	return chartDirs, nil
}

// repoMayHaveHelmChart looks for a Chart.yaml in the repository's file list at
// ref. GitHub truncates the list of very large repositories, in which case a
// chart cannot be ruled out.
func repoMayHaveHelmChart(ctx context.Context, client *github.Client, owner, repoName, ref string) (bool, error) {
	tree, _, err := client.Git.GetTree(ctx, owner, repoName, neturl.PathEscape(ref), true)
	if err != nil {
		return false, fmt.Errorf("failed to list files of %s/%s at %s: %w", owner, repoName, ref, err)
	}
	for _, entry := range tree.Entries {
		if entry.GetType() == "blob" && strings.EqualFold(path.Base(entry.GetPath()), "Chart.yaml") {
			return true, nil
		}
	}
	return tree.GetTruncated(), nil
}

// extractTarGz extracts a gzip-compressed tar stream to dest, guarding
// against path traversal ("zip-slip") from malicious archive entries.
func extractTarGz(r io.Reader, dest string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	cleanDest := filepath.Clean(dest)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		target := filepath.Join(cleanDest, filepath.Clean(hdr.Name))
		if target != cleanDest && !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("tar entry %q escapes destination directory", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			out.Close()
		}
	}
}

// findHelmChartDir searches an extracted archive for a Chart.yaml and
// returns the directory containing it -- that directory is the chart root
// `helm template` should be pointed at, regardless of how deeply the
// archive nests it (e.g. "<archive>/<chartname>/Chart.yaml").
func findHelmChartDir(root string) (string, bool) {
	var found string
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if !d.IsDir() && strings.EqualFold(d.Name(), "Chart.yaml") {
			found = filepath.Dir(path)
			return filepath.SkipAll
		}
		return nil
	})
	return found, found != ""
}

// runHelmTemplateImages renders a chart via the Helm Go SDK (the same code
// path the `helm template` CLI command itself uses) and extracts every
// container image reference from the rendered manifests. Rendering
// in-process avoids depending on a `helm` binary being present in the
// container image.
func runHelmTemplateImages(chartDir string) ([]chartImage, error) {
	manifest, err := renderHelmChartManifest(chartDir)
	if err != nil {
		return nil, err
	}
	var images []chartImage
	for _, img := range extractImagesFromManifest([]byte(manifest)) {
		if strings.Contains(img.Image, helmPlaceholderValue) {
			log.Printf("      ⏭️  skipping image %s: built from a defaulted helm value", img.Image)
			continue
		}
		images = append(images, img)
	}
	return images, nil
}

// maxHelmDefaultRetries bounds how many missing values are defaulted for one chart.
const maxHelmDefaultRetries = 25

// helmNilValueRe matches the template error Helm raises when a chart reads a
// value under a map that was never defined, e.g.
//
//	executing "DeployHubProject/charts/relscanner-job/templates/cronjob.yaml"
//	at <.Values.global.github.appName>: nil pointer evaluating interface {}.appName
var helmNilValueRe = regexp.MustCompile(`executing "([^"]+)" at <\.Values\.([A-Za-z0-9_.]+)>:\s+nil pointer evaluating interface \{\}\.([A-Za-z0-9_]+)`)

// helmRequiredValueRe matches the error a chart raises on purpose (the Helm
// `required` / `fail` functions) when a value it needs is not set, e.g.
//
//	execution error at (DeployHubProject/charts/ortelius/templates/secret.yaml:3:17):
//	ERROR: .Values.rbac_repo is required for security and must be explicitly set.
var helmRequiredValueRe = regexp.MustCompile(`execution error at \(([^:)]+):\d+:\d+\):[^\n]*?\.Values\.([A-Za-z0-9_.]+)`)

// helmPlaceholderValue is what every missing value is set to. The render only
// exists to discover the chart's images, so the value itself does not matter,
// but it must be non-empty (`required` rejects "") and recognisable: an image
// reference built from a defaulted value (e.g. "XXX:XXX") is dropped by
// runHelmTemplateImages instead of being scanned as a real image.
const helmPlaceholderValue = "XXX"

// helmSubchartRe pulls the subchart names out of a template path such as
// "root/charts/sub/charts/subsub/templates/x.yaml".
var helmSubchartRe = regexp.MustCompile(`/charts/([^/]+)`)

// renderHelmChartManifest renders a chart like `helm template`, but defaults
// values the chart reads without defining instead of failing.
//
// Charts scanned here are rendered with no values file of our own, so a
// template that reads e.g. .Values.global.github.appName (where nothing defines
// global.github) fails with "nil pointer evaluating interface {}.appName" and
// every image in the chart is lost. When that happens the missing path is
// set to helmPlaceholderValue and the chart is rendered again, up to
// maxHelmDefaultRetries times. Both nil-pointer errors and
// "<.Values.x> is required" errors raised by `required`/`fail` are handled. Values the chart defines are never overridden,
// and any other kind of error is returned unchanged.
func renderHelmChartManifest(chartDir string) (string, error) {
	defaults := map[string]interface{}{}
	var lastErr error
	for attempt := 0; attempt <= maxHelmDefaultRetries; attempt++ {
		manifest, err := renderHelmChartOnce(chartDir, defaults)
		if err == nil {
			return manifest, nil
		}
		lastErr = err

		path, ok := missingHelmValue(err)
		if !ok || !setHelmValueDefault(defaults, path) {
			break
		}
		log.Printf("      ℹ️  helm template: defaulting missing value %s=%q for %s", strings.Join(path, "."), helmPlaceholderValue, filepath.Base(chartDir))
	}
	return "", lastErr
}

// helmMissingValueError is a render failure whose missing value was recovered
// from the template source (see helmValuePathFromTemplate); path is the value's
// location from the root chart's values.
type helmMissingValueError struct {
	path []string
	err  error
}

func (e *helmMissingValueError) Error() string { return e.err.Error() }
func (e *helmMissingValueError) Unwrap() error { return e.err }

// helmTemplateLocRe captures the "<template>:<line>:<col>" position Helm
// prints before `executing "<template>"`, e.g.
//
//	DeployHubProject/charts/ortelius/templates/secret.yaml:22:52
//	  executing "DeployHubProject/charts/ortelius/templates/secret.yaml" at <b64enc>:
//	    invalid value; expected string
var helmTemplateLocRe = regexp.MustCompile(`:(\d+):(\d+)\s+executing "([^"]+)"`)

// helmBadValueTypeRe matches the errors a template function raises when it is
// handed a missing (nil) value instead of the type it needs.
var helmBadValueTypeRe = regexp.MustCompile(`invalid value; expected \w+|wrong type for value; expected \w+; got`)

// helmValueRefRe matches a ".Values.a.b.c" reference in template source.
var helmValueRefRe = regexp.MustCompile(`\.Values((?:\.[A-Za-z0-9_]+)+)`)

// helmValuePathFromTemplate finds the value behind an error like
// `b64enc: invalid value; expected string`, which does not say which value was
// missing. It reads the failing template line from the loaded chart (subcharts
// included, even when packaged as .tgz) and takes the last ".Values.x"
// reference before the error column.
func helmValuePathFromTemplate(root *chartv2.Chart, err error) ([]string, bool) {
	msg := err.Error()
	if !helmBadValueTypeRe.MatchString(msg) {
		return nil, false
	}
	m := helmTemplateLocRe.FindStringSubmatch(msg)
	if m == nil {
		return nil, false
	}
	lineNo, _ := strconv.Atoi(m[1])
	col, _ := strconv.Atoi(m[2])
	tmplName := m[3]

	src, ok := findHelmTemplate(root, root.Name(), tmplName)
	if !ok {
		return nil, false
	}
	lines := strings.Split(string(src), "\n")
	if lineNo < 1 || lineNo > len(lines) {
		return nil, false
	}
	line := lines[lineNo-1]

	var ref string
	for _, loc := range helmValueRefRe.FindAllStringSubmatchIndex(line, -1) {
		if loc[0] <= col {
			ref = line[loc[2]:loc[3]]
		}
	}
	parts := strings.Split(strings.TrimPrefix(ref, "."), ".")
	if ref == "" || len(parts) == 0 {
		return nil, false
	}
	return helmValuePath(tmplName, parts), true
}

// findHelmTemplate returns the source of the template Helm calls tmplName
// ("<root>/charts/<sub>/templates/<file>"), searching the chart and its
// dependencies.
func findHelmTemplate(c *chartv2.Chart, prefix, tmplName string) ([]byte, bool) {
	for _, f := range c.Templates {
		if prefix+"/"+f.Name == tmplName {
			return f.Data, true
		}
	}
	for _, dep := range c.Dependencies() {
		if data, ok := findHelmTemplate(dep, prefix+"/charts/"+dep.Name(), tmplName); ok {
			return data, true
		}
	}
	return nil, false
}

// missingHelmValue extracts, from a Helm template error, the path of the value
// the chart needs, as seen from the root chart's values. Two kinds of error are
// recognised:
//   - nil pointer evaluating interface {}.x (the value's parent map was never
//     defined)
//   - an `execution error ... .Values.x ...` raised by `required`/`fail`
//   - a function given a missing value (e.g. b64enc: "invalid value; expected
//     string"), which does not name the value; renderHelmChartOnce recovers it
//     from the template source and returns a helmMissingValueError
//
// "global" values are shared; every other path is prefixed with the subchart
// names found in the template path (a subchart reads its own values under its
// chart name).
func missingHelmValue(err error) ([]string, bool) {
	var mv *helmMissingValueError
	if errors.As(err, &mv) {
		return mv.path, true
	}
	msg := err.Error()
	if m := helmNilValueRe.FindStringSubmatch(msg); m != nil {
		parts := strings.Split(m[2], ".")
		if len(parts) < 2 || parts[len(parts)-1] != m[3] {
			return nil, false
		}
		return helmValuePath(m[1], parts), true
	}
	if m := helmRequiredValueRe.FindStringSubmatch(msg); m != nil {
		valuePath := strings.Trim(m[2], ".")
		if valuePath == "" {
			return nil, false
		}
		return helmValuePath(m[1], strings.Split(valuePath, ".")), true
	}
	return nil, false
}

// helmValuePath turns a value path read inside a template into a path from the
// root chart's values, prefixing the subchart names in the template path.
func helmValuePath(tmplPath string, parts []string) []string {
	if parts[0] == "global" {
		return parts
	}
	var path []string
	if i := strings.Index(tmplPath, "/templates/"); i >= 0 {
		for _, sub := range helmSubchartRe.FindAllStringSubmatch(tmplPath[:i], -1) {
			path = append(path, sub[1])
		}
	}
	return append(path, parts...)
}

// setHelmValueDefault sets path to helmPlaceholderValue in defaults, creating
// the maps on the way. It reports false when the value was already set, so the
// caller stops retrying a default that did not help.
func setHelmValueDefault(defaults map[string]interface{}, path []string) bool {
	cur := defaults
	for _, key := range path[:len(path)-1] {
		next, ok := cur[key].(map[string]interface{})
		if !ok {
			next = map[string]interface{}{}
			cur[key] = next
		}
		cur = next
	}
	leaf := path[len(path)-1]
	if _, exists := cur[leaf]; exists {
		return false
	}
	cur[leaf] = helmPlaceholderValue
	return true
}

// mergeMissingValues copies src into dst without overriding anything dst
// already defines; maps present on both sides are merged recursively. The one
// exception is a value dst defines as an empty string: charts often ship blank
// placeholders for secrets (e.g. arangodb_pass: "") that their `required` checks
// then reject, so a non-empty default replaces it.
func mergeMissingValues(dst, src map[string]interface{}) {
	for k, sv := range src {
		dv, ok := dst[k]
		if !ok || dv == nil {
			dst[k] = sv
			continue
		}
		if ds, isStr := dv.(string); isStr && ds == "" {
			if ss, srcIsStr := sv.(string); srcIsStr && ss != "" {
				dst[k] = ss
			}
			continue
		}
		dm, dIsMap := dv.(map[string]interface{})
		sm, sIsMap := sv.(map[string]interface{})
		if dIsMap && sIsMap {
			mergeMissingValues(dm, sm)
		}
	}
}

// renderHelmChartOnce loads a chart from disk and renders it exactly
// like `helm template <chartDir>` would -- action.DryRunClient means no
// Kubernetes cluster is contacted and nothing is installed; Helm just
// computes default capabilities and coalesces the chart's own values.yaml
// (no --set/-f overrides, matching plain `helm template` with no extra
// flags) before executing the chart's templates.
func renderHelmChartOnce(chartDir string, defaults map[string]interface{}) (string, error) {
	chartRequested, err := loader.Load(chartDir)
	if err != nil {
		return "", fmt.Errorf("failed to load chart %s: %w", chartDir, err)
	}

	// Fill in defaults for values the chart's own values.yaml leaves undefined
	// (see renderHelmChartManifest); values the chart does define are kept.
	vals := chartRequested.Values
	if vals == nil {
		vals = map[string]interface{}{}
	}
	mergeMissingValues(vals, defaults)

	settings := cli.New()
	actionConfig := new(action.Configuration)
	// "memory" storage driver + DryRunClient below means no Kubernetes API
	// calls are ever made -- this stays entirely local. Unlike Helm v3,
	// Init() no longer takes a debug-log callback param.
	if err := actionConfig.Init(settings.RESTClientGetter(), settings.Namespace(), "memory"); err != nil {
		return "", fmt.Errorf("failed to init helm action config for %s: %w", chartDir, err)
	}

	client := action.NewInstall(actionConfig)
	// Helm v4 replaced the old DryRun bool + ClientOnly bool pair with a
	// single DryRunStrategy enum; DryRunClient is the local-only-render
	// equivalent of v3's DryRun=true, ClientOnly=true.
	client.DryRunStrategy = action.DryRunClient
	client.Replace = true
	client.IncludeCRDs = true
	client.ReleaseName = "relscanner-job"
	client.Namespace = "default"
	// We're scanning arbitrary third-party charts with no real values file
	// of our own -- reject only on genuine template failures (missing
	// `required` values, nil derefs), not on values.schema.json strictness
	// about fields we were never going to supply.
	client.DisableOpenAPIValidation = true

	// Run's return type is release.Releaser (an alias for `any` in v4, to
	// support multiple release schema versions), so the concrete type has
	// to be asserted before .Manifest is reachable.
	rel, err := client.Run(chartRequested, vals)
	if err != nil {
		renderErr := fmt.Errorf("failed to render chart %s: %w", chartDir, err)
		// Some failures do not name the value (e.g. "b64enc: invalid value;
		// expected string"); recover it from the template source.
		if path, ok := helmValuePathFromTemplate(chartRequested, err); ok {
			return "", &helmMissingValueError{path: path, err: renderErr}
		}
		return "", renderErr
	}
	rendered, ok := rel.(*helmrelease.Release)
	if !ok || rendered == nil {
		return "", fmt.Errorf("unexpected release type rendering chart %s", chartDir)
	}
	return rendered.Manifest, nil
}

// imageLineRe matches any "image: <ref>" line in rendered Kubernetes YAML,
// regardless of which Kind or container/initContainer it belongs to.
var imageLineRe = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*['"]?([^'"\s]+)['"]?\s*$`)

func extractImagesFromManifest(manifest []byte) []chartImage {
	seen := make(map[string]bool)
	var images []chartImage
	chart := ""
	for _, line := range strings.Split(string(manifest), "\n") {
		// Helm starts every rendered document with its template's path.
		if source, ok := strings.CutPrefix(line, "# Source: "); ok {
			chart = chartPath(strings.TrimSpace(source))
			continue
		}
		m := imageLineRe.FindStringSubmatch(line)
		if m == nil || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		images = append(images, chartImage{Image: m[1], Chart: chart})
	}
	return images
}

// postImageSBOMRelease builds an SBOM for a container image referenced by a
// Helm chart (same OCI-attestation -> Cosign -> Syft -> minimal cascade used
// for every other image SBOM in this scanner) and posts it as its own
// release, separate from the chart's own source release, so each image gets
// independent CVE matching.
// postImageSBOMRelease intentionally does NOT apply repoMapping.ArtifactNamespace
// to this release's DockerRepo -- see the imgOrg comment below: a chart can
// reference images published under several different orgs, so the image's
// own registry namespace is always the correct DockerRepo, not the chart
// repo's mapped namespace. repoMapping.GitopsEndpoint IS applied, though:
// these image releases are the actual gitops-deployed artifacts, so they're
// what should be linked to the mapped runtime endpoint.
func postImageSBOMRelease(ctx context.Context, dbConn database.DBConnection, state *ScannerState, imageRef, sourceOwner, sourceRepoName, sourceGitURL, sourceCommit string, isPublic bool, repoMapping model.RepoMapping) (releaseDependency, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return releaseDependency{}, fmt.Errorf("invalid image reference %q: %w", imageRef, err)
	}

	// CompName must carry the "org/name" shape every other release in this
	// file uses (see processGitHubSourceRelease / processWorkflowScanTarget:
	// CompName = "owner/repo"). It's tempting to use the chart's own
	// sourceOwner for the org half, but that's wrong: a single chart
	// (owned by e.g. DeployHubProject) legitimately references images
	// published under several different orgs (quay.io/ortelius/..,
	// quay.io/deployhub/..). The org half has to come from the image's OWN
	// registry namespace, not the chart repo that happens to reference it
	// -- falling back to sourceOwner only if the image ref genuinely has no
	// separable namespace of its own.
	imgOrg := resolveImageOrg(dockerImageOrg(imageRef), sourceOwner)
	compName := fmt.Sprintf("%s/%s", imgOrg, dockerImageBasename(imageRef))
	dockerTag := ref.Identifier()
	dep := releaseDependency{Name: compName, Version: util.CleanVersion(dockerTag), Image: imageRef}

	// Cheap DB check before any of the expensive work below (docker pull,
	// Syft/cdxgen scan, cosign/OCI attestation lookups). A chart can
	// reference 10+ images per release; without this, every 15-minute scan
	// redid every image's full pull-and-scan even though nothing about that
	// image/tag had changed since the last successful sync -- and if the
	// process gets OOMKilled partway through a batch (as this one has been),
	// the images already synced before the crash get redone too, since the
	// in-memory watermark for that never made it to a save point.
	if exists, err := releaseAlreadySynced(ctx, dbConn, state, compName, dockerTag); err != nil {
		log.Printf("      ⚠️  failed to check existing release for %s %s: %v", compName, dockerTag, err)
	} else if exists {
		log.Printf("      ⏭️  Chart image release %s already exists, skipping SBOM generation", imageRef)
		// The SBOM is not rebuilt, but the git repo (from the image's own labels)
		// and the OpenSSF scorecard are re-fetched and written to the release.
		refreshChartImageRelease(ctx, dbConn, imageRef, compName, dockerTag)
		syncGitopsEndpoint(ctx, dbConn, sourceOwner, compName, dockerTag, repoMapping.GitopsEndpoint)
		dep.Digest = storedDockerSha(ctx, dbConn, compName, dockerTag)
		return dep, nil
	}

	var sbomBytes []byte
	var dockerSHA string

	if extracted, err := extractSBOMFromImage(imageRef); err == nil {
		sbomBytes = extracted
	}
	if len(sbomBytes) == 0 {
		generated, sha, err := generateSBOMFromInput(ctx, imageRef)
		if err == nil {
			sbomBytes = generated
			dockerSHA = sha
		}
	}
	if len(sbomBytes) == 0 {
		if holdUnscannedImages {
			return dep, fmt.Errorf("could not scan %s", imageRef)
		}
		sbomBytes = minimalImageSBOM(imageRef)
	}
	if dockerSHA == "" {
		dockerSHA = resolveDockerImageDigest(imageRef)
	}

	// The git repo/commit for an image release must come from the image itself
	// (its OCI labels), NOT from the parent chart that merely references it: a
	// chart in one repo routinely deploys images built from several other
	// repos. Only when the image carries no usable repo label do we fall back
	// to the chart's repo, which is the best we can say about its origin.
	gitOrg, gitRepo, gitURL, gitCommit := sourceOwner, sourceRepoName, sourceGitURL, sourceCommit
	if details, labelErr := extractImageLabels(imageRef); labelErr != nil {
		log.Printf("      ⚠️  could not read OCI labels for %s, using chart repo %s for git url: %v", imageRef, sourceGitURL, labelErr)
	} else if labelURL, labelOrg, labelRepo := gitRepoFromImageLabels(details); labelURL != "" {
		gitOrg, gitRepo, gitURL = labelOrg, labelRepo, labelURL
		// The revision label describes the image's own repo, so it replaces the
		// chart's commit. If it is absent, the chart's commit would be wrong for
		// this repo; leave it empty and rely on the image digest as ContentSha,
		// except when no digest is available (the backend rejects a release with
		// no ContentSha), where the chart's commit is kept as a last resort.
		gitCommit = strings.TrimSpace(details.Revision)
		if gitCommit == "" && dockerSHA == "" {
			gitCommit = sourceCommit
		}
		log.Printf("      🔗 Using git repo from image labels for %s: %s", imageRef, labelURL)
	} else {
		log.Printf("      ℹ️  no usable git repo label on %s, using chart repo %s", imageRef, sourceGitURL)
	}

	mapping := util.GetDerivedEnvMapping(make(map[string]string))
	mapping["CompName"] = compName
	mapping["DockerRepo"] = ref.Context().Name()
	mapping["DockerTag"] = dockerTag
	mapping["DockerSha"] = dockerSHA
	mapping["ProjectType"] = "container"
	mapping["GitOrg"] = gitOrg
	mapping["GitRepoProject"] = gitRepo
	mapping["GitRepo"] = gitRepo
	mapping["GitUrl"] = gitURL
	mapping["GitCommit"] = gitCommit

	dep.Digest = dockerSHA

	release := buildRelease(mapping, "container", isPublic)
	populateContentSha(release)
	attachScorecard(release)

	sbomObj := model.NewSBOM()
	sbomObj.Content = json.RawMessage(sbomBytes)
	req := model.ReleaseWithSBOM{ProjectRelease: *release, SBOM: *sbomObj}

	if err := postRelease(serverURL, req); err != nil {
		return dep, err
	}
	markReleaseSynced(state, compName, dockerTag)
	syncGitopsEndpoint(ctx, dbConn, sourceOwner, compName, dockerTag, repoMapping.GitopsEndpoint)

	log.Printf("      🚀 Chart image release %s synced (SHA: %s)", imageRef, release.ContentSha)
	return dep, nil
}

// qualifyGitopsEndpoint turns the endpoint name a user mapped a repo to into
// the "<org>/<endpoint>" form stored in the endpoint collection, so the
// endpoint is listed under the repo's org instead of the default "library"
// org. A bare "dh-prod" becomes "<owner>/dh-prod"; a value that already has an
// org ("org/dh-prod") is kept as-is.
func qualifyGitopsEndpoint(owner, endpoint string) string {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" || strings.Contains(endpoint, "/") {
		return endpoint
	}
	return fmt.Sprintf("%s/%s", owner, endpoint)
}

// ensureEndpoint creates the endpoint unless one with the same name already
// exists. Endpoint documents get an auto-generated _key and `name` has no
// unique index, so a plain CreateDocument adds a duplicate on every call; the
// endpoint may also already exist from a real cluster sync.
func ensureEndpoint(ctx context.Context, dbConn database.DBConnection, endpoint *model.Endpoint) error {
	cursor, err := dbConn.Database.Query(ctx, `FOR e IN endpoint FILTER e.name == @name LIMIT 1 RETURN 1`, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": endpoint.Name},
	})
	if err != nil {
		return err
	}
	exists := cursor.HasMore()
	cursor.Close()
	if exists {
		return nil
	}
	_, err = dbConn.Collections["endpoint"].CreateDocument(ctx, endpoint)
	return err
}

// gitopsSyncExists reports whether the release is already linked to the endpoint.
func gitopsSyncExists(ctx context.Context, dbConn database.DBConnection, endpointName, releaseName, releaseVersion string) (bool, error) {
	query := `FOR s IN sync FILTER s.endpoint_name == @endpoint && s.release_name == @release && s.release_version == @version LIMIT 1 RETURN 1`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"endpoint": endpointName, "release": releaseName, "version": releaseVersion},
	})
	if err != nil {
		return false, err
	}
	defer cursor.Close()
	return cursor.HasMore(), nil
}

// syncGitopsEndpoint links a release to the runtime endpoint the user mapped
// this repo to on the welcome page (RepoMapping.GitopsEndpoint: a bare endpoint
// name, or "<org>/<endpoint>"). The endpoint is qualified with the repo owner
// as its org -- the same Endpoint+Sync shape a real cluster sync produces -- so
// gitops repos show up correlated with where they actually run.
// Idempotent: safe to call on every scan cycle, it only creates the sync record
// when the release is not linked to the endpoint yet. No-op when the endpoint
// or release version is empty, so callers can pass it unconditionally.
func syncGitopsEndpoint(ctx context.Context, dbConn database.DBConnection, owner, releaseName, releaseVersion, gitopsEndpoint string) {
	endpointName := qualifyGitopsEndpoint(owner, gitopsEndpoint)
	if endpointName == "" || releaseVersion == "" {
		return
	}
	// Sync records must carry the version exactly as the backend stores the
	// release (branch prefix stripped), otherwise the endpoint can't join the
	// sync record to its release.
	releaseVersion = util.CleanVersion(releaseVersion)

	endpoint := model.NewEndpoint()
	endpoint.Name = endpointName
	endpoint.EndpointType = model.EndpointTypeCluster
	endpoint.Environment = "production"
	endpoint.ParseAndSetNameComponents()
	// Create it only once: the endpoint may already exist from a real cluster
	// sync (Synced Endpoints) or a previous scan cycle.
	if err := ensureEndpoint(ctx, dbConn, endpoint); err != nil {
		log.Printf("      ⚠️  failed to ensure gitops endpoint %s: %v", endpointName, err)
		return
	}

	exists, err := gitopsSyncExists(ctx, dbConn, endpointName, releaseName, releaseVersion)
	if err != nil {
		log.Printf("      ⚠️  failed to check gitops endpoint sync %s for %s@%s: %v", endpointName, releaseName, releaseVersion, err)
		return
	}
	if exists {
		return
	}

	sync := model.NewSync()
	sync.EndpointName = endpointName
	sync.ReleaseName = releaseName
	sync.ReleaseVersion = releaseVersion
	if _, err := dbConn.Collections["sync"].CreateDocument(ctx, sync); err != nil {
		log.Printf("      ⚠️  failed to sync gitops endpoint %s for %s@%s: %v", endpointName, releaseName, releaseVersion, err)
		return
	}
	// The dashboard reads endpoint counts from the release's stored stats.
	if err := database.RefreshReleaseStats(ctx, dbConn.Database, releaseName); err != nil {
		log.Printf("      ⚠️  %v", err)
	}
}

// minimalImageSBOM is the last-resort SBOM for a chart-referenced image when
// no OCI attestation/Cosign signature is found and Syft can't reach or scan
// it -- mirrors minimalCycloneDXSBOM's shape but with an OCI purl instead of
// a GitHub one, since this component is an image, not a git repo.
func minimalImageSBOM(imageRef string) []byte {
	imgName := dockerImageBasename(imageRef)
	imgTag := ""
	if ref, err := name.ParseReference(imageRef); err == nil {
		imgTag = ref.Identifier()
	}
	purl := fmt.Sprintf("pkg:oci/%s@%s", imgName, imgTag)

	bom := map[string]interface{}{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"metadata": map[string]interface{}{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]interface{}{
				"type":    "container",
				"name":    imgName,
				"version": imgTag,
				"purl":    purl,
				"bom-ref": purl,
			},
		},
		"components": []interface{}{},
	}

	out, _ := json.Marshal(bom)
	return out
}

func resolveGitHubReleaseCommit(ctx context.Context, client *github.Client, owner, repoName, tagName string) (string, error) {
	ref, _, err := client.Git.GetRef(ctx, owner, repoName, "tags/"+tagName)
	if err != nil {
		return "", err
	}
	if ref == nil || ref.Object == nil || ref.Object.GetSHA() == "" {
		return "", fmt.Errorf("tag ref %s has no object SHA", tagName)
	}

	// Annotated tags point at a tag object, not a commit; peel (including
	// nested tag objects) to the underlying commit.
	objType, objSHA := ref.Object.GetType(), ref.Object.GetSHA()
	for depth := 0; objType == "tag"; depth++ {
		if depth >= 5 {
			return "", fmt.Errorf("annotated tag %s is nested too deeply", tagName)
		}
		tag, _, err := client.Git.GetTag(ctx, owner, repoName, objSHA)
		if err != nil {
			return "", err
		}
		if tag == nil || tag.Object == nil || tag.Object.GetSHA() == "" {
			return "", fmt.Errorf("annotated tag %s has no target SHA", tagName)
		}
		objType, objSHA = tag.Object.GetType(), tag.Object.GetSHA()
	}

	return objSHA, nil
}

func releaseVersionFromGitHubRelease(owner, repoName string, ghRelease *github.RepositoryRelease) string {
	version := normalizeComponentVersion(owner, repoName, ghRelease.GetTagName())
	if version != "" {
		return version
	}
	return strings.TrimSpace(ghRelease.GetName())
}

func normalizeComponentVersion(owner, repoName, tag string) string {
	v := strings.TrimSpace(tag)
	if v == "" {
		return ""
	}
	v = strings.TrimPrefix(v, "refs/tags/")
	v = strings.TrimPrefix(v, "v")

	if owner == "curl" && repoName == "curl" {
		v = strings.TrimPrefix(v, "curl-")
		v = strings.ReplaceAll(v, "_", ".")
	}

	return v
}

func githubTimestampToString(ts github.Timestamp) string {
	if ts.IsZero() {
		return ""
	}
	return ts.Time.UTC().Format(time.RFC3339)
}

// -------------------- OCI & SBOM LOGIC --------------------

func extractImageLabels(imageRef string) (*GitDetails, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return nil, err
	}
	desc, err := remote.Get(ref)
	if err != nil {
		return nil, err
	}
	img, err := desc.Image()
	if err != nil {
		return nil, err
	}
	configFile, err := img.ConfigFile()
	if err != nil {
		return nil, err
	}

	labels := configFile.Config.Labels
	return &GitDetails{
		Authors:  labels["org.opencontainers.image.authors"],
		Licenses: labels["org.opencontainers.image.licenses"],
		Revision: labels["org.opencontainers.image.revision"],
		Source:   labels["org.opencontainers.image.source"],
		URL:      labels["org.opencontainers.image.url"],
		Version:  labels["org.opencontainers.image.version"],
	}, nil
}

func extractSBOMFromImage(imageRef string) ([]byte, error) {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return nil, err
	}

	if sbom, err := extractSBOMFromOCIReferrers(ref); err == nil {
		return sbom, nil
	}

	desc, err := remote.Get(ref)
	if err != nil {
		return nil, err
	}
	leafRef, _ := name.ParseReference(fmt.Sprintf("%s@%s", ref.Context().Name(), desc.Digest.String()))

	if sbom, err := extractSBOMFromCosignAttestation(leafRef); err == nil {
		return sbom, nil
	}
	return nil, fmt.Errorf("no OCI SBOM found")
}

func extractSBOMFromOCIReferrers(ref name.Reference) ([]byte, error) {
	desc, err := remote.Get(ref)
	if err != nil {
		return nil, err
	}
	idx, err := remote.Referrers(ref.Context().Digest(desc.Digest.String()))
	if err != nil {
		return nil, err
	}
	manifest, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}

	for _, m := range manifest.Manifests {
		aType := strings.ToLower(m.ArtifactType)
		if aType == "" {
			aType = strings.ToLower(string(m.MediaType))
		}
		if strings.Contains(aType, "sbom") || strings.Contains(aType, "cyclonedx") {
			rDigest, _ := name.NewDigest(fmt.Sprintf("%s@%s", ref.Context().Name(), m.Digest.String()))
			img, err := remote.Image(rDigest)
			if err != nil {
				continue
			}
			layers, _ := img.Layers()
			if len(layers) > 0 {
				rc, _ := layers[0].Uncompressed()
				defer rc.Close()
				return io.ReadAll(rc)
			}
		}
	}
	return nil, fmt.Errorf("not found")
}

func extractSBOMFromCosignAttestation(ref name.Reference) ([]byte, error) {
	desc, err := remote.Get(ref)
	if err != nil {
		return nil, err
	}
	idx, err := remote.Referrers(ref.Context().Digest(desc.Digest.String()))
	if err != nil {
		return nil, err
	}
	manifest, _ := idx.IndexManifest()

	for _, m := range manifest.Manifests {
		if !strings.Contains(string(m.MediaType), "dsse") {
			continue
		}
		rDigest, _ := name.NewDigest(fmt.Sprintf("%s@%s", ref.Context().Name(), m.Digest.String()))
		img, _ := remote.Image(rDigest)
		layers, _ := img.Layers()
		if len(layers) > 0 {
			rc, _ := layers[0].Uncompressed()
			content, _ := io.ReadAll(rc)
			rc.Close()

			var env struct {
				Payload string `json:"payload"`
			}
			if err := json.Unmarshal(content, &env); err == nil {
				data, _ := base64.StdEncoding.DecodeString(env.Payload)
				var statement map[string]interface{}
				if err := json.Unmarshal(data, &statement); err == nil {
					if pred, ok := statement["predicate"]; ok {
						return json.Marshal(pred)
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("not found")
}

func resolveDockerImageDigest(imageRef string) string {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		log.Printf("      ⚠️  failed to parse Docker image reference %s: %v", imageRef, err)
		return ""
	}

	desc, err := remote.Get(ref)
	if err != nil {
		log.Printf("      ⚠️  failed to resolve Docker image digest for %s: %v", imageRef, err)
		return ""
	}

	return desc.Digest.String()
}

func dockerImageBasename(imageRef string) string {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return ""
	}

	repo := ref.Context().RepositoryStr()
	if repo == "" {
		return ""
	}

	parts := strings.Split(repo, "/")
	return parts[len(parts)-1]
}

// dockerImageOrg returns the namespace/org segment of an image's own
// registry path -- e.g. "ortelius" for quay.io/ortelius/ms-foo, "deployhub"
// for quay.io/deployhub/ms-bar, "library" for a bare Docker Hub image like
// postgres:12 (index.docker.io/library/postgres). This is the image's own
// publishing org, which is NOT necessarily the same as the source repo/chart
// that references it -- a chart owned by DeployHubProject can (and does)
// reference images published under both ortelius and deployhub. Falls back
// to the empty string if the ref has no separable namespace segment at all
// (single-segment RepositoryStr, which name.ParseReference shouldn't
// normally produce since it always resolves a default namespace).
func dockerImageOrg(imageRef string) string {
	ref, err := name.ParseReference(imageRef)
	if err != nil {
		return ""
	}

	repo := ref.Context().RepositoryStr()
	if idx := strings.LastIndex(repo, "/"); idx != -1 {
		return repo[:idx]
	}
	return ""
}

// labelGitHosts are the git hosts whose "owner/repo" URL shape we trust when
// reading an image's source labels. Anything else (a product site in
// org.opencontainers.image.url, for instance) is ignored rather than guessed at.
var labelGitHosts = map[string]bool{
	"github.com": true,
	"gitlab.com": true,
}

// gitRepoFromImageLabels derives the canonical repo URL, owner and repo name
// from an image's OCI labels. org.opencontainers.image.source is preferred
// (it is defined to be the source repository); org.opencontainers.image.url is
// the fallback because many CI setups only set that one. Candidates that are not
// a recognised git host's "owner/repo" URL are skipped, so a label pointing at a
// marketing site yields no result and the caller can fall back. The owner keeps
// whatever casing the label uses (typically GitHub's canonical, mixed case).
// Returns empty strings when no label has a usable repo URL.
func gitRepoFromImageLabels(d *GitDetails) (gitURL, owner, repo string) {
	if d == nil {
		return "", "", ""
	}
	for _, candidate := range []string{d.Source, d.URL} {
		if u, o, r := normalizeGitRepoURL(candidate); u != "" {
			return u, o, r
		}
	}
	return "", "", ""
}

// normalizeGitRepoURL turns the many spellings of a repo URL found in image
// labels ("git+https://...", "git@github.com:o/r.git", ".../o/r/tree/main",
// trailing slashes, ".git") into "https://host/owner/repo". It returns empty
// strings if the value is not an owner/repo URL on a host in labelGitHosts.
func normalizeGitRepoURL(raw string) (gitURL, owner, repo string) {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "git+")
	if raw == "" {
		return "", "", ""
	}

	// scp-style: git@github.com:owner/repo.git
	if !strings.Contains(raw, "://") {
		if at := strings.Index(raw, "@"); at != -1 {
			raw = raw[at+1:]
		}
		raw = "https://" + strings.Replace(raw, ":", "/", 1)
	}

	u, err := neturl.Parse(raw)
	if err != nil {
		return "", "", ""
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	if !labelGitHosts[host] {
		return "", "", ""
	}

	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segments) < 2 || segments[0] == "" || segments[1] == "" {
		return "", "", ""
	}
	owner = segments[0]
	repo = strings.TrimSuffix(segments[1], ".git")
	if repo == "" {
		return "", "", ""
	}
	return fmt.Sprintf("https://%s/%s/%s", host, owner, repo), owner, repo
}

// resolveImageOrg picks the org to use in a release name for an image whose own
// registry namespace is imgOrg, referenced from a repo owned by sourceOwner.
//
// OCI repository names must be lowercase, so an image published from the GitHub
// org "DeployHubProject" always shows up in its image ref as "deployhubproject".
// The GitHub owner keeps its original mixed casing. When the two match ignoring
// case (compared with strings.ToLower), the GitHub owner's mixed-case spelling is
// returned so the release name, org and gitops endpoint all line up and no
// duplicate lowercase org is created. The match is also applied to the first
// segment of a nested namespace ("deployhubproject/team" -> "DeployHubProject/team").
// An image org that genuinely differs from the source owner (e.g. a chart in
// DeployHubProject that references quay.io/ortelius/...) is returned unchanged,
// and an empty imgOrg falls back to sourceOwner.
func resolveImageOrg(imgOrg, sourceOwner string) string {
	if imgOrg == "" {
		return sourceOwner
	}
	if sourceOwner == "" {
		return imgOrg
	}

	lowerOwner := strings.ToLower(sourceOwner)
	if strings.ToLower(imgOrg) == lowerOwner {
		return sourceOwner
	}
	if first, rest, found := strings.Cut(imgOrg, "/"); found && strings.ToLower(first) == lowerOwner {
		return sourceOwner + "/" + rest
	}
	return imgOrg
}

// -------------------- EXISTING HELPERS --------------------

func isCCppRepo(root string) bool {
	counts := map[string]int{
		"C":           0,
		"C++":         0,
		"Objective-C": 0,
	}
	markerFound := false

	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if shouldSkipRepoDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}

		base := filepath.Base(path)
		if strings.HasPrefix(base, ".") {
			return nil
		}
		if isCppBuildMarker(base) {
			markerFound = true
		}
		if enry.IsVendor(path) {
			return nil
		}

		content, err := os.ReadFile(path)
		if err != nil || enry.IsBinary(content) || enry.IsGenerated(path, content) {
			return nil
		}

		// enry.GetLanguage silently falls back to picking the alphabetically
		// first candidate whenever an extension is ambiguous and the content
		// classifier can't confidently pick between them -- it never reports
		// that the guess was a coin flip. That's exactly what happens for
		// DeployHub-Pro's own ".re" procedure/recipe scripts: ".re" is
		// shared between C++ and Reason in go-enry's extension table, their
		// content doesn't read like either, and "C++" sorts before "Reason"
		// alphabetically -- so every one of those non-C++ files silently
		// counted as a C++ hit, which alone was enough to trip cppCount >= 3
		// and route the whole release through the C/C++ (cdxgen) SBOM path
		// instead of Syft. Use the safe/unsafe flag explicitly: an
		// extension match is trusted outright only if it's unambiguous;
		// otherwise the content classifier has to independently confirm
		// C/C++/Objective-C with confidence, not just win a tiebreak.
		lang, safe := enry.GetLanguageByExtension(path)
		if !safe {
			lang, safe = enry.GetLanguageByContent(path, content)
		}
		if !safe {
			return nil
		}
		if _, ok := counts[lang]; ok {
			counts[lang]++
		}
		return nil
	})

	cppCount := counts["C"] + counts["C++"] + counts["Objective-C"]
	return cppCount >= 3 || (cppCount > 0 && markerFound)
}

func shouldSkipRepoDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", "dist", "build", "target", ".cache":
		return true
	default:
		return false
	}
}

func isCppBuildMarker(name string) bool {
	switch strings.ToLower(name) {
	case "cmakelists.txt", "configure", "configure.ac", "makefile", "meson.build", "conanfile.txt", "conanfile.py", "vcpkg.json", "compile_commands.json":
		return true
	default:
		return false
	}
}

func generateCdxgenSBOM(repoDir string) ([]byte, error) {
	outFile := filepath.Join(repoDir, "bom.cdx.json")
	cmd := exec.Command("cdxgen", "-t", "cpp", "-o", outFile, "--spec-version", "1.6", repoDir)
	cmd.Dir = repoDir
	// ATOM_CMD overrides the command cdxgen uses to launch atom (its
	// source-analysis helper). /bin/false makes any atom invocation fail
	// immediately, so source analysis is skipped.
	cmd.Env = append(os.Environ(), "ATOM_CMD=/bin/false")

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cdxgen failed: %w: %s", err, stderr.String())
	}
	return os.ReadFile(outFile)
}

func cleanupCycloneDXMainComponent(sbomBytes []byte, owner, repoName, componentVersion string) ([]byte, error) {
	var bom map[string]interface{}
	if err := json.Unmarshal(sbomBytes, &bom); err != nil {
		return nil, fmt.Errorf("failed to parse CycloneDX SBOM: %w", err)
	}

	metadata, ok := bom["metadata"].(map[string]interface{})
	if !ok {
		metadata = map[string]interface{}{}
		bom["metadata"] = metadata
	}

	// Reuse the shared, centrally-normalized purl builder (same one CVE
	// matching uses) instead of hand-rolling the string, so owner/repo
	// casing is consistent with every other consumer of github purls.
	purl := util.GetBasePURLFromComponents("Github", owner, repoName) + "@" + componentVersion

	metadata["component"] = map[string]interface{}{
		"type":    "application",
		"name":    repoName,
		"version": componentVersion,
		"purl":    purl,
		"bom-ref": purl,
		"externalReferences": []map[string]interface{}{
			{
				"type": "vcs",
				"url":  fmt.Sprintf("https://github.com/%s/%s", owner, repoName),
			},
		},
	}

	return json.Marshal(bom)
}

func minimalCycloneDXSBOM(owner, repoName, componentVersion string) []byte {
	// Reuse the shared, centrally-normalized purl builder (same one CVE
	// matching uses) instead of hand-rolling the string, so owner/repo
	// casing is consistent with every other consumer of github purls.
	purl := util.GetBasePURLFromComponents("Github", owner, repoName) + "@" + componentVersion

	bom := map[string]interface{}{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"metadata": map[string]interface{}{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": map[string]interface{}{
				"type":    "application",
				"name":    repoName,
				"version": componentVersion,
				"purl":    purl,
				"bom-ref": purl,
				"externalReferences": []map[string]interface{}{
					{
						"type": "vcs",
						"url":  fmt.Sprintf("https://github.com/%s/%s", owner, repoName),
					},
				},
			},
		},
		"components": []interface{}{},
	}

	out, _ := json.Marshal(bom)
	return out
}

func cleanStereoscopeTemps() {
	files, _ := filepath.Glob("/tmp/stereoscope*")
	for _, f := range files {
		os.RemoveAll(f)
	}
}

func findLatestRelevantRuns(ctx context.Context, client *github.Client, owner, repoName string, maxRuns int, lastProcessedID int64) ([]WorkflowScanTarget, int64, error) {
	if maxRuns <= 0 {
		maxRuns = 5
	}

	if lastProcessedID == -1 {
		return nil, -1, fmt.Errorf("no relevant successful workflow runs found in latest %d workflow runs", maxRuns)
	}

	runs, _, err := client.Actions.ListRepositoryWorkflowRuns(ctx, owner, repoName, &github.ListWorkflowRunsOptions{
		Status: "success",
		ListOptions: github.ListOptions{
			PerPage: maxRuns,
		},
	})
	if err != nil {
		scanIncomplete = true
		return nil, 0, fmt.Errorf("failed to list workflow runs for %s/%s: %w", owner, repoName, err)
	}

	var targets []WorkflowScanTarget
	var highestSeenID int64
	var lowestUnresolvedID int64 // earliest run ID still worth retrying next cycle

	for _, run := range runs.WorkflowRuns {
		if run.GetID() > highestSeenID {
			highestSeenID = run.GetID()
		}

		if run.GetID() <= lastProcessedID {
			log.Printf("      ⏭️  workflow run %s/%s %d already processed, skipping", owner, repoName, run.GetID())
			continue
		}

		event := run.GetEvent()
		if event == "pull_request" || event == "pull_request_target" {
			log.Printf("      ⏭️  Skipping PR workflow run %s/%s %d", owner, repoName, run.GetID())
			continue
		}

		analysis, err := fetchAndAnalyzeRun(ctx, client, owner, repoName, run.GetID())
		if err != nil {
			if isExpiredWorkflowLogs(err) {
				// Permanent: GitHub has discarded these logs and never will
				// have them again. Skip for good -- don't hold up the
				// watermark waiting to retry something that can't succeed.
				log.Printf("      ⏭️  workflow run %s/%s %d logs have expired on GitHub; giving up (will not retry)", owner, repoName, run.GetID())
			} else {
				// Possibly transient (network blip, rate limit, etc). Keep
				// the watermark from advancing past this run so it gets
				// retried next scan cycle.
				log.Printf("      ⚠️  failed to analyze workflow run %d for %s/%s: %v (will retry next cycle)", run.GetID(), owner, repoName, err)
				scanIncomplete = true
				if lowestUnresolvedID == 0 || run.GetID() < lowestUnresolvedID {
					lowestUnresolvedID = run.GetID()
				}
			}
			continue
		}

		if analysis == nil {
			continue
		}

		if analysis.DockerImage == "" && !analysis.HasSBOM && analysis.ReleaseVersion == "" {
			log.Printf("      ⏭️  workflow run %s/%s %d has no image/SBOM/release signal", owner, repoName, run.GetID())
			continue
		}

		targets = append(targets, WorkflowScanTarget{
			RunID:     run.GetID(),
			CommitSHA: run.GetHeadSHA(),
			Branch:    run.GetHeadBranch(),
			Analysis:  analysis,
		})
	}

	// The watermark is only safe to advance up to the newest run that has
	// no unresolved (possibly-transient) failure below it -- anything at or
	// above a still-retryable failure must stay un-checkpointed.
	safeWatermark := highestSeenID
	if lowestUnresolvedID != 0 && lowestUnresolvedID-1 < safeWatermark {
		safeWatermark = lowestUnresolvedID - 1
	}

	if len(targets) == 0 {
		checkpoint := safeWatermark
		if checkpoint == 0 {
			checkpoint = -1
		}
		return nil, checkpoint, fmt.Errorf("no relevant successful workflow runs found in latest %d workflow runs", maxRuns)
	}

	for i, j := 0, len(targets)-1; i < j; i, j = i+1, j-1 {
		targets[i], targets[j] = targets[j], targets[i]
	}

	return targets, safeWatermark, nil
}

// errWorkflowLogsExpired marks a fetchAndAnalyzeRun failure as GitHub having
// permanently discarded a workflow run's logs (410 Gone). Needed because
// client.Actions.GetWorkflowRunLogs returns this specific failure as a bare
// fmt.Errorf("unexpected status code: %v", ...) — not the typed
// *github.ErrorResponse isExpiredWorkflowLogs otherwise checks for — even
// though the real HTTP response (with the actual status code) is sitting
// right there in the discarded second return value. Without wrapping it
// here, isExpiredWorkflowLogs can never structurally match this case, and a
// run whose logs expired retries every single scan cycle, forever, with no
// way to ever succeed.
var errWorkflowLogsExpired = errors.New("workflow run logs expired")

func fetchAndAnalyzeRun(ctx context.Context, client *github.Client, owner, repo string, runID int64) (*LogAnalysis, error) {
	url, resp, err := client.Actions.GetWorkflowRunLogs(ctx, owner, repo, runID, 3)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusGone {
			return nil, fmt.Errorf("%w: %v", errWorkflowLogsExpired, err)
		}
		return nil, err
	}
	defer resp.Body.Close()
	logData, _ := downloadFile(url.String())
	return parseLogs(logData)
}

// isExpiredWorkflowLogs reports whether err is GitHub's response for a
// workflow run whose log archive has passed its retention window (410
// Gone). This is permanent -- the logs are never coming back -- unlike
// network blips or rate limiting, which should still be retried next cycle.
func isExpiredWorkflowLogs(err error) bool {
	if errors.Is(err, errWorkflowLogsExpired) {
		return true
	}
	var ghErr *github.ErrorResponse
	if errors.As(err, &ghErr) && ghErr.Response != nil {
		return ghErr.Response.StatusCode == http.StatusGone
	}
	return false
}

func downloadSBOMArtifact(ctx context.Context, client *github.Client, owner, repo string, runID int64) ([]byte, error) {
	artifacts, _, err := client.Actions.ListWorkflowRunArtifacts(ctx, owner, repo, runID, &github.ListOptions{PerPage: 100})
	if err != nil {
		return nil, err
	}

	var target *github.Artifact
	for _, a := range artifacts.Artifacts {
		n := strings.ToLower(a.GetName())
		if strings.Contains(n, "sbom") || strings.Contains(n, "cyclonedx") {
			target = a
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("no sbom artifact")
	}

	url, _, _ := client.Actions.DownloadArtifact(ctx, owner, repo, target.GetID(), 10)
	zipBytes, _ := downloadFile(url.String())
	r, _ := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	for _, f := range r.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			rc, _ := f.Open()
			defer rc.Close()
			return io.ReadAll(rc)
		}
	}
	return nil, fmt.Errorf("no json")
}

type LogAnalysis struct {
	DockerImage    string
	ReleaseVersion string
	HasSBOM        bool
}

type WorkflowScanTarget struct {
	RunID     int64
	CommitSHA string
	Branch    string
	Analysis  *LogAnalysis
}

func stripANSI(str string) string {
	const ansi = "[\u001B\u009B][[\\]()#;?]*(?:(?:(?:[a-zA-Z\\d]*(?:;[a-zA-Z\\d]*)*)?\u0007)|(?:(?:\\d{1,4}(?:;\\d{0,4})*)?[\\dA-PRZcf-ntqry=><~]))"
	return regexp.MustCompile(ansi).ReplaceAllString(str, "")
}

func parseLogs(zipData []byte) (*LogAnalysis, error) {
	r, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, err
	}
	analysis := &LogAnalysis{}
	reManifest := regexp.MustCompile(`(?i).*Created\s+manifest\s+list\s+([^\s]+)`)
	reSBOM := regexp.MustCompile(`(?i)(syft|trivy|cyclonedx|spdx)`)

	for _, f := range r.File {
		rc, _ := f.Open()
		content, _ := io.ReadAll(rc)
		rc.Close()
		scanner := bufio.NewScanner(strings.NewReader(string(content)))
		for scanner.Scan() {
			line := stripANSI(scanner.Text())
			if matches := reManifest.FindStringSubmatch(line); len(matches) > 1 {
				image := strings.TrimSpace(matches[1])
				analysis.DockerImage = image
				parts := strings.Split(image, ":")
				if len(parts) > 1 {
					analysis.ReleaseVersion = parts[len(parts)-1]
				}
			}
			if reSBOM.MatchString(line) {
				analysis.HasSBOM = true
			}
		}
	}
	return analysis, nil
}

func collectGitScanMetadata(repoDir string, commitSHA string) GitScanMetadata {
	meta := GitScanMetadata{CommitVerified: "No"}
	commitSHA = strings.TrimSpace(commitSHA)
	if repoDir == "" || commitSHA == "" {
		return meta
	}

	meta.CommitTimestamp = gitOutput(repoDir, "show", "-s", "--format=%cI", commitSHA)
	meta.CommitAuthors = gitOutput(repoDir, "show", "-s", "--format=%an <%ae>", commitSHA)
	meta.SignedOffBy = extractSignedOffBy(gitOutput(repoDir, "show", "-s", "--format=%B", commitSHA))
	meta.CommittersCount = countUniqueGitOutput(repoDir, "log", "--format=%cN <%cE>", commitSHA+"^.."+commitSHA)
	meta.TotalCommittersCount = countUniqueGitOutput(repoDir, "log", "--format=%cN <%cE>", "--all")
	meta.PrevComponentCommit = gitOutput(repoDir, "rev-parse", commitSHA+"^")
	meta.LinesAdded, meta.LinesDeleted = gitCommitLineStats(repoDir, commitSHA)
	meta.LinesTotal = gitRepoLineTotal(repoDir)

	totalCommits := gitOutput(repoDir, "rev-list", "--count", "HEAD")
	if authorEmail := gitOutput(repoDir, "show", "-s", "--format=%ae", commitSHA); authorEmail != "" {
		authorCommits := gitOutput(repoDir, "rev-list", "--count", "--author="+authorEmail, "HEAD")
		meta.ContribPercentage = calculateContributionPercentage(authorCommits, totalCommits)
	}

	if gitCommitSignatureVerified(repoDir, commitSHA) {
		meta.CommitVerified = "Yes"
	}

	return meta
}

func applyGitScanMetadata(mapping map[string]string, meta GitScanMetadata) {
	setMappingIfNotEmpty(mapping, "GitCommitDate", meta.CommitTimestamp)
	setMappingIfNotEmpty(mapping, "GitCommitTimestamp", meta.CommitTimestamp)
	setMappingIfNotEmpty(mapping, "GitCommitAuthors", meta.CommitAuthors)
	setMappingIfNotEmpty(mapping, "GitCommittersCount", meta.CommittersCount)
	setMappingIfNotEmpty(mapping, "GitTotalCommittersCount", meta.TotalCommittersCount)
	setMappingIfNotEmpty(mapping, "GitContribPercentage", meta.ContribPercentage)
	setMappingIfNotEmpty(mapping, "GitLinesAdded", meta.LinesAdded)
	setMappingIfNotEmpty(mapping, "GitLinesDeleted", meta.LinesDeleted)
	setMappingIfNotEmpty(mapping, "GitLinesTotal", meta.LinesTotal)
	setMappingIfNotEmpty(mapping, "GitPreviousCommit", meta.PrevComponentCommit)
	setMappingIfNotEmpty(mapping, "GitPrevComponentCommit", meta.PrevComponentCommit)
	setMappingIfNotEmpty(mapping, "GitCommitVerified", meta.CommitVerified)
	setMappingIfNotEmpty(mapping, "GitSignedOffBy", meta.SignedOffBy)
}

func setMappingIfNotEmpty(mapping map[string]string, key string, value string) {
	if strings.TrimSpace(value) != "" {
		mapping[key] = value
	}
}

func gitOutput(repoDir string, args ...string) string {
	cmd := exec.Command("git", args...)
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func countUniqueGitOutput(repoDir string, args ...string) string {
	out := gitOutput(repoDir, args...)
	if strings.TrimSpace(out) == "" {
		return ""
	}
	seen := make(map[string]struct{})
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			seen[line] = struct{}{}
		}
	}
	return fmt.Sprintf("%d", len(seen))
}

func gitCommitLineStats(repoDir string, commitSHA string) (string, string) {
	cmd := exec.Command("git", "diff", "--numstat", commitSHA+"^", commitSHA)
	cmd.Dir = repoDir
	out, err := cmd.Output()
	if err != nil {
		return "", ""
	}

	var addedTotal int
	var deletedTotal int
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[0] != "-" {
			if n, err := strconv.Atoi(fields[0]); err == nil {
				addedTotal += n
			}
		}
		if fields[1] != "-" {
			if n, err := strconv.Atoi(fields[1]); err == nil {
				deletedTotal += n
			}
		}
	}

	return fmt.Sprintf("%d", addedTotal), fmt.Sprintf("%d", deletedTotal)
}

func gitRepoLineTotal(repoDir string) string {
	filesOut := gitOutput(repoDir, "ls-files")
	if strings.TrimSpace(filesOut) == "" {
		return ""
	}

	total := 0
	for _, file := range strings.Split(filesOut, "\n") {
		file = strings.TrimSpace(file)
		if file == "" {
			continue
		}
		content, err := os.ReadFile(filepath.Join(repoDir, file))
		if err != nil || bytes.IndexByte(content, 0) >= 0 {
			continue
		}
		lines := bytes.Count(content, []byte("\n"))
		if len(content) > 0 && !bytes.HasSuffix(content, []byte("\n")) {
			lines++
		}
		total += lines
	}

	return fmt.Sprintf("%d", total)
}

func gitCommitSignatureVerified(repoDir string, commitSHA string) bool {
	status := gitOutput(repoDir, "show", "-s", "--format=%G?", commitSHA)
	return status == "G" || status == "U"
}

func extractSignedOffBy(commitBody string) string {
	re := regexp.MustCompile(`(?im)^Signed-off-by:\s*(.+)$`)
	matches := re.FindStringSubmatch(commitBody)
	if len(matches) < 2 {
		return ""
	}
	return strings.TrimSpace(matches[1])
}

func calculateContributionPercentage(authorCommits string, totalCommits string) string {
	authorCount, err1 := strconv.Atoi(strings.TrimSpace(authorCommits))
	totalCount, err2 := strconv.Atoi(strings.TrimSpace(totalCommits))
	if err1 != nil || err2 != nil || totalCount == 0 {
		return ""
	}
	return fmt.Sprintf("%.2f%%", float64(authorCount)/float64(totalCount)*100)
}

func applyReleaseMetadataFields(release *model.ProjectRelease, mapping map[string]string) {
	setReleaseField(release, []string{"DockerBasename", "ImageBasename", "Basename"}, mapping["DockerBasename"])
	setReleaseField(release, []string{"DockerDigest", "ImageDigest"}, mapping["DockerSha"])
	setReleaseField(release, []string{"GitRepo", "GitRepository", "GitRepoName", "Repo"}, mapping["GitRepo"])
	setReleaseField(release, []string{"GitTag", "Tag"}, mapping["GitTag"])
	setReleaseField(release, []string{"BuildID", "BuildId"}, mapping["BuildId"])
	setReleaseField(release, []string{"BuildNumber"}, mapping["BuildNumber"])
	setReleaseField(release, []string{"BuildURL", "BuildUrl"}, mapping["BuildUrl"])
	setReleaseField(release, []string{"BuildDate", "BuildTimestamp"}, mapping["BuildDate"])
	setReleaseField(release, []string{"GitCommitDate", "GitCommitTimestamp", "CommitTimestamp"}, mapping["GitCommitDate"])
	setReleaseField(release, []string{"GitCommitAuthors", "CommitAuthors"}, mapping["GitCommitAuthors"])
	setReleaseField(release, []string{"GitCommittersCnt", "GitCommittersCount", "CommittersCount"}, mapping["GitCommittersCount"])
	setReleaseField(release, []string{"GitTotalCommittersCnt", "GitTotalCommittersCount", "TotalCommittersCount"}, mapping["GitTotalCommittersCount"])
	setReleaseField(release, []string{"GitContribPercentage", "ContribPercentage"}, mapping["GitContribPercentage"])
	setReleaseField(release, []string{"GitLinesAdded", "LinesAdded"}, mapping["GitLinesAdded"])
	setReleaseField(release, []string{"GitLinesDeleted", "LinesDeleted"}, mapping["GitLinesDeleted"])
	setReleaseField(release, []string{"GitLinesTotal", "LinesTotal"}, mapping["GitLinesTotal"])
	setReleaseField(release, []string{"GitPrevCompCommit", "GitPreviousCommit", "GitPrevComponentCommit", "PrevComponentCommit"}, mapping["GitPreviousCommit"])
	setReleaseField(release, []string{"GitVerifyCommit", "GitCommitVerified", "CommitVerified"}, mapping["GitCommitVerified"])
	setReleaseField(release, []string{"GitSignedOffBy", "SignedOffBy"}, mapping["GitSignedOffBy"])
}

func setReleaseField(release *model.ProjectRelease, fieldNames []string, value string) {
	value = strings.TrimSpace(value)
	if value == "" || release == nil {
		return
	}

	rv := reflect.ValueOf(release)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return
	}

	for _, fieldName := range fieldNames {
		field := elem.FieldByName(fieldName)
		if !field.IsValid() || !field.CanSet() {
			continue
		}

		switch field.Kind() {
		case reflect.String:
			field.SetString(value)
			return
		case reflect.Bool:
			field.SetBool(strings.EqualFold(value, "yes") || strings.EqualFold(value, "true"))
			return
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if n, err := strconv.ParseInt(strings.TrimSuffix(value, "%"), 10, field.Type().Bits()); err == nil {
				field.SetInt(n)
				return
			}
		case reflect.Float32, reflect.Float64:
			if n, err := strconv.ParseFloat(strings.TrimSuffix(value, "%"), field.Type().Bits()); err == nil {
				field.SetFloat(n)
				return
			}
		case reflect.Struct:
			if field.Type() == reflect.TypeOf(time.Time{}) {
				if ts, err := time.Parse(time.RFC3339, value); err == nil {
					field.Set(reflect.ValueOf(ts))
					return
				}
			}
		}
	}
}

func buildRelease(mapping map[string]string, projectType string, isPublic bool) *model.ProjectRelease {
	release := model.NewProjectRelease()
	release.Name = getOrDefault(mapping["CompName"], mapping["GitRepoProject"], "unknown")
	release.Version = getOrDefault(mapping["DockerTag"], mapping["GitVersion"], mapping["GitTag"], "0.0.0")
	release.ProjectType = projectType
	release.DockerRepo = mapping["DockerRepo"]
	release.DockerTag = mapping["DockerTag"]
	release.DockerSha = mapping["DockerSha"]
	release.GitBranch = mapping["GitBranch"]
	release.GitCommit = mapping["GitCommit"]
	release.GitOrg = mapping["GitOrg"]
	release.GitRepoProject = mapping["GitRepoProject"]
	release.GitURL = mapping["GitUrl"]
	release.IsPublic = isPublic
	applyReleaseMetadataFields(release, mapping)
	return release
}

// fetchOpenSSFScorecard requests one scorecard from the OpenSSF Scorecard REST
// API. A non-empty commitSha is sent as the commit query parameter, asking for
// the result at that exact commit; empty asks for the repo's latest result.
// A non-200 answer is returned as a *scorecardStatusError. Use lookupScorecard
// for the commit-then-latest fallback and per-run caching.
func fetchOpenSSFScorecard(gitURL, commitSha string) (*model.ScorecardAPIResponse, float64, error) {
	platform, org, repo, err := parseGitURL(gitURL)
	if err != nil {
		return nil, 0, fmt.Errorf("cannot parse git url %q: %w", gitURL, err)
	}
	apiURL := fmt.Sprintf("%s/%s/%s/%s", scorecardAPIBase, platform, org, repo)
	if commitSha != "" {
		apiURL += "?commit=" + neturl.QueryEscape(commitSha)
	}
	resp, err := scorecardHTTPClient.Get(apiURL)
	if err != nil {
		return nil, 0, fmt.Errorf("scorecard request %s failed: %w", apiURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, &scorecardStatusError{URL: apiURL, Status: resp.StatusCode}
	}
	var res model.ScorecardAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, 0, fmt.Errorf("scorecard API %s returned unreadable JSON: %w", apiURL, err)
	}
	return &res, res.Score, nil
}

func parseGitURL(gitURL string) (p, o, r string, err error) {
	gitURL = strings.TrimPrefix(strings.TrimSuffix(gitURL, ".git"), "https://")
	parts := strings.Split(gitURL, "/")
	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("invalid")
	}
	return parts[0], parts[1], parts[2], nil
}

func populateContentSha(release *model.ProjectRelease) {
	if (release.ProjectType == "docker" || release.ProjectType == "container") && release.DockerSha != "" {
		release.ContentSha = release.DockerSha
	} else {
		release.ContentSha = release.GitCommit
	}
}

func getOrDefault(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func downloadFile(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func generateSBOMFromInput(ctx context.Context, input string) ([]byte, string, error) {
	src, err := syft.GetSource(ctx, input, nil)
	if err != nil {
		return nil, "", err
	}
	s, err := syft.CreateSBOM(ctx, src, nil)
	if err != nil {
		return nil, "", err
	}
	dockerSHA := ""
	if s.Source.Metadata != nil {
		dockerSHA = s.Source.ID
	}
	var buf bytes.Buffer
	enc, _ := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	enc.Encode(&buf, *s)
	return buf.Bytes(), dockerSHA, nil
}

func getInstallationToken(appID, pemStr, installID string) (string, error) {
	block, _ := pem.Decode([]byte(pemStr))
	key, _ := x509.ParsePKCS1PrivateKey(block.Bytes)
	claims := jwt.RegisteredClaims{
		Issuer: appID, IssuedAt: jwt.NewNumericDate(time.Now().Add(-60 * time.Second)),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	signedJWT, _ := token.SignedString(key)
	api := fmt.Sprintf("https://api.github.com/app/installations/%s/access_tokens", installID)
	req, _ := http.NewRequest("POST", api, nil)
	req.Header.Set("Authorization", "Bearer "+signedJWT)
	resp, _ := http.DefaultClient.Do(req)
	var res struct {
		Token string `json:"token"`
	}
	json.NewDecoder(resp.Body).Decode(&res)
	return res.Token, nil
}

func githubCloneURL(token, owner, repoName string) string {
	if token == "" {
		return fmt.Sprintf("https://github.com/%s/%s.git", owner, repoName)
	}
	return fmt.Sprintf("https://x-access-token:%s@github.com/%s/%s.git", token, owner, repoName)
}

func gitCloneCheckout(repoURL, commitSHA, dest string) error {
	commitSHA = strings.TrimSpace(commitSHA)
	if commitSHA == "" {
		return fmt.Errorf("empty commit SHA")
	}

	if err := exec.Command("git", "clone", "--depth", "2", repoURL, dest).Run(); err == nil {
		if err := exec.Command("git", "-C", dest, "checkout", "-b", "relscanner-checkout", commitSHA).Run(); err == nil {
			_ = gitEnsurePreviousCommit(dest, commitSHA)
			return nil
		}
	}

	if err := resetGitDir(dest); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", dest, "init").Run(); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", dest, "remote", "add", "origin", repoURL).Run(); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", dest, "fetch", "--depth", "2", "origin", commitSHA).Run(); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", dest, "checkout", "-b", "relscanner-checkout", "FETCH_HEAD").Run(); err != nil {
		return err
	}
	_ = gitEnsurePreviousCommit(dest, commitSHA)
	return nil
}

func gitCloneCheckoutRef(repoURL, ref, dest string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fmt.Errorf("empty git ref")
	}

	if err := exec.Command("git", "clone", "--depth", "2", "--branch", ref, repoURL, dest).Run(); err == nil {
		if head, resolveErr := gitResolveHead(dest); resolveErr == nil {
			_ = gitEnsurePreviousCommit(dest, head)
		}
		return nil
	}

	if err := resetGitDir(dest); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", dest, "init").Run(); err != nil {
		return err
	}
	if err := exec.Command("git", "-C", dest, "remote", "add", "origin", repoURL).Run(); err != nil {
		return err
	}

	fetchTagRef := fmt.Sprintf("refs/tags/%s:refs/tags/%s", ref, ref)
	if err := exec.Command("git", "-C", dest, "fetch", "--depth", "2", "origin", fetchTagRef).Run(); err == nil {
		if err := exec.Command("git", "-C", dest, "checkout", ref).Run(); err != nil {
			return err
		}
	} else if err := exec.Command("git", "-C", dest, "fetch", "--depth", "2", "origin", ref).Run(); err == nil {
		if err := exec.Command("git", "-C", dest, "checkout", "FETCH_HEAD").Run(); err != nil {
			return err
		}
	} else {
		return err
	}

	if head, resolveErr := gitResolveHead(dest); resolveErr == nil {
		_ = gitEnsurePreviousCommit(dest, head)
	}
	return nil
}

func resetGitDir(dest string) error {
	if err := os.RemoveAll(dest); err != nil {
		return err
	}
	return os.MkdirAll(dest, 0o755)
}

func gitEnsurePreviousCommit(repoDir, commitSHA string) error {
	commitSHA = strings.TrimSpace(commitSHA)
	if commitSHA == "" {
		resolved, err := gitResolveHead(repoDir)
		if err != nil {
			return err
		}
		commitSHA = resolved
	}

	if err := exec.Command("git", "-C", repoDir, "rev-parse", "--verify", commitSHA+"^").Run(); err == nil {
		return nil
	}

	var lastErr error
	for i := 0; i < 5; i++ {
		if err := exec.Command("git", "-C", repoDir, "fetch", "--deepen", "1", "origin").Run(); err != nil {
			lastErr = err
			break
		}
		if err := exec.Command("git", "-C", repoDir, "rev-parse", "--verify", commitSHA+"^").Run(); err == nil {
			return nil
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("previous commit not available for %s", commitSHA)
}

func gitResolveHead(repoDir string) (string, error) {
	out, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func postRelease(serverURL string, payload interface{}) error {
	jsonData, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal release payload: %w", err)
	}

	const maxAttempts = 4
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := http.Post(serverURL+"/api/v1/releases", "application/json", bytes.NewBuffer(jsonData))
		if err != nil {
			lastErr = err
		} else {
			func() {
				defer resp.Body.Close()
				if resp.StatusCode == 201 {
					lastErr = nil
				} else {
					lastErr = fmt.Errorf("status %d", resp.StatusCode)
				}
			}()
			if lastErr == nil {
				return nil
			}
		}

		// Retry on network errors and 5xx (including Cloudflare's 5xx family like 525
		// "SSL handshake failed") — these are typically transient origin/proxy issues,
		// not payload problems, so retrying with backoff avoids silently dropping an
		// otherwise-successful scan's results.
		if attempt < maxAttempts {
			backoff := time.Duration(attempt*attempt) * time.Second
			log.Printf("      ⚠️  postRelease attempt %d/%d failed (%v), retrying in %s...", attempt, maxAttempts, lastErr, backoff)
			time.Sleep(backoff)
		}
	}
	return fmt.Errorf("postRelease failed after %d attempts: %w", maxAttempts, lastErr)
}
