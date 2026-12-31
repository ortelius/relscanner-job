package cmd

// Each repository is scanned in a child process, so one that hangs, panics or
// runs out of memory fails on its own and the run carries on. Failures are
// stored in the metadata collection, where the backend reads them for the
// organization cards.
//
// The CronJob kills the whole run at its activeDeadlineSeconds (13 minutes), so
// scanning stops within a budget that ends before then, and the repositories
// that have waited longest go first.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"
	"github.com/spf13/cobra"
)

const (
	defaultScanTimeout = 8 * time.Minute
	// defaultScanBudget leaves time before the job deadline for the steps that
	// follow the scans.
	defaultScanBudget = 10 * time.Minute
	// minScanTime is the least time worth starting a scan with.
	minScanTime = time.Minute

	attemptsKey       = "relscanner_attempts"
	defaultRetryAfter = 24 * time.Hour

	// setupExitCode marks a child that could not start scanning, which says
	// nothing about the repository.
	setupExitCode = 10
	// incompleteExitCode marks a scan that finished with something left to
	// retry, so the repository must not be treated as unchanged.
	incompleteExitCode = 11

	statusRunning = "running"
	statusFailed  = "failed"
)

// scanRequest is what a child needs to scan one repository. It is passed on
// stdin so the token does not appear in the process list.
type scanRequest struct {
	Provider string            `json:"provider"`
	Owner    string            `json:"owner"`
	Name     string            `json:"name"`
	Token    string            `json:"token"`
	IsPublic bool              `json:"is_public"`
	Mapping  model.RepoMapping `json:"mapping"`
}

// scanStatus exists while a repository is being scanned and after it has
// failed. A successful scan removes it.
type scanStatus struct {
	Key       string `json:"_key"`
	Type      string `json:"type"`
	Status    string `json:"status"`
	Provider  string `json:"provider"`
	Owner     string `json:"owner"`
	Name      string `json:"name"`
	Private   bool   `json:"private"`
	Reason    string `json:"reason"` // why the last attempt failed
	StartedAt string `json:"started_at"`
	FailedAt  string `json:"failed_at"`
	// Interrupted is set while retrying a scan that a stopped run left unfinished.
	Interrupted bool `json:"interrupted"`
}

// scanIncomplete is set in a child, which scans a single repository, when
// something failed that a later scan should retry.
var scanIncomplete bool

type scanAction int

const (
	actionScan scanAction = iota
	actionSkip
	actionMarkDead // runs have twice stopped while scanning this repository
)

func decideScan(previous *scanStatus, now time.Time, timeout, retryAfter time.Duration) scanAction {
	if previous == nil {
		return actionScan
	}
	since := func(stamp string) time.Duration {
		t, err := time.Parse(time.RFC3339, stamp)
		if err != nil {
			return 1<<63 - 1
		}
		return now.Sub(t)
	}
	if previous.Status == statusRunning {
		// A young marker may belong to a run that is still going.
		if since(previous.StartedAt) <= timeout+time.Minute {
			return actionSkip
		}
		// A run can stop for reasons unrelated to the repository (job
		// deadline, redeploy), so it gets one more try.
		if !previous.Interrupted {
			return actionScan
		}
		return actionMarkDead
	}
	if since(previous.FailedAt) < retryAfter {
		return actionSkip
	}
	return actionScan
}

func scanStatusKey(provider, owner, name string) string {
	return strings.ReplaceAll(strings.ToLower("scan:"+provider+":"+owner+":"+name), "/", ":")
}

func durationFromEnv(name string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		log.Printf("⚠️  ignoring %s=%q: not a duration such as 45m or 2h", name, raw)
		return fallback
	}
	return d
}

var errTimedOut = errors.New("took longer than")

// scanLimit is how long a scan starting now may run, and false when too little
// of the budget is left to start one.
func scanLimit(remaining, timeout time.Duration) (time.Duration, bool) {
	if remaining < minScanTime && remaining < timeout {
		return 0, false
	}
	return min(remaining, timeout), true
}

// sortByWait puts repositories that have never been scanned first, then those
// scanned longest ago. attempts holds RFC3339 times by status key.
func sortByWait(queue []scanRequest, attempts map[string]string) {
	at := func(r scanRequest) string { return attempts[scanStatusKey(r.Provider, r.Owner, r.Name)] }
	sort.SliceStable(queue, func(i, j int) bool { return at(queue[i]) < at(queue[j]) })
}

// runIsolated runs one child to completion and returns why it failed, or nil.
// The child gets its own temp directory, removed afterwards even if the child
// was killed before it could clean up.
func runIsolated(ctx context.Context, timeout time.Duration, stdin []byte, exe string, args ...string) error {
	tempDir, err := os.MkdirTemp("", "relscanner-scan-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	child := exec.CommandContext(ctx, exe, args...)
	child.Stdin = bytes.NewReader(stdin)
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Env = append(os.Environ(), "TMPDIR="+tempDir, "TMP="+tempDir, "TEMP="+tempDir)
	child.WaitDelay = 10 * time.Second
	killWithDescendants(child)

	err = child.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w %s", errTimedOut, timeout)
	}
	return err
}

type isolatedScanner struct {
	ctx        context.Context
	db         database.DBConnection
	seen       map[string]bool
	queue      []scanRequest
	deadline   time.Time // no scan runs past this
	timeout    time.Duration
	retryAfter time.Duration
}

func newIsolatedScanner(ctx context.Context, db database.DBConnection) *isolatedScanner {
	return &isolatedScanner{
		ctx: ctx, db: db, seen: map[string]bool{},
		deadline:   time.Now().Add(durationFromEnv("RELSCANNER_SCAN_BUDGET", defaultScanBudget)),
		timeout:    durationFromEnv("RELSCANNER_SCAN_TIMEOUT", defaultScanTimeout),
		retryAfter: durationFromEnv("RELSCANNER_RETRY_AFTER", defaultRetryAfter),
	}
}

// add queues one repository, at most once per run.
func (s *isolatedScanner) add(req scanRequest) {
	key := scanStatusKey(req.Provider, req.Owner, req.Name)
	if s.seen[key] || repoSkipped(req.Owner, req.Name) {
		return
	}
	s.seen[key] = true
	s.queue = append(s.queue, req)
}

// run scans the queue until it is done or the budget is spent.
func (s *isolatedScanner) run() {
	attempts, err := s.loadAttempts()
	if err != nil {
		log.Printf("⚠️  could not read when repositories were last scanned: %v", err)
	}
	sortByWait(s.queue, attempts)

	for i, req := range s.queue {
		if s.ctx.Err() != nil {
			return
		}
		limit, ok := scanLimit(time.Until(s.deadline), s.timeout)
		if !ok {
			log.Printf("⏱️  Time budget spent; %d repositories are left for the next run", len(s.queue)-i)
			return
		}
		s.scan(req, limit)
	}
}

// scan scans one repository for at most limit.
func (s *isolatedScanner) scan(req scanRequest, limit time.Duration) {
	key := scanStatusKey(req.Provider, req.Owner, req.Name)
	repo := req.Owner + "/" + req.Name

	previous, err := s.load(key)
	if err != nil {
		log.Printf("⚠️  could not read the scan status of %s: %v", repo, err)
	}
	status := scanStatus{
		Key: key, Type: "scan_status", Status: statusRunning, Provider: req.Provider,
		Owner: req.Owner, Name: req.Name, Private: !req.IsPublic,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if previous != nil {
		status.Reason = previous.Reason // stays on the card while retrying
		status.Interrupted = previous.Status == statusRunning
	}

	// GitLab repositories and backfill runs are always scanned, as is anything
	// with a failed or unfinished status.
	var probe *repoProbe
	if previous == nil && req.Provider == "github" && !backfillDependencies() {
		var same bool
		if probe, same = s.probe(req); same {
			log.Printf("      ⏭️  %s is unchanged since its last scan", repo)
			s.recordAttempt(key) // it has had its turn in the queue
			return
		}
	}

	switch decideScan(previous, time.Now().UTC(), s.timeout, s.retryAfter) {
	case actionSkip:
		log.Printf("      ⏭️  Skipping %s: it failed recently or another run is scanning it", repo)
		return
	case actionMarkDead:
		s.fail(*previous, "the scanner twice stopped before finishing it, possibly out of memory")
		return
	case actionScan:
	}

	// Checking for changes used some of the budget.
	limit = min(limit, max(time.Until(s.deadline), time.Second))

	s.save(status)
	input, err := json.Marshal(req)
	if err != nil {
		log.Printf("⚠️  could not start the scan of %s: %v", repo, err)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		log.Printf("⚠️  could not start the scan of %s: %v", repo, err)
		return
	}

	started := time.Now()
	err = runIsolated(s.ctx, limit, input, exe, "scan-repo")
	log.Printf("      ⏱️  %s took %s", repo, time.Since(started).Round(time.Second))

	// Being interrupted, or cut short by the run's budget, is not the
	// repository's fault. It keeps its place at the front of the queue.
	if s.ctx.Err() != nil || (errors.Is(err, errTimedOut) && limit < s.timeout) {
		if previous != nil {
			s.save(*previous)
		} else {
			s.remove(key)
		}
		return
	}
	s.recordAttempt(key)

	var exit *exec.ExitError
	switch {
	case err == nil:
		s.remove(key)
		s.saveProbe(req, probe)
	case errors.As(err, &exit) && exit.ExitCode() == incompleteExitCode:
		s.remove(key)
		s.remove(probeKey(req))
	case errors.As(err, &exit) && exit.ExitCode() == setupExitCode:
		log.Printf("⚠️  the scan of %s could not start", repo)
		s.remove(key)
	case errors.As(err, &exit):
		s.fail(status, fmt.Sprintf("the scan crashed (%v), possibly out of memory", err))
	default:
		s.fail(status, err.Error())
	}
}

// probe reads the repository's current state and reports whether it matches the
// last complete scan. It returns nil when the state could not be read, in which
// case the repository is scanned.
func (s *isolatedScanner) probe(req scanRequest) (*repoProbe, bool) {
	var previous *repoProbe
	cursor, err := s.db.Database.Query(context.Background(), `RETURN DOCUMENT("metadata", @key)`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": probeKey(req)}})
	if err != nil {
		log.Printf("⚠️  could not read the last scan of %s/%s: %v", req.Owner, req.Name, err)
		return nil, false
	}
	defer cursor.Close()
	if cursor.HasMore() {
		if _, err := cursor.ReadDocument(context.Background(), &previous); err != nil {
			previous = nil
		}
	}

	current, err := probeRepo(s.ctx, req.Token, githubCloneURL(req.Token, req.Owner, req.Name), req.Owner, req.Name, previous)
	if err != nil {
		log.Printf("      ⚠️  could not check %s/%s for changes, scanning it: %v", req.Owner, req.Name, err)
		return nil, false
	}
	if current.Local, err = s.localState(req); err != nil {
		log.Printf("      ⚠️  could not check %s/%s for changes, scanning it: %v", req.Owner, req.Name, err)
		return nil, false
	}
	if !unchanged(previous, current, time.Now()) {
		return &current, false
	}
	// Keep the newest ETags, but not the time of the last full scan.
	current.Key, current.Type, current.ScannedAt = probeKey(req), probeType, previous.ScannedAt
	s.writeProbe(current)
	return &current, true
}

// localState fingerprints the watermarks and mapping of a repository.
func (s *isolatedScanner) localState(req scanRequest) (string, error) {
	cursor, err := s.db.Database.Query(context.Background(), `
		LET state = DOCUMENT("metadata/relscanner_state")
		RETURN [state.processed_repos[@repo], state.processed_releases[@repo].last_release_id]`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"repo": fmt.Sprintf("github/%s/%s", req.Owner, req.Name)}})
	if err != nil {
		return "", err
	}
	defer cursor.Close()
	var watermarks []*int64
	if _, err := cursor.ReadDocument(context.Background(), &watermarks); err != nil {
		return "", err
	}
	local, err := json.Marshal([]interface{}{watermarks, req.Mapping, req.IsPublic})
	return digest(string(local)), err
}

// saveProbe records a complete scan. The GitHub state is the one read before the
// scan, so anything published during it is picked up next time.
func (s *isolatedScanner) saveProbe(req scanRequest, probe *repoProbe) {
	if probe == nil {
		return
	}
	local, err := s.localState(req)
	if err != nil {
		log.Printf("⚠️  could not record the scan of %s/%s: %v", req.Owner, req.Name, err)
		return
	}
	probe.Key, probe.Type, probe.Local = probeKey(req), probeType, local
	probe.ScannedAt = time.Now().UTC().Format(time.RFC3339)
	s.writeProbe(*probe)
}

func (s *isolatedScanner) writeProbe(probe repoProbe) {
	s.write(`UPSERT { _key: @doc._key } INSERT @doc REPLACE @doc IN metadata`,
		map[string]interface{}{"doc": probe})
}

const probeType = "scan_probe"

func probeKey(req scanRequest) string {
	return "probe:" + scanStatusKey(req.Provider, req.Owner, req.Name)
}

func (s *isolatedScanner) fail(status scanStatus, reason string) {
	log.Printf("❌ Scan failed for %s/%s: %s", status.Owner, status.Name, reason)
	status.Status = statusFailed
	status.Reason = reason
	status.FailedAt = time.Now().UTC().Format(time.RFC3339)
	s.save(status)
}

func (s *isolatedScanner) loadAttempts() (map[string]string, error) {
	cursor, err := s.db.Database.Query(context.Background(), `RETURN DOCUMENT("metadata", @key).attempts`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": attemptsKey}})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()
	attempts := map[string]string{}
	if cursor.HasMore() {
		if _, err := cursor.ReadDocument(context.Background(), &attempts); err != nil {
			return nil, err
		}
	}
	return attempts, nil
}

// recordAttempt is saved after each scan, so a killed run does not lose it.
func (s *isolatedScanner) recordAttempt(key string) {
	s.write(`UPSERT { _key: @doc } INSERT { _key: @doc, attempts: { [@key]: @at } }
		UPDATE { attempts: { [@key]: @at } } IN metadata OPTIONS { mergeObjects: true }`,
		map[string]interface{}{"doc": attemptsKey, "key": key, "at": time.Now().UTC().Format(time.RFC3339)})
}

func (s *isolatedScanner) load(key string) (*scanStatus, error) {
	cursor, err := s.db.Database.Query(context.Background(), `RETURN DOCUMENT("metadata", @key)`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": key}})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()
	var status *scanStatus
	if cursor.HasMore() {
		if _, err := cursor.ReadDocument(context.Background(), &status); err != nil {
			return nil, err
		}
	}
	return status, nil
}

func (s *isolatedScanner) save(status scanStatus) {
	s.write(`UPSERT { _key: @doc._key } INSERT @doc REPLACE @doc IN metadata`,
		map[string]interface{}{"doc": status})
}

func (s *isolatedScanner) remove(key string) {
	s.write(`REMOVE { _key: @key } IN metadata OPTIONS { ignoreErrors: true }`,
		map[string]interface{}{"key": key})
}

// write uses its own context, so a status is still recorded after an interrupt.
func (s *isolatedScanner) write(query string, vars map[string]interface{}) {
	cursor, err := s.db.Database.Query(context.Background(), query, &arangodb.QueryOptions{BindVars: vars})
	if err != nil {
		log.Printf("⚠️  could not record scan status: %v", err)
		return
	}
	cursor.Close()
}

var scanRepoCmd = &cobra.Command{
	Use:    "scan-repo",
	Short:  "Scan the one repository described on stdin (used by process-workflow)",
	Hidden: true,
	RunE: func(_ *cobra.Command, _ []string) error {
		return scanOneRepo(os.Stdin)
	},
}

func init() {
	rootCmd.AddCommand(scanRepoCmd)
}

// scanOneRepo is the child side. Ordinary errors are logged and still count as
// a completed scan; only a crash or the time limit marks a repository failed.
func scanOneRepo(input io.Reader) error {
	var req scanRequest
	if err := json.NewDecoder(input).Decode(&req); err != nil {
		log.Printf("⚠️  invalid scan request: %v", err)
		os.Exit(setupExitCode)
	}
	serverURL = util.GetEnvOrDefault("API_BASE_URL", "http://localhost:3000")
	dbConn := database.InitializeDatabase()
	if dbConn.Database == nil {
		os.Exit(setupExitCode)
	}

	ctx := context.Background()
	state, err := loadScannerState(ctx, &dbConn)
	if err != nil {
		state = newScannerState()
	}

	switch req.Provider {
	case "github":
		err = processTrackedGitHubRepo(ctx, dbConn, req.Token, req.Owner, req.Name, req.IsPublic, state, req.Mapping)
	case "gitlab":
		err = processGitLabRepo(req.Token, req.Owner, req.Name, req.IsPublic, state.ProcessedRepos)
	default:
		err = fmt.Errorf("unknown provider %q", req.Provider)
	}
	if err != nil {
		log.Printf("⚠️  error processing %s/%s/%s: %v", req.Provider, req.Owner, req.Name, err)
		scanIncomplete = true
	}
	if err := saveScannerState(ctx, &dbConn, state); err != nil {
		log.Printf("⚠️  could not save scanner state: %v", err)
		scanIncomplete = true
	}
	if scanIncomplete {
		os.Exit(incompleteExitCode)
	}
	return nil
}
