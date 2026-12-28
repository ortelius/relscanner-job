package cmd

// Each repository is scanned in a child process, so one that hangs, panics or
// runs out of memory fails on its own and the run carries on. Failures are
// stored in the metadata collection, where the backend reads them for the
// organization cards.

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
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"
	"github.com/spf13/cobra"
)

const (
	defaultScanTimeout = 30 * time.Minute
	defaultRetryAfter  = 24 * time.Hour

	// setupExitCode marks a child that could not start scanning, which says
	// nothing about the repository.
	setupExitCode = 10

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
}

type scanAction int

const (
	actionScan scanAction = iota
	actionSkip
	actionMarkDead // an earlier run stopped while scanning this repository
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
		return fmt.Errorf("took longer than %s", timeout)
	}
	return err
}

type isolatedScanner struct {
	ctx        context.Context
	db         database.DBConnection
	seen       map[string]bool
	timeout    time.Duration
	retryAfter time.Duration
}

func newIsolatedScanner(ctx context.Context, db database.DBConnection) *isolatedScanner {
	return &isolatedScanner{
		ctx: ctx, db: db, seen: map[string]bool{},
		timeout:    durationFromEnv("RELSCANNER_SCAN_TIMEOUT", defaultScanTimeout),
		retryAfter: durationFromEnv("RELSCANNER_RETRY_AFTER", defaultRetryAfter),
	}
}

// scan scans one repository, at most once per run.
func (s *isolatedScanner) scan(req scanRequest) {
	key := scanStatusKey(req.Provider, req.Owner, req.Name)
	if s.ctx.Err() != nil || s.seen[key] || repoSkipped(req.Owner, req.Name) {
		return
	}
	s.seen[key] = true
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
	}

	switch decideScan(previous, time.Now().UTC(), s.timeout, s.retryAfter) {
	case actionSkip:
		log.Printf("      ⏭️  Skipping %s: it failed recently or another run is scanning it", repo)
		return
	case actionMarkDead:
		s.fail(*previous, "the scanner stopped while scanning it, possibly out of memory")
		return
	case actionScan:
	}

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

	err = runIsolated(s.ctx, s.timeout, input, exe, "scan-repo")
	var exit *exec.ExitError
	switch {
	case s.ctx.Err() != nil: // interrupted by the operator
		s.remove(key)
	case err == nil:
		s.remove(key)
	case errors.As(err, &exit) && exit.ExitCode() == setupExitCode:
		log.Printf("⚠️  the scan of %s could not start", repo)
		s.remove(key)
	case errors.As(err, &exit):
		s.fail(status, fmt.Sprintf("the scan crashed (%v), possibly out of memory", err))
	default:
		s.fail(status, err.Error())
	}
}

func (s *isolatedScanner) fail(status scanStatus, reason string) {
	log.Printf("❌ Scan failed for %s/%s: %s", status.Owner, status.Name, reason)
	status.Status = statusFailed
	status.Reason = reason
	status.FailedAt = time.Now().UTC().Format(time.RFC3339)
	s.save(status)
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
	}
	if err := saveScannerState(ctx, &dbConn, state); err != nil {
		log.Printf("⚠️  could not save scanner state: %v", err)
	}
	return nil
}
