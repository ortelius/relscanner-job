package cmd

// Tag-driven release discovery for GitHub repositories that have version tags.
// Each new tag gets one release; its SBOM comes from, in order, the GitHub
// release's assets, the image built for that commit, or the tagged source.
// Helm chart images are then synced as separate releases.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/google/go-github/v69/github"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"
)

// Set by the tag flow in the child process, which works on one tag at a time.
var (
	// holdUnscannedImages fails a chart image that could not be scanned, so it
	// is retried instead of being stored with an empty SBOM.
	holdUnscannedImages bool
	// waitForPyPI lets a Python version that is not published yet be retried.
	waitForPyPI   bool
	pypiIsPending bool
)

var errWaiting = errors.New("waiting for a release or build")

type tagState struct {
	Key     string               `json:"_key"`
	Type    string               `json:"type"`
	Mapping string               `json:"mapping"`
	Tags    map[string]tagRecord `json:"tags"`
}

type tagFlow struct {
	db          database.DBConnection
	client      *github.Client
	token       string
	owner, repo string
	upstream    string
	fork        bool
	public      bool
	state       *ScannerState
	mapping     model.RepoMapping
	settle      time.Duration
	maxAttempts int
}

// processByTags handles a repository that has version tags or releases. handled
// is false when it has neither, leaving it to workflow run discovery.
func processByTags(ctx context.Context, f *tagFlow) (handled bool, err error) {
	tags, err := listQualifyingVersionTags(ctx, f.client, f.owner, f.repo)
	if err != nil {
		return true, err
	}
	releases, _, err := f.client.Repositories.ListReleases(ctx, f.owner, f.repo, &github.ListOptions{PerPage: 10})
	if err != nil {
		return true, err
	}

	versions := map[string]string{}
	var refs []tagRef
	for _, t := range tags {
		versions[t.TagName] = t.Version
		refs = append(refs, tagRef{t.TagName, t.CommitSHA})
	}
	// Releases whose tags do not look like versions are still releases.
	for _, r := range releases {
		name := r.GetTagName()
		if r.GetDraft() || name == "" || versions[name] != "" {
			continue
		}
		if _, ok := parseGitVersionTag(f.owner, f.repo, name); ok {
			continue // listed above, or a duplicate of a listed version
		}
		sha, err := resolveGitHubReleaseCommit(ctx, f.client, f.owner, f.repo, name)
		if err != nil {
			return true, err
		}
		versions[name] = releaseVersionFromGitHubRelease(f.owner, f.repo, r)
		refs = append(refs, tagRef{name, sha})
	}
	if len(refs) == 0 {
		return false, nil
	}

	st, err := f.load(ctx)
	if err != nil {
		return true, err
	}
	encoded, err := json.Marshal(f.mapping)
	if err != nil {
		return true, err
	}
	baseline := len(st.Tags) == 0 || st.Mapping != digest(string(encoded)) || backfillDependencies()
	st.Mapping = digest(string(encoded))

	due, more := planTags(st.Tags, refs, baseline, time.Now())
	scanIncomplete = scanIncomplete || more
	// Saved first, so an interrupted run does not take a new baseline.
	if err := f.save(ctx, st); err != nil {
		return true, err
	}

	for _, ref := range due {
		rec := st.Tags[ref.Name]
		last := rec.Attempts >= f.maxAttempts-1
		holdUnscannedImages, waitForPyPI, pypiIsPending = !last, !last, false

		err := f.process(ctx, ref, versions[ref.Name], &rec)
		switch {
		case err == nil:
			rec.Done = true
		case errors.Is(err, errWaiting):
			log.Printf("      ⏳ %s/%s %s: %v", f.owner, f.repo, ref.Name, err)
			scanIncomplete = true
		default:
			rec = rec.failed(f.maxAttempts)
			log.Printf("      ⚠️  tag %s/%s %s failed (attempt %d of %d): %v", f.owner, f.repo, ref.Name, rec.Attempts, f.maxAttempts, err)
			if rec.Done {
				log.Printf("      ⚠️  giving up on %s/%s %s", f.owner, f.repo, ref.Name)
			} else {
				scanIncomplete = true
			}
		}
		holdUnscannedImages, waitForPyPI = false, false
		st.Tags[ref.Name] = rec
		if err := f.save(ctx, st); err != nil {
			return true, err
		}
	}
	return true, nil
}

// process syncs one tag. rec.Posted is set once the parent release is stored.
func (f *tagFlow) process(ctx context.Context, ref tagRef, version string, rec *tagRecord) error {
	releaseName := f.owner + "/" + f.repo
	gitURL := "https://github.com/" + releaseName

	release, resp, err := f.client.Repositories.GetReleaseByTag(ctx, f.owner, f.repo, ref.Name)
	if err != nil {
		if resp == nil || resp.StatusCode != http.StatusNotFound {
			return fmt.Errorf("could not look up the release: %w", err)
		}
		release = nil
	}
	if release != nil {
		version = releaseVersionFromGitHubRelease(f.owner, f.repo, release)
	}

	tempDir, err := os.MkdirTemp("", "relscanner-tag-*")
	if err != nil {
		return err
	}
	defer func() {
		os.RemoveAll(tempDir)
		cleanStereoscopeTemps()
	}()
	cloned := false
	checkout := func() error {
		if cloned {
			return nil
		}
		if err := gitCloneCheckoutTag(githubCloneURL(f.token, f.owner, f.repo), ref.Name, ref.SHA, tempDir); err != nil {
			return fmt.Errorf("failed to check out tag %s: %w", ref.Name, err)
		}
		cloned = true
		return nil
	}

	// A release stored before this flow is kept unless the tag has moved, which
	// planTags marks by setting FirstSeen.
	if !rec.Posted && rec.FirstSeen == "" {
		exists, err := releaseAlreadySynced(ctx, f.db, f.state, releaseName, version)
		if err != nil {
			return err
		}
		rec.Posted = exists
	}

	if rec.Posted {
		syncGitopsEndpoint(ctx, f.db, f.owner, releaseName, version, f.mapping.GitopsEndpoint)
	} else {
		if err := f.post(ctx, ref, version, release, rec, checkout, tempDir); err != nil {
			return err
		}
		if !rec.Posted {
			return nil // too large to scan
		}
	}

	var chartDirs []string
	if release != nil {
		hasChart := false
		for _, a := range release.Assets {
			hasChart = hasChart || isHelmChartArchiveAsset(a.GetName())
		}
		if hasChart {
			chartTemp := func(string) (string, error) { return tempDirFor(tempDir) }
			chartDirs, err = downloadGitHubReleaseHelmChartAssets(ctx, f.client, f.owner, f.repo, release.GetID(), ref.SHA, chartTemp)
			if err != nil {
				return fmt.Errorf("could not download the Helm chart: %w", err)
			}
		}
	} else {
		if err := checkout(); err != nil {
			return err
		}
		if dir, ok := findHelmChartDir(tempDir); ok {
			chartDirs = []string{dir}
		}
	}
	if failures := syncChartImages(ctx, f.db, f.state, chartDirs, releaseName, version, f.owner, f.repo, gitURL, ref.SHA, f.public, f.mapping); failures > 0 {
		return fmt.Errorf("%d chart image(s) not synced", failures)
	}
	return nil
}

// tempDirFor returns a directory beside the checkout, which cloning would empty.
func tempDirFor(checkout string) (string, error) {
	dir := checkout + "-chart"
	return dir, os.MkdirAll(dir, 0o700)
}

// post builds and stores the parent release of a tag.
func (f *tagFlow) post(ctx context.Context, ref tagRef, version string, release *github.RepositoryRelease, rec *tagRecord, checkout func() error, tempDir string) error {
	releaseName := f.owner + "/" + f.repo
	var sbom []byte
	var image string
	assetSBOM, imageSBOM, runActive := false, false, false

	if release != nil {
		if data, err := downloadGitHubReleaseSBOMAsset(ctx, f.client, f.owner, f.repo, release.GetID()); err == nil && len(data) > 0 {
			sbom, assetSBOM = data, true
		} else {
			assets := tempDir + "-assets"
			defer os.RemoveAll(assets)
			dir := func(string) (string, error) { return assets, os.MkdirAll(assets, 0o700) }
			if path, _, err := downloadGitHubReleaseJavaArtifactAsset(ctx, f.client, f.owner, f.repo, release.GetID(), dir); err == nil && path != "" {
				if generated, _, err := generateSBOMFromInput(ctx, path); err == nil {
					sbom, assetSBOM = generated, true
				}
			}
		}
	}

	// A fork's workflow runs are usually upstream syncs, not builds of releases.
	if len(sbom) == 0 && !f.fork {
		runs, _, err := f.client.Actions.ListRepositoryWorkflowRuns(ctx, f.owner, f.repo, &github.ListWorkflowRunsOptions{
			HeadSHA: ref.SHA, ListOptions: github.ListOptions{PerPage: 20},
		})
		if err != nil {
			return fmt.Errorf("could not list workflow runs: %w", err)
		}
		for _, run := range runs.WorkflowRuns {
			if run.GetStatus() != "completed" {
				runActive = true
				continue
			}
			if run.GetConclusion() != "success" || strings.HasPrefix(run.GetEvent(), "pull_request") {
				continue
			}
			analysis, err := fetchAndAnalyzeRun(ctx, f.client, f.owner, f.repo, run.GetID())
			if err != nil {
				if isExpiredWorkflowLogs(err) {
					continue
				}
				return fmt.Errorf("could not read workflow run %d: %w", run.GetID(), err)
			}
			if analysis == nil {
				continue
			}
			if analysis.DockerImage != "" {
				if data, err := extractSBOMFromImage(analysis.DockerImage); err == nil && len(data) > 0 {
					sbom = data
				} else if data, _, err := generateSBOMFromInput(ctx, analysis.DockerImage); err == nil {
					sbom = data
				}
				if len(sbom) > 0 {
					image, imageSBOM = analysis.DockerImage, true
					break
				}
			}
			if analysis.HasSBOM {
				if data, err := downloadSBOMArtifact(ctx, f.client, f.owner, f.repo, run.GetID()); err == nil && len(data) > 0 {
					sbom, imageSBOM = data, true
					break
				}
			}
		}
	}

	if shouldWait(rec.FirstSeen, time.Now(), f.settle, release != nil, assetSBOM, imageSBOM, runActive) {
		return errWaiting
	}

	if err := checkout(); err != nil {
		return err
	}
	if len(sbom) == 0 {
		generated, skip := generateSourceCheckoutSBOM(ctx, tempDir, f.owner, f.repo, ref.Name, version)
		if skip {
			return nil
		}
		if pypiIsPending {
			return errNotOnPyPI
		}
		sbom = generated
	} else if cleaned, err := cleanupCycloneDXMainComponent(sbom, f.owner, f.repo, version); err == nil {
		sbom = cleaned
	}
	if len(sbom) == 0 {
		sbom = minimalCycloneDXSBOM(f.owner, f.repo, version)
	}

	mapping := util.GetDerivedEnvMapping(make(map[string]string))
	mapping["CompName"] = releaseName
	mapping["GitRepoProject"] = f.repo
	mapping["GitRepo"] = f.repo
	mapping["GitOrg"] = f.owner
	mapping["GitCommit"] = ref.SHA
	mapping["GitTag"] = ref.Name
	mapping["GitVersion"] = version
	mapping["GitUrl"] = "https://github.com/" + releaseName
	mapping["ProjectType"] = "application"
	if release != nil {
		mapping["GitBranch"] = release.GetTargetCommitish()
		mapping["BuildId"] = fmt.Sprintf("%d", release.GetID())
		mapping["BuildNumber"] = fmt.Sprintf("%d", release.GetID())
		mapping["BuildUrl"] = release.GetHTMLURL()
		mapping["BuildDate"] = githubTimestampToString(release.GetPublishedAt())
	}
	if image != "" {
		mapping["DockerRepo"] = image
		mapping["DockerTag"] = version
		mapping["DockerSha"] = resolveDockerImageDigest(image)
		mapping["ProjectType"] = "container"
	}
	if f.mapping.ArtifactNamespace != "" {
		mapping["DockerRepo"] = fmt.Sprintf("%s/%s", f.mapping.ArtifactNamespace, f.repo)
	}
	applyGitScanMetadata(mapping, collectGitScanMetadata(tempDir, ref.SHA))

	built := buildRelease(mapping, mapping["ProjectType"], f.public)
	populateContentSha(built)
	attachScorecard(built)

	sbomObj := model.NewSBOM()
	sbomObj.Content = json.RawMessage(sbom)
	payload := model.ReleaseWithSBOM{ProjectRelease: *built, SBOM: *sbomObj}
	var req interface{} = payload
	if release == nil {
		req = forkReleaseRequest{ReleaseWithSBOM: payload, ReleaseSource: ReleaseSourceGitTag, IsFork: f.fork, UpstreamRepo: f.upstream}
	}
	if err := postRelease(serverURL, req); err != nil {
		return err
	}
	rec.Posted = true
	markReleaseSynced(f.state, releaseName, version)
	syncGitopsEndpoint(ctx, f.db, f.owner, releaseName, version, f.mapping.GitopsEndpoint)
	log.Printf("      🚀 Release %s %s synced (SHA: %s)", releaseName, version, built.ContentSha)
	return nil
}

func (f *tagFlow) key() string {
	return "tags:" + scanStatusKey("github", f.owner, f.repo)
}

func (f *tagFlow) load(ctx context.Context) (tagState, error) {
	st := tagState{}
	cursor, err := f.db.Database.Query(ctx, `RETURN DOCUMENT("metadata", @key)`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": f.key()}})
	if err != nil {
		return st, err
	}
	defer cursor.Close()
	if cursor.HasMore() {
		var found *tagState
		if _, err := cursor.ReadDocument(ctx, &found); err != nil {
			return st, err
		}
		if found != nil {
			st = *found
		}
	}
	st.Key, st.Type = f.key(), "tag_state"
	if st.Tags == nil {
		st.Tags = map[string]tagRecord{}
	}
	return st, nil
}

func (f *tagFlow) save(ctx context.Context, st tagState) error {
	cursor, err := f.db.Database.Query(ctx, `UPSERT { _key: @doc._key } INSERT @doc REPLACE @doc IN metadata`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"doc": st}})
	if err != nil {
		return err
	}
	return cursor.Close()
}

func maxTagAttempts() int {
	if n, err := strconv.Atoi(os.Getenv("RELSCANNER_MAX_TAG_ATTEMPTS")); err == nil && n > 0 {
		return n
	}
	return 5
}
