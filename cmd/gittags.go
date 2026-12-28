package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/google/go-github/v69/github"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"
)

// Release discovery sources. Tag-based releases are versioned source
// snapshots only; they do not establish that a package was published to a
// third-party registry.
const (
	ReleaseSourceGitHubRelease = "github_release"
	ReleaseSourceGitTag        = "git_tag"
	ReleaseSourceWorkflowBuild = "workflow_build"
)

// maxGitTagReleases caps tag-based discovery to the latest N qualifying tags.
const maxGitTagReleases = 5

// maxTagListPages bounds GitHub tag pagination (100 tags per page).
const maxTagListPages = 100

// forkReleaseRequest is the release payload posted for tag-based releases.
// The embedded ReleaseWithSBOM flattens to the exact JSON the API already
// accepts; the extra provenance fields are additive. NOTE: the backend
// model.ProjectRelease must declare release_source / is_fork / upstream_repo
// for them to be persisted -- until then the API ignores them.
type forkReleaseRequest struct {
	model.ReleaseWithSBOM
	ReleaseSource string `json:"release_source,omitempty"`
	IsFork        bool   `json:"is_fork,omitempty"`
	UpstreamRepo  string `json:"upstream_repo,omitempty"`
}

// gitVersionTag is a Git tag that parsed as a software version.
type gitVersionTag struct {
	TagName    string // original tag name, used for checkout
	Version    string // normalizeComponentVersion(tag), the Ortelius release version
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

// versionTagRe recognizes MAJOR.MINOR.PATCH with an optional prerelease and
// build metadata, after any "v" prefix is stripped:
//
//	1.2.3  12.0.499  5.1.0-rc.1  2.0.0-beta.1  5.1.0.rc1 (dot-separated rc form)
var versionTagRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z]+(?:[.\-][0-9A-Za-z]+)*)|\.((?:alpha|beta|rc|pre|preview)[0-9A-Za-z]*(?:[.\-][0-9A-Za-z]+)*))?(?:\+[0-9A-Za-z]+(?:[.\-][0-9A-Za-z]+)*)?$`)

var alphaDigitRe = regexp.MustCompile(`([A-Za-z])([0-9])`)

// parseGitVersionTag returns the parsed tag, or ok=false when the tag name is
// not a recognizable software version (branch markers, "latest", etc.).
func parseGitVersionTag(owner, repoName, tagName string) (gitVersionTag, bool) {
	version := normalizeComponentVersion(owner, repoName, tagName)
	m := versionTagRe.FindStringSubmatch(version)
	if m == nil {
		return gitVersionTag{}, false
	}
	pre := m[4]
	if pre == "" {
		pre = m[5]
	}

	// Reuse the Ortelius semver parser on a canonical M.m.p[-pre] string.
	canonical := fmt.Sprintf("%s.%s.%s", m[1], m[2], m[3])
	if pre != "" {
		canonical += "-" + pre
	}
	parsed := util.ParseSemver(canonical)
	if parsed == nil || parsed.Major == nil || parsed.Minor == nil || parsed.Patch == nil {
		return gitVersionTag{}, false
	}

	return gitVersionTag{
		TagName:    tagName,
		Version:    version,
		Major:      *parsed.Major,
		Minor:      *parsed.Minor,
		Patch:      *parsed.Patch,
		Prerelease: parsed.Prerelease,
	}, true
}

// prereleaseIdentifiers splits a prerelease into semver identifiers, also
// splitting letter/digit boundaries so "rc1" orders the same as "rc.1".
func prereleaseIdentifiers(pre string) []string {
	pre = alphaDigitRe.ReplaceAllString(pre, "$1.$2")
	return strings.FieldsFunc(pre, func(r rune) bool { return r == '.' || r == '-' })
}

func isNumericIdentifier(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// comparePrerelease follows semver precedence: a release outranks any of its
// prereleases; identifiers compare numerically if numeric, otherwise
// lexically; numeric identifiers rank below alphanumeric ones; a longer
// identifier list outranks its prefix.
func comparePrerelease(a, b string) int {
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}

	ai, bi := prereleaseIdentifiers(a), prereleaseIdentifiers(b)
	for i := 0; i < len(ai) && i < len(bi); i++ {
		an, bn := isNumericIdentifier(ai[i]), isNumericIdentifier(bi[i])
		switch {
		case an && bn:
			x, _ := strconv.ParseUint(ai[i], 10, 64)
			y, _ := strconv.ParseUint(bi[i], 10, 64)
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		case an:
			return -1
		case bn:
			return 1
		default:
			if c := strings.Compare(ai[i], bi[i]); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(ai) < len(bi):
		return -1
	case len(ai) > len(bi):
		return 1
	}
	return 0
}

// compareGitVersionTags compares version precedence (build metadata and tag
// spelling are ignored).
func compareGitVersionTags(a, b gitVersionTag) int {
	for _, p := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	return comparePrerelease(a.Prerelease, b.Prerelease)
}

// listQualifyingVersionTags pages through every tag of a repository and
// returns the recognizable version tags, newest version first, with tags that
// normalize to the same version collapsed to one (the lowest tag name wins).
// GitHub's tag ordering is never relied upon.
func listQualifyingVersionTags(ctx context.Context, client *github.Client, owner, repoName string) ([]gitVersionTag, error) {
	var tags []gitVersionTag

	opt := &github.ListOptions{PerPage: 100}
	for page := 0; page < maxTagListPages; page++ {
		ghTags, resp, err := client.Repositories.ListTags(ctx, owner, repoName, opt)
		if err != nil {
			return nil, fmt.Errorf("failed to list tags for %s/%s: %w", owner, repoName, err)
		}
		for _, t := range ghTags {
			if tag, ok := parseGitVersionTag(owner, repoName, t.GetName()); ok {
				tags = append(tags, tag)
			}
		}
		if resp == nil || resp.NextPage == 0 {
			break
		}
		if page == maxTagListPages-1 {
			log.Printf("      ⚠️  tag listing for %s/%s truncated at %d pages", owner, repoName, maxTagListPages)
		}
		opt.Page = resp.NextPage
	}

	// Descending by version precedence; ties (equivalent versions) are ordered
	// by version string then tag name ascending, so keeping the first of each
	// duplicate run is deterministic.
	sort.Slice(tags, func(i, j int) bool {
		if c := compareGitVersionTags(tags[i], tags[j]); c != 0 {
			return c > 0
		}
		if tags[i].Version != tags[j].Version {
			return tags[i].Version < tags[j].Version
		}
		return tags[i].TagName < tags[j].TagName
	})

	deduped := tags[:0]
	seen := make(map[string]bool, len(tags))
	for _, t := range tags {
		if seen[t.Version] {
			continue
		}
		seen[t.Version] = true
		deduped = append(deduped, t)
	}
	return deduped, nil
}

// hasGitHubReleases reports whether the repo has at least one non-draft
// GitHub Release with a tag -- the same filter processGitHubSourceReleases
// applies. An API failure is returned as an error so it is never mistaken for
// "no releases".
func hasGitHubReleases(ctx context.Context, client *github.Client, owner, repoName string) (bool, error) {
	opt := &github.ListOptions{PerPage: 100}
	for {
		releases, resp, err := client.Repositories.ListReleases(ctx, owner, repoName, opt)
		if err != nil {
			return false, fmt.Errorf("failed to list releases for %s/%s: %w", owner, repoName, err)
		}
		for _, r := range releases {
			if !r.GetDraft() && strings.TrimSpace(r.GetTagName()) != "" {
				return true, nil
			}
		}
		if resp == nil || resp.NextPage == 0 {
			return false, nil
		}
		opt.Page = resp.NextPage
	}
}

// processRepoReleaseDiscovery selects the release source for a repository:
//
//	non-fork:                       workflow runs + GitHub Releases
//	non-fork with neither:          Git version tags
//	fork with GitHub Releases:      GitHub Releases only
//	fork without GitHub Releases:   Git version tags only
//	fork without releases or tags:  skipped (logged)
//
// Forks never use workflow runs: a successful CI run on a fork is usually an
// upstream sync, not a release.
func processRepoReleaseDiscovery(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName string, repo *github.Repository, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	if !repo.GetFork() {
		if err := processSingleRepo(ctx, dbConn, client, token, owner, repoName, isPublic, state.ProcessedRepos, state.TouchedRepos, repoMapping); err != nil {
			log.Printf("      ⚠️  workflow scan skipped for %s/%s: %v", owner, repoName, err)
		}
		if err := processGitHubSourceReleases(ctx, dbConn, client, token, owner, repoName, isPublic, state, repoMapping); err != nil {
			return err
		}
		if repoSkipped(owner, repoName) {
			return nil
		}

		// Tags are the fallback for repositories that publish nothing else.
		// Skipping those with releases from another source avoids listing the
		// same software twice under different version names.
		hasReleases, err := hasGitHubReleases(ctx, client, owner, repoName)
		if err != nil || hasReleases {
			return err
		}
		other, err := hasNonTagReleases(ctx, dbConn, fmt.Sprintf("%s/%s", owner, repoName))
		if err != nil || other {
			return err
		}
		log.Printf("      No releases for %s/%s; using Git tag-based release discovery", owner, repoName)
		return processGitTagReleases(ctx, dbConn, client, token, owner, repoName, "", isPublic, state, repoMapping)
	}

	if repoSkipped(owner, repoName) {
		return nil
	}

	// Apps.ListRepos results omit parent metadata; load the full repo.
	if repo.GetParent() == nil && repo.GetSource() == nil {
		if full, _, err := client.Repositories.Get(ctx, owner, repoName); err != nil {
			log.Printf("      ⚠️  could not load fork metadata for %s/%s: %v", owner, repoName, err)
		} else {
			repo = full
		}
	}
	upstream := repo.GetParent().GetFullName()
	if upstream == "" {
		upstream = repo.GetSource().GetFullName()
	}

	log.Printf("      Processing repository %s/%s", owner, repoName)
	log.Printf("      Repository is a fork of %s", upstream)

	hasReleases, err := hasGitHubReleases(ctx, client, owner, repoName)
	if err != nil {
		// A failed lookup says nothing about whether releases exist, so do
		// not fall through to tag discovery.
		return err
	}
	if hasReleases {
		log.Printf("      GitHub Releases found for %s/%s; skipping workflow-based release discovery for fork", owner, repoName)
		return processGitHubSourceReleases(ctx, dbConn, client, token, owner, repoName, isPublic, state, repoMapping)
	}

	log.Printf("      No GitHub Releases found")
	log.Printf("      Using Git tag-based release discovery")
	log.Printf("      Skipping workflow-based release discovery for fork")
	return processGitTagReleases(ctx, dbConn, client, token, owner, repoName, upstream, isPublic, state, repoMapping)
}

// hasNonTagReleases reports whether a release with this name was stored from
// anything other than a Git tag, such as a workflow build.
func hasNonTagReleases(ctx context.Context, dbConn database.DBConnection, releaseName string) (bool, error) {
	query := `FOR r IN release FILTER r.name == @name AND r.release_source != @tag LIMIT 1 RETURN 1`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": releaseName, "tag": ReleaseSourceGitTag},
	})
	if err != nil {
		return false, fmt.Errorf("failed to look up releases of %s: %w", releaseName, err)
	}
	defer cursor.Close()
	return cursor.HasMore(), nil
}

// processGitTagReleases syncs the latest maxGitTagReleases version tags of a
// repository that has no GitHub Releases. upstream is empty unless it is a fork.
func processGitTagReleases(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName, upstream string, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	tags, err := listQualifyingVersionTags(ctx, client, owner, repoName)
	if err != nil {
		return err
	}
	log.Printf("      Found %d qualifying version tags", len(tags))
	if len(tags) == 0 {
		log.Printf("      ⏭️  Skipping %s/%s: no GitHub Releases and no qualifying version tags", owner, repoName)
		return nil
	}

	if len(tags) > maxGitTagReleases {
		tags = tags[:maxGitTagReleases]
	}
	log.Printf("      Selected latest %d version tags", len(tags))

	// Newest first, so the latest version is synced before older ones.
	for _, tag := range tags {
		if err := processGitTagRelease(ctx, dbConn, client, token, owner, repoName, upstream, tag, isPublic, state, repoMapping); err != nil {
			log.Printf("      ⚠️  tag release %s/%s %s failed: %v", owner, repoName, tag.TagName, err)
		}
	}
	return nil
}

// processGitTagRelease builds and posts one release from a Git tag. The
// source is checked out at the tag's resolved commit; the default branch is
// never scanned.
func processGitTagRelease(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName, upstream string, tag gitVersionTag, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	releaseName := fmt.Sprintf("%s/%s", owner, repoName)
	tagName := tag.TagName
	version := tag.Version
	gitURL := fmt.Sprintf("https://github.com/%s/%s", owner, repoName)

	log.Printf("      Processing tag %s", tagName)

	commitSHA, err := resolveGitHubReleaseCommit(ctx, client, owner, repoName, tagName)
	if err != nil {
		return fmt.Errorf("failed to resolve tag %s to a commit: %w", tagName, err)
	}
	log.Printf("      Resolved tag %s to commit %s", tagName, commitSHA)

	// Release identity is name + version + contentsha (= commit), so a release
	// is unchanged only if one already exists at this exact commit.
	known, err := releaseContentShas(ctx, dbConn, releaseName, version)
	if err != nil {
		log.Printf("      ⚠️  failed to check existing release for %s %s: %v", releaseName, version, err)
	}
	for _, sha := range known {
		if sha == commitSHA {
			log.Printf("      ⏭️  Tag release %s %s already synced at commit %s, skipping", releaseName, version, commitSHA)
			if backfillDependencies() {
				return backfillTagDependencies(ctx, dbConn, state, token, owner, repoName, tag, commitSHA, isPublic, repoMapping)
			}
			return nil
		}
	}
	if len(known) > 0 {
		log.Printf("      Tag %s now resolves to %s (previously synced at a different commit); regenerating SBOM", tagName, commitSHA)
	}

	tempDir, err := os.MkdirTemp("", "relscanner-tag-*")
	if err != nil {
		return err
	}
	defer func() {
		os.RemoveAll(tempDir)
		cleanStereoscopeTemps()
	}()

	if err := gitCloneCheckoutTag(githubCloneURL(token, owner, repoName), tagName, commitSHA, tempDir); err != nil {
		return fmt.Errorf("failed to check out tag %s: %w", tagName, err)
	}

	log.Printf("      Generating source SBOM for %s@%s", releaseName, tagName)
	sbomBytes, skip := generateSourceCheckoutSBOM(ctx, tempDir, owner, repoName, tagName, version)
	if skip {
		return nil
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
	mapping["GitTag"] = tagName
	mapping["GitVersion"] = version
	mapping["GitUrl"] = gitURL
	mapping["ProjectType"] = "application"

	if repoMapping.ArtifactNamespace != "" {
		mapping["DockerRepo"] = fmt.Sprintf("%s/%s", repoMapping.ArtifactNamespace, repoName)
	}

	applyGitScanMetadata(mapping, collectGitScanMetadata(tempDir, commitSHA))

	release := buildRelease(mapping, "application", isPublic)
	populateContentSha(release)
	attachScorecard(release)

	sbomObj := model.NewSBOM()
	sbomObj.Content = json.RawMessage(sbomBytes)
	req := forkReleaseRequest{
		ReleaseWithSBOM: model.ReleaseWithSBOM{ProjectRelease: *release, SBOM: *sbomObj},
		ReleaseSource:   ReleaseSourceGitTag,
		IsFork:          upstream != "",
		UpstreamRepo:    upstream,
	}

	if err := postRelease(serverURL, req); err != nil {
		return err
	}
	syncGitopsEndpoint(ctx, dbConn, owner, releaseName, version, repoMapping.GitopsEndpoint)
	log.Printf("      Successfully synchronized tag-based release %s %s (SHA: %s)", releaseName, version, release.ContentSha)

	// Container images referenced by a Helm chart in the tagged source are
	// separate releases with their own SBOMs; they are not merged into the
	// source SBOM above.
	if chartDir, ok := findHelmChartDir(tempDir); ok {
		syncChartImages(ctx, dbConn, state, []string{chartDir}, releaseName, version, owner, repoName, gitURL, commitSHA, isPublic, repoMapping)
	}

	return nil
}

// backfillTagDependencies records the chart dependencies of an already synced
// tag release without rebuilding its SBOM.
func backfillTagDependencies(ctx context.Context, dbConn database.DBConnection, state *ScannerState, token, owner, repoName string, tag gitVersionTag, commitSHA string, isPublic bool, repoMapping model.RepoMapping) error {
	tempDir, err := os.MkdirTemp("", "relscanner-tag-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempDir)

	if err := gitCloneCheckoutTag(githubCloneURL(token, owner, repoName), tag.TagName, commitSHA, tempDir); err != nil {
		return fmt.Errorf("failed to check out tag %s: %w", tag.TagName, err)
	}
	if chartDir, ok := findHelmChartDir(tempDir); ok {
		gitURL := fmt.Sprintf("https://github.com/%s/%s", owner, repoName)
		syncChartImages(ctx, dbConn, state, []string{chartDir}, fmt.Sprintf("%s/%s", owner, repoName), tag.Version, owner, repoName, gitURL, commitSHA, isPublic, repoMapping)
	}
	return nil
}

// releaseContentShas returns the content SHAs of every stored release with
// this name and version (normalized the way the backend stores it).
func releaseContentShas(ctx context.Context, dbConn database.DBConnection, releaseName, version string) ([]string, error) {
	query := `FOR r IN release FILTER r.name == @name && r.version == @version RETURN r.contentsha`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": releaseName, "version": util.CleanVersion(version)},
	})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()

	var shas []string
	for cursor.HasMore() {
		var sha string
		if _, err := cursor.ReadDocument(ctx, &sha); err == nil {
			shas = append(shas, sha)
		}
	}
	return shas, nil
}

// gitCloneCheckoutTag fetches exactly refs/tags/<tag> into dest, checks it
// out detached, and verifies both the tag's peeled commit and HEAD equal
// expectedSHA. It never touches a branch, so a branch sharing the tag's name
// cannot be scanned by mistake.
func gitCloneCheckoutTag(repoURL, tag, expectedSHA, dest string) error {
	tag = strings.TrimSpace(tag)
	expectedSHA = strings.TrimSpace(expectedSHA)
	if tag == "" || expectedSHA == "" {
		return fmt.Errorf("empty tag or expected commit")
	}
	ref := "refs/tags/" + tag

	run := func(args ...string) (string, error) {
		out, err := exec.Command("git", append([]string{"-C", dest}, args...)...).CombinedOutput()
		if err != nil {
			// Keep the access token out of logs.
			msg := strings.ReplaceAll(strings.TrimSpace(string(out)), repoURL, "<repo>")
			return "", fmt.Errorf("git %s: %w: %s", args[0], err, msg)
		}
		return strings.TrimSpace(string(out)), nil
	}

	if err := resetGitDir(dest); err != nil {
		return err
	}
	if _, err := run("init"); err != nil {
		return err
	}
	if _, err := run("remote", "add", "origin", repoURL); err != nil {
		return err
	}
	if _, err := run("fetch", "--depth", "2", "origin", ref+":"+ref); err != nil {
		return err
	}
	if _, err := run("checkout", "--detach", ref); err != nil {
		return err
	}

	tagCommit, err := run("rev-parse", ref+"^{commit}")
	if err != nil {
		return err
	}
	head, err := gitResolveHead(dest)
	if err != nil {
		return err
	}
	if tagCommit != expectedSHA || head != expectedSHA {
		return fmt.Errorf("tag %s checked out at %s (tag commit %s), expected %s", tag, head, tagCommit, expectedSHA)
	}

	_ = gitEnsurePreviousCommit(dest, head)
	return nil
}
