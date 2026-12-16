package cmd

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/google/go-github/v69/github"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
)

// Tag fallback for repos that publish no GitHub Releases.
//
// processGitHubSourceReleases only knows about GitHub Release objects, so a
// repo that just pushes git tags (v1.2.3) was never scanned and its
// organization showed up in Ortelius with zero releases. When a repo has no
// non-draft GitHub Releases at all, the newest stable version tag is treated as
// a release instead. Repos that do have GitHub Releases are untouched.

// tagFallbackMaxReleases is how many of the newest stable tags are scanned for a
// repo with no GitHub Releases. Only the latest is wanted: each tag costs a
// checkout and an SBOM generation, and the UI only shows the latest release.
const tagFallbackMaxReleases = 1

// tagFallbackMaxPages bounds how far back the tag list is read (100 tags per
// page) when looking for the newest stable version.
const tagFallbackMaxPages = 3

var (
	// A version-like run of numbers, e.g. "1.2.3" in "v1.2.3", "release-1.2.3"
	// or "api/v1.2" (curl-style "8_1_0" is accepted too).
	tagVersionRunRe = regexp.MustCompile(`\d+(?:[._]\d+)*`)

	// Pre-release and moving-tag markers, matched as whole tokens so that
	// "v1.2.3-rc.1" and "nightly-2024-01-01" are rejected but a name that merely
	// contains the letters (e.g. "predator") is not.
	tagUnstableRe = regexp.MustCompile(`(?i)(^|[-._+/])(alpha|beta|rc|pre|preview|dev|nightly|snapshot|canary|edge|latest|stable|test|head|main|master)(\d*)($|[-._+/])`)
)

// isStableVersionTag reports whether a tag looks like a published, stable
// version: it contains a version number and is not a pre-release or a moving
// tag such as "latest" or "nightly".
func isStableVersionTag(tag string) bool {
	tag = strings.TrimSpace(strings.TrimPrefix(tag, "refs/tags/"))
	// At least two numeric parts ("1.2"): a bare number is a build counter
	// ("build-42") or a moving major tag ("v4"), not a release version.
	if tag == "" || len(tagVersionParts(tag)) < 2 {
		return false
	}
	return !tagUnstableRe.MatchString(tag)
}

// tagVersionParts returns the numeric parts of the first version-like run in a
// tag, for ordering ("v1.10.0" -> [1 10 0]).
func tagVersionParts(tag string) []int {
	run := tagVersionRunRe.FindString(tag)
	fields := strings.FieldsFunc(run, func(r rune) bool { return r == '.' || r == '_' })
	parts := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			n = 0
		}
		parts = append(parts, n)
	}
	return parts
}

// compareTagVersions orders tags by numeric version, newest greater. Missing
// trailing parts count as zero, so "1.2" and "1.2.0" tie on version and are
// then ordered by name.
func compareTagVersions(a, b string) int {
	pa, pb := tagVersionParts(a), tagVersionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return strings.Compare(a, b)
}

// newestStableTags returns up to max stable tags, newest version first.
func newestStableTags(tags []*github.RepositoryTag, max int) []*github.RepositoryTag {
	stable := make([]*github.RepositoryTag, 0, len(tags))
	for _, t := range tags {
		if isStableVersionTag(t.GetName()) && t.GetCommit().GetSHA() != "" {
			stable = append(stable, t)
		}
	}
	sort.SliceStable(stable, func(i, j int) bool {
		return compareTagVersions(stable[i].GetName(), stable[j].GetName()) > 0
	})
	if len(stable) > max {
		stable = stable[:max]
	}
	return stable
}

// tagAsRelease builds the release object the rest of the scanner expects from a
// tag. It has no GitHub release ID (so no assets are looked up) and uses the
// tagged commit's date as the publish time.
func tagAsRelease(ctx context.Context, client *github.Client, owner, repoName string, tag *github.RepositoryTag) *github.RepositoryRelease {
	name := tag.GetName()
	sha := tag.GetCommit().GetSHA()
	url := fmt.Sprintf("https://github.com/%s/%s/releases/tag/%s", owner, repoName, name)

	rel := &github.RepositoryRelease{
		TagName:         github.Ptr(name),
		Name:            github.Ptr(name),
		TargetCommitish: github.Ptr(sha),
		HTMLURL:         github.Ptr(url),
	}

	commit, _, err := client.Repositories.GetCommit(ctx, owner, repoName, sha, nil)
	if err != nil {
		log.Printf("      ⚠️  could not read commit %s for tag %s/%s %s: %v", sha, owner, repoName, name, err)
		return rel
	}
	when := commit.GetCommit().GetCommitter().GetDate()
	if when.IsZero() {
		when = commit.GetCommit().GetAuthor().GetDate()
	}
	if !when.IsZero() {
		rel.PublishedAt = &github.Timestamp{Time: when.Time.UTC()}
		rel.CreatedAt = &github.Timestamp{Time: when.Time.UTC()}
	}
	return rel
}

// processTagFallbackReleases scans the newest stable version tag(s) of a repo
// that has no GitHub Releases. Nothing is stored in the release watermark: tags
// have no release ID, and processGitHubSourceRelease already skips work for a
// version that is stored.
func processTagFallbackReleases(ctx context.Context, dbConn database.DBConnection, client *github.Client, token, owner, repoName string, isPublic bool, state *ScannerState, repoMapping model.RepoMapping) error {
	var all []*github.RepositoryTag
	opt := &github.ListOptions{PerPage: 100}
	for page := 0; page < tagFallbackMaxPages; page++ {
		tags, resp, err := client.Repositories.ListTags(ctx, owner, repoName, opt)
		if err != nil {
			return fmt.Errorf("failed to list tags for %s/%s: %w", owner, repoName, err)
		}
		all = append(all, tags...)
		if resp == nil || resp.NextPage == 0 {
			break
		}
		opt.Page = resp.NextPage
	}

	chosen := newestStableTags(all, tagFallbackMaxReleases)
	if len(chosen) == 0 {
		return nil
	}

	log.Printf("      🏷️  %s/%s has no GitHub Releases; using newest stable tag(s) instead", owner, repoName)
	for _, tag := range chosen {
		rel := tagAsRelease(ctx, client, owner, repoName, tag)
		if err := processGitHubSourceRelease(ctx, dbConn, client, token, owner, repoName, rel, isPublic, state, repoMapping); err != nil {
			log.Printf("      ⚠️  tag release %s/%s %s failed: %v", owner, repoName, tag.GetName(), err)
		}
	}
	return nil
}
