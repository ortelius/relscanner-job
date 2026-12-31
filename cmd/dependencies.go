package cmd

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/util"
)

// releaseDependency is one image release referenced by a parent release's Helm
// charts. It is stored in the parent's "dependencies" list; Name and Version
// match the child release.
type releaseDependency struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Chart   string `json:"chart,omitempty"` // chart and subchart path, e.g. "platform/ortelius"
	Image   string `json:"image"`
	Digest  string `json:"digest,omitempty"`
}

// chartImage is a container image found in a rendered chart.
type chartImage struct {
	Image string
	Chart string
}

// backfillDependencies makes one run revisit releases that are already synced,
// so parents posted before dependency lists existed get one.
func backfillDependencies() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("RELSCANNER_BACKFILL_DEPENDENCIES")), "true")
}

// chartPath turns a rendered template's source, such as
// "root/charts/sub/templates/x.yaml", into the chart path "root/sub".
func chartPath(source string) string {
	parts := strings.Split(source, "/")
	path := []string{parts[0]}
	for i := 1; i+1 < len(parts) && parts[i] == "charts"; i += 2 {
		path = append(path, parts[i+1])
	}
	return strings.Join(path, "/")
}

// syncChartImages posts every image referenced by the charts as its own release
// and records the list on the parent release. An image that fails to sync stays
// in the list so the gap is visible.
func syncChartImages(ctx context.Context, dbConn database.DBConnection, state *ScannerState, chartDirs []string, parentName, parentVersion, owner, repoName, gitURL, commitSHA string, isPublic bool, repoMapping model.RepoMapping) (failures int) {
	var deps []releaseDependency
	seen := map[string]bool{}

	for _, chartDir := range chartDirs {
		images, err := runHelmTemplateImages(chartDir)
		if err != nil {
			log.Printf("      ⚠️  helm template failed for %s %s (%s): %v", parentName, parentVersion, filepath.Base(chartDir), err)
			failures++
			continue
		}
		if len(images) == 0 {
			log.Printf("      ℹ️  Helm chart %s for %s %s references no container images", filepath.Base(chartDir), parentName, parentVersion)
			continue
		}

		log.Printf("      🔍 Helm chart %s for %s %s references %d image(s)", filepath.Base(chartDir), parentName, parentVersion, len(images))
		for _, image := range images {
			if seen[image.Image] {
				continue
			}
			seen[image.Image] = true

			dep, err := postImageSBOMRelease(ctx, dbConn, state, image.Image, owner, repoName, gitURL, commitSHA, isPublic, repoMapping)
			if err != nil {
				if dep.Name != "" {
					failures++
				}
				log.Printf("      ⚠️  failed to sync SBOM release for chart image %s (from %s %s): %v", image.Image, parentName, parentVersion, err)
			}
			if dep.Name == "" {
				continue // not a valid image reference
			}
			dep.Chart = image.Chart
			deps = append(deps, dep)
		}
	}

	// Nothing found, possibly because rendering failed: keep any stored list.
	if len(deps) == 0 {
		return failures
	}
	if err := saveReleaseDependencies(ctx, dbConn, parentName, parentVersion, deps); err != nil {
		log.Printf("      ⚠️  failed to save dependencies of %s %s: %v", parentName, parentVersion, err)
		failures++
	}
	return failures
}

// saveReleaseDependencies replaces the dependency list of a stored release.
// It writes directly because re-posting an existing release does not update it.
func saveReleaseDependencies(ctx context.Context, dbConn database.DBConnection, releaseName, version string, deps []releaseDependency) error {
	keys, err := findReleaseKeys(ctx, dbConn, releaseName, version)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		log.Printf("      ⚠️  release %s %s not found, dependencies not saved", releaseName, version)
		return nil
	}
	for _, key := range keys {
		if err := updateReleaseByKey(ctx, dbConn, key, map[string]interface{}{"dependencies": deps}); err != nil {
			return err
		}
	}
	log.Printf("      🧩 Recorded %d dependencies on %s %s", len(deps), releaseName, version)
	return nil
}

// storedDockerSha returns the image digest of an already synced release, or "".
func storedDockerSha(ctx context.Context, dbConn database.DBConnection, releaseName, version string) string {
	query := `FOR r IN release FILTER r.name == @name && r.version == @version && r.dockersha != null LIMIT 1 RETURN r.dockersha`
	cursor, err := dbConn.Database.Query(ctx, query, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"name": releaseName, "version": util.CleanVersion(version)},
	})
	if err != nil {
		return ""
	}
	defer cursor.Close()

	var sha string
	if cursor.HasMore() {
		if _, err := cursor.ReadDocument(ctx, &sha); err != nil {
			return ""
		}
	}
	return sha
}
