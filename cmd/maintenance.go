package cmd

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/restapi/modules/lifecycle"
)

const maintenanceKey = "relscanner_maintenance"

// maintenanceState records when the passes that follow the scans last ran.
type maintenanceState struct {
	LifecycleSignature string `json:"lifecycle_signature"`
	LifecycleAt        string `json:"lifecycle_at"`
	ScorecardAt        string `json:"scorecard_at"`
}

func loadMaintenanceState(ctx context.Context, dbConn database.DBConnection) maintenanceState {
	var state maintenanceState
	cursor, err := dbConn.Database.Query(ctx, `RETURN DOCUMENT("metadata", @key)`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": maintenanceKey}})
	if err != nil {
		log.Printf("⚠️  could not read maintenance state: %v", err)
		return state
	}
	defer cursor.Close()
	if cursor.HasMore() {
		if _, err := cursor.ReadDocument(ctx, &state); err != nil {
			return maintenanceState{}
		}
	}
	return state
}

func saveMaintenanceState(ctx context.Context, dbConn database.DBConnection, fields map[string]interface{}) {
	cursor, err := dbConn.Database.Query(ctx,
		`UPSERT { _key: @key } INSERT MERGE({ _key: @key }, @fields) UPDATE @fields IN metadata`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": maintenanceKey, "fields": fields}})
	if err != nil {
		log.Printf("⚠️  could not save maintenance state: %v", err)
		return
	}
	cursor.Close()
}

// lifecycleSignature changes when a release is added or removed, and when
// osvdev-job or the backend rewrites the edges linking releases to CVEs.
func lifecycleSignature(ctx context.Context, dbConn database.DBConnection) (string, error) {
	cursor, err := dbConn.Database.Query(ctx, `
		LET newest = FIRST(FOR e IN release2cve COLLECT AGGREGATE latest = MAX(e.created_at) RETURN latest)
		RETURN [LENGTH(release), LENGTH(release2cve), newest]`, nil)
	if err != nil {
		return "", err
	}
	defer cursor.Close()
	var values []interface{}
	if _, err := cursor.ReadDocument(ctx, &values); err != nil {
		return "", err
	}
	signature, err := json.Marshal(values)
	return string(signature), err
}

// runLifecycleIfNeeded is Pass 4.
func runLifecycleIfNeeded(ctx context.Context, dbConn database.DBConnection) {
	previous := loadMaintenanceState(ctx, dbConn)
	signature, err := lifecycleSignature(ctx, dbConn)
	if err != nil {
		log.Printf("⚠️  could not check for release changes: %v", err)
	}
	if err == nil && signature == previous.LifecycleSignature && !due(previous.LifecycleAt, time.Now(), fullScanEvery) {
		log.Printf("⏭️  [Pass 4] No release or CVE changes; skipping lifecycle maintenance")
		return
	}

	log.Printf("🔍 [Pass 4] Maintaining release lifecycle history for latest %d versions...", lifecycle.DefaultSentinelHistoryVersions)
	if err := lifecycle.MaintainRecentSentinelHistory(ctx, dbConn, "", lifecycle.DefaultSentinelHistoryVersions); err != nil {
		log.Printf("⚠️  release lifecycle maintenance failed: %v", err)
		return
	}
	log.Printf("✅ [Pass 4] Release lifecycle maintenance complete; retained latest %d versions", lifecycle.DefaultSentinelHistoryVersions)
	// The signature read before the pass, so changes made during it run it again.
	saveMaintenanceState(ctx, dbConn, map[string]interface{}{
		"lifecycle_signature": signature,
		"lifecycle_at":        time.Now().UTC().Format(time.RFC3339),
	})
}

// runScorecardRefreshIfDue is Pass 5. New releases get a scorecard when they are
// posted, so refreshing the existing ones daily is enough.
func runScorecardRefreshIfDue(ctx context.Context, dbConn database.DBConnection) {
	if !due(loadMaintenanceState(ctx, dbConn).ScorecardAt, time.Now(), fullScanEvery) {
		return
	}
	log.Printf("🔍 [Pass 5] Refreshing OpenSSF scorecards for latest releases...")
	if refreshLatestReleaseScorecards(ctx, dbConn) {
		saveMaintenanceState(ctx, dbConn, map[string]interface{}{"scorecard_at": time.Now().UTC().Format(time.RFC3339)})
	}
}
