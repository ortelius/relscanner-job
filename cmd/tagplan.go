package cmd

// Which tags of a repository need work. Standard library only.

import "time"

const (
	firstScanTags = 5  // tags taken from a repository seen for the first time
	maxTagsPerRun = 10 // newest first; the rest wait for the next run
	maxTagWait    = 24 * time.Hour
)

type tagRef struct{ Name, SHA string }

type tagRecord struct {
	SHA      string `json:"sha"`
	Done     bool   `json:"done"`
	Posted   bool   `json:"posted"` // parent release stored; only chart images are left
	Attempts int    `json:"attempts"`
	// FirstSeen is empty for tags that existed before the repository was tracked.
	FirstSeen string `json:"first_seen"`
}

// planTags updates records from refs, ordered newest version first, and returns
// the tags to process. baseline marks a first scan or a changed mapping. more
// reports that due tags were left for a later run.
func planTags(records map[string]tagRecord, refs []tagRef, baseline bool, now time.Time) (due []tagRef, more bool) {
	for i, ref := range refs {
		rec, known := records[ref.Name]
		switch {
		case baseline:
			rec = tagRecord{SHA: ref.SHA, Done: i >= firstScanTags}
		case !known:
			rec = tagRecord{SHA: ref.SHA, FirstSeen: now.UTC().Format(time.RFC3339)}
		case rec.SHA != ref.SHA: // the tag was moved
			rec = tagRecord{SHA: ref.SHA, FirstSeen: now.UTC().Format(time.RFC3339)}
		}
		records[ref.Name] = rec
		if rec.Done {
			continue
		}
		if len(due) == maxTagsPerRun {
			more = true
			continue
		}
		due = append(due, ref)
	}
	return due, more
}

func youngerThan(firstSeen string, now time.Time, limit time.Duration) bool {
	t, err := time.Parse(time.RFC3339, firstSeen)
	return err == nil && now.Sub(t) < limit
}

// shouldWait reports whether to hold back a release whose better SBOM may still
// appear. The backend ignores a second post, so it cannot be replaced later.
func shouldWait(firstSeen string, now time.Time, settle time.Duration, hasRelease, assetSBOM, imageSBOM, runActive bool) bool {
	switch {
	case assetSBOM:
		return false
	case !hasRelease && youngerThan(firstSeen, now, settle):
		return true
	default:
		return !imageSBOM && runActive && youngerThan(firstSeen, now, maxTagWait)
	}
}

// failed counts a failed attempt and gives up after limit of them.
func (r tagRecord) failed(limit int) tagRecord {
	r.Attempts++
	r.Done = r.Attempts >= limit
	return r
}
