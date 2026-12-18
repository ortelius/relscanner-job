package cmd

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// defaultMaxSBOMFiles is the largest number of git-tracked files in a checkout
// that the scanner will try to generate an SBOM for. Reference points:
// nginx ~540 files, curl ~4.7k, arangodb ~19k, nodejs/node ~57k. torvalds/linux
// (80k+ files, several GB) exhausts the job's 1Gi memory limit inside
// isCCppRepo/cdxgen, which kills the whole run and starves every repo scanned
// after it. The cdxgen scan runs with ATOM_CMD=/bin/false (see
// generateCdxgenSBOM); watch job memory on repos near this limit.
const defaultMaxSBOMFiles = 75000

// maxSBOMFiles returns the file-count gate. RELSCANNER_MAX_SBOM_FILES overrides
// the default; 0 or a negative value disables the gate.
func maxSBOMFiles() int {
	raw := strings.TrimSpace(os.Getenv("RELSCANNER_MAX_SBOM_FILES"))
	if raw == "" {
		return defaultMaxSBOMFiles
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return defaultMaxSBOMFiles
	}
	return n
}

// countTrackedFiles returns how many files git tracks in the checkout at dir.
// It reads only the git index, so it is fast even for very large trees and
// never opens the files themselves.
func countTrackedFiles(dir string) (int, error) {
	out, err := exec.Command("git", "-C", dir, "ls-files", "-z").Output()
	if err != nil {
		return 0, fmt.Errorf("git ls-files failed: %w", err)
	}
	return bytes.Count(out, []byte{0}), nil
}

// exceedsSBOMFileGate reports whether the checkout at dir has more tracked
// files than the gate allows, along with the count. If the count cannot be
// determined the gate does not trigger, so a git hiccup never blocks a scan.
func exceedsSBOMFileGate(dir string) (bool, int, error) {
	limit := maxSBOMFiles()
	if limit <= 0 {
		return false, 0, nil
	}
	n, err := countTrackedFiles(dir)
	if err != nil {
		return false, 0, err
	}
	return n > limit, n, nil
}
