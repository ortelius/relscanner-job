package cmd

// Dependency resolution for Python projects that have a pyproject.toml and no
// requirements.txt. Standard library only.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var pypiBase = "https://pypi.org/pypi"

// errNotOnPyPI means the project is published but this version is not yet.
var errNotOnPyPI = errors.New("version is not on PyPI yet")

var (
	tomlSectionRe = regexp.MustCompile(`^\s*\[\s*([^\]]+?)\s*\]`)
	tomlNameRe    = regexp.MustCompile(`^\s*name\s*=\s*["']([A-Za-z0-9][A-Za-z0-9._-]*)["']`)
	versionSafeRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+!_-]*$`)
)

func pythonProject(dir string) bool {
	_, pyproject := os.Stat(filepath.Join(dir, "pyproject.toml"))
	_, requirements := os.Stat(filepath.Join(dir, "requirements.txt"))
	return pyproject == nil && errors.Is(requirements, os.ErrNotExist)
}

func pyprojectName(content string) string {
	section := ""
	for _, line := range strings.Split(content, "\n") {
		if m := tomlSectionRe.FindStringSubmatch(line); m != nil {
			section = m[1]
		} else if section == "project" || section == "tool.poetry" {
			if m := tomlNameRe.FindStringSubmatch(line); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

type pypiInfo struct {
	Info struct {
		HomePage    string            `json:"home_page"`
		ProjectURLs map[string]string `json:"project_urls"`
	} `json:"info"`
	URLs []struct {
		Uploaded string `json:"upload_time_iso_8601"`
	} `json:"urls"`
}

func pypiGet(ctx context.Context, path string) (*pypiInfo, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pypiBase+path, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	info := &pypiInfo{}
	return info, resp.StatusCode, json.NewDecoder(resp.Body).Decode(info)
}

// belongsTo reports whether the PyPI project links to the repository, so that a
// package which merely shares the name is not scanned in its place.
func (p *pypiInfo) belongsTo(owner, repo string) bool {
	link := regexp.MustCompile(`(?i)github\.com/` + regexp.QuoteMeta(owner+"/"+repo) + `(\.git)?([/#?]|$)`)
	if link.MatchString(p.Info.HomePage) {
		return true
	}
	for _, u := range p.Info.ProjectURLs {
		if link.MatchString(u) {
			return true
		}
	}
	return false
}

// resolvePython writes requirements-resolved.txt in workDir and returns its
// path. It resolves name==version when PyPI has that release of this
// repository's package, and otherwise the dependencies in pyproject.toml. With
// wait set, a version not yet on PyPI returns errNotOnPyPI. commitTime limits
// the fallback to packages that existed when the code was committed.
func resolvePython(ctx context.Context, srcDir, workDir, owner, repo, version, commitTime string, wait bool) (string, error) {
	content, err := os.ReadFile(filepath.Join(srcDir, "pyproject.toml"))
	if err != nil {
		return "", err
	}
	input, before := filepath.Join(srcDir, "pyproject.toml"), commitTime

	if name := pyprojectName(string(content)); name != "" && versionSafeRe.MatchString(version) {
		release, status, err := pypiGet(ctx, "/"+name+"/"+version+"/json")
		if err != nil {
			return "", err
		}
		switch {
		case status == http.StatusOK && release.belongsTo(owner, repo):
			input = filepath.Join(workDir, "requirements.in")
			if err := os.WriteFile(input, []byte(name+"=="+version+"\n"), 0o600); err != nil {
				return "", err
			}
			// The package is uploaded after its commit, so the cut-off is the upload.
			var last time.Time
			for _, u := range release.URLs {
				if t, err := time.Parse(time.RFC3339, u.Uploaded); err == nil && t.After(last) {
					last = t
				}
			}
			if !last.IsZero() {
				before = last.Add(time.Minute).UTC().Format(time.RFC3339)
			}
		case status == http.StatusNotFound && wait:
			project, _, err := pypiGet(ctx, "/"+name+"/json")
			if err != nil {
				return "", err
			}
			if project != nil && project.belongsTo(owner, repo) {
				return "", errNotOnPyPI
			}
		case status != http.StatusOK && status != http.StatusNotFound:
			return "", fmt.Errorf("PyPI answered %d for %s", status, name)
		}
	}

	output := filepath.Join(workDir, "requirements-resolved.txt")
	// --only-binary stops uv from building packages, which would run their code.
	args := []string{"pip", "compile", input, "-o", output, "--only-binary", ":all:", "--python-platform", "linux", "--python-version", "3.12"}
	if before != "" {
		args = append(args, "--exclude-newer", before)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "uv", args...)
	cmd.Dir = workDir
	// No tokens or database passwords in the resolver's environment.
	cmd.Env = []string{"UV_CACHE_DIR=" + filepath.Join(workDir, "cache"), "UV_NO_CONFIG=1"}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE"} {
		if v := os.Getenv(k); v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("uv pip compile: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return output, nil
}
