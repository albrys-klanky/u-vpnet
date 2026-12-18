package binary

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
	"github.com/albrys-klanky/u-vpnet/internal/state"
)

var validGitHubIdentRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

const (
	DefaultRepoOwner = "albrys-klanky"
	DefaultRepoName  = "u-sing-box"
	DefaultBuildTags = "with_gvisor,with_awg"
)

// USingBoxProvider resolves Linux amd64 binaries for albrys-klanky/u-sing-box via:
//  1. Explicit local binary (--binary),
//  2. GitHub Releases with strict SHA256SUMS verification, or
//  3. Local Go cross-compilation (CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -tags with_gvisor,with_awg)
//     pinned to the configured commit and cached locally.
type USingBoxProvider struct {
	HTTPClient *http.Client
	APIBaseURL string // Optional GitHub API base URL override (used when ResolveOptions.APIBaseURL is empty)
}

func NewUSingBoxProvider() *USingBoxProvider {
	return &USingBoxProvider{
		HTTPClient: &http.Client{Timeout: 2 * time.Minute},
	}
}

func (p *USingBoxProvider) Name() string {
	return state.EngineTypeUSingBox
}

func (p *USingBoxProvider) Resolve(ctx context.Context, target Platform, opts ResolveOptions) (Artifact, error) {
	if err := target.Validate(); err != nil {
		return Artifact{}, err
	}

	// Mode 1: explicit prebuilt local binary (--binary).
	if strings.TrimSpace(opts.LocalBinary) != "" {
		return resolveLocalBinary(opts.LocalBinary)
	}

	cacheDir := strings.TrimSpace(opts.CacheDir)
	ephemeralDir := ""
	if cacheDir == "" {
		tmpDir, err := os.MkdirTemp("", "u-vpnet-bin-*")
		if err != nil {
			return Artifact{}, fmt.Errorf("create ephemeral binary staging dir: %w", err)
		}
		ephemeralDir = tmpDir
		cacheDir = tmpDir
	} else {
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			return Artifact{}, fmt.Errorf("create binary cache dir %q: %w", cacheDir, err)
		}
	}
	cleanupEphemeral := true
	defer func() {
		if cleanupEphemeral && ephemeralDir != "" {
			_ = os.RemoveAll(ephemeralDir)
		}
	}()
	attachCleanup := func(art Artifact) Artifact {
		if ephemeralDir != "" {
			dir := ephemeralDir
			art.Cleanup = func() { _ = os.RemoveAll(dir) }
			cleanupEphemeral = false
		}
		return art
	}

	commit := opts.Commit
	if commit == "" {
		commit = state.DefaultEngineCommit
	}
	ref := opts.Ref
	if ref == "" {
		ref = state.DefaultEngineRef
	}
	owner := opts.RepoOwner
	if owner == "" {
		owner = DefaultRepoOwner
	}
	repo := opts.RepoName
	if repo == "" {
		repo = DefaultRepoName
	}

	// Check cache first when a persistent CacheDir is configured.
	cacheKey := commit
	if len(cacheKey) > 12 {
		cacheKey = cacheKey[:12]
	}
	if opts.ReleaseTag != "" && opts.ReleaseTag != "latest" {
		cacheKey = sanitizeCacheKey(opts.ReleaseTag)
	}
	cachedPath := filepath.Join(cacheDir, fmt.Sprintf("u-sing-box-%s-%s-%s", cacheKey, target.OS, target.Arch))
	if ephemeralDir == "" {
		if art, ok := checkCachedBinary(cachedPath, cacheKey); ok {
			return art, nil
		}
	}

	// Mode 2: GitHub Releases download with strict SHA256SUMS check.
	apiBase := opts.APIBaseURL
	if apiBase == "" {
		apiBase = p.APIBaseURL
	}
	relArt, relErr := p.resolveFromGitHubRelease(ctx, target, owner, repo, opts.ReleaseTag, apiBase, cacheDir)
	if relErr == nil {
		return attachCleanup(relArt), nil
	}

	// Mode 3: Local Go cross-compilation fallback (opt-in only via --allow-build).
	if opts.AllowBuild {
		builtArt, buildErr := buildUSingBoxLocally(ctx, target, owner, repo, ref, commit, cachedPath)
		if buildErr == nil {
			return attachCleanup(builtArt), nil
		}
		return Artifact{}, fmt.Errorf("resolve u-sing-box failed (release: %v; local cross-build: %w)", relErr, buildErr)
	}

	return Artifact{}, fmt.Errorf("resolve u-sing-box from GitHub Releases failed: %w (pass --binary <path> or --allow-build)", relErr)
}

func resolveLocalBinary(binPath string) (Artifact, error) {
	info, err := os.Stat(binPath)
	if err != nil {
		return Artifact{}, fmt.Errorf("stat local binary %q: %w", binPath, err)
	}
	if info.IsDir() || info.Size() == 0 {
		return Artifact{}, fmt.Errorf("local binary %q is empty or a directory", binPath)
	}
	raw, err := os.ReadFile(binPath)
	if err != nil {
		return Artifact{}, fmt.Errorf("read local binary %q: %w", binPath, err)
	}
	return Artifact{
		Path:    binPath,
		SHA256:  crypto.SHA256Hex(raw),
		Version: "local",
		Source:  "local-binary",
	}, nil
}

func checkCachedBinary(cachedPath, version string) (Artifact, bool) {
	info, err := os.Stat(cachedPath)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return Artifact{}, false
	}
	sumBytes, err := os.ReadFile(cachedPath + ".sha256")
	if err != nil {
		// Require .sha256 sidecar to treat cached binary as verified.
		return Artifact{}, false
	}
	expected := strings.TrimSpace(string(sumBytes))
	if len(expected) != 64 {
		return Artifact{}, false
	}
	raw, err := os.ReadFile(cachedPath)
	if err != nil {
		return Artifact{}, false
	}
	actual := crypto.SHA256Hex(raw)
	if !strings.EqualFold(expected, actual) {
		return Artifact{}, false
	}
	return Artifact{
		Path:    cachedPath,
		SHA256:  actual,
		Version: version,
		Source:  "cache",
	}, true
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func (p *USingBoxProvider) resolveFromGitHubRelease(ctx context.Context, target Platform, owner, repo, releaseTag, apiBase, cacheDir string) (Artifact, error) {
	if !validGitHubIdentRe.MatchString(owner) || !validGitHubIdentRe.MatchString(repo) {
		return Artifact{}, fmt.Errorf("invalid GitHub repository %q/%q", owner, repo)
	}
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	apiBase = strings.TrimRight(apiBase, "/")

	relURL := fmt.Sprintf("%s/repos/%s/%s/releases/latest", apiBase, url.PathEscape(owner), url.PathEscape(repo))
	if releaseTag != "" && releaseTag != "latest" {
		relURL = fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(releaseTag))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relURL, nil)
	if err != nil {
		return Artifact{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "u-vpnet")

	client := p.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return Artifact{}, fmt.Errorf("fetch release metadata: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Artifact{}, fmt.Errorf("GitHub release metadata returned HTTP %d", resp.StatusCode)
	}

	var rel githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return Artifact{}, fmt.Errorf("decode release metadata: %w", err)
	}

	suffix := fmt.Sprintf("-%s-%s.tar.gz", target.OS, target.Arch)
	altSuffix := fmt.Sprintf("_%s_%s.tar.gz", target.OS, target.Arch)

	var binAsset, sumAsset *githubAsset
	for i := range rel.Assets {
		a := &rel.Assets[i]
		lower := strings.ToLower(a.Name)
		if (strings.HasSuffix(lower, suffix) || strings.HasSuffix(lower, altSuffix)) && binAsset == nil {
			binAsset = a
		}
		if strings.Contains(lower, "sha256") || strings.Contains(lower, "checksum") {
			sumAsset = a
		}
	}
	if binAsset == nil {
		return Artifact{}, fmt.Errorf("release %q has no %s/%s .tar.gz asset", rel.TagName, target.OS, target.Arch)
	}
	if sumAsset == nil {
		return Artifact{}, fmt.Errorf("release %q has no SHA256SUMS asset (refusing unverified download)", rel.TagName)
	}

	// Download SHA256SUMS
	sumRaw, err := downloadBytes(ctx, client, sumAsset.BrowserDownloadURL)
	if err != nil {
		return Artifact{}, fmt.Errorf("download SHA256SUMS: %w", err)
	}
	expectedSum, ok := parseSHA256Sums(string(sumRaw), binAsset.Name)
	if !ok {
		return Artifact{}, fmt.Errorf("SHA256SUMS does not contain checksum for %q", binAsset.Name)
	}

	// Download archive and verify SHA-256 strictly before extracting!
	archiveRaw, err := downloadBytes(ctx, client, binAsset.BrowserDownloadURL)
	if err != nil {
		return Artifact{}, fmt.Errorf("download %s: %w", binAsset.Name, err)
	}
	actualArchiveSum := crypto.SHA256Hex(archiveRaw)
	if !strings.EqualFold(actualArchiveSum, expectedSum) {
		return Artifact{}, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", binAsset.Name, expectedSum, actualArchiveSum)
	}

	// Extract u-sing-box / sing-box binary safely from verified .tar.gz.
	binBytes, err := extractBinaryFromTarGz(archiveRaw)
	if err != nil {
		return Artifact{}, fmt.Errorf("extract binary from %s: %w", binAsset.Name, err)
	}

	destPath := filepath.Join(cacheDir, fmt.Sprintf("u-sing-box-%s-%s-%s", sanitizeCacheKey(rel.TagName), target.OS, target.Arch))
	if err := writeBinaryAndChecksum(destPath, binBytes); err != nil {
		return Artifact{}, err
	}

	return Artifact{
		Path:    destPath,
		SHA256:  crypto.SHA256Hex(binBytes),
		Version: rel.TagName,
		Source:  "github-release",
	}, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "u-vpnet")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256*1024*1024))
}

func parseSHA256Sums(content, assetName string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		sum := fields[0]
		name := strings.TrimPrefix(fields[1], "*")
		if path.Base(name) == assetName || name == assetName {
			if len(sum) == 64 {
				return strings.ToLower(sum), true
			}
		}
	}
	return "", false
}

func extractBinaryFromTarGz(archive []byte) ([]byte, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := path.Base(hdr.Name)
		if base == "u-sing-box" || base == "sing-box" {
			return io.ReadAll(io.LimitReader(tr, 256*1024*1024))
		}
	}
	return nil, errors.New("archive did not contain u-sing-box or sing-box binary")
}

func buildUSingBoxLocally(ctx context.Context, target Platform, owner, repo, ref, commit, destPath string) (Artifact, error) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return Artifact{}, errors.New("go toolchain not found in PATH for local cross-compilation")
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return Artifact{}, errors.New("git not found in PATH for local cross-compilation")
	}

	workDir, err := os.MkdirTemp("", "u-vpnet-usingbox-build-*")
	if err != nil {
		return Artifact{}, err
	}
	defer os.RemoveAll(workDir)

	if !validGitHubIdentRe.MatchString(owner) || !validGitHubIdentRe.MatchString(repo) {
		return Artifact{}, fmt.Errorf("invalid GitHub repository %q/%q", owner, repo)
	}
	repoURL := fmt.Sprintf("https://github.com/%s/%s.git", owner, repo)
	if commit != "" {
		// Fetch pinned commit directly via shallow fetch; fall back to full clone if remote disallows direct SHA fetch.
		initCmd := exec.CommandContext(ctx, gitBin, "init", workDir)
		if out, err := initCmd.CombinedOutput(); err != nil {
			return Artifact{}, fmt.Errorf("git init: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		fetchCmd := exec.CommandContext(ctx, gitBin, "-C", workDir, "fetch", "--depth", "1", repoURL, commit)
		if _, err := fetchCmd.CombinedOutput(); err == nil {
			coCmd := exec.CommandContext(ctx, gitBin, "-C", workDir, "checkout", "FETCH_HEAD")
			if out, err := coCmd.CombinedOutput(); err != nil {
				return Artifact{}, fmt.Errorf("git checkout FETCH_HEAD (%s): %w (%s)", commit, err, strings.TrimSpace(string(out)))
			}
		} else {
			_ = os.RemoveAll(workDir)
			if err := os.MkdirAll(workDir, 0o700); err != nil {
				return Artifact{}, err
			}
			cloneArgs := []string{"clone"}
			if ref != "" {
				cloneArgs = append(cloneArgs, "--branch", ref)
			}
			cloneArgs = append(cloneArgs, repoURL, workDir)
			cloneCmd := exec.CommandContext(ctx, gitBin, cloneArgs...)
			if out, err := cloneCmd.CombinedOutput(); err != nil {
				return Artifact{}, fmt.Errorf("git clone %s: %w (%s)", repoURL, err, strings.TrimSpace(string(out)))
			}
			coCmd := exec.CommandContext(ctx, gitBin, "-C", workDir, "checkout", commit)
			if out, err := coCmd.CombinedOutput(); err != nil {
				return Artifact{}, fmt.Errorf("git checkout %s: %w (%s)", commit, err, strings.TrimSpace(string(out)))
			}
		}
	} else {
		cloneCmd := exec.CommandContext(ctx, gitBin, "clone", "--branch", ref, "--depth", "1", repoURL, workDir)
		if out, err := cloneCmd.CombinedOutput(); err != nil {
			return Artifact{}, fmt.Errorf("git clone %s: %w (%s)", repoURL, err, strings.TrimSpace(string(out)))
		}
	}

	tmpOut := filepath.Join(workDir, "u-sing-box")
	buildCmd := exec.CommandContext(ctx, goBin, "build", "-trimpath", "-tags", DefaultBuildTags, "-ldflags", "-s -w", "-o", tmpOut, "./cmd/sing-box")
	buildCmd.Dir = workDir
	buildCmd.Env = append(os.Environ(),
		"CGO_ENABLED=0",
		"GOOS="+target.OS,
		"GOARCH="+target.Arch,
	)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		return Artifact{}, fmt.Errorf("go build u-sing-box: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	binBytes, err := os.ReadFile(tmpOut)
	if err != nil {
		return Artifact{}, err
	}
	if err := writeBinaryAndChecksum(destPath, binBytes); err != nil {
		return Artifact{}, err
	}
	return Artifact{
		Path:    destPath,
		SHA256:  crypto.SHA256Hex(binBytes),
		Version: commit,
		Source:  "local-build",
	}, nil
}

func writeAtomicFile(destPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".u-sing-box-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(destPath, perm)
}

func writeBinaryAndChecksum(destPath string, binBytes []byte) error {
	if err := writeAtomicFile(destPath, binBytes, 0o755); err != nil {
		return fmt.Errorf("write cached binary %q: %w", destPath, err)
	}
	sum := crypto.SHA256Hex(binBytes)
	if err := writeAtomicFile(destPath+".sha256", []byte(sum+"\n"), 0o600); err != nil {
		return fmt.Errorf("write checksum sidecar %q: %w", destPath+".sha256", err)
	}
	return nil
}

func sanitizeCacheKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "latest"
	}
	return b.String()
}
