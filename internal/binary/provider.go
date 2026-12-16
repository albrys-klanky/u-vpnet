package binary

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// Platform identifies the target OS and CPU architecture for a proxy binary.
type Platform struct {
	OS   string
	Arch string
}

// LinuxAMD64 is the default target platform for Ubuntu LTS x86-64 servers.
var LinuxAMD64 = Platform{OS: "linux", Arch: "amd64"}

// Artifact describes a resolved, verified proxy engine binary on local disk.
type Artifact struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Version string `json:"version"`
	Source  string `json:"source"` // "local-binary", "cache", "github-release", "local-build"
}

// ResolveOptions controls how BinaryProvider locates or builds the proxy binary.
type ResolveOptions struct {
	LocalBinary string // Explicit prebuilt binary path (--binary)
	CacheDir    string // Local cache directory (defaults to ~/.cache/awgmesh/bin)
	Commit      string // Pinned git commit for local build / cache key
	Ref         string // Git ref (branch/tag) for local build
	ReleaseTag  string // Explicit GitHub release tag (or "latest")
	RepoOwner   string // Defaults to "albrys-klanky"
	RepoName    string // Defaults to "u-sing-box"
	APIBaseURL  string // Overridable GitHub API base URL for testing
	AllowBuild  bool   // Fallback to local Go cross-compilation if release unavailable
}

// BinaryProvider isolates obtaining a verified proxy engine binary behind a clean adapter interface.
type BinaryProvider interface {
	Name() string
	Resolve(ctx context.Context, target Platform, opts ResolveOptions) (Artifact, error)
}

// DefaultCacheDir returns ~/.cache/awgmesh/bin (or os.TempDir fallback).
func DefaultCacheDir() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "awgmesh", "bin")
	}
	return filepath.Join(os.TempDir(), "awgmesh-bin-cache")
}

// ValidatePlatform checks OS/Arch fields.
func (p Platform) Validate() error {
	if p.OS == "" || p.Arch == "" {
		return fmt.Errorf("invalid target platform %q/%q", p.OS, p.Arch)
	}
	return nil
}
