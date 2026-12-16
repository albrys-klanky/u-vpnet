package binary

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/albrys-klanky/u-vpnet/internal/crypto"
)

func buildTestTarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	hdr := &tar.Header{
		Name: name,
		Mode: 0o755,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestUSingBoxProviderLocalBinary(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "u-sing-box")
	payload := []byte("#!/bin/sh\necho u-sing-box\n")
	if err := os.WriteFile(binPath, payload, 0o755); err != nil {
		t.Fatalf("write local bin: %v", err)
	}

	p := NewUSingBoxProvider()
	art, err := p.Resolve(context.Background(), LinuxAMD64, ResolveOptions{LocalBinary: binPath})
	if err != nil {
		t.Fatalf("Resolve local binary: %v", err)
	}
	if art.Source != "local-binary" || art.SHA256 != crypto.SHA256Hex(payload) {
		t.Fatalf("unexpected artifact: %+v", art)
	}
}

func TestUSingBoxProviderGitHubReleaseVerifiedAndTampered(t *testing.T) {
	binPayload := []byte("ELF-mock-u-sing-box-binary-bytes")
	archive := buildTestTarGz(t, "u-sing-box-v1.14.9-u.1-linux-amd64/u-sing-box", binPayload)
	archiveSum := crypto.SHA256Hex(archive)
	tamperChecksum := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/albrys-klanky/u-sing-box/releases/tags/v1.14.9-u.1":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v1.14.9-u.1",
				Assets: []githubAsset{
					{
						Name:               "u-sing-box-v1.14.9-u.1-linux-amd64.tar.gz",
						BrowserDownloadURL: srv.URL + "/download/archive.tar.gz",
					},
					{
						Name:               "SHA256SUMS",
						BrowserDownloadURL: srv.URL + "/download/SHA256SUMS",
					},
				},
			})
		case "/download/archive.tar.gz":
			_, _ = w.Write(archive)
		case "/download/SHA256SUMS":
			sum := archiveSum
			if tamperChecksum {
				sum = strings.Repeat("0", 64)
			}
			_, _ = w.Write([]byte(sum + "  u-sing-box-v1.14.9-u.1-linux-amd64.tar.gz\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := NewUSingBoxProvider()
	p.HTTPClient = srv.Client()

	// 1. Tampered SHA256SUMS must be rejected!
	tamperChecksum = true
	_, err := p.Resolve(context.Background(), LinuxAMD64, ResolveOptions{
		CacheDir:   t.TempDir(),
		ReleaseTag: "v1.14.9-u.1",
		APIBaseURL: srv.URL,
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch rejection, got: %v", err)
	}

	// 2. Valid SHA256SUMS downloads, verifies, extracts, and caches!
	tamperChecksum = false
	cacheDir := t.TempDir()
	art, err := p.Resolve(context.Background(), LinuxAMD64, ResolveOptions{
		CacheDir:   cacheDir,
		ReleaseTag: "v1.14.9-u.1",
		APIBaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("Resolve valid release: %v", err)
	}
	if art.Source != "github-release" || art.SHA256 != crypto.SHA256Hex(binPayload) {
		t.Fatalf("unexpected artifact: %+v", art)
	}

	// 3. Second call hits local cache without re-downloading.
	art2, err := p.Resolve(context.Background(), LinuxAMD64, ResolveOptions{
		CacheDir:   cacheDir,
		ReleaseTag: "v1.14.9-u.1",
		APIBaseURL: "http://127.0.0.1:1", // unreachable to prove cache hit
	})
	if err != nil {
		t.Fatalf("expected cache hit, got: %v", err)
	}
	if art2.Source != "cache" || art2.SHA256 != art.SHA256 {
		t.Fatalf("expected cache artifact, got: %+v", art2)
	}

	// 4. Removing the .sha256 sidecar must invalidate cache hit.
	if err := os.Remove(art.Path + ".sha256"); err != nil {
		t.Fatalf("remove sidecar: %v", err)
	}
	if _, err := p.Resolve(context.Background(), LinuxAMD64, ResolveOptions{
		CacheDir:   cacheDir,
		ReleaseTag: "v1.14.9-u.1",
		APIBaseURL: "http://127.0.0.1:1",
	}); err == nil {
		t.Fatal("expected cache miss when .sha256 sidecar is missing")
	}

	// 5. Invalid owner/repo characters must be rejected.
	if _, err := p.Resolve(context.Background(), LinuxAMD64, ResolveOptions{
		CacheDir:   t.TempDir(),
		ReleaseTag: "v1.14.9-u.1",
		RepoOwner:  "../evil",
		APIBaseURL: srv.URL,
	}); err == nil || !strings.Contains(err.Error(), "invalid GitHub repository") {
		t.Fatalf("expected invalid GitHub repository error, got: %v", err)
	}
}
