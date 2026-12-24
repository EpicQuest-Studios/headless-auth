package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeRelease serves one version whose "binary" is a shell script that prints says.
func fakeRelease(t *testing.T, version, goos, says string, breakChecksum bool) Source {
	t.Helper()
	binary := []byte("#!/bin/sh\necho " + says + "\n")
	var archive bytes.Buffer
	name := fmt.Sprintf("headlessauthctl_%s_%s_%s", version, goos, runtime.GOARCH)
	if goos == "windows" {
		name += ".zip"
		w := zip.NewWriter(&archive)
		f, err := w.Create("headlessauthctl.exe")
		if err != nil {
			t.Fatal(err)
		}
		f.Write(binary)
		w.Close()
	} else {
		name += ".tar.gz"
		gz := gzip.NewWriter(&archive)
		w := tar.NewWriter(gz)
		for file, body := range map[string][]byte{"LICENSE": []byte("license"), "headlessauthctl": binary} {
			if err := w.WriteHeader(&tar.Header{Name: file, Mode: 0o755, Size: int64(len(body))}); err != nil {
				t.Fatal(err)
			}
			w.Write(body)
		}
		w.Close()
		gz.Close()
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	if breakChecksum {
		sum = strings.Repeat("0", 64)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/tag/v"+version, http.StatusFound)
	})
	mux.HandleFunc("/download/v"+version+"/"+name, func(w http.ResponseWriter, _ *http.Request) { w.Write(archive.Bytes()) })
	mux.HandleFunc("/download/v"+version+"/SHA256SUMS", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%s  something-else.tar.gz\n%s  %s\n", strings.Repeat("1", 64), sum, name)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return Source{URL: server.URL, GOOS: goos, GOARCH: runtime.GOARCH}
}

func oldBinary(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "headlessauthctl")
	if err := os.WriteFile(path, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func onlyFile(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("left something behind: %v", entries)
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		candidate, current string
		want               bool
	}{
		{"0.8.0", "0.7.0", true},
		{"0.10.0", "0.9.9", true},
		{"1.0.0", "0.99.99", true},
		{"0.7.0", "0.7.0", false},
		{"0.7.0", "0.7.1", false},
		{"", "0.7.0", false},
		{"0.8", "0.7.0", false},
		{"0.8.0\x1b[2J", "0.7.0", false},
	} {
		if got := Newer(c.candidate, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.candidate, c.current, got)
		}
	}
}

func TestLatestReadsTheReleaseRedirect(t *testing.T) {
	src := fakeRelease(t, "0.8.0", runtime.GOOS, "", false)
	got, err := src.Latest(context.Background())
	if err != nil || got != "0.8.0" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestLatestWithoutAnyRelease(t *testing.T) {
	// GitHub redirects to the empty list of releases.
	server := httptest.NewServer(http.RedirectHandler("/releases", http.StatusFound))
	defer server.Close()
	if got, err := (Source{URL: server.URL}).Latest(context.Background()); err == nil {
		t.Fatalf("got %q without an error", got)
	}
}

func TestInstallReplacesTheBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	src := fakeRelease(t, "0.8.0", runtime.GOOS, "headlessauthctl 0.8.0", false)
	path := oldBinary(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := src.Install(context.Background(), "0.8.0", link); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content(t, path), "headlessauthctl 0.8.0") {
		t.Fatal("the binary was not replaced")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}
	if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced instead of the file it points to")
	}
	onlyFile(t, path)
}

func TestInstallKeepsTheOldBinaryWhenSomethingIsWrong(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	for name, c := range map[string]struct {
		src     Source
		version string
		want    string
	}{
		"checksum":        {fakeRelease(t, "0.8.0", runtime.GOOS, "headlessauthctl 0.8.0", true), "0.8.0", "checksum"},
		"does not run":    {fakeRelease(t, "0.8.0", runtime.GOOS, "something else", false), "0.8.0", "does not run"},
		"unknown version": {fakeRelease(t, "0.8.0", runtime.GOOS, "", false), "0.9.0", "0.9.0"},
		"not a version":   {fakeRelease(t, "0.8.0", runtime.GOOS, "", false), "../0.8.0", "not a version"},
	} {
		t.Run(name, func(t *testing.T) {
			path := oldBinary(t)
			err := c.src.Install(context.Background(), c.version, path)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
			if content(t, path) != "old" {
				t.Fatal("the old binary is gone")
			}
			onlyFile(t, path)
		})
	}
}

func TestInstallSaysWhenTheFolderIsNotWritable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs file permissions that apply to this user")
	}
	src := fakeRelease(t, "0.8.0", runtime.GOOS, "headlessauthctl 0.8.0", false)
	path := oldBinary(t)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	err := src.Install(context.Background(), "0.8.0", path)
	if err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("got %v", err)
	}
}

// A running program cannot be overwritten on Windows, only renamed.
func TestInstallForWindowsMovesTheRunningBinaryAside(t *testing.T) {
	src := fakeRelease(t, "0.8.0", "windows", "headlessauthctl 0.8.0", false)
	path := oldBinary(t)
	for range 2 { // the second time, the first copy that was moved aside is still there
		if err := src.Install(context.Background(), "0.8.0", path); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(content(t, path), "headlessauthctl 0.8.0") {
			t.Fatal("the binary was not replaced")
		}
	}
	if _, err := os.Stat(path + ".old"); err != nil {
		t.Fatal(err)
	}
}
