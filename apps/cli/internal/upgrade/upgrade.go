// Package upgrade finds newer releases of headlessauthctl and replaces the running
// binary with one, after checking its checksum.
package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ReleasesURL is where releases are published. It is a variable so that a test build can
// point somewhere else.
var ReleasesURL = "https://github.com/EpicQuest-Studios/headless-auth/releases"

const maxDownload = 200 << 20

var versionPattern = regexp.MustCompile(`^\d{1,9}\.\d{1,9}\.\d{1,9}$`)

// IsVersion reports whether s is a release version such as 1.2.3.
func IsVersion(s string) bool { return versionPattern.MatchString(s) }

// Newer reports whether candidate is a later version than current.
func Newer(candidate, current string) bool {
	if !IsVersion(candidate) || !IsVersion(current) {
		return false
	}
	a, b := strings.Split(candidate, "."), strings.Split(current, ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// Source is a place with releases, and the platform to pick from them.
type Source struct {
	URL    string
	GOOS   string
	GOARCH string
}

// NotesURL is the page with the release notes of a version.
func (s Source) NotesURL(version string) string { return s.URL + "/tag/v" + version }

// Latest asks for the newest version. GitHub answers with a redirect to its page, which
// unlike the API has no hourly limit per address.
func (s Source) Latest(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL+"/latest", nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("could not look up the latest version: %w", err)
	}
	resp.Body.Close()
	version, found := strings.CutPrefix(path.Base(resp.Header.Get("Location")), "v")
	if !found || !IsVersion(version) {
		return "", fmt.Errorf("found no release at %s", s.URL)
	}
	return version, nil
}

// Install replaces the binary at executable with the given version. If anything is wrong
// with the download, the old binary stays.
func (s Source) Install(ctx context.Context, version, executable string) error {
	if !IsVersion(version) {
		return fmt.Errorf("%q is not a version", version)
	}
	executable, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("headlessauthctl_%s_%s_%s", version, s.GOOS, s.GOARCH)
	extract := fromTarGz
	if s.GOOS == "windows" {
		name += ".zip"
		extract = fromZip
	} else {
		name += ".tar.gz"
	}
	base := s.URL + "/download/v" + version + "/"
	sums, err := download(ctx, base+"SHA256SUMS")
	if err != nil {
		return err
	}
	archive, err := download(ctx, base+name)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(archive)
	if want := checksumOf(string(sums), name); want == "" || want != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("the checksum of %s is wrong; nothing was changed", name)
	}
	binary, err := extract(archive)
	if err != nil {
		return fmt.Errorf("could not unpack %s: %w", name, err)
	}
	return s.replace(ctx, version, executable, binary)
}

func (s Source) replace(ctx context.Context, version, executable string, binary []byte) error {
	dir := filepath.Dir(executable)
	// In the same folder, so that the rename below replaces the binary in one step.
	file, err := os.CreateTemp(dir, ".headlessauthctl-*.exe")
	if err != nil {
		return explain(err, dir)
	}
	defer os.Remove(file.Name())
	_, err = file.Write(binary)
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := os.Chmod(file.Name(), 0o755); err != nil {
		return err
	}
	if s.GOOS != "windows" {
		out, err := exec.CommandContext(ctx, file.Name(), "--version").Output()
		if err != nil || strings.TrimSpace(string(out)) != "headlessauthctl "+version {
			return errors.New("the downloaded headlessauthctl does not run on this computer; nothing was changed")
		}
		return explain(os.Rename(file.Name(), executable), dir)
	}
	// Windows does not let anyone overwrite a program that is running, only rename it.
	aside := executable + ".old"
	if err := os.Rename(executable, aside); err != nil {
		return explain(err, dir)
	}
	if err := os.Rename(file.Name(), executable); err != nil {
		return errors.Join(err, os.Rename(aside, executable))
	}
	return nil
}

func explain(err error, dir string) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("may not write to %s; run the command as an administrator, for example with sudo", dir)
	}
	return err
}

func download(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if via[0].URL.Scheme == "https" && next.URL.Scheme != "https" {
				return errors.New("refused a redirect to an unencrypted address")
			}
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("could not download %s: %s", url, resp.Status)
	}
	return readAll(resp.Body)
}

func readAll(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxDownload+1))
	if err == nil && len(data) > maxDownload {
		err = errors.New("the file is too large")
	}
	return data, err
}

func checksumOf(sums, name string) string {
	for line := range strings.Lines(sums) {
		if fields := strings.Fields(line); len(fields) == 2 && fields[1] == name {
			return fields[0]
		}
	}
	return ""
}

func fromTarGz(archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	files := tar.NewReader(gz)
	for {
		header, err := files.Next()
		if err != nil {
			return nil, err // io.EOF: it is not in there
		}
		if header.Name == "headlessauthctl" && header.Typeflag == tar.TypeReg {
			return readAll(files)
		}
	}
}

func fromZip(archive []byte) ([]byte, error) {
	files, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	file, err := files.Open("headlessauthctl.exe")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readAll(file)
}
