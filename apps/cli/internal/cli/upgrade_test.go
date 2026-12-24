package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type releaseServer struct {
	url    string
	checks atomic.Int32
}

func newReleaseServer(t *testing.T, latest string, delay time.Duration) *releaseServer {
	t.Helper()
	s := &releaseServer{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/latest" {
			http.NotFound(w, r)
			return
		}
		s.checks.Add(1)
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
		}
		http.Redirect(w, r, "/tag/v"+latest, http.StatusFound)
	}))
	t.Cleanup(server.Close)
	s.url = server.URL
	return s
}

type noticeRun struct {
	releases string
	cache    string
	tty      bool
	env      map[string]string
	args     []string
}

func (n noticeRun) run(t *testing.T) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := n.args
	if args == nil {
		args = []string{"config", "list"}
	}
	code := Run(context.Background(), args, &Runtime{
		Stdout:      &stdout,
		Stderr:      &stderr,
		Stdin:       strings.NewReader(""),
		ConfigPath:  filepath.Join(t.TempDir(), "config.json"),
		Env:         func(name string) string { return n.env[name] },
		IsTTY:       func() bool { return n.tty },
		ReleasesURL: n.releases,
		CacheDir:    n.cache,
	})
	return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func TestNoticeOfANewerVersionOnceChecked(t *testing.T) {
	server := newReleaseServer(t, "99.0.0", 0)
	run := noticeRun{releases: server.url, cache: t.TempDir(), tty: true}
	for i := range 2 {
		result := run.run(t)
		if result.code != 0 || !strings.Contains(result.stderr, "99.0.0") || !strings.Contains(result.stderr, "headlessauthctl upgrade") {
			t.Fatalf("run %d: %+v", i, result)
		}
		if strings.Contains(result.stdout, "99.0.0") {
			t.Fatal("the notice must not mix with the output")
		}
	}
	if got := server.checks.Load(); got != 1 {
		t.Fatalf("asked GitHub %d times on the same day", got)
	}
}

func TestNoNoticeWhenUpToDateOrNotWanted(t *testing.T) {
	for name, c := range map[string]struct {
		latest string
		run    noticeRun
		checks int32
	}{
		"up to date":  {version, noticeRun{tty: true}, 1},
		"in a script": {"99.0.0", noticeRun{}, 0},
		"json":        {"99.0.0", noticeRun{tty: true, args: []string{"config", "list", "--json"}}, 0},
		"turned off":  {"99.0.0", noticeRun{tty: true, env: map[string]string{"HEADLESS_AUTH_NO_UPDATE_CHECK": "1"}}, 0},
		"CI":          {"99.0.0", noticeRun{tty: true, env: map[string]string{"CI": "true"}}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			server := newReleaseServer(t, c.latest, 0)
			c.run.releases, c.run.cache = server.url, t.TempDir()
			result := c.run.run(t)
			if result.code != 0 || result.stderr != "" {
				t.Fatalf("%+v", result)
			}
			if got := server.checks.Load(); got != c.checks {
				t.Fatalf("asked GitHub %d times, want %d", got, c.checks)
			}
		})
	}
}

func TestSlowCheckHoldsUpOneCommandBrieflyAndOnlyOnce(t *testing.T) {
	server := newReleaseServer(t, "99.0.0", time.Minute)
	run := noticeRun{releases: server.url, cache: t.TempDir(), tty: true}
	start := time.Now()
	for range 3 {
		if result := run.run(t); result.code != 0 || result.stderr != "" {
			t.Fatalf("%+v", result)
		}
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("took %s", took)
	}
	if got := server.checks.Load(); got != 1 {
		t.Fatalf("asked GitHub %d times", got)
	}
}

func TestUpgradeWhenAlreadyUpToDate(t *testing.T) {
	server := newReleaseServer(t, version, 0)
	result := noticeRun{releases: server.url, cache: t.TempDir(), args: []string{"upgrade"}}.run(t)
	if result.code != 0 || !strings.Contains(result.stdout, version) || !strings.Contains(result.stdout, "up to date") {
		t.Fatalf("%+v", result)
	}
	result = noticeRun{releases: server.url, cache: t.TempDir(), args: []string{"upgrade", "--json"}}.run(t)
	var payload struct {
		Previous string
		Version  string
		Changed  bool
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil || payload.Version != version || payload.Previous != version || payload.Changed {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestUpgradeErrors(t *testing.T) {
	server := newReleaseServer(t, version, 0)
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"upgrade", "one", "two"}, 2, "one version"},
		{[]string{"upgrade", "newest"}, 2, "not a version"},
		{[]string{"upgrade", "98.0.0"}, 1, "98.0.0"}, // never published
	} {
		result := noticeRun{releases: server.url, cache: t.TempDir(), args: c.args}.run(t)
		if result.code != c.code || !strings.Contains(result.stderr, c.want) {
			t.Errorf("%v: %+v", c.args, result)
		}
	}
}
