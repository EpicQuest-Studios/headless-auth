package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiclient "github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/config"
)

// serviceAt answers like a service of the given version that accepts testOperatorToken.
func serviceAt(t *testing.T, version string) *cliHarness {
	t.Helper()
	return newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
			jsonResponse(t, w, 200, map[string]any{"status": "ok", "service": "headless-auth-api", "version": version})
		case r.Header.Get("authorization") != "Bearer "+testOperatorToken:
			jsonResponse(t, w, 401, map[string]any{"error": map[string]any{"code": "unauthorized", "message": "bad operator token"}})
		case r.URL.Path == "/readyz":
			jsonResponse(t, w, 200, map[string]any{"status": "ok", "db": "up"})
		case r.URL.Path == "/v1/stats":
			jsonResponse(t, w, 200, map[string]any{"counts": map[string]any{}})
		case r.URL.Path == "/v1/roles":
			jsonResponse(t, w, 200, map[string]any{"roles": []any{}, "nextCursor": nil})
		default:
			http.NotFound(w, r)
		}
	})
}

type terminal struct {
	tty     bool
	config  string
	env     map[string]string
	secret  string // typed when asked for the token
	release string // the latest published version, if the tool may look
}

func (s terminal) run(t *testing.T, args ...string) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rt := &Runtime{
		Stdout:     &stdout,
		Stderr:     &stderr,
		Stdin:      strings.NewReader(""),
		ConfigPath: s.config,
		Env:        func(name string) string { return s.env[name] },
		IsTTY:      func() bool { return s.tty },
		ReadSecret: func() (string, error) {
			if s.secret == "" {
				return "", errors.New("nothing typed")
			}
			return s.secret, nil
		},
	}
	if s.release != "" {
		rt.ReleasesURL, rt.CacheDir = newReleaseServer(t, s.release, 0).url, t.TempDir()
	}
	code := Run(context.Background(), args, rt)
	return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func newConfig(t *testing.T) string { return filepath.Join(t.TempDir(), "config.json") }

func TestConnectRemembersTheService(t *testing.T) {
	h := serviceAt(t, version)
	s := terminal{tty: true, config: newConfig(t), secret: testOperatorToken}
	result := s.run(t, "connect", h.server.URL)
	if result.code != 0 || !strings.Contains(result.stdout, h.server.URL) {
		t.Fatalf("%+v", result)
	}
	if strings.Contains(result.stdout+result.stderr, testOperatorToken) {
		t.Fatal("printed the token")
	}
	if info, err := os.Stat(s.config); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	// Later commands need nothing else.
	if result := (terminal{config: s.config}).run(t, "roles", "list"); result.code != 0 {
		t.Fatalf("%+v", result)
	}
}

func TestConnectKeepsTheTokenOutOfTheFileWhenItIsInTheEnvironment(t *testing.T) {
	h := serviceAt(t, version)
	env := map[string]string{"HEADLESS_AUTH_OPERATOR_TOKEN": testOperatorToken, "PROD_TOKEN": testOperatorToken}
	for _, args := range [][]string{{}, {"--operator-token-env", "PROD_TOKEN"}} {
		s := terminal{config: newConfig(t), env: env}
		if result := s.run(t, append([]string{"connect", h.server.URL}, args...)...); result.code != 0 {
			t.Fatalf("%+v", result)
		}
		data, err := os.ReadFile(s.config)
		if err != nil || strings.Contains(string(data), testOperatorToken) {
			t.Fatalf("%s %v", data, err)
		}
		if result := s.run(t, "roles", "list"); result.code != 0 {
			t.Fatalf("%+v", result)
		}
	}
}

func TestConnectSavesNothingThatDoesNotWork(t *testing.T) {
	h := serviceAt(t, version)
	for name, c := range map[string]struct {
		s    terminal
		args []string
		code int
		want string
	}{
		"wrong token":   {terminal{tty: true, secret: "wrong-token"}, []string{h.server.URL}, 1, "token"},
		"unreachable":   {terminal{tty: true, secret: testOperatorToken}, []string{"http://127.0.0.1:1"}, 1, "127.0.0.1:1"},
		"no token":      {terminal{}, []string{h.server.URL}, 2, "HEADLESS_AUTH_OPERATOR_TOKEN"},
		"empty env":     {terminal{}, []string{h.server.URL, "--operator-token-env", "UNSET"}, 2, "UNSET"},
		"no address":    {terminal{}, nil, 2, "address"},
		"bad address":   {terminal{tty: true, secret: testOperatorToken}, []string{"ftp://x"}, 2, "http"},
		"nothing typed": {terminal{tty: true}, []string{h.server.URL}, 1, "nothing typed"},
	} {
		t.Run(name, func(t *testing.T) {
			c.s.config = newConfig(t)
			result := c.s.run(t, append([]string{"connect"}, c.args...)...)
			if result.code != c.code || !strings.Contains(result.stderr, c.want) {
				t.Fatalf("%+v", result)
			}
			if strings.Contains(result.stderr, "wrong-token") {
				t.Fatal("printed the token")
			}
			if _, err := os.Stat(c.s.config); err == nil {
				t.Fatal("saved it anyway")
			}
		})
	}
}

func TestConnectToSeveralServices(t *testing.T) {
	first, second := serviceAt(t, version), serviceAt(t, version)
	s := terminal{tty: true, config: newConfig(t), secret: testOperatorToken}
	s.run(t, "connect", first.server.URL)
	s.run(t, "connect", second.server.URL, "--name", "staging")
	file, err := config.Load(s.config)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(first.server.URL, "http://")
	if len(file.Profiles) != 2 || file.ActiveProfile != "staging" || file.Profiles[name].URL != first.server.URL {
		t.Fatalf("%+v", file)
	}
	// The name is an address, with dots in it.
	if result := s.run(t, "config", "set", "profile."+name+".defaultLimit", "7"); result.code != 0 {
		t.Fatalf("%+v", result)
	}
	// Connecting again keeps the other settings.
	s.run(t, "connect", first.server.URL)
	file, _ = config.Load(s.config)
	if file.ActiveProfile != name || file.Profiles[name].DefaultLimit != 7 {
		t.Fatalf("%+v", file)
	}
}

func TestConnectAssumesHTTPSAndJSONHasNoToken(t *testing.T) {
	s := terminal{config: newConfig(t), env: map[string]string{"HEADLESS_AUTH_OPERATOR_TOKEN": testOperatorToken}}
	if result := s.run(t, "connect", "127.0.0.1:1"); !strings.Contains(result.stderr, "https://127.0.0.1:1") {
		t.Fatalf("%+v", result)
	}
	h := serviceAt(t, version)
	result := s.run(t, "connect", h.server.URL, "--json")
	var payload struct{ Profile, URL, Version string }
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil || payload.URL != h.server.URL || payload.Version != version || payload.Profile == "" {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestWarningWhenTheServiceHasAnotherVersion(t *testing.T) {
	old := version
	version = "0.9.0"
	defer func() { version = old }()
	for _, c := range []struct {
		service string
		want    []string
		not     string
	}{
		{"0.9.0", nil, ""},
		{"", nil, ""},
		{"0.9.1\x1b[2J", nil, ""},
		{"0.10.0", []string{"0.10.0", "0.9.0", "headlessauthctl upgrade 0.10.0"}, "pgrade the service"},
		{"0.8.0", []string{"0.8.0", "0.9.0", "pgrade the service", "headlessauthctl upgrade 0.8.0"}, ""},
		// That version of the tool does not exist, or could not upgrade itself again.
		{"0.7.0", []string{"0.7.0", "pgrade the service"}, "headlessauthctl upgrade"},
	} {
		h := serviceAt(t, c.service)
		s := terminal{tty: true, config: newConfig(t)}
		args := append(baseArgs(h), "roles", "list")
		result := s.run(t, args...)
		if result.code != 0 || (c.want == nil) != (result.stderr == "") {
			t.Fatalf("%s: %+v", c.service, result)
		}
		for _, want := range c.want {
			if !strings.Contains(result.stderr, want) {
				t.Errorf("%s: %q not in %q", c.service, want, result.stderr)
			}
		}
		if c.not != "" && strings.Contains(result.stderr, c.not) {
			t.Errorf("%s: %q in %q", c.service, c.not, result.stderr)
		}
		// Scripts are left alone, except when they ask for the status.
		if c.want != nil {
			s.tty = false
			if result := s.run(t, args...); result.stderr != "" {
				t.Errorf("script: %+v", result)
			}
			if result := s.run(t, append(baseArgs(h), "status")...); result.code != 0 || !strings.Contains(result.stderr, c.service) {
				t.Errorf("status: %+v", result)
			}
			if result := s.run(t, append(baseArgs(h), "status", "--json")...); result.stderr != "" {
				t.Errorf("status --json: %+v", result)
			}
		}
	}
}

func TestWarningAlsoAfterAFailedCommand(t *testing.T) {
	h := serviceAt(t, "99.0.0")
	result := terminal{tty: true, config: newConfig(t)}.run(t, append(baseArgs(h), "groups", "list")...)
	if result.code != 1 || !strings.Contains(result.stderr, "99.0.0") {
		t.Fatalf("%+v", result)
	}
}

// "Get the newest" and "match your service" would contradict each other.
func TestOnlyOneOfTheTwoVersionNotices(t *testing.T) {
	h := serviceAt(t, "98.0.0")
	s := terminal{tty: true, config: newConfig(t), release: "99.0.0"}
	if result := s.run(t, append(baseArgs(h), "roles", "list")...); !strings.Contains(result.stderr, "98.0.0") || strings.Contains(result.stderr, "99.0.0") {
		t.Fatalf("%+v", result)
	}
	h = serviceAt(t, version)
	if result := s.run(t, append(baseArgs(h), "roles", "list")...); !strings.Contains(result.stderr, "99.0.0") {
		t.Fatalf("%+v", result)
	}
}

// Over http anyone on the way can read the token, so a warning afterwards is too late.
func TestConnectSendsNothingOverAnUnencryptedConnection(t *testing.T) {
	h := serviceAt(t, version)
	run := func(address string, extra ...string) (cliResult, int, bool) {
		asked := false
		var stdout, stderr bytes.Buffer
		before := len(h.requests)
		code := Run(context.Background(), append([]string{"connect", address}, extra...), &Runtime{
			Stdout: &stdout, Stderr: &stderr, ConfigPath: newConfig(t),
			Env:   func(string) string { return "" },
			IsTTY: func() bool { return true },
			ReadSecret: func() (string, error) {
				asked = true
				return testOperatorToken, nil
			},
			NewClient: func(r config.Resolved) (apiclient.OperatorAPI, error) {
				return apiclient.New(h.server.URL, r.ClientID, r.ClientSecret, r.OperatorToken)
			},
		})
		return cliResult{code, stdout.String(), stderr.String()}, len(h.requests) - before, asked
	}
	for _, address := range []string{"http://auth.example.com", "http://10.0.0.5:3000", "http://localhost.example.com"} {
		result, requests, asked := run(address)
		if result.code == 0 || requests != 0 || asked || !strings.Contains(result.stderr, "https") || !strings.Contains(result.stderr, "--allow-http") {
			t.Errorf("%s: %+v requests=%d asked=%v", address, result, requests, asked)
		}
	}
	if result, requests, _ := run("http://auth.example.com", "--allow-http"); result.code != 0 || requests == 0 {
		t.Errorf("--allow-http: %+v", result)
	}
	for _, address := range []string{"http://localhost:3000", "http://127.0.0.2:3000", "http://[::1]:3000", "http://auth.localhost", "https://auth.example.com"} {
		if result, _, _ := run(address); result.code != 0 {
			t.Errorf("%s: %+v", address, result)
		}
	}
}
