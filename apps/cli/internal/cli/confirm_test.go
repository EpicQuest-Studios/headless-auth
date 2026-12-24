package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var permanentCommands = []struct {
	args     []string
	question string
	request  string
}{
	{[]string{"users", "erase", "alice"}, "Erase user alice (sub-1)", "DELETE /v1/users/sub-1"},
	{[]string{"users", "revoke-credential", "alice", "cred-1"}, "Remove passkey cred-1 of user alice (sub-1)", "DELETE /v1/users/sub-1/credentials/cred-1"},
	{[]string{"users", "reset-totp", "alice"}, "Remove the authenticator app of user alice (sub-1)", "DELETE /v1/users/sub-1/totp"},
	{[]string{"account", "delete"}, "Erase the account this account token belongs to", "DELETE /v1/inline/account"},
	{[]string{"account", "revoke", "cred-1"}, "Remove passkey cred-1 of the account this account token belongs to", "DELETE /v1/inline/account/credentials/cred-1"},
	{[]string{"roles", "delete", "admin"}, "Delete role admin and take it from everyone who has it", "DELETE /v1/roles/admin"},
	{[]string{"groups", "delete", "eng"}, "Delete group eng with its memberships and roles", "DELETE /v1/groups/eng"},
	{[]string{"invites", "revoke", "invite-1"}, "Revoke invite invite-1", "DELETE /v1/invites/invite-1"},
	{[]string{"jwks", "retire", "k1"}, "Retire signing key k1", "DELETE /v1/jwks/keys/k1"},
}

func TestPermanentCommandsAskFirst(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/users/resolve" {
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil})
			return
		}
		jsonResponse(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 1})
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	run := func(tty bool, answer string, args ...string) (cliResult, []string) {
		h.mu.Lock()
		h.requests = nil
		h.mu.Unlock()
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), append(baseArgs(h), args...), &Runtime{
			Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader(answer),
			ConfigPath: configPath,
			Env:        func(name string) string { return map[string]string{"HEADLESS_AUTH_ACCOUNT_TOKEN": "t"}[name] },
			IsTTY:      func() bool { return tty },
		})
		h.mu.Lock()
		defer h.mu.Unlock()
		var changes []string
		for _, req := range h.requests {
			if req.method != http.MethodGet {
				changes = append(changes, req.method+" "+req.path)
			}
		}
		return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}, changes
	}

	for _, command := range permanentCommands {
		t.Run(strings.Join(command.args[:2], " "), func(t *testing.T) {
			full := command.question + " on " + h.server.URL + "? This cannot be undone. [y/N]"

			for _, answer := range []string{"", "\n", "n\n", "yep\n"} {
				got, changes := run(true, answer, command.args...)
				if got.code != 1 || len(changes) != 0 {
					t.Errorf("answer %q: code %d, requests %v", answer, got.code, changes)
				}
				if !strings.Contains(got.stderr, full) || got.stdout != "" {
					t.Errorf("answer %q: stdout %q, stderr %q, want %q", answer, got.stdout, got.stderr, full)
				}
				if !strings.Contains(got.stderr, "nothing was changed") {
					t.Errorf("answer %q does not say so: %q", answer, got.stderr)
				}
			}
			for _, answer := range []string{"y\n", "YES\n", " y"} {
				got, changes := run(true, answer, append(command.args, "--json")...)
				if got.code != 0 || len(changes) != 1 || changes[0] != command.request {
					t.Errorf("answer %q: code %d, requests %v, stderr %q", answer, got.code, changes, got.stderr)
				}
				if !strings.HasPrefix(got.stdout, "{") {
					t.Errorf("the question got into the JSON: %q", got.stdout)
				}
			}

			script, changes := run(false, "y\n", command.args...)
			if script.code != 2 || len(changes) != 0 || !strings.Contains(script.stderr, "--yes") {
				t.Errorf("without a terminal: code %d, requests %v, stderr %q", script.code, changes, script.stderr)
			}
			if strings.Contains(script.stderr, "Usage:") {
				t.Errorf("the whole usage hides the reason: %q", script.stderr)
			}
			for _, tty := range []bool{true, false} {
				got, changes := run(tty, "", append(command.args, "--yes")...)
				if got.code != 0 || len(changes) != 1 || strings.Contains(got.stderr, "[y/N]") {
					t.Errorf("--yes, terminal %t: code %d, requests %v, stderr %q", tty, got.code, changes, got.stderr)
				}
			}
		})
	}
}

func TestInterruptingTheQuestionChangesNothing(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(t, w, 200, map[string]any{"ok": true})
	})
	stdin, keepOpen := io.Pipe()
	defer keepOpen.Close()
	ctx, interrupt := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer interrupt()
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, append(baseArgs(h), "roles", "delete", "admin"), &Runtime{
			Stdout: &stdout, Stderr: &stderr, Stdin: stdin,
			ConfigPath: filepath.Join(t.TempDir(), "config.json"),
			Env:        func(string) string { return "" },
			IsTTY:      func() bool { return true },
		})
	}()
	select {
	case code := <-done:
		if code != 1 {
			t.Errorf("code = %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Ctrl+C does not end the question")
	}
	for _, req := range h.requests {
		if req.method == http.MethodDelete {
			t.Errorf("sent %s %s", req.method, req.path)
		}
	}
}
