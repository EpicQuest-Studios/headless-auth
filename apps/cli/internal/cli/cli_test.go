package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	apiclient "github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/config"
)

const (
	testClientID      = "default"
	testSecret        = "test-secret"
	testOperatorToken = "test-operator-token"
)

type cliRecordedRequest struct {
	method string
	path   string
	query  url.Values
	body   string
	auth   string
}

type cliHarness struct {
	server   *httptest.Server
	mu       sync.Mutex // commands also ask for the service's version, at the same time
	requests []cliRecordedRequest
}

func newCLIHarness(t *testing.T, handler http.HandlerFunc) *cliHarness {
	t.Helper()
	h := &cliHarness{}
	h.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		h.requests = append(h.requests, cliRecordedRequest{
			method: r.Method,
			path:   r.URL.Path,
			query:  r.URL.Query(),
			body:   string(body),
			auth:   r.Header.Get("authorization"),
		})
		h.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(h.server.Close)
	return h
}

func jsonResponse(t *testing.T, w http.ResponseWriter, status int, payload any) {
	t.Helper()
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("encode response: %v", err)
	}
}

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func runTestCLI(t *testing.T, h *cliHarness, args []string, env map[string]string, configPath string) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rt := &Runtime{
		Stdout:     &stdout,
		Stderr:     &stderr,
		Stdin:      strings.NewReader(""),
		ConfigPath: configPath,
		Env:        func(name string) string { return env[name] },
		IsTTY:      func() bool { return false },
	}
	if h != nil {
		rt.NewClient = func(resolved config.Resolved) (apiclient.OperatorAPI, error) {
			return apiclient.New(resolved.URL, resolved.ClientID, resolved.ClientSecret, resolved.OperatorToken, resolved.AllowHTTP)
		}
	}
	code := Run(context.Background(), args, rt)
	return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func baseArgs(h *cliHarness) []string {
	return []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", testSecret, "--operator-token", testOperatorToken}
}

func TestRolesListJSONAndQuery(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 200, map[string]any{
			"roles":      []map[string]any{{"name": "admin", "description": nil, "createdAt": 1}},
			"nextCursor": "cursor-2",
		})
	})
	result := runTestCLI(t, h, append(baseArgs(h), "roles", "list", "--limit", "25", "--cursor", "cursor-1", "--sort", "created_at", "--order", "desc", "--q", "adm", "--json"), nil, filepath.Join(t.TempDir(), "config.json"))
	if result.code != 0 {
		t.Fatalf("exit=%d stderr=%s", result.code, result.stderr)
	}
	req := h.requests[0]
	if req.method != http.MethodGet || req.path != "/v1/roles" {
		t.Fatalf("unexpected request %s %s", req.method, req.path)
	}
	for key, want := range map[string]string{"limit": "25", "cursor": "cursor-1", "sort": "created_at", "order": "desc", "q": "adm"} {
		if got := req.query.Get(key); got != want {
			t.Errorf("query %s=%q want %q", key, got, want)
		}
	}
	var payload struct {
		Roles []struct {
			Name        string  `json:"name"`
			Description *string `json:"description"`
		} `json:"roles"`
		NextCursor *string `json:"nextCursor"`
	}
	if err := json.Unmarshal([]byte(result.stdout), &payload); err != nil {
		t.Fatalf("stdout is not JSON: %q: %v", result.stdout, err)
	}
	if len(payload.Roles) != 1 || payload.Roles[0].Name != "admin" || payload.Roles[0].Description != nil || payload.NextCursor == nil || *payload.NextCursor != "cursor-2" {
		t.Fatalf("unexpected JSON payload: %+v", payload)
	}
	if strings.Contains(result.stdout+result.stderr, testSecret) {
		t.Fatal("CLI output leaks client secret")
	}
}

func TestUsersCredentialPasswordAndEraseCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.URL.Path == "/v1/users/sub-1/credentials" && r.Method == http.MethodGet:
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "credentials": []map[string]any{{"credentialId": "cred-1", "deviceName": "Laptop", "createdAt": 1}}})
		case r.URL.Path == "/v1/users/sub-1/credentials/cred-1" && r.Method == http.MethodDelete:
			jsonResponse(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 1})
		case r.URL.Path == "/v1/inline/password/set":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": "alice", "password_set": true})
		case r.URL.Path == "/v1/users/sub-1" && r.Method == http.MethodDelete:
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	creds := runTestCLI(t, h, append(baseArgs(h), "users", "credentials", "alice"), nil, configPath)
	if creds.code != 0 || !strings.Contains(creds.stdout, "cred-1") || !strings.Contains(creds.stdout, "Laptop") {
		t.Fatalf("credentials output: code=%d stdout=%q stderr=%q", creds.code, creds.stdout, creds.stderr)
	}
	revoked := runTestCLI(t, h, append(baseArgs(h), "users", "revoke-credential", "alice", "cred-1", "--json", "--yes"), nil, configPath)
	if revoked.code != 0 || !strings.Contains(revoked.stdout, "remainingCredentials") {
		t.Fatalf("revoke output: code=%d stdout=%q stderr=%q", revoked.code, revoked.stdout, revoked.stderr)
	}
	password := "user pass:word"
	set := runTestCLI(t, h, append(baseArgs(h), "users", "set-password", "alice", "--username", "alice", "--password", password), nil, configPath)
	if set.code != 0 || !strings.Contains(set.stdout, "password set for user: sub-1") {
		t.Fatalf("set-password output: code=%d stdout=%q stderr=%q", set.code, set.stdout, set.stderr)
	}
	if strings.Contains(set.stdout+set.stderr, password) {
		t.Fatal("set-password output leaks password")
	}
	erased := runTestCLI(t, h, append(baseArgs(h), "users", "erase", "alice", "--yes"), nil, configPath)
	if erased.code != 0 || !strings.Contains(erased.stdout, "user erased: sub-1") {
		t.Fatalf("erase output: code=%d stdout=%q stderr=%q", erased.code, erased.stdout, erased.stderr)
	}

	seen := map[string]bool{}
	for _, req := range h.requests {
		seen[req.method+" "+req.path] = true
		if req.path == "/v1/inline/password/set" {
			if !strings.HasPrefix(req.auth, "Basic ") {
				t.Errorf("inline endpoint auth = %q, want Basic RP credentials", req.auth)
			}
		} else if req.auth != "Bearer "+testOperatorToken {
			t.Errorf("%s %s auth = %q, want operator bearer", req.method, req.path, req.auth)
		}
	}
	for _, want := range []string{
		"GET /v1/users/resolve",
		"GET /v1/users/sub-1/credentials",
		"DELETE /v1/users/sub-1/credentials/cred-1",
		"POST /v1/inline/password/set",
		"DELETE /v1/users/sub-1",
	} {
		if !seen[want] {
			t.Errorf("missing request %s", want)
		}
	}
}

func TestGroupsInvitesAndAuditCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.URL.Path == "/v1/groups/eng/roles/admin":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/users/sub-1/groups/eng":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/users/sub-1/groups":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "groups": []string{"eng"}})
		case r.URL.Path == "/v1/invites" && r.Method == http.MethodPost:
			jsonResponse(t, w, 201, map[string]any{"inviteId": "invite-1", "inviteToken": "pki_once", "expiresAt": 2})
		case r.URL.Path == "/v1/invites" && r.Method == http.MethodGet:
			jsonResponse(t, w, 200, map[string]any{"invites": []map[string]any{{"inviteId": "invite-1", "label": "launch", "status": "active", "createdAt": 1, "expiresAt": 2, "consumedAt": nil}}, "nextCursor": nil})
		case r.URL.Path == "/v1/invites/invite-1":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/audit":
			jsonResponse(t, w, 200, map[string]any{"events": []map[string]any{{"id": "audit-1", "actor": "rp:default", "action": "role.created", "target": "role:admin", "ip": nil, "ua": nil, "createdAt": 1}}, "nextCursor": "audit-next"})
		default:
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	for _, args := range [][]string{
		{"groups", "add-role", "eng", "admin"},
		{"groups", "add-user", "eng", "alice"},
		{"groups", "user", "alice"},
		{"invites", "create", "--label", "launch", "--expires-in", "60"},
		{"invites", "list", "--status", "active", "--order", "asc"},
		{"invites", "revoke", "invite-1", "--yes"},
		{"audit", "list", "--limit", "10", "--action", "role.created", "--actor", "rp:default", "--target", "role:admin", "--from", "1", "--to", "2", "--order", "asc"},
	} {
		result := runTestCLI(t, h, append(baseArgs(h), args...), nil, configPath)
		if result.code != 0 {
			t.Errorf("%v failed: code=%d stderr=%q", args, result.code, result.stderr)
		}
	}
	seen := map[string]bool{}
	var auditReq *cliRecordedRequest
	for i, req := range h.requests {
		seen[req.method+" "+req.path] = true
		if req.path == "/v1/audit" {
			auditReq = &h.requests[i]
		}
	}
	for _, want := range []string{
		"PUT /v1/groups/eng/roles/admin",
		"PUT /v1/users/sub-1/groups/eng",
		"GET /v1/users/sub-1/groups",
		"POST /v1/invites",
		"GET /v1/invites",
		"DELETE /v1/invites/invite-1",
	} {
		if !seen[want] {
			t.Errorf("missing request %s", want)
		}
	}
	if auditReq == nil {
		t.Fatal("missing audit request")
	}
	for key, want := range map[string]string{"limit": "10", "action": "role.created", "actor": "rp:default", "target": "role:admin", "from": "1", "to": "2", "order": "asc"} {
		if got := auditReq.query.Get(key); got != want {
			t.Errorf("audit query %s=%q want %q", key, got, want)
		}
	}
}

func TestSystemDiscoveryJWKSStatsAndMetricsCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			jsonResponse(t, w, 200, map[string]any{"status": "ok", "service": "headless-auth-api", "version": "test", "now": "now"})
		case "/readyz":
			jsonResponse(t, w, 200, map[string]any{"status": "ok", "service": "headless-auth-api", "version": "test", "db": "up", "now": "now"})
		case "/v1/stats":
			jsonResponse(t, w, 200, map[string]any{"counts": map[string]int{"users": 2, "credentials": 3, "auth_requests_24h": 0, "authorization_codes_active": 0, "assertions_24h": 0, "active_jwks_keys": 1, "email_verifications_pending": 0, "audit_events": 4}})
		case "/.well-known/openid-configuration":
			jsonResponse(t, w, 200, map[string]any{"issuer": "issuer", "token_endpoint": "token", "jwks_uri": "jwks", "registration_mode": "invite", "rp_id_mode": "origin", "acr_values_supported": []string{"urn:headless-auth:acr:passkey"}})
		case "/.well-known/jwks.json":
			jsonResponse(t, w, 200, map[string]any{"keys": []map[string]any{{"kid": "kid", "alg": "ES256", "use": "sig"}}})
		case "/metrics":
			w.Header().Set("content-type", "text/plain")
			io.WriteString(w, "headless_auth_users 2\n")
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	status := runTestCLI(t, h, append(baseArgs(h), "status", "--json"), nil, configPath)
	if status.code != 0 || !strings.Contains(status.stdout, "\"health\"") || !strings.Contains(status.stdout, "\"stats\"") {
		t.Fatalf("status output: code=%d stdout=%q stderr=%q", status.code, status.stdout, status.stderr)
	}
	discovery := runTestCLI(t, h, []string{"--url", h.server.URL, "discovery"}, nil, configPath)
	if discovery.code != 0 || !strings.Contains(discovery.stdout, "registration_mode: invite") {
		t.Fatalf("discovery output: code=%d stdout=%q stderr=%q", discovery.code, discovery.stdout, discovery.stderr)
	}
	jwks := runTestCLI(t, h, []string{"--url", h.server.URL, "jwks"}, nil, configPath)
	if jwks.code != 0 || !strings.Contains(jwks.stdout, "kid") {
		t.Fatalf("jwks output: code=%d stdout=%q stderr=%q", jwks.code, jwks.stdout, jwks.stderr)
	}
	metricsDenied := runTestCLI(t, h, []string{"--url", h.server.URL, "metrics"}, nil, configPath)
	if metricsDenied.code != 2 || !strings.Contains(metricsDenied.stderr, "missing operator token") {
		t.Fatalf("metrics without operator token: code=%d stderr=%q", metricsDenied.code, metricsDenied.stderr)
	}
	metrics := runTestCLI(t, h, []string{"--url", h.server.URL, "--operator-token", testOperatorToken, "metrics"}, nil, configPath)
	if metrics.code != 0 || strings.TrimSpace(metrics.stdout) != "headless_auth_users 2" {
		t.Fatalf("metrics output: code=%d stdout=%q stderr=%q", metrics.code, metrics.stdout, metrics.stderr)
	}
}

func TestOperatorTokenGateAndInlineClientCredentials(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/inline/password/set" {
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "username": "alice", "password_set": true})
			return
		}
		jsonResponse(t, w, 200, map[string]any{"roles": []any{}, "nextCursor": nil})
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	denied := runTestCLI(t, h, []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", testSecret, "roles", "list"}, nil, configPath)
	if denied.code != 2 || !strings.Contains(denied.stderr, "missing operator token") {
		t.Fatalf("roles without operator token: code=%d stderr=%q", denied.code, denied.stderr)
	}
	if len(h.requests) != 0 {
		t.Fatal("request was sent without an operator token")
	}

	// set-password is the RP-authenticated command and must not demand the
	// operator token.
	set := runTestCLI(t, h, []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", testSecret, "users", "set-password", "alice", "--password", "pw"}, nil, configPath)
	if set.code != 0 {
		t.Fatalf("set-password without operator token: code=%d stderr=%q", set.code, set.stderr)
	}
	if got := h.requests[len(h.requests)-1].auth; !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("set-password auth = %q, want Basic RP credentials", got)
	}

	noClient := runTestCLI(t, h, []string{"--url", h.server.URL, "--operator-token", testOperatorToken, "users", "set-password", "alice", "--password", "pw"}, nil, configPath)
	if noClient.code != 2 || !strings.Contains(noClient.stderr, "missing client credentials") {
		t.Fatalf("set-password without client creds: code=%d stderr=%q", noClient.code, noClient.stderr)
	}
}

func TestUsersGetAndVerifyEmailCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/sub-1":
			jsonResponse(t, w, 200, map[string]any{
				"sub": "sub-1", "username": "alice", "email": "alice@example.com", "emailVerified": false,
				"status": "active", "createdAt": 42, "hasPassword": true, "passkeyCount": 2,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/email/verify/start":
			jsonResponse(t, w, 202, map[string]any{"ok": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	get := runTestCLI(t, h, append(baseArgs(h), "users", "get", "sub-1"), nil, configPath)
	if get.code != 0 || !strings.Contains(get.stdout, "sub: sub-1") || !strings.Contains(get.stdout, "passkeyCount: 2") || !strings.Contains(get.stdout, "alice@example.com") {
		t.Fatalf("users get output: code=%d stdout=%q stderr=%q", get.code, get.stdout, get.stderr)
	}
	if got := h.requests[0].auth; got != "Bearer "+testOperatorToken {
		t.Fatalf("users get auth = %q, want operator bearer", got)
	}

	verify := runTestCLI(t, h, append(baseArgs(h), "users", "verify-email", "--sub", "sub-1", "--email", "new@example.com"), nil, configPath)
	if verify.code != 0 || !strings.Contains(verify.stdout, "email verification started: new@example.com -> sub-1") {
		t.Fatalf("verify-email output: code=%d stdout=%q stderr=%q", verify.code, verify.stdout, verify.stderr)
	}
	verifyReq := h.requests[len(h.requests)-1]
	if verifyReq.method != http.MethodPost || verifyReq.path != "/v1/inline/email/verify/start" {
		t.Fatalf("verify-email request = %s %s", verifyReq.method, verifyReq.path)
	}
	if !strings.HasPrefix(verifyReq.auth, "Basic ") {
		t.Fatalf("verify-email auth = %q, want Basic RP credentials", verifyReq.auth)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(verifyReq.body), &body); err != nil || body["sub"] != "sub-1" || body["email"] != "new@example.com" {
		t.Fatalf("verify-email body = %q err=%v", verifyReq.body, err)
	}

	// Without --email the command falls back to the user's stored address.
	fallback := runTestCLI(t, h, append(baseArgs(h), "users", "verify-email", "--sub", "sub-1"), nil, configPath)
	if fallback.code != 0 || !strings.Contains(fallback.stdout, "alice@example.com") {
		t.Fatalf("verify-email fallback: code=%d stdout=%q stderr=%q", fallback.code, fallback.stdout, fallback.stderr)
	}
	var fallbackBody map[string]any
	if err := json.Unmarshal([]byte(h.requests[len(h.requests)-1].body), &fallbackBody); err != nil || fallbackBody["email"] != "alice@example.com" {
		t.Fatalf("fallback body = %q err=%v", h.requests[len(h.requests)-1].body, err)
	}

	missingSub := runTestCLI(t, h, append(baseArgs(h), "users", "verify-email", "--email", "a@b.c"), nil, configPath)
	if missingSub.code != 2 || !strings.Contains(missingSub.stderr, "missing --sub") {
		t.Fatalf("verify-email without --sub: code=%d stderr=%q", missingSub.code, missingSub.stderr)
	}
	noClient := runTestCLI(t, h, []string{"--url", h.server.URL, "--operator-token", testOperatorToken, "users", "verify-email", "--sub", "sub-1", "--email", "a@b.c"}, nil, configPath)
	if noClient.code != 2 || !strings.Contains(noClient.stderr, "missing client credentials") {
		t.Fatalf("verify-email without client creds: code=%d stderr=%q", noClient.code, noClient.stderr)
	}
}

func TestAccountSelfServiceCommandsUseAccountToken(t *testing.T) {
	accountToken := "test-account-token.jwt"
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inline/account/credentials":
			jsonResponse(t, w, 200, map[string]any{
				"sub": "sub-1", "username": "alice", "email": "alice@example.com", "emailVerified": true,
				"hasPassword": false,
				"credentials": []map[string]any{{"credentialId": "cred-1", "deviceName": "Laptop", "createdAt": 1}},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/inline/account/credentials/cred-1":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "remainingCredentials": 0, "account_token": "renewed-token", "account_token_expires_in": 600})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/inline/account/recovery-codes/rotate":
			jsonResponse(t, w, 200, map[string]any{"recoveryCodes": []string{"pkr_one", "pkr_two"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/inline/account":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "erased": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	creds := runTestCLI(t, h, append(baseArgs(h), "account", "credentials", "--account-token", accountToken), nil, configPath)
	if creds.code != 0 || !strings.Contains(creds.stdout, "sub: sub-1") || !strings.Contains(creds.stdout, "cred-1") {
		t.Fatalf("account credentials: code=%d stdout=%q stderr=%q", creds.code, creds.stdout, creds.stderr)
	}
	if got := h.requests[0].auth; got != "Bearer "+accountToken {
		t.Fatalf("account credentials auth = %q, want bearer account token", got)
	}
	// HEADLESS_AUTH_ACCOUNT_TOKEN supplies the credential when --account-token is omitted.
	envCreds := runTestCLI(t, h, append(baseArgs(h), "account", "credentials"), map[string]string{"HEADLESS_AUTH_ACCOUNT_TOKEN": "env-token"}, configPath)
	if envCreds.code != 0 {
		t.Fatalf("account credentials via env: code=%d stderr=%q", envCreds.code, envCreds.stderr)
	}
	if got := h.requests[len(h.requests)-1].auth; got != "Bearer env-token" {
		t.Fatalf("env account token auth = %q", got)
	}
	revoke := runTestCLI(t, h, append(baseArgs(h), "account", "revoke", "cred-1", "--yes", "--account-token", accountToken), nil, configPath)
	if revoke.code != 0 || !strings.Contains(revoke.stdout, "remainingCredentials: 0") {
		t.Fatalf("account revoke: code=%d stdout=%q stderr=%q", revoke.code, revoke.stdout, revoke.stderr)
	}
	if !strings.Contains(revoke.stdout, "sign in again") || strings.Contains(revoke.stdout+revoke.stderr, "renewed-token") {
		t.Fatalf("account revoke must announce the ended token and never print its replacement: %q", revoke.stdout)
	}
	rotate := runTestCLI(t, h, append(baseArgs(h), "account", "rotate-recovery-codes", "--account-token", accountToken), nil, configPath)
	if rotate.code != 0 || !strings.Contains(rotate.stdout, "pkr_one") || !strings.Contains(rotate.stdout, "pkr_two") {
		t.Fatalf("account rotate: code=%d stdout=%q stderr=%q", rotate.code, rotate.stdout, rotate.stderr)
	}
	deleted := runTestCLI(t, h, append(baseArgs(h), "account", "delete", "--yes", "--account-token", accountToken), nil, configPath)
	if deleted.code != 0 || !strings.Contains(deleted.stdout, "account erased") {
		t.Fatalf("account delete: code=%d stdout=%q stderr=%q", deleted.code, deleted.stdout, deleted.stderr)
	}

	want := []string{
		"GET /v1/inline/account/credentials",
		"GET /v1/inline/account/credentials",
		"DELETE /v1/inline/account/credentials/cred-1",
		"POST /v1/inline/account/recovery-codes/rotate",
		"DELETE /v1/inline/account",
	}
	for i, req := range h.requests {
		if got := req.method + " " + req.path; got != want[i] {
			t.Fatalf("request %d = %s, want %s", i, got, want[i])
		}
	}
	if strings.Contains(creds.stdout+creds.stderr+revoke.stdout+rotate.stdout+deleted.stdout, accountToken) {
		t.Fatal("CLI output leaks account token")
	}

	missing := runTestCLI(t, h, append(baseArgs(h), "account", "credentials"), nil, configPath)
	if missing.code != 2 || !strings.Contains(missing.stderr, "HEADLESS_AUTH_ACCOUNT_TOKEN") {
		t.Fatalf("account without token: code=%d stderr=%q", missing.code, missing.stderr)
	}
	unknown := runTestCLI(t, h, append(baseArgs(h), "account", "explode", "--account-token", accountToken), nil, configPath)
	if unknown.code != 2 || !strings.Contains(unknown.stderr, "unknown account action") {
		t.Fatalf("account unknown action: code=%d stderr=%q", unknown.code, unknown.stderr)
	}
}

func TestAccountErrorOutputRedactsAccountToken(t *testing.T) {
	accountToken := "echoed-account-token"
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 500, map[string]any{"error": map[string]string{"code": "echo", "message": "echo " + accountToken}})
	})
	result := runTestCLI(t, h, []string{"--url", h.server.URL, "account", "credentials", "--account-token", accountToken}, nil, filepath.Join(t.TempDir(), "config.json"))
	if result.code == 0 {
		t.Fatal("expected failure")
	}
	if strings.Contains(result.stderr+result.stdout, accountToken) {
		t.Fatalf("CLI output leaks account token: %q %q", result.stderr, result.stdout)
	}
	if !strings.Contains(result.stderr, "echo") {
		t.Fatalf("stderr lost server code: %q", result.stderr)
	}
}

func TestConfigCommandsAndProfilePrecedence(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "headlessauthctl", "config.json")
	rtEnv := map[string]string{}
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 200, map[string]any{"roles": []map[string]any{}, "nextCursor": nil})
	})

	init := runTestCLI(t, nil, []string{"config", "init", "--url", h.server.URL, "--client-id", "default", "--client-secret-env", "PROFILE_SECRET", "--operator-token-env", "PROFILE_TOKEN"}, rtEnv, configPath)
	if init.code != 0 {
		t.Fatalf("config init: code=%d stderr=%q", init.code, init.stderr)
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("config missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "PROFILE_SECRET") || !strings.Contains(string(data), "PROFILE_TOKEN") {
		t.Fatalf("config missing secret/token env indirections: %s", data)
	}

	list := runTestCLI(t, nil, []string{"config", "list"}, rtEnv, configPath)
	if list.code != 0 || !strings.Contains(list.stdout, "env:PROFILE_SECRET") || !strings.Contains(list.stdout, "env:PROFILE_TOKEN") {
		t.Fatalf("config list: code=%d stdout=%q stderr=%q", list.code, list.stdout, list.stderr)
	}
	show := runTestCLI(t, nil, []string{"config", "show", "--json"}, rtEnv, configPath)
	if show.code != 0 {
		t.Fatalf("config show: code=%d stderr=%q", show.code, show.stderr)
	}
	var shown struct {
		ActiveProfile string `json:"activeProfile"`
		Profiles      map[string]struct {
			ClientSecret string `json:"clientSecret"`
		} `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(show.stdout), &shown); err != nil {
		t.Fatalf("show JSON: %v", err)
	}
	if shown.ActiveProfile != "local" {
		t.Fatalf("active profile = %q", shown.ActiveProfile)
	}

	rtEnv["PROFILE_SECRET"] = testSecret
	rtEnv["PROFILE_TOKEN"] = testOperatorToken
	roles := runTestCLI(t, h, []string{"roles", "list"}, rtEnv, configPath)
	if roles.code != 0 {
		t.Fatalf("roles through profile: code=%d stderr=%q", roles.code, roles.stderr)
	}
	if got := h.requests[len(h.requests)-1].auth; got != "Bearer "+testOperatorToken {
		t.Fatalf("profile operator token not used: %q", got)
	}
	if got := h.requests[len(h.requests)-1].query.Get("limit"); got != "50" {
		t.Fatalf("profile/default limit query = %q, want 50", got)
	}

	set := runTestCLI(t, nil, []string{"config", "set", "profile.local.theme", "light"}, rtEnv, configPath)
	if set.code != 0 {
		t.Fatalf("config set: code=%d stderr=%q", set.code, set.stderr)
	}
	use := runTestCLI(t, nil, []string{"config", "use", "local"}, rtEnv, configPath)
	if use.code != 0 || !strings.Contains(use.stdout, "active profile: local") {
		t.Fatalf("config use: code=%d stdout=%q stderr=%q", use.code, use.stdout, use.stderr)
	}
}

func TestNoArgsNonTTYPrintsHelpAndTUICommandLaunches(t *testing.T) {
	var stdout, stderr bytes.Buffer
	called := false
	rt := &Runtime{
		Stdout:     &stdout,
		Stderr:     &stderr,
		Stdin:      strings.NewReader(""),
		ConfigPath: filepath.Join(t.TempDir(), "config.json"),
		Env:        func(string) string { return "" },
		IsTTY:      func() bool { return false },
	}
	if code := Run(context.Background(), nil, rt); code != 0 {
		t.Fatalf("no args code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "headlessauthctl — operate") {
		t.Fatalf("no-arg non-TTY did not print help: %q", stdout.String())
	}

	rt.IsTTY = func() bool { return true }
	rt.LaunchTUI = func(context.Context, config.Resolved, *config.File, string) error {
		called = true
		return nil
	}
	if code := Run(context.Background(), nil, rt); code != 0 || !called {
		t.Fatalf("TTY no-args did not launch TUI: code=%d called=%t", code, called)
	}
	called = false
	if code := Run(context.Background(), []string{"tui"}, rt); code != 0 || !called {
		t.Fatalf("tui did not launch: code=%d called=%t", code, called)
	}
}

func TestAPIErrorIsRedactedInCLIOutput(t *testing.T) {
	secret := "p%a ss:cret&=+"
	token := "operator-t0k3n"
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 500, map[string]any{"error": map[string]string{"code": "echo", "message": "echo " + secret + " " + token}})
	})
	result := runTestCLI(t, h, []string{"--url", h.server.URL, "--client-id", testClientID, "--client-secret", secret, "--operator-token", token, "roles", "list"}, nil, filepath.Join(t.TempDir(), "config.json"))
	if result.code == 0 {
		t.Fatal("expected failure")
	}
	if strings.Contains(result.stderr, secret) || strings.Contains(result.stderr, token) {
		t.Fatalf("stderr leaks credentials: %q", result.stderr)
	}
	if !strings.Contains(result.stderr, "echo") {
		t.Fatalf("stderr lost server code: %q", result.stderr)
	}
}

func TestUsersResetTotpCommand(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.URL.Path == "/v1/users/sub-1/totp" && r.Method == http.MethodDelete:
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		case r.URL.Path == "/v1/users/sub-1":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "status": "active", "totpEnabled": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	got := runTestCLI(t, h, append(baseArgs(h), "users", "get", "sub-1"), nil, configPath)
	if got.code != 0 || !strings.Contains(got.stdout, "totpEnabled: true") {
		t.Fatalf("users get = %d %q %q", got.code, got.stdout, got.stderr)
	}
	reset := runTestCLI(t, h, append(baseArgs(h), "users", "reset-totp", "alice", "--yes"), nil, configPath)
	if reset.code != 0 || strings.TrimSpace(reset.stdout) != "TOTP reset for user: sub-1" {
		t.Fatalf("reset-totp = %d %q %q", reset.code, reset.stdout, reset.stderr)
	}
	last := h.requests[len(h.requests)-1]
	if last.method != http.MethodDelete || last.path != "/v1/users/sub-1/totp" || last.auth != "Bearer "+testOperatorToken {
		t.Fatalf("last request = %s %s", last.method, last.path)
	}
}

func TestEmailTestCommand(t *testing.T) {
	reply := map[string]any{"ok": true}
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 200, reply)
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	ok := runTestCLI(t, h, append(baseArgs(h), "email", "test", "--to", "ops@example.com"), nil, configPath)
	if ok.code != 0 || !strings.Contains(ok.stdout, "test email accepted") {
		t.Fatalf("ok run: code=%d stdout=%q stderr=%q", ok.code, ok.stdout, ok.stderr)
	}
	if strings.Contains(ok.stdout+ok.stderr, "ops@example.com") {
		t.Errorf("address echoed in output: %q %q", ok.stdout, ok.stderr)
	}

	req := h.requests[len(h.requests)-1]
	if req.method != http.MethodPost || req.path != "/v1/email/test" || req.auth != "Bearer "+testOperatorToken {
		t.Fatalf("request = %s %s auth=%q", req.method, req.path, req.auth)
	}
	if !strings.Contains(req.body, `"to":"ops@example.com"`) {
		t.Errorf("body = %q", req.body)
	}

	// A failed send is a failed command: non-zero exit and the reason code on stderr.
	reply = map[string]any{"ok": false, "reason": "smtp_535"}
	failed := runTestCLI(t, h, append(baseArgs(h), "email", "test", "--to", "ops@example.com"), nil, configPath)
	if failed.code == 0 {
		t.Fatalf("a failed send must not exit 0; stdout=%q", failed.stdout)
	}
	if !strings.Contains(failed.stderr, "smtp_535") || strings.Contains(failed.stdout+failed.stderr, "ops@example.com") {
		t.Errorf("stderr=%q stdout=%q", failed.stderr, failed.stdout)
	}

	// JSON mode prints the outcome as the API gave it, still with a failing exit code.
	asJSON := runTestCLI(t, h, append(baseArgs(h), "email", "test", "--to", "ops@example.com", "--json"), nil, configPath)
	if asJSON.code == 0 || !strings.Contains(asJSON.stdout, `"reason": "smtp_535"`) && !strings.Contains(asJSON.stdout, `"reason":"smtp_535"`) {
		t.Errorf("json: code=%d stdout=%q", asJSON.code, asJSON.stdout)
	}

	// Usage errors.
	for _, args := range [][]string{
		{"email", "test"},
		{"email", "test", "--to", "ops@example.com", "extra"},
		{"email", "send", "--to", "ops@example.com"},
	} {
		res := runTestCLI(t, h, append(baseArgs(h), args...), nil, configPath)
		if res.code == 0 {
			t.Errorf("%v should fail", args)
		}
	}
}

func TestJWKSRotationCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/.well-known/jwks.json":
			jsonResponse(t, w, 200, map[string]any{"keys": []map[string]any{{"kid": "k1", "alg": "ES256", "use": "sig"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/jwks/keys":
			jsonResponse(t, w, 200, map[string]any{
				"keys": []map[string]any{{"kid": "k2", "status": "active", "alg": "ES256", "createdAt": 200}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/jwks/rotate":
			jsonResponse(t, w, 201, map[string]any{
				"activeKid":     "k2",
				"previousKids":  []string{"k1"},
				"verifyingKids": []string{"k1"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/jwks/keys/k1":
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	// Bare `jwks` remains public.
	pub := runTestCLI(t, h, []string{"--url", h.server.URL, "jwks"}, nil, configPath)
	if pub.code != 0 || !strings.Contains(pub.stdout, "k1") {
		t.Fatalf("public jwks = %d %q %q", pub.code, pub.stdout, pub.stderr)
	}

	// Subcommands require operator token.
	for _, sub := range [][]string{{"jwks", "list"}, {"jwks", "rotate"}, {"jwks", "retire", "k1", "--yes"}} {
		denied := runTestCLI(t, h, append([]string{"--url", h.server.URL}, sub...), nil, configPath)
		if denied.code != 2 || !strings.Contains(denied.stderr, "missing operator token") {
			t.Fatalf("%v without token = %d %q", sub, denied.code, denied.stderr)
		}
	}

	list := runTestCLI(t, h, append(baseArgs(h), "jwks", "list"), nil, configPath)
	if list.code != 0 || !strings.Contains(list.stdout, "k2\tactive\tES256") {
		t.Fatalf("jwks list = %d %q %q", list.code, list.stdout, list.stderr)
	}

	rot := runTestCLI(t, h, append(baseArgs(h), "jwks", "rotate"), nil, configPath)
	if rot.code != 0 || !strings.Contains(rot.stdout, "rotated active JWKS key: k2") {
		t.Fatalf("jwks rotate = %d %q %q", rot.code, rot.stdout, rot.stderr)
	}

	retire := runTestCLI(t, h, append(baseArgs(h), "jwks", "retire", "k1", "--yes"), nil, configPath)
	if retire.code != 0 || strings.TrimSpace(retire.stdout) != "retired JWKS key: k1" {
		t.Fatalf("jwks retire = %d %q %q", retire.code, retire.stdout, retire.stderr)
	}

	for _, bad := range [][]string{{"jwks", "list", "extra"}, {"jwks", "rotate", "extra"}, {"jwks", "retire"}, {"jwks", "unknown"}} {
		res := runTestCLI(t, h, append(baseArgs(h), bad...), nil, configPath)
		if res.code != 2 {
			t.Errorf("%v code = %d, want 2", bad, res.code)
		}
	}
}

func TestUsersSuspendAndReactivateCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{"sub": "sub-1", "username": "alice", "email": nil, "emailVerified": false})
		case r.URL.Path == "/v1/users/sub-1/suspend" && r.Method == http.MethodPost:
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "status": "suspended"})
		case r.URL.Path == "/v1/users/sub-1/reactivate" && r.Method == http.MethodPost:
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-1", "status": "active"})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "not found"}})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")

	for action, want := range map[string]string{
		"suspend":    "user suspended: sub-1",
		"reactivate": "user active: sub-1",
	} {
		got := runTestCLI(t, h, append(baseArgs(h), "users", action, "alice"), nil, configPath)
		if got.code != 0 || strings.TrimSpace(got.stdout) != want {
			t.Fatalf("%s = %d %q %q", action, got.code, got.stdout, got.stderr)
		}
		if last := h.requests[len(h.requests)-1]; last.auth != "Bearer "+testOperatorToken {
			t.Fatalf("%s auth = %q", action, last.auth)
		}
	}
}

func TestUsersCreateCommand(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(t, w, 201, map[string]any{"sub": "sub-9", "username": "alice", "email": "alice@example.com", "emailVerified": true, "status": "active"})
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	args := append(baseArgs(h), "users", "create", "--username", "alice", "--email", "alice@example.com")

	refused := runTestCLI(t, h, args, nil, configPath)
	if refused.code != 2 || !strings.Contains(refused.stderr, "--email-verified") || len(h.requests) != 0 {
		t.Fatalf("unverified email = %d %q (%d requests)", refused.code, refused.stderr, len(h.requests))
	}

	env := map[string]string{"HEADLESS_AUTH_USER_PASSWORD": "a-user-password"}
	created := runTestCLI(t, h, append(args, "--email-verified"), env, configPath)
	if created.code != 0 || strings.TrimSpace(created.stdout) != "user created: sub-9" {
		t.Fatalf("create = %d %q %q", created.code, created.stdout, created.stderr)
	}
	last := h.requests[len(h.requests)-1]
	if last.method != http.MethodPost || last.path != "/v1/users" || last.auth != "Bearer "+testOperatorToken {
		t.Fatalf("request = %s %s %q", last.method, last.path, last.auth)
	}
	for _, want := range []string{`"password":"a-user-password"`, `"email_verified":true`} {
		if !strings.Contains(last.body, want) {
			t.Errorf("body %q lacks %s", last.body, want)
		}
	}
	if strings.Contains(created.stdout+created.stderr, "a-user-password") {
		t.Error("password echoed")
	}
}

func TestUsersImportCommand(t *testing.T) {
	batches := 0
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		batches++
		if batches == 3 {
			jsonResponse(t, w, 429, map[string]any{"error": map[string]string{"code": "rate_limited", "message": "too many requests"}})
			return
		}
		jsonResponse(t, w, 200, map[string]any{"created": 1, "conflicts": 1, "invalid": 0, "results": []map[string]any{
			{"index": 0, "ref": fmt.Sprintf("old-%d", batches), "status": "created", "sub": fmt.Sprintf("sub-%d", batches)},
			{"index": 1, "ref": "dup", "status": "conflict", "code": "username_taken", "message": "username is already taken"},
		}})
	})
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	write := func(name string, lines int) string {
		path := filepath.Join(dir, name)
		body := strings.Repeat(`{"ref":"r","username":"u","password_hash":"$2b$10$legacy"}`+"\n\n", lines)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// 501 rows need two requests.
	ok := runTestCLI(t, h, append(baseArgs(h), "users", "import", write("ok.jsonl", 501)), nil, configPath)
	if ok.code != 0 || batches != 2 {
		t.Fatalf("import = %d, %d batches, %q", ok.code, batches, ok.stderr)
	}
	for _, want := range []string{"created: 2", "conflicts: 2", "created\told-1\tsub-1", "created\told-2\tsub-2", "conflict\tdup\tusername_taken"} {
		if !strings.Contains(ok.stdout, want) {
			t.Errorf("stdout lacks %q: %q", want, ok.stdout)
		}
	}

	// The third request fails; nothing it might have reported is lost silently.
	batches = 1
	partial := runTestCLI(t, h, append(baseArgs(h), "users", "import", write("partial.jsonl", 501)), nil, configPath)
	if partial.code != 1 || !strings.Contains(partial.stdout, "created\told-2\tsub-2") || !strings.Contains(partial.stderr, "stopped before row 501") {
		t.Fatalf("partial = %d %q %q", partial.code, partial.stdout, partial.stderr)
	}

	bad := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(bad, []byte("{\"username\":\"a\"}\n{\"password_hash\":\"$2b$secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	batches = 0
	malformed := runTestCLI(t, h, append(baseArgs(h), "users", "import", bad), nil, configPath)
	if malformed.code != 1 || !strings.Contains(malformed.stderr, "line 2") || batches != 0 {
		t.Fatalf("malformed = %d %q, %d batches", malformed.code, malformed.stderr, batches)
	}
	if strings.Contains(malformed.stderr, "$2b$secret") {
		t.Errorf("hash echoed: %q", malformed.stderr)
	}
}
