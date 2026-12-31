package cli

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPIKeysAndAuditVerifyCommands(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/users/resolve":
			jsonResponse(t, w, 200, map[string]any{
				"sub": "sub-svc", "kind": "service", "username": "svc", "email": nil, "emailVerified": false,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/api-keys":
			jsonResponse(t, w, 201, map[string]any{
				"id": "k-1", "sub": "sub-svc", "audience": "llm0:inference", "signingKid": "kid-1",
				"label": "prod", "roles": []string{"reader"}, "groups": []string{}, "scopes": []string{"inference:chat"},
				"ext": map[string]any{"tenant": "acme"}, "status": "active",
				"createdAt": 1, "expiresAt": 2, "revokedAt": nil,
				"token": "eyJ.once.sig", "token_type": "Bearer",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/api-keys/k-1/rotate":
			jsonResponse(t, w, 201, map[string]any{
				"key": map[string]any{
					"id": "k-2", "sub": "sub-svc", "audience": "llm0:inference", "signingKid": "kid-1",
					"label": "prod", "roles": []string{"reader"}, "groups": []string{}, "scopes": []string{"inference:chat"},
					"ext": map[string]any{}, "status": "active",
					"createdAt": 3, "expiresAt": 4, "revokedAt": nil,
					"token": "eyJ.two.sig", "token_type": "Bearer",
				},
				"previousKey": map[string]any{"id": "k-1", "status": "revoked", "expiresAt": 2, "revokedAt": 3},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/users/sub-svc/api-keys":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "sub": "sub-svc", "revoked": 1, "revokedAt": 5})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/jwks/keys/kid-old":
			jsonResponse(t, w, 200, map[string]any{"ok": true, "kid": "kid-old"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/audit/verify":
			jsonResponse(t, w, 200, map[string]any{
				"status": "valid", "checked": 3, "unchained": 0, "otherKey": 0,
				"headSeq": 1, "tailSeq": 3, "prunedThroughSeq": 0, "breaks": []any{},
			})
		default:
			jsonResponse(t, w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "not found"}})
		}
	})
	cfg := filepath.Join(t.TempDir(), "config.json")

	res := runTestCLI(t, h, append(baseArgs(h), "api-keys", "create", "svc", "--audience", "llm0:inference", "--roles", "reader", "--scopes", "inference:chat", "--ext", `{"tenant":"acme"}`, "--json"), nil, cfg)
	if res.code != 0 || !strings.Contains(res.stdout, "eyJ.once.sig") {
		t.Fatalf("api-keys create exit=%d stdout=%s stderr=%s", res.code, res.stdout, res.stderr)
	}
	var lastBody map[string]any
	for _, req := range h.requests {
		if req.method == http.MethodPost && req.path == "/v1/api-keys" {
			_ = json.Unmarshal([]byte(req.body), &lastBody)
		}
	}
	if lastBody["audience"] != "llm0:inference" {
		t.Fatalf("unexpected create body: %+v", lastBody)
	}

	rot := runTestCLI(t, h, append(baseArgs(h), "api-keys", "rotate", "k-1", "--revoke-old"), nil, cfg)
	if rot.code != 0 || !strings.Contains(rot.stdout, "eyJ.two.sig") {
		t.Fatalf("api-keys rotate exit=%d stdout=%s stderr=%s", rot.code, rot.stdout, rot.stderr)
	}

	revAll := runTestCLI(t, h, append(baseArgs(h), "api-keys", "revoke-user", "svc", "--yes"), nil, cfg)
	if revAll.code != 0 || !strings.Contains(revAll.stdout, "revoked 1 api key") {
		t.Fatalf("api-keys revoke-user exit=%d stdout=%s stderr=%s", revAll.code, revAll.stdout, revAll.stderr)
	}

	retire := runTestCLI(t, h, append(baseArgs(h), "jwks", "retire", "kid-old", "--force", "--yes"), nil, cfg)
	if retire.code != 0 {
		t.Fatalf("jwks retire --force exit=%d stderr=%s", retire.code, retire.stderr)
	}

	verify := runTestCLI(t, h, append(baseArgs(h), "audit", "verify", "--json"), nil, cfg)
	if verify.code != 0 || !strings.Contains(verify.stdout, `"status": "valid"`) {
		t.Fatalf("audit verify exit=%d stdout=%s stderr=%s", verify.code, verify.stdout, verify.stderr)
	}
}
