package cli

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebhooksListAndResend(t *testing.T) {
	h := newCLIHarness(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/webhooks/failed":
			jsonResponse(t, w, 200, map[string]any{"events": []map[string]any{{
				"id": "event-1", "type": "credential.revoked", "occurredAt": "2026-12-01T10:00:00.000Z",
				"sub": "sub-1", "actor": "operator", "data": map[string]any{"credentialId": "cred-9"},
				"attempts": 148, "failedAt": 1_800_000_000_000,
			}}, "nextCursor": "next-1"})
		case "POST /v1/webhooks/failed/event-1/resend":
			jsonResponse(t, w, 200, map[string]any{"resent": 1})
		case "POST /v1/webhooks/failed/resend":
			jsonResponse(t, w, 200, map[string]any{"resent": 7})
		default:
			jsonResponse(t, w, 200, map[string]any{"ok": true})
		}
	})
	configPath := filepath.Join(t.TempDir(), "config.json")
	run := func(args ...string) cliResult {
		return runTestCLI(t, h, append(baseArgs(h), args...), nil, configPath)
	}

	listed := run("webhooks", "failed", "--limit", "5", "--order", "asc")
	if listed.code != 0 {
		t.Fatalf("failed: %+v", listed)
	}
	for _, want := range []string{"event-1", "credential.revoked", "2026-12-01T10:00:00.000Z", "sub-1", "attempts:148", "next-1"} {
		if !strings.Contains(listed.stdout, want) {
			t.Errorf("list lacks %q: %q", want, listed.stdout)
		}
	}
	if q := h.requests[0].query; q.Get("limit") != "5" || q.Get("order") != "asc" {
		t.Errorf("query = %v", q)
	}
	if asJSON := run("webhooks", "failed", "--json"); !strings.Contains(asJSON.stdout, `"credentialId": "cred-9"`) {
		t.Errorf("--json lost the data: %q", asJSON.stdout)
	}
	if one := run("webhooks", "resend", "event-1"); one.code != 0 || !strings.Contains(one.stdout, "events queued again: 1") {
		t.Errorf("resend one: %+v", one)
	}
	if all := run("webhooks", "resend", "--all"); all.code != 0 || !strings.Contains(all.stdout, "events queued again: 7") {
		t.Errorf("resend all: %+v", all)
	}

	before := len(h.requests)
	for _, args := range [][]string{
		{"webhooks", "resend"}, {"webhooks", "resend", "event-1", "--all"}, {"webhooks", "nonsense"},
	} {
		if bad := run(args...); bad.code != 2 {
			t.Errorf("%v: code %d", args, bad.code)
		}
	}
	for _, req := range h.requests[before:] {
		if strings.Contains(req.path, "webhooks") {
			t.Errorf("a wrong command reached %s", req.path)
		}
	}
}
