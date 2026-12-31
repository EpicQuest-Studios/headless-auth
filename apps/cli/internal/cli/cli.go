// Package cli implements headlessauthctl's scriptable command-line interface and
// launches the interactive terminal UI when appropriate.
package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/config"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/ui"
)

// A variable only so that a test build can pretend to be older.
var version = "0.8.0"

const usage = `headlessauthctl — operate and inspect a headless-auth deployment

Usage:
  headlessauthctl                         open the interactive TUI when attached to a TTY
  headlessauthctl tui                     open the interactive TUI

System and discovery:
  headlessauthctl status
  headlessauthctl stats
  headlessauthctl discovery
  headlessauthctl jwks
  headlessauthctl jwks list
  headlessauthctl jwks rotate
  headlessauthctl jwks retire <kid> [--force]
  headlessauthctl metrics

Users:
  headlessauthctl users list [--limit n] [--cursor cursor] [--sort created_at|username|email] [--order asc|desc] [--status status] [--kind human|service] [--q query]
  headlessauthctl users resolve <user>
  headlessauthctl users get <sub>
  headlessauthctl users credentials <user>
  headlessauthctl users revoke-credential <user> <credentialId>
  headlessauthctl users reset-totp <user>
  headlessauthctl users set-password <user> --password <password> [--username <username>]
  headlessauthctl users verify-email --sub <sub> [--email <email>]
  headlessauthctl users create [--kind human|service] [--username <username>] [--email <email> --email-verified] [--password <password>]
  headlessauthctl users import <file.jsonl>
  headlessauthctl users suspend <user>
  headlessauthctl users reactivate <user>
  headlessauthctl users erase <user>

API keys (when API_KEYS_ENABLED=true):
  headlessauthctl api-keys list [--sub user] [--status active|expired|revoked] [--audience aud] [--origin operator|self_service] [--signing-kid kid] [--expiring-within seconds] [--limit n] [--cursor cursor] [--sort created_at|expires_at] [--order asc|desc]
  headlessauthctl api-keys get <id>
  headlessauthctl api-keys create <user> [--audience aud] [--label text] [--roles a,b | --inherit-roles] [--groups a,b | --inherit-groups] [--scopes a,b] [--ext json] [--expires-in seconds]
  headlessauthctl api-keys rotate <id> [--revoke-old] [--label text] [--expires-in seconds]
  headlessauthctl api-keys revoke <id>
  headlessauthctl api-keys revoke-user <user>
  headlessauthctl api-keys revoked [--since epoch-ms] [--audience aud] [--limit n] [--cursor cursor] [--order asc|desc]

Account (end-user self-service, authenticated by the user's account token):
  headlessauthctl account credentials --account-token <token>
  headlessauthctl account revoke <credentialId> --account-token <token>
  headlessauthctl account rotate-recovery-codes --account-token <token>
  headlessauthctl account delete --account-token <token>

Roles:
  headlessauthctl roles list [--limit n] [--cursor cursor] [--sort name|created_at] [--order asc|desc] [--q query]
  headlessauthctl roles create <role> [--description text]
  headlessauthctl roles delete <role>
  headlessauthctl roles assign <role> <user>
  headlessauthctl roles revoke <role> <user>
  headlessauthctl roles user <user>

Groups:
  headlessauthctl groups list [--limit n] [--cursor cursor] [--sort name|created_at] [--order asc|desc] [--q query]
  headlessauthctl groups create <group> [--description text]
  headlessauthctl groups delete <group>
  headlessauthctl groups roles <group>
  headlessauthctl groups add-role <group> <role>
  headlessauthctl groups remove-role <group> <role>
  headlessauthctl groups add-user <group> <user>
  headlessauthctl groups remove-user <group> <user>
  headlessauthctl groups user <user>

Email:
  headlessauthctl email test --to <address>

Webhooks (security events your receiver did not accept within 72 hours, kept for 30 days):
  headlessauthctl webhooks failed [--limit n] [--cursor cursor] [--order asc|desc]
  headlessauthctl webhooks resend <eventId>
  headlessauthctl webhooks resend --all

Invites and audit:
  headlessauthctl invites list [--limit n] [--cursor cursor] [--sort created_at|expires_at] [--order asc|desc] [--status active|expired|consumed]
  headlessauthctl invites create [--label text] [--expires-in seconds]
  headlessauthctl invites revoke <inviteId>
  headlessauthctl audit list [--limit n] [--cursor cursor] [--action action] [--actor actor] [--target target] [--from epoch-ms] [--to epoch-ms] [--order asc|desc]
  headlessauthctl audit verify [--anchor-seq seq --anchor-mac mac] [--strict]

Configuration:
  headlessauthctl config init [--name local] [--url URL] [--client-id id] [--client-secret-env ENV] [--operator-token-env ENV]
  headlessauthctl config list
  headlessauthctl config use <profile>
  headlessauthctl config set <key> <value>
  headlessauthctl config show

This tool:
  headlessauthctl connect <url> [--name name]
                                          check and remember your service and operator token for later commands
  headlessauthctl upgrade [version]       replace this binary with the latest release, or the one you name

Global options:
  --profile name          use a named configuration profile
  --url URL               API base URL (default http://localhost:3000)
  --allow-http            allow an unencrypted http:// address on another computer; with
                          connect or config init, also for later commands
  --client-id id          relying-party client id (users set-password/verify-email only)
  --client-secret key     relying-party client secret (never printed)
  --operator-token token  operator bearer token for the management API (never printed)
  --account-token token   end-user account token for account self-service commands (never printed)
  --yes                   do not ask before deleting something for good; scripts need it
  --json                  print machine-readable JSON
  -h, --help              print this help
  --version               print version

Environment:
  HEADLESS_AUTH_URL, HEADLESS_AUTH_CLIENT_ID, HEADLESS_AUTH_CLIENT_SECRET, HEADLESS_AUTH_OPERATOR_TOKEN
  HEADLESS_AUTH_PROFILE, HEADLESS_AUTH_THEME, HEADLESS_AUTH_DEFAULT_LIMIT, HEADLESS_AUTH_CONFIG
  HEADLESS_AUTH_ACCOUNT_TOKEN, HEADLESS_AUTH_USER_PASSWORD
  HEADLESS_AUTH_NO_UPDATE_CHECK=1 turns off the daily look for a newer version on github.com
  Generic fallbacks: CLIENT_ID, CLIENT_SECRET, OPERATOR_TOKEN
  Prefer these for secrets, tokens and passwords: other users of this computer can see
  command-line options while the command runs, and your shell saves them in its history.

The operator token authorizes the management surface (/v1/users, /v1/roles,
/v1/groups, /v1/invites, /v1/webhooks, /v1/jwks, /v1/email/test, /v1/audit, /v1/stats, /metrics). The RP client
credentials remain in use for "users set-password"
(POST /v1/inline/password/set) and "users verify-email"
(POST /v1/inline/email/verify/start). "account" commands authenticate with the
end user's account token (--account-token or HEADLESS_AUTH_ACCOUNT_TOKEN) instead.

User identifiers may be a pairwise sub, username, or verified email address.
`

// Runtime supplies IO and replaceable dependencies. Tests use it to inject
// httptest-backed clients and isolated XDG configuration paths.
type Runtime struct {
	Stdout     io.Writer
	Stderr     io.Writer
	Stdin      io.Reader
	Env        func(string) string
	ConfigPath string
	IsTTY      func() bool
	NewClient  func(config.Resolved) (client.OperatorAPI, error)
	LaunchTUI  func(context.Context, config.Resolved, *config.File, string) error
	// Where releases and the time of the last look for one are kept. Without a
	// ReleasesURL, a Runtime never looks.
	ReleasesURL string
	CacheDir    string
	// ReadSecret reads a line from the terminal without showing it.
	ReadSecret func() (string, error)
}

type usageError struct{ message string }

func (e *usageError) Error() string { return e.message }

type parsedArgs struct {
	positionals []string
	values      map[string]string
	bools       map[string]bool
}

var valueFlags = map[string]bool{
	"url":                true,
	"client-id":          true,
	"client-secret":      true,
	"operator-token":     true,
	"operator-token-env": true,
	"profile":            true,
	"theme":              true,
	"default-limit":      true,
	"description":        true,
	"limit":              true,
	"cursor":             true,
	"sort":               true,
	"order":              true,
	"q":                  true,
	"status":             true,
	"label":              true,
	"expires-in":         true,
	"action":             true,
	"actor":              true,
	"target":             true,
	"from":               true,
	"to":                 true,
	"username":           true,
	"password":           true,
	"name":               true,
	"client-secret-env":  true,
	"sub":                true,
	"email":              true,
	"account-token":      true,
	"kind":               true,
	"audience":           true,
	"roles":              true,
	"groups":             true,
	"scopes":             true,
	"ext":                true,
	"signing-kid":        true,
	"since":              true,
	"expiring-within":    true,
	"origin":             true,
	"anchor-seq":         true,
	"anchor-mac":         true,
}

var boolFlags = map[string]bool{
	"json":           true,
	"help":           true,
	"version":        true,
	"email-verified": true,
	"allow-http":     true,
	"all":            true,
	"yes":            true,
	"force":          true,
	"inherit-roles":  true,
	"inherit-groups": true,
	"revoke-old":     true,
	"strict":         true,
}

func parse(argv []string) (parsedArgs, error) {
	out := parsedArgs{values: map[string]string{}, bools: map[string]bool{}}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			out.positionals = append(out.positionals, argv[i+1:]...)
			break
		}
		if arg == "-h" {
			out.bools["help"] = true
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			out.positionals = append(out.positionals, arg)
			continue
		}
		nameValue := strings.TrimPrefix(arg, "--")
		name, value, hasValue := nameValue, "", false
		if idx := strings.IndexByte(nameValue, '='); idx >= 0 {
			name, value, hasValue = nameValue[:idx], nameValue[idx+1:], true
		}
		if boolFlags[name] {
			if hasValue {
				return out, &usageError{"--" + name + " does not accept a value"}
			}
			out.bools[name] = true
			continue
		}
		if !valueFlags[name] {
			return out, &usageError{"unknown flag --" + name}
		}
		if !hasValue {
			if i+1 >= len(argv) {
				return out, &usageError{"missing value for --" + name}
			}
			i++
			value = argv[i]
		}
		if value == "" {
			return out, &usageError{"missing value for --" + name}
		}
		out.values[name] = value
	}
	return out, nil
}

func envOrDefault(runtime *Runtime) func(string) string {
	if runtime != nil && runtime.Env != nil {
		return runtime.Env
	}
	return os.Getenv
}

func stdout(runtime *Runtime) io.Writer {
	if runtime != nil && runtime.Stdout != nil {
		return runtime.Stdout
	}
	return os.Stdout
}

func stderr(runtime *Runtime) io.Writer {
	if runtime != nil && runtime.Stderr != nil {
		return runtime.Stderr
	}
	return os.Stderr
}

func stdin(runtime *Runtime) io.Reader {
	if runtime != nil && runtime.Stdin != nil {
		return runtime.Stdin
	}
	return os.Stdin
}

func configPath(runtime *Runtime, getenv func(string) string) (string, error) {
	if runtime != nil && runtime.ConfigPath != "" {
		return runtime.ConfigPath, nil
	}
	if override := getenv("HEADLESS_AUTH_CONFIG"); override != "" {
		return override, nil
	}
	return config.DefaultPath()
}

func isTerminalFile(file *os.File) bool {
	if file == nil {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func isTTY(runtime *Runtime) bool {
	if runtime != nil && runtime.IsTTY != nil {
		return runtime.IsTTY()
	}
	in, inOK := stdin(runtime).(*os.File)
	out, outOK := stdout(runtime).(*os.File)
	return inOK && outOK && isTerminalFile(in) && isTerminalFile(out)
}

func newClient(runtime *Runtime) func(config.Resolved) (client.OperatorAPI, error) {
	if runtime != nil && runtime.NewClient != nil {
		return runtime.NewClient
	}
	return func(resolved config.Resolved) (client.OperatorAPI, error) {
		return client.New(resolved.URL, resolved.ClientID, resolved.ClientSecret, resolved.OperatorToken, resolved.AllowHTTP)
	}
}

func defaultLaunchTUI(ctx context.Context, runtime *Runtime) func(context.Context, config.Resolved, *config.File, string) error {
	if runtime != nil && runtime.LaunchTUI != nil {
		return runtime.LaunchTUI
	}
	factory := newClient(runtime)
	getenv := envOrDefault(runtime)
	return func(ctx context.Context, resolved config.Resolved, file *config.File, path string) error {
		api, err := factory(resolved)
		if err != nil {
			return err
		}
		model := ui.New(api, resolved, file, path, factory, getenv).WithVersion(version)
		program := tea.NewProgram(model)
		final, err := program.Run()
		if err != nil {
			return err
		}
		if finalModel, ok := final.(ui.Model); ok && finalModel.QuitNotice() != "" {
			return errors.New(finalModel.QuitNotice())
		}
		return nil
	}
}

func flagsFromParsed(parsed parsedArgs) config.Flags {
	flags := config.Flags{
		URL:           parsed.values["url"],
		ClientID:      parsed.values["client-id"],
		ClientSecret:  parsed.values["client-secret"],
		OperatorToken: parsed.values["operator-token"],
		Profile:       parsed.values["profile"],
		Theme:         parsed.values["theme"],
		AllowHTTP:     parsed.bools["allow-http"],
	}
	if raw := parsed.values["default-limit"]; raw != "" {
		parsedLimit, err := strconv.Atoi(raw)
		if err != nil {
			parsedLimit = -1
		}
		flags.DefaultLimit = parsedLimit
		flags.DefaultLimitIsSet = true
	}
	return flags
}

func resolveConfig(runtime *Runtime, parsed parsedArgs) (*config.File, config.Resolved, string, error) {
	getenv := envOrDefault(runtime)
	path, err := configPath(runtime, getenv)
	if err != nil {
		return nil, config.Resolved{}, "", err
	}
	file, err := config.Load(path)
	if err != nil {
		return nil, config.Resolved{}, "", err
	}
	resolved, err := config.Resolve(file, flagsFromParsed(parsed), getenv)
	if err != nil {
		return nil, config.Resolved{}, "", err
	}
	return file, resolved, path, nil
}

func launchTUI(ctx context.Context, runtime *Runtime, parsed parsedArgs) error {
	file, resolved, path, err := resolveConfig(runtime, parsed)
	if err != nil {
		return err
	}
	return defaultLaunchTUI(ctx, runtime)(ctx, resolved, file, path)
}

func writeJSON(w io.Writer, payload any) error {
	data, err := jsonMarshalIndent(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(data))
	return err
}

func jsonMarshalIndent(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}

func writeHuman(w io.Writer, text string) {
	fmt.Fprintln(w, text)
}

func redact(text, clientID string, secrets ...string) string {
	if text == "" {
		return text
	}
	out := text
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		encodedSecret := url.QueryEscape(secret)
		variants := []string{
			secret,
			encodedSecret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.StdEncoding.EncodeToString([]byte(clientID + ":" + secret)),
			base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID) + ":" + encodedSecret)),
		}
		for _, variant := range variants {
			if variant != "" {
				out = strings.ReplaceAll(out, variant, "<redacted>")
			}
		}
	}
	return out
}

// exitCode reports err, if any, and returns the matching exit status.
func exitCode(runtime *Runtime, err error) int {
	if err == nil {
		return 0
	}
	code := 1
	var usageErr *usageError
	if errors.As(err, &usageErr) {
		fmt.Fprint(stderr(runtime), usage)
		code = 2
	}
	fmt.Fprintln(stderr(runtime), "error:", err)
	return code
}

// Run executes one CLI invocation and returns the process exit status.
func Run(ctx context.Context, argv []string, runtime *Runtime) int {
	parsed, err := parse(argv)
	if err != nil {
		fmt.Fprint(stderr(runtime), usage)
		fmt.Fprintln(stderr(runtime), "error:", err)
		return 2
	}
	if parsed.bools["help"] {
		fmt.Fprint(stdout(runtime), usage)
		return 0
	}
	if parsed.bools["version"] {
		fmt.Fprintln(stdout(runtime), "headlessauthctl", version)
		return 0
	}
	if len(parsed.positionals) > 0 && parsed.positionals[0] == "upgrade" {
		return exitCode(runtime, runUpgrade(ctx, runtime, parsed))
	}
	if len(parsed.positionals) > 0 && parsed.positionals[0] == "connect" {
		return exitCode(runtime, runConnect(ctx, runtime, parsed))
	}
	// Getting the newest version and matching the service can contradict each other, so
	// a warning about the service's version replaces the notice.
	warned := false
	finishUpdateCheck := startUpdateCheck(ctx, runtime, parsed)
	defer func() { finishUpdateCheck(!warned) }()

	if len(parsed.positionals) == 0 {
		if isTTY(runtime) {
			if err := launchTUI(ctx, runtime, parsed); err != nil {
				fmt.Fprintln(stderr(runtime), "error:", err)
				return 1
			}
			return 0
		}
		fmt.Fprint(stdout(runtime), usage)
		return 0
	}
	if parsed.positionals[0] == "tui" {
		if len(parsed.positionals) != 1 {
			fmt.Fprintln(stderr(runtime), "error: tui does not accept arguments")
			return 2
		}
		if err := launchTUI(ctx, runtime, parsed); err != nil {
			fmt.Fprintln(stderr(runtime), "error:", err)
			return 1
		}
		return 0
	}

	// config commands manipulate the redacted profile file without requiring a
	// client secret or a reachable API.
	if parsed.positionals[0] == "config" {
		return exitCode(runtime, runConfigCommand(ctx, runtime, parsed))
	}

	_, resolved, _, err := resolveConfig(runtime, parsed)
	if err != nil {
		fmt.Fprintln(stderr(runtime), "error:", err)
		return 2
	}
	api, err := newClient(runtime)(resolved)
	if err != nil {
		fmt.Fprintln(stderr(runtime), "error:", err)
		return 2
	}
	resource := parsed.positionals[0]
	publicResource := resource == "discovery" || (resource == "jwks" && len(parsed.positionals) == 1)
	// `users set-password` and `users verify-email` authenticate with the RP
	// client credentials (/v1/inline/password/set and /v1/inline/email/verify/
	// start) and do not call an operator endpoint.
	needsRpClient := resource == "users" && len(parsed.positionals) > 1 &&
		(parsed.positionals[1] == "set-password" || parsed.positionals[1] == "verify-email")
	// `account` commands authenticate with the end user's account token, which is
	// validated inside accountCommand to keep the missing-token error a usage error.
	selfService := resource == "account"
	if !publicResource && !needsRpClient && !selfService && resolved.OperatorToken == "" {
		fmt.Fprintln(stderr(runtime), "error: missing operator token; run: headlessauthctl connect <url of your service>, or set HEADLESS_AUTH_OPERATOR_TOKEN")
		return 2
	}
	if needsRpClient && (resolved.ClientID == "" || resolved.ClientSecret == "") {
		fmt.Fprintln(stderr(runtime), "error: missing client credentials; users set-password and users verify-email use RP client auth — configure a profile or use --client-id/--client-secret")
		return 2
	}
	if parsed.values["limit"] == "" {
		parsed.values["limit"] = strconv.Itoa(resolved.DefaultLimit)
	}
	secretValues := []string{resolved.ClientSecret, resolved.OperatorToken, parsed.values["account-token"], envOrDefault(runtime)("HEADLESS_AUTH_ACCOUNT_TOKEN")}
	finishVersionCheck := startVersionCheck(ctx, runtime, api, parsed)
	defer func() { warned = finishVersionCheck() }()
	confirm := newConfirm(ctx, runtime, parsed.bools["yes"], config.DisplayURL(resolved.URL))
	result, err := execute(ctx, api, confirm, parsed, envOrDefault(runtime))
	if err != nil {
		var notConfirmed *notConfirmedError
		if errors.As(err, &notConfirmed) {
			fmt.Fprintln(stderr(runtime), "error:", notConfirmed)
			return notConfirmed.code
		}
		var usageErr *usageError
		if errors.As(err, &usageErr) {
			fmt.Fprint(stderr(runtime), usage)
			fmt.Fprintln(stderr(runtime), "error:", redact(err.Error(), resolved.ClientID, secretValues...))
			return 2
		}
		fmt.Fprintln(stderr(runtime), "error:", redact(err.Error(), resolved.ClientID, secretValues...))
		return 1
	}
	if parsed.bools["json"] {
		if err := writeJSON(stdout(runtime), result.payload); err != nil {
			fmt.Fprintln(stderr(runtime), "error:", err)
			return 1
		}
	} else if result.failure == "" || result.human != "" {
		writeHuman(stdout(runtime), result.human)
	}
	if result.failure != "" {
		fmt.Fprintln(stderr(runtime), "error:", redact(result.failure, resolved.ClientID, secretValues...))
		return 1
	}
	return 0
}
