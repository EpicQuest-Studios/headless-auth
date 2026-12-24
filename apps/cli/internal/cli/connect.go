package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/config"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/upgrade"
	"github.com/charmbracelet/x/term"
)

const operatorTokenEnv = "HEADLESS_AUTH_OPERATOR_TOKEN"

// runConnect checks the address and the operator token of a service and remembers both, so
// that later commands need neither. A token from the environment is not written down, only
// the name of its variable.
func runConnect(ctx context.Context, runtime *Runtime, parsed parsedArgs) error {
	getenv := envOrDefault(runtime)
	if len(parsed.positionals) != 2 {
		return &usageError{"expected the address of your service: connect https://auth.example.com"}
	}
	address := parsed.positionals[1]
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	address, err := config.NormalizeURL(address)
	if err != nil {
		return &usageError{err.Error()}
	}
	target, err := url.Parse(address)
	if err != nil {
		return err
	}
	if target.Scheme == "http" && !isThisComputer(target.Hostname()) && !parsed.bools["allow-http"] {
		return &usageError{address + " is not encrypted, so others on the network could read the operator token. Use https, or add --allow-http if you trust the network"}
	}
	path, err := configPath(runtime, getenv)
	if err != nil {
		return err
	}
	file, err := config.Load(path)
	if err != nil {
		return err
	}

	token, tokenEnv := parsed.values["operator-token"], ""
	if token == "" {
		tokenEnv = firstNonEmpty(parsed.values["operator-token-env"], operatorTokenEnv)
		token = getenv(tokenEnv)
		if token == "" && parsed.values["operator-token-env"] != "" {
			return &usageError{"the environment variable " + tokenEnv + " is empty"}
		}
	}
	if token == "" {
		if !isTTY(runtime) {
			return &usageError{"no operator token; set " + operatorTokenEnv}
		}
		tokenEnv = ""
		fmt.Fprint(stderr(runtime), "Operator token (not shown while you type): ")
		token, err = readSecret(ctx, runtime)
		fmt.Fprintln(stderr(runtime))
		if err != nil {
			return err
		}
	}

	name := firstNonEmpty(parsed.values["name"], target.Host)
	profile := file.Profiles[name]
	profile.URL = address
	profile.OperatorToken, profile.OperatorTokenEnv = "", tokenEnv
	if tokenEnv == "" {
		profile.OperatorToken = token
	}
	profile.ClientID = firstNonEmpty(profile.ClientID, "default")
	if profile.ClientSecret == "" {
		profile.ClientSecretEnv = firstNonEmpty(profile.ClientSecretEnv, "HEADLESS_AUTH_CLIENT_SECRET")
	}

	api, err := newClient(runtime)(config.Resolved{URL: address, ClientID: profile.ClientID, OperatorToken: token})
	if err != nil {
		return err
	}
	health, err := api.Health(ctx)
	if err != nil {
		return fmt.Errorf("could not reach %s: %s", address, redact(err.Error(), "", token))
	}
	if _, err := api.Stats(ctx); err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden) {
			return fmt.Errorf("%s does not accept this operator token; nothing was saved", address)
		}
		return fmt.Errorf("could not check the operator token: %s", redact(err.Error(), "", token))
	}

	file.Profiles[name] = profile
	file.ActiveProfile = name
	if err := config.Save(path, file); err != nil {
		return err
	}
	if parsed.bools["json"] {
		return writeJSON(stdout(runtime), map[string]any{"profile": name, "url": address, "version": health.Version})
	}
	writeHuman(stdout(runtime), fmt.Sprintf("Connected to %s. Commands now use this service.", address))
	if tokenEnv == "" {
		writeHuman(stdout(runtime), "The operator token is saved in "+path+", which only you can read.")
	} else {
		writeHuman(stdout(runtime), "The operator token is not saved: keep "+tokenEnv+" set.")
	}
	if len(file.Profiles) > 1 {
		writeHuman(stdout(runtime), "To switch between your services: headlessauthctl config use <name>, with a name from headlessauthctl config list")
	}
	if other := getenv("HEADLESS_AUTH_URL"); other != "" && strings.TrimRight(other, "/") != address {
		fmt.Fprintln(stderr(runtime), "warning: HEADLESS_AUTH_URL is set to another address and goes first; unset it to use this service")
	}
	if warning := versionWarning(health.Version); warning != "" {
		fmt.Fprintln(stderr(runtime), warning)
	}
	return nil
}

func isThisComputer(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback())
}

func readSecret(ctx context.Context, runtime *Runtime) (string, error) {
	if runtime != nil && runtime.ReadSecret != nil {
		return runtime.ReadSecret()
	}
	fd := os.Stdin.Fd()
	before, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	type answer struct {
		text []byte
		err  error
	}
	typed := make(chan answer, 1)
	go func() {
		text, err := term.ReadPassword(fd)
		typed <- answer{text, err}
	}()
	select {
	case a := <-typed:
		text := strings.TrimSpace(string(a.text))
		if a.err != nil && !errors.Is(a.err, io.EOF) {
			return "", a.err
		}
		if text == "" {
			return "", errors.New("no operator token entered")
		}
		return text, nil
	case <-ctx.Done(): // Ctrl+C: make typing visible again
		_ = term.Restore(fd, before)
		return "", errors.New("cancelled")
	}
}

// versionWarning says what to do when the service has another version than this tool. They
// are released together, and before 1.0 each version may change the API.
func versionWarning(service string) string {
	if !upgrade.IsVersion(service) || service == version {
		return ""
	}
	text := fmt.Sprintf("warning: the service is version %s, but this tool is %s, so some commands may not work.", service, version)
	if upgrade.Newer(service, version) {
		return text + " To match it: headlessauthctl upgrade " + service
	}
	text += " Upgrade the service"
	// Earlier versions of this tool cannot be installed, or not upgraded again.
	if !upgrade.Newer("0.7.1", service) {
		text += ", or match it: headlessauthctl upgrade " + service
	}
	return text + "."
}

// startVersionCheck asks the service for its version while the command runs. The returned
// function prints a warning if it differs, and reports whether it did.
func startVersionCheck(ctx context.Context, runtime *Runtime, api client.OperatorAPI, parsed parsedArgs) func() bool {
	if parsed.bools["json"] || (!isTTY(runtime) && parsed.positionals[0] != "status") {
		return func() bool { return false }
	}
	ctx, cancel := context.WithCancel(ctx)
	found := make(chan string, 1)
	go func() {
		health, err := api.Health(ctx)
		if err != nil {
			health.Version = ""
		}
		found <- health.Version
	}()
	return func() bool {
		defer cancel()
		select {
		case service := <-found:
			if warning := versionWarning(service); warning != "" {
				fmt.Fprintln(stderr(runtime), "\n"+warning)
				return true
			}
		case <-time.After(checkPatience):
		}
		return false
	}
}
