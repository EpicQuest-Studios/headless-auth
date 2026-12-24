package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/upgrade"
)

const (
	checkEvery = 24 * time.Hour
	// How long a finished command waits for a check that is still running.
	checkPatience = time.Second
)

// releases is where newer versions come from. Tests have none unless they set one, so
// they never reach GitHub.
func releases(runtime *Runtime) (upgrade.Source, bool) {
	url := upgrade.ReleasesURL
	if runtime != nil {
		url = runtime.ReleasesURL
	}
	return upgrade.Source{URL: url, GOOS: goruntime.GOOS, GOARCH: goruntime.GOARCH}, url != ""
}

func runUpgrade(ctx context.Context, runtime *Runtime, parsed parsedArgs) error {
	source, ok := releases(runtime)
	if !ok {
		return fmt.Errorf("no place to get releases from")
	}
	if len(parsed.positionals) > 2 {
		return &usageError{"upgrade takes at most one version"}
	}
	var target string
	if len(parsed.positionals) == 2 {
		target = strings.TrimPrefix(parsed.positionals[1], "v")
		if !upgrade.IsVersion(target) {
			return &usageError{fmt.Sprintf("%q is not a version, such as 1.2.3", parsed.positionals[1])}
		}
	} else {
		latest, err := source.Latest(ctx)
		if err != nil {
			return err
		}
		target = version
		if upgrade.Newer(latest, version) {
			target = latest
		}
	}

	changed := target != version
	if changed {
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		fmt.Fprintf(stderr(runtime), "Downloading headlessauthctl %s\n", target)
		if err := source.Install(ctx, target, executable); err != nil {
			return err
		}
	}
	if parsed.bools["json"] {
		return writeJSON(stdout(runtime), map[string]any{"previous": version, "version": target, "changed": changed})
	}
	if changed {
		writeHuman(stdout(runtime), fmt.Sprintf("Replaced headlessauthctl %s with %s\nRelease notes: %s", version, target, source.NotesURL(target)))
	} else {
		writeHuman(stdout(runtime), "headlessauthctl "+version+" is up to date")
	}
	return nil
}

type lastCheck struct {
	CheckedAt time.Time `json:"checkedAt"`
	Latest    string    `json:"latest"`
}

// startUpdateCheck looks for a newer version while the command runs, at most once a day.
// The returned function ends the check and prints the notice, if wanted. Only a person at
// a terminal gets one.
func startUpdateCheck(ctx context.Context, runtime *Runtime, parsed parsedArgs) func(show bool) {
	nothing := func(bool) {}
	getenv := envOrDefault(runtime)
	source, ok := releases(runtime)
	if !ok || parsed.bools["json"] || getenv("HEADLESS_AUTH_NO_UPDATE_CHECK") != "" || getenv("CI") != "" || !isTTY(runtime) {
		return nothing
	}
	if file, isFile := stderr(runtime).(*os.File); isFile && !isTerminalFile(file) {
		return nothing
	}
	path, err := checkFile(runtime)
	if err != nil {
		return nothing
	}
	var last lastCheck
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &last) // a damaged file only means checking again
	}
	if age := time.Since(last.CheckedAt); age >= 0 && age < checkEvery {
		return func(show bool) {
			if show {
				printNotice(runtime, source, last.Latest)
			}
		}
	}

	// Saved before asking, so that without a connection only one command a day waits.
	last.CheckedAt = time.Now()
	if err := saveCheck(path, last); err != nil {
		return nothing
	}
	found := make(chan string, 1)
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		latest, err := source.Latest(ctx)
		if err != nil {
			latest = last.Latest
		} else {
			_ = saveCheck(path, lastCheck{CheckedAt: last.CheckedAt, Latest: latest})
		}
		found <- latest
	}()
	return func(show bool) {
		defer cancel()
		select {
		case latest := <-found:
			if show {
				printNotice(runtime, source, latest)
			}
		case <-time.After(checkPatience):
		}
	}
}

func printNotice(runtime *Runtime, source upgrade.Source, latest string) {
	if upgrade.Newer(latest, version) {
		fmt.Fprintf(stderr(runtime), "\nheadlessauthctl %s is available, you have %s. Upgrade your service first, then run: headlessauthctl upgrade\nRelease notes: %s\n",
			latest, version, source.NotesURL(latest))
	}
}

func checkFile(runtime *Runtime) (string, error) {
	if runtime != nil && runtime.CacheDir != "" {
		return filepath.Join(runtime.CacheDir, "latest-version.json"), nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "headlessauthctl", "latest-version.json"), nil
}

func saveCheck(path string, check lastCheck) error {
	data, err := json.Marshal(check)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
