package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
)

// confirmFunc asks before something is deleted for good. A nil result means go ahead.
type confirmFunc func(what string) error

// notConfirmedError stops a command before it has changed anything.
type notConfirmedError struct {
	message string
	code    int
}

func (e *notConfirmedError) Error() string { return e.message }

// newConfirm answers for --yes, asks in a terminal, and refuses where nobody can answer.
func newConfirm(ctx context.Context, runtime *Runtime, yes bool, service string) confirmFunc {
	return func(what string) error {
		if yes {
			return nil
		}
		if !isTTY(runtime) {
			return &notConfirmedError{"this cannot be undone, so without a terminal it needs --yes; nothing was changed", 2}
		}
		// On stderr, so that --json leaves only JSON on stdout.
		fmt.Fprintf(stderr(runtime), "%s on %s? This cannot be undone. [y/N] ", what, service)
		typed := make(chan string, 1)
		go func() {
			line, _ := bufio.NewReader(stdin(runtime)).ReadString('\n')
			typed <- line
		}()
		select {
		case line := <-typed:
			switch strings.ToLower(strings.TrimSpace(line)) {
			case "y", "yes":
				return nil
			}
		case <-ctx.Done(): // Ctrl+C
			fmt.Fprintln(stderr(runtime))
		}
		return &notConfirmedError{"cancelled; nothing was changed", 1}
	}
}

func userLabel(user client.UserResolve) string {
	for _, name := range []*string{user.Username, user.Email} {
		if name != nil && *name != "" {
			return fmt.Sprintf("user %s (%s)", *name, user.Sub)
		}
	}
	return "user " + user.Sub
}
