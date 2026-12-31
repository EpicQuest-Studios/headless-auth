package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/client"
	"github.com/EpicQuest-Studios/headless-auth/apps/cli/internal/config"
)

type commandResult struct {
	payload any
	human   string
	// failure, when set, marks a command that reached the API but did not succeed (for
	// example a test email the provider rejected). The payload is still printed in
	// --json mode; the failure text goes to stderr and the exit code is 1.
	failure string
}

func expectArgs(args []string, count int, usage string) error {
	if len(args) != count {
		return &usageError{"invalid arguments; expected: " + usage}
	}
	return nil
}

func positiveIntFlag(values map[string]string, name string, maximum int) (int, error) {
	raw := values[name]
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > maximum {
		return 0, &usageError{fmt.Sprintf("--%s must be between 1 and %d", name, maximum)}
	}
	return value, nil
}

func nonNegativeInt64Flag(values map[string]string, name string) (int64, bool, error) {
	raw := values[name]
	if raw == "" {
		return 0, false, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 0 {
		return 0, false, &usageError{"--" + name + " must be a non-negative integer"}
	}
	return value, true, nil
}

func pageOptions(values map[string]string) (client.PageOptions, error) {
	limit, err := positiveIntFlag(values, "limit", config.MaxLimit)
	if err != nil {
		return client.PageOptions{}, err
	}
	return client.PageOptions{
		Limit:  limit,
		Cursor: values["cursor"],
		Sort:   values["sort"],
		Order:  values["order"],
		Q:      values["q"],
		Status: values["status"],
		Kind:   values["kind"],
	}, nil
}

func auditOptions(values map[string]string) (client.AuditListOptions, error) {
	limit, err := positiveIntFlag(values, "limit", config.MaxLimit)
	if err != nil {
		return client.AuditListOptions{}, err
	}
	from, hasFrom, err := nonNegativeInt64Flag(values, "from")
	if err != nil {
		return client.AuditListOptions{}, err
	}
	to, hasTo, err := nonNegativeInt64Flag(values, "to")
	if err != nil {
		return client.AuditListOptions{}, err
	}
	if hasFrom && hasTo && from > to {
		return client.AuditListOptions{}, &usageError{"--from must be less than or equal to --to"}
	}
	return client.AuditListOptions{
		Limit:   limit,
		Cursor:  values["cursor"],
		Order:   values["order"],
		Action:  values["action"],
		Actor:   values["actor"],
		Target:  values["target"],
		From:    from,
		To:      to,
		HasFrom: hasFrom,
		HasTo:   hasTo,
	}, nil
}

func stringPtr(value *string) string {
	if value == nil || *value == "" {
		return "-"
	}
	return *value
}

func nextCursorValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func appendNextCursor(human, nextCursor string) string {
	if nextCursor == "" {
		return human
	}
	return human + "\nnextCursor: " + nextCursor
}

func rolesHuman(roles []client.Role) string {
	if len(roles) == 0 {
		return "no roles"
	}
	lines := make([]string, 0, len(roles))
	for _, role := range roles {
		line := role.Name
		if role.Description != nil && *role.Description != "" {
			line += "\t" + *role.Description
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func groupsHuman(groups []client.Group) string {
	if len(groups) == 0 {
		return "no groups"
	}
	lines := make([]string, 0, len(groups))
	for _, group := range groups {
		line := group.Name
		if group.Description != nil && *group.Description != "" {
			line += "\t" + *group.Description
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func usersHuman(users []client.User) string {
	if len(users) == 0 {
		return "no users"
	}
	lines := make([]string, 0, len(users))
	for _, user := range users {
		password := "no-password"
		if user.HasPassword {
			password = "password"
		}
		lines = append(lines, strings.Join([]string{
			user.Sub,
			stringPtr(user.Username),
			stringPtr(user.Email),
			user.Status,
			fmt.Sprintf("passkeys:%d", user.PasskeyCount),
			password,
		}, "\t"))
	}
	return strings.Join(lines, "\n")
}

func credentialsHuman(credentials []client.Credential) string {
	if len(credentials) == 0 {
		return "no credentials"
	}
	lines := make([]string, 0, len(credentials))
	for _, credential := range credentials {
		lastUsed := "-"
		if credential.LastUsedAt != nil {
			lastUsed = strconv.FormatInt(*credential.LastUsedAt, 10)
		}
		lines = append(lines, strings.Join([]string{
			credential.CredentialID,
			stringPtr(credential.DeviceName),
			strings.Join(credential.Transports, ","),
			fmt.Sprintf("createdAt:%d", credential.CreatedAt),
			"lastUsedAt:" + lastUsed,
		}, "\t"))
	}
	return strings.Join(lines, "\n")
}

func invitesHuman(invites []client.Invite) string {
	if len(invites) == 0 {
		return "no invites"
	}
	lines := make([]string, 0, len(invites))
	for _, invite := range invites {
		parts := []string{
			invite.InviteID,
			invite.Status,
			fmt.Sprintf("expiresAt:%d", invite.ExpiresAt),
		}
		if invite.Label != nil && *invite.Label != "" {
			parts = append(parts, *invite.Label)
		}
		lines = append(lines, strings.Join(parts, "\t"))
	}
	return strings.Join(lines, "\n")
}

func failedWebhooksHuman(events []client.FailedWebhook) string {
	if len(events) == 0 {
		return "no failed webhook events"
	}
	lines := make([]string, 0, len(events))
	for _, event := range events {
		lines = append(lines, strings.Join([]string{
			event.ID,
			event.OccurredAt,
			event.Type,
			stringPtr(event.Sub),
			fmt.Sprintf("attempts:%d", event.Attempts),
		}, "\t"))
	}
	return strings.Join(lines, "\n")
}

func auditHuman(events []client.AuditEvent) string {
	if len(events) == 0 {
		return "no audit events"
	}
	lines := make([]string, 0, len(events))
	for _, event := range events {
		lines = append(lines, strings.Join([]string{
			strconv.FormatInt(event.CreatedAt, 10),
			event.Action,
			event.Actor,
			stringPtr(event.Target),
		}, "\t"))
	}
	return strings.Join(lines, "\n")
}

func statusCommand(ctx context.Context, api client.OperatorAPI) (commandResult, error) {
	health, err := api.Health(ctx)
	if err != nil {
		return commandResult{}, err
	}
	ready, err := api.Ready(ctx)
	if err != nil {
		return commandResult{}, err
	}
	stats, err := api.Stats(ctx)
	if err != nil {
		return commandResult{}, err
	}
	payload := map[string]any{"health": health, "readiness": ready, "stats": stats}
	human := strings.Join([]string{
		"health: " + health.Status,
		fmt.Sprintf("readiness: %s (db:%s)", ready.Status, ready.DB),
		fmt.Sprintf("service: %s %s", health.Service, health.Version),
		fmt.Sprintf("users: %d", stats.Counts.Users),
		fmt.Sprintf("credentials: %d", stats.Counts.Credentials),
		fmt.Sprintf("audit_events: %d", stats.Counts.AuditEvents),
	}, "\n")
	return commandResult{payload: payload, human: human}, nil
}

func discoveryCommand(ctx context.Context, api client.OperatorAPI) (commandResult, error) {
	discovery, err := api.Discovery(ctx)
	if err != nil {
		return commandResult{}, err
	}
	human := strings.Join([]string{
		"issuer: " + discovery.Issuer,
		"token_endpoint: " + discovery.TokenEndpoint,
		"jwks_uri: " + discovery.JwksURI,
		"registration_mode: " + valueOrDash(discovery.RegistrationMode),
		"rp_id_mode: " + valueOrDash(discovery.RPIDMode),
		"acr_values_supported: " + strings.Join(discovery.ACRValuesSupported, ","),
	}, "\n")
	return commandResult{payload: discovery, human: human}, nil
}

func jwksCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, bools map[string]bool) (commandResult, error) {
	switch action {
	case "":
		jwks, err := api.JWKS(ctx)
		if err != nil {
			return commandResult{}, err
		}
		if len(jwks.Keys) == 0 {
			return commandResult{payload: jwks, human: "no public keys"}, nil
		}
		lines := []string{fmt.Sprintf("public keys: %d", len(jwks.Keys))}
		for _, key := range jwks.Keys {
			lines = append(lines, fmt.Sprintf("%v\t%v\t%v", key["kid"], key["alg"], key["use"]))
		}
		return commandResult{payload: jwks, human: strings.Join(lines, "\n")}, nil
	case "list":
		if err := expectArgs(args, 0, "jwks list"); err != nil {
			return commandResult{}, err
		}
		list, err := api.ListJWKSKeys(ctx)
		if err != nil {
			return commandResult{}, err
		}
		if len(list.Keys) == 0 {
			return commandResult{payload: list, human: "no signing keys"}, nil
		}
		lines := []string{fmt.Sprintf("signing keys: %d", len(list.Keys))}
		for _, key := range list.Keys {
			lines = append(lines, strings.Join([]string{
				key.Kid,
				key.Status,
				stringPtr(key.Alg),
				strconv.Itoa(key.ActiveAPIKeyCount),
				strconv.FormatInt(key.CreatedAt, 10),
			}, "\t"))
		}
		return commandResult{payload: list, human: strings.Join(lines, "\n")}, nil
	case "rotate":
		if err := expectArgs(args, 0, "jwks rotate"); err != nil {
			return commandResult{}, err
		}
		rotated, err := api.RotateJWKSKey(ctx)
		if err != nil {
			return commandResult{}, err
		}
		human := "rotated active JWKS key: " + rotated.ActiveKid
		if len(rotated.VerifyingKids) > 0 {
			human += " (verifying: " + strings.Join(rotated.VerifyingKids, ", ") + ")"
		}
		return commandResult{payload: rotated, human: human}, nil
	case "retire":
		if err := expectArgs(args, 1, "jwks retire <kid> [--force]"); err != nil {
			return commandResult{}, err
		}
		kid := args[0]
		force := bools["force"]
		prompt := "Retire signing key " + kid
		if force {
			prompt += " (forcing invalidation of active API keys)"
		}
		if err := confirm(prompt); err != nil {
			return commandResult{}, err
		}
		if err := api.RetireJWKSKey(ctx, kid, force); err != nil {
			return commandResult{}, err
		}
		return commandResult{
			payload: map[string]any{"ok": true, "kid": kid},
			human:   "retired JWKS key: " + kid,
		}, nil
	default:
		return commandResult{}, &usageError{"unknown jwks action; expected list, rotate, or retire"}
	}
}

func metricsCommand(ctx context.Context, api client.OperatorAPI) (commandResult, error) {
	metrics, err := api.Metrics(ctx)
	if err != nil {
		return commandResult{}, err
	}
	return commandResult{payload: map[string]string{"metrics": metrics}, human: strings.TrimRight(metrics, "\n")}, nil
}

func statsCommand(ctx context.Context, api client.OperatorAPI) (commandResult, error) {
	stats, err := api.Stats(ctx)
	if err != nil {
		return commandResult{}, err
	}
	human := strings.Join([]string{
		fmt.Sprintf("users: %d", stats.Counts.Users),
		fmt.Sprintf("credentials: %d", stats.Counts.Credentials),
		fmt.Sprintf("auth_requests_24h: %d", stats.Counts.AuthRequests24h),
		fmt.Sprintf("authorization_codes_active: %d", stats.Counts.AuthorizationCodesActive),
		fmt.Sprintf("assertions_24h: %d", stats.Counts.Assertions24h),
		fmt.Sprintf("active_jwks_keys: %d", stats.Counts.ActiveJWKSKeys),
		fmt.Sprintf("email_verifications_pending: %d", stats.Counts.EmailVerificationsPending),
		fmt.Sprintf("audit_events: %d", stats.Counts.AuditEvents),
	}, "\n")
	return commandResult{payload: stats, human: human}, nil
}

func resolveUser(ctx context.Context, api client.OperatorAPI, identifier string) (client.UserResolve, error) {
	if identifier == "" {
		return client.UserResolve{}, &usageError{"user identifier must not be empty"}
	}
	return api.ResolveUser(ctx, identifier)
}

func usersCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, values map[string]string, bools map[string]bool, getenv func(string) string) (commandResult, error) {
	switch action {
	case "list":
		if err := expectArgs(args, 0, "users list"); err != nil {
			return commandResult{}, err
		}
		opts, err := pageOptions(values)
		if err != nil {
			return commandResult{}, err
		}
		users, err := api.ListUsers(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: users, human: appendNextCursor(usersHuman(users.Users), nextCursorValue(users.NextCursor))}, nil
	case "resolve":
		if err := expectArgs(args, 1, "users resolve <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"sub: " + user.Sub,
			"username: " + stringPtr(user.Username),
			"email: " + stringPtr(user.Email),
			fmt.Sprintf("emailVerified: %t", user.EmailVerified),
		}, "\n")
		return commandResult{payload: user, human: human}, nil
	case "get":
		if err := expectArgs(args, 1, "users get <sub>"); err != nil {
			return commandResult{}, err
		}
		user, err := api.GetUser(ctx, args[0])
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"sub: " + user.Sub,
			"username: " + stringPtr(user.Username),
			"email: " + stringPtr(user.Email),
			fmt.Sprintf("emailVerified: %t", user.EmailVerified),
			"status: " + user.Status,
			fmt.Sprintf("hasPassword: %t", user.HasPassword),
			fmt.Sprintf("totpEnabled: %t", user.TotpEnabled),
			fmt.Sprintf("passkeyCount: %d", user.PasskeyCount),
			fmt.Sprintf("createdAt: %d", user.CreatedAt),
		}, "\n")
		return commandResult{payload: user, human: human}, nil
	case "credentials":
		if err := expectArgs(args, 1, "users credentials <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		credentials, err := api.ListCredentials(ctx, user.Sub)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: credentials, human: credentialsHuman(credentials.Credentials)}, nil
	case "revoke-credential":
		if err := expectArgs(args, 2, "users revoke-credential <user> <credentialId>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		if err := confirm("Remove passkey " + args[1] + " of " + userLabel(user)); err != nil {
			return commandResult{}, err
		}
		revoked, err := api.RevokeCredential(ctx, user.Sub, args[1])
		if err != nil {
			return commandResult{}, err
		}
		payload := map[string]any{"ok": revoked.OK, "sub": user.Sub, "credentialId": args[1], "remainingCredentials": revoked.RemainingCredentials}
		human := fmt.Sprintf("credential revoked: %s -> %s\nremainingCredentials: %d", args[1], user.Sub, revoked.RemainingCredentials)
		return commandResult{payload: payload, human: human}, nil
	case "set-password":
		if err := expectArgs(args, 1, "users set-password <user> --password <password> [--username <username>]"); err != nil {
			return commandResult{}, err
		}
		password := values["password"]
		if password == "" {
			password = getenv("HEADLESS_AUTH_USER_PASSWORD")
		}
		if password == "" {
			return commandResult{}, &usageError{"missing password; use --password or HEADLESS_AUTH_USER_PASSWORD"}
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		set, err := api.SetPassword(ctx, client.PasswordSetRequest{Sub: user.Sub, Username: values["username"], Password: password})
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: set, human: "password set for user: " + set.Sub}, nil
	case "verify-email":
		if err := expectArgs(args, 0, "users verify-email --sub <sub> [--email <email>]"); err != nil {
			return commandResult{}, err
		}
		sub := values["sub"]
		if sub == "" {
			return commandResult{}, &usageError{"missing --sub; expected: users verify-email --sub <sub> [--email <email>]"}
		}
		email := values["email"]
		if email == "" {
			user, err := api.GetUser(ctx, sub)
			if err != nil {
				return commandResult{}, err
			}
			if user.Email != nil {
				email = *user.Email
			}
			if email == "" {
				return commandResult{}, &usageError{"missing --email; the user has no stored email address to verify"}
			}
		}
		if err := api.StartEmailVerification(ctx, client.EmailVerifyStartRequest{Sub: sub, Email: email}); err != nil {
			return commandResult{}, err
		}
		return commandResult{
			payload: map[string]any{"ok": true, "sub": sub, "email": email},
			human:   fmt.Sprintf("email verification started: %s -> %s", email, sub),
		}, nil
	case "reset-totp":
		if err := expectArgs(args, 1, "users reset-totp <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		if err := confirm("Remove the authenticator app of " + userLabel(user)); err != nil {
			return commandResult{}, err
		}
		if err := api.ResetTotp(ctx, user.Sub); err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: map[string]any{"ok": true, "sub": user.Sub}, human: "TOTP reset for user: " + user.Sub}, nil
	case "create":
		if err := expectArgs(args, 0, userCreateUsage); err != nil {
			return commandResult{}, err
		}
		password := values["password"]
		if password == "" {
			password = getenv("HEADLESS_AUTH_USER_PASSWORD")
		}
		if values["email"] != "" && !bools["email-verified"] {
			return commandResult{}, &usageError{"--email needs --email-verified: only addresses you know belong to the user can be stored"}
		}
		created, err := api.CreateUser(ctx, client.UserCreateRequest{
			Kind:          values["kind"],
			Username:      values["username"],
			Email:         values["email"],
			EmailVerified: bools["email-verified"],
			Password:      password,
		})
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: created, human: "user created: " + created.Sub}, nil
	case "import":
		if err := expectArgs(args, 1, "users import <file.jsonl>"); err != nil {
			return commandResult{}, err
		}
		return importUsers(ctx, api, args[0])
	case "suspend", "reactivate":
		if err := expectArgs(args, 1, "users "+action+" <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		change := api.SuspendUser
		if action == "reactivate" {
			change = api.ReactivateUser
		}
		changed, err := change(ctx, user.Sub)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: changed, human: "user " + changed.Status + ": " + changed.Sub}, nil
	case "erase":
		if err := expectArgs(args, 1, "users erase <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		if err := confirm("Erase " + userLabel(user)); err != nil {
			return commandResult{}, err
		}
		if err := api.EraseUser(ctx, user.Sub); err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: map[string]any{"ok": true, "sub": user.Sub}, human: "user erased: " + user.Sub}, nil
	}
	return commandResult{}, &usageError{"unknown users action; expected list, resolve, get, credentials, revoke-credential, set-password, verify-email, reset-totp, create, import, suspend, reactivate, or erase"}
}

// accountCommand covers the end-user self-service surface. Every action
// authenticates with the account token (--account-token flag or
// HEADLESS_AUTH_ACCOUNT_TOKEN) sent as the bearer credential — never the operator token.
func accountCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, values map[string]string, getenv func(string) string) (commandResult, error) {
	accountToken := values["account-token"]
	if accountToken == "" {
		accountToken = getenv("HEADLESS_AUTH_ACCOUNT_TOKEN")
	}
	if accountToken == "" {
		return commandResult{}, &usageError{"missing account token; use --account-token or HEADLESS_AUTH_ACCOUNT_TOKEN"}
	}
	switch action {
	case "credentials":
		if err := expectArgs(args, 0, "account credentials --account-token <token>"); err != nil {
			return commandResult{}, err
		}
		account, err := api.AccountCredentials(ctx, accountToken)
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"sub: " + account.Sub,
			"username: " + stringPtr(account.Username),
			"email: " + stringPtr(account.Email),
			fmt.Sprintf("emailVerified: %t", account.EmailVerified),
			fmt.Sprintf("hasPassword: %t", account.HasPassword),
			credentialsHuman(account.Credentials),
		}, "\n")
		return commandResult{payload: account, human: human}, nil
	case "revoke":
		if err := expectArgs(args, 1, "account revoke <credentialId> --account-token <token>"); err != nil {
			return commandResult{}, err
		}
		if err := confirm("Remove passkey " + args[0] + " of the account this account token belongs to"); err != nil {
			return commandResult{}, err
		}
		revoked, err := api.RevokeOwnCredential(ctx, accountToken, args[0])
		if err != nil {
			return commandResult{}, err
		}
		payload := map[string]any{"ok": revoked.OK, "credentialId": args[0], "remainingCredentials": revoked.RemainingCredentials}
		// The reply carries a replacement token, which is a secret and stays out of the output.
		human := fmt.Sprintf("credential revoked: %s\nremainingCredentials: %d\nthis ended the account token; sign in again to make more changes", args[0], revoked.RemainingCredentials)
		return commandResult{payload: payload, human: human}, nil
	case "rotate-recovery-codes":
		if err := expectArgs(args, 0, "account rotate-recovery-codes --account-token <token>"); err != nil {
			return commandResult{}, err
		}
		rotation, err := api.RotateRecoveryCodes(ctx, accountToken)
		if err != nil {
			return commandResult{}, err
		}
		lines := append([]string{"recovery codes rotated; store them now — they are shown exactly once:"}, rotation.RecoveryCodes...)
		return commandResult{payload: rotation, human: strings.Join(lines, "\n")}, nil
	case "delete":
		if err := expectArgs(args, 0, "account delete --account-token <token>"); err != nil {
			return commandResult{}, err
		}
		if err := confirm("Erase the account this account token belongs to"); err != nil {
			return commandResult{}, err
		}
		if err := api.DeleteOwnAccount(ctx, accountToken); err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: map[string]any{"ok": true, "erased": true}, human: "account erased"}, nil
	}
	return commandResult{}, &usageError{"unknown account action; expected credentials, revoke, rotate-recovery-codes, or delete"}
}

func rolesCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, values map[string]string) (commandResult, error) {
	switch action {
	case "list":
		if err := expectArgs(args, 0, "roles list"); err != nil {
			return commandResult{}, err
		}
		opts, err := pageOptions(values)
		if err != nil {
			return commandResult{}, err
		}
		roles, err := api.ListRoles(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: roles, human: appendNextCursor(rolesHuman(roles.Roles), nextCursorValue(roles.NextCursor))}, nil
	case "create":
		if err := expectArgs(args, 1, "roles create <role> [--description <text>]"); err != nil {
			return commandResult{}, err
		}
		role, err := api.CreateRole(ctx, args[0], values["description"])
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: role, human: "role created: " + role.Name}, nil
	case "delete":
		if err := expectArgs(args, 1, "roles delete <role>"); err != nil {
			return commandResult{}, err
		}
		if err := confirm("Delete role " + args[0] + " and take it from everyone who has it"); err != nil {
			return commandResult{}, err
		}
		if err := api.DeleteRole(ctx, args[0]); err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: map[string]any{"ok": true, "role": args[0]}, human: "role deleted: " + args[0]}, nil
	case "assign", "revoke":
		if err := expectArgs(args, 2, "roles "+action+" <role> <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[1])
		if err != nil {
			return commandResult{}, err
		}
		if action == "assign" {
			err = api.AssignUserRole(ctx, user.Sub, args[0])
		} else {
			err = api.RevokeUserRole(ctx, user.Sub, args[0])
		}
		if err != nil {
			return commandResult{}, err
		}
		verb := "assigned"
		if action == "revoke" {
			verb = "revoked"
		}
		return commandResult{payload: map[string]any{"ok": true, "role": args[0], "sub": user.Sub}, human: fmt.Sprintf("role %s: %s -> %s", verb, args[0], user.Sub)}, nil
	case "user":
		if err := expectArgs(args, 1, "roles user <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		roles, err := api.GetUserRoles(ctx, user.Sub)
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"effective roles: " + firstNonEmpty(strings.Join(roles.Roles, ", "), "(none)"),
			"direct roles: " + firstNonEmpty(strings.Join(roles.DirectRoles, ", "), "(none)"),
		}, "\n")
		return commandResult{payload: roles, human: human}, nil
	}
	return commandResult{}, &usageError{"unknown roles action; expected list, create, delete, assign, revoke, or user"}
}

func groupsCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, values map[string]string) (commandResult, error) {
	switch action {
	case "list":
		if err := expectArgs(args, 0, "groups list"); err != nil {
			return commandResult{}, err
		}
		opts, err := pageOptions(values)
		if err != nil {
			return commandResult{}, err
		}
		groups, err := api.ListGroups(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: groups, human: appendNextCursor(groupsHuman(groups.Groups), nextCursorValue(groups.NextCursor))}, nil
	case "create":
		if err := expectArgs(args, 1, "groups create <group> [--description <text>]"); err != nil {
			return commandResult{}, err
		}
		group, err := api.CreateGroup(ctx, args[0], values["description"])
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: group, human: "group created: " + group.Name}, nil
	case "delete":
		if err := expectArgs(args, 1, "groups delete <group>"); err != nil {
			return commandResult{}, err
		}
		if err := confirm("Delete group " + args[0] + " with its memberships and roles"); err != nil {
			return commandResult{}, err
		}
		if err := api.DeleteGroup(ctx, args[0]); err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: map[string]any{"ok": true, "group": args[0]}, human: "group deleted: " + args[0]}, nil
	case "roles":
		if err := expectArgs(args, 1, "groups roles <group>"); err != nil {
			return commandResult{}, err
		}
		roles, err := api.ListGroupRoles(ctx, args[0])
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: roles, human: "roles: " + firstNonEmpty(strings.Join(roles.Roles, ", "), "(none)")}, nil
	case "add-role", "remove-role":
		if err := expectArgs(args, 2, "groups "+action+" <group> <role>"); err != nil {
			return commandResult{}, err
		}
		var err error
		if action == "add-role" {
			err = api.AssignGroupRole(ctx, args[0], args[1])
		} else {
			err = api.RemoveGroupRole(ctx, args[0], args[1])
		}
		if err != nil {
			return commandResult{}, err
		}
		verb := "added to"
		if action == "remove-role" {
			verb = "removed from"
		}
		return commandResult{payload: map[string]any{"ok": true, "group": args[0], "role": args[1]}, human: fmt.Sprintf("role %s group: %s -> %s", verb, args[1], args[0])}, nil
	case "add-user", "remove-user":
		if err := expectArgs(args, 2, "groups "+action+" <group> <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[1])
		if err != nil {
			return commandResult{}, err
		}
		if action == "add-user" {
			err = api.AddUserGroup(ctx, user.Sub, args[0])
		} else {
			err = api.RemoveUserGroup(ctx, user.Sub, args[0])
		}
		if err != nil {
			return commandResult{}, err
		}
		verb := "added to"
		if action == "remove-user" {
			verb = "removed from"
		}
		return commandResult{payload: map[string]any{"ok": true, "group": args[0], "sub": user.Sub}, human: fmt.Sprintf("user %s group: %s -> %s", verb, user.Sub, args[0])}, nil
	case "user":
		if err := expectArgs(args, 1, "groups user <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		groups, err := api.GetUserGroups(ctx, user.Sub)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: groups, human: "groups: " + firstNonEmpty(strings.Join(groups.Groups, ", "), "(none)")}, nil
	}
	return commandResult{}, &usageError{"unknown groups action; expected list, create, delete, roles, add-role, remove-role, add-user, remove-user, or user"}
}

func invitesCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, values map[string]string) (commandResult, error) {
	switch action {
	case "list":
		if err := expectArgs(args, 0, "invites list"); err != nil {
			return commandResult{}, err
		}
		opts, err := pageOptions(values)
		if err != nil {
			return commandResult{}, err
		}
		invites, err := api.ListInvites(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: invites, human: appendNextCursor(invitesHuman(invites.Invites), nextCursorValue(invites.NextCursor))}, nil
	case "create":
		if err := expectArgs(args, 0, "invites create [--label <text>] [--expires-in <seconds>]"); err != nil {
			return commandResult{}, err
		}
		expires, err := positiveIntFlag(values, "expires-in", 31_536_000)
		if err != nil {
			return commandResult{}, err
		}
		invite, err := api.CreateInvite(ctx, client.InviteCreateRequest{Label: values["label"], ExpiresInSeconds: expires})
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"invite created: " + invite.InviteID,
			"inviteToken: " + invite.InviteToken,
			fmt.Sprintf("expiresAt: %d", invite.ExpiresAt),
		}, "\n")
		return commandResult{payload: invite, human: human}, nil
	case "revoke":
		if err := expectArgs(args, 1, "invites revoke <inviteId>"); err != nil {
			return commandResult{}, err
		}
		if err := confirm("Revoke invite " + args[0]); err != nil {
			return commandResult{}, err
		}
		if err := api.RevokeInvite(ctx, args[0]); err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: map[string]any{"ok": true, "inviteId": args[0]}, human: "invite revoked: " + args[0]}, nil
	}
	return commandResult{}, &usageError{"unknown invites action; expected list, create, or revoke"}
}

func webhooksCommand(ctx context.Context, api client.OperatorAPI, action string, args []string, values map[string]string, all bool) (commandResult, error) {
	switch action {
	case "failed":
		if err := expectArgs(args, 0, "webhooks failed"); err != nil {
			return commandResult{}, err
		}
		opts, err := pageOptions(values)
		if err != nil {
			return commandResult{}, err
		}
		failed, err := api.ListFailedWebhooks(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: failed, human: appendNextCursor(failedWebhooksHuman(failed.Events), nextCursorValue(failed.NextCursor))}, nil
	case "resend":
		eventID := ""
		if !all {
			if err := expectArgs(args, 1, "webhooks resend <eventId>, or webhooks resend --all"); err != nil {
				return commandResult{}, err
			}
			eventID = args[0]
		} else if err := expectArgs(args, 0, "webhooks resend --all"); err != nil {
			return commandResult{}, err
		}
		resend, err := api.ResendFailedWebhooks(ctx, eventID)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: resend, human: fmt.Sprintf("events queued again: %d", resend.Resent)}, nil
	}
	return commandResult{}, &usageError{"unknown webhooks action; expected failed or resend"}
}

func emailCommand(ctx context.Context, api client.OperatorAPI, action string, args []string, values map[string]string) (commandResult, error) {
	const usageText = "email test --to <address>"
	if action != "test" {
		return commandResult{}, &usageError{"unknown email action; expected test"}
	}
	if err := expectArgs(args, 0, usageText); err != nil {
		return commandResult{}, err
	}
	to := strings.TrimSpace(values["to"])
	if to == "" {
		return commandResult{}, &usageError{"missing --to; expected: " + usageText}
	}
	result, err := api.SendTestEmail(ctx, to)
	if err != nil {
		return commandResult{}, err
	}
	// The address is never echoed back: it is already on the operator's command line.
	if !result.OK {
		reason := result.Reason
		if reason == "" {
			reason = "unknown"
		}
		return commandResult{payload: result, failure: "test email failed: " + reason}, nil
	}
	return commandResult{payload: result, human: "test email accepted by the provider"}, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func apiKeysHuman(keys []client.APIKey) string {
	if len(keys) == 0 {
		return "no API keys"
	}
	lines := []string{fmt.Sprintf("api keys: %d", len(keys))}
	for _, k := range keys {
		lines = append(lines, strings.Join([]string{
			k.ID,
			k.Status,
			k.Origin,
			k.Audience,
			k.Sub,
			stringPtr(k.Label),
			strconv.FormatInt(k.ExpiresAt, 10),
		}, "\t"))
	}
	return strings.Join(lines, "\n")
}

func apiKeysCommand(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, action string, args []string, values map[string]string, bools map[string]bool) (commandResult, error) {
	switch action {
	case "list":
		if err := expectArgs(args, 0, "api-keys list"); err != nil {
			return commandResult{}, err
		}
		limit, err := positiveIntFlag(values, "limit", config.MaxLimit)
		if err != nil {
			return commandResult{}, err
		}
		expiringWithin, err := positiveIntFlag(values, "expiring-within", 31_536_000)
		if err != nil {
			return commandResult{}, err
		}
		sub := ""
		if values["sub"] != "" {
			user, err := resolveUser(ctx, api, values["sub"])
			if err != nil {
				return commandResult{}, err
			}
			sub = user.Sub
		}
		list, err := api.ListAPIKeys(ctx, client.APIKeyListOptions{
			Limit:                 limit,
			Cursor:                values["cursor"],
			Sort:                  values["sort"],
			Order:                 values["order"],
			Sub:                   sub,
			Status:                values["status"],
			Audience:              values["audience"],
			Origin:                values["origin"],
			SigningKid:            values["signing-kid"],
			ExpiringWithinSeconds: expiringWithin,
		})
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: list, human: appendNextCursor(apiKeysHuman(list.APIKeys), nextCursorValue(list.NextCursor))}, nil
	case "get":
		if err := expectArgs(args, 1, "api-keys get <id>"); err != nil {
			return commandResult{}, err
		}
		key, err := api.GetAPIKey(ctx, args[0])
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"id: " + key.ID,
			"sub: " + key.Sub,
			"audience: " + key.Audience,
			"origin: " + key.Origin,
			"signingKid: " + key.SigningKid,
			"label: " + stringPtr(key.Label),
			"status: " + key.Status,
			"roles: " + strings.Join(key.Roles, ","),
			"groups: " + strings.Join(key.Groups, ","),
			"scopes: " + strings.Join(key.Scopes, ","),
			fmt.Sprintf("expiresAt: %d", key.ExpiresAt),
		}, "\n")
		return commandResult{payload: key, human: human}, nil
	case "create":
		if err := expectArgs(args, 1, "api-keys create <user> [--audience aud] [--label text] [--roles a,b|--inherit-roles] [--groups a,b|--inherit-groups] [--scopes a,b] [--ext json] [--expires-in seconds]"); err != nil {
			return commandResult{}, err
		}
		if values["roles"] != "" && bools["inherit-roles"] {
			return commandResult{}, &usageError{"use --roles or --inherit-roles, not both"}
		}
		if values["groups"] != "" && bools["inherit-groups"] {
			return commandResult{}, &usageError{"use --groups or --inherit-groups, not both"}
		}
		expires, err := positiveIntFlag(values, "expires-in", 31_536_000)
		if err != nil {
			return commandResult{}, err
		}
		var ext map[string]any
		if raw := values["ext"]; raw != "" {
			if err := json.Unmarshal([]byte(raw), &ext); err != nil {
				return commandResult{}, &usageError{"--ext must be valid JSON object"}
			}
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		created, err := api.CreateAPIKey(ctx, client.APIKeyCreateRequest{
			Sub:              user.Sub,
			Audience:         values["audience"],
			Label:            values["label"],
			Roles:            splitCSV(values["roles"]),
			Groups:           splitCSV(values["groups"]),
			InheritRoles:     bools["inherit-roles"],
			InheritGroups:    bools["inherit-groups"],
			Scopes:           splitCSV(values["scopes"]),
			Ext:              ext,
			ExpiresInSeconds: expires,
		})
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"api key created: " + created.ID,
			"audience: " + created.Audience,
			"token: " + created.Token,
			fmt.Sprintf("expiresAt: %d", created.ExpiresAt),
		}, "\n")
		return commandResult{payload: created, human: human}, nil
	case "rotate":
		if err := expectArgs(args, 1, "api-keys rotate <id> [--revoke-old] [--label text] [--expires-in seconds]"); err != nil {
			return commandResult{}, err
		}
		expires, err := positiveIntFlag(values, "expires-in", 31_536_000)
		if err != nil {
			return commandResult{}, err
		}
		rotated, err := api.RotateAPIKey(ctx, args[0], client.APIKeyRotateRequest{
			RevokeOld:        bools["revoke-old"],
			ExpiresInSeconds: expires,
			Label:            values["label"],
		})
		if err != nil {
			return commandResult{}, err
		}
		human := strings.Join([]string{
			"api key rotated: " + rotated.Key.ID,
			"previousKey: " + rotated.PreviousKey.ID + " (" + rotated.PreviousKey.Status + ")",
			"token: " + rotated.Key.Token,
			fmt.Sprintf("expiresAt: %d", rotated.Key.ExpiresAt),
		}, "\n")
		return commandResult{payload: rotated, human: human}, nil
	case "revoke":
		if err := expectArgs(args, 1, "api-keys revoke <id>"); err != nil {
			return commandResult{}, err
		}
		if err := confirm("Revoke API key " + args[0]); err != nil {
			return commandResult{}, err
		}
		res, err := api.RevokeAPIKey(ctx, args[0])
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: res, human: "api key revoked: " + res.ID}, nil
	case "revoke-user":
		if err := expectArgs(args, 1, "api-keys revoke-user <user>"); err != nil {
			return commandResult{}, err
		}
		user, err := resolveUser(ctx, api, args[0])
		if err != nil {
			return commandResult{}, err
		}
		if err := confirm("Revoke all active API keys for " + userLabel(user)); err != nil {
			return commandResult{}, err
		}
		res, err := api.RevokeUserAPIKeys(ctx, user.Sub)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: res, human: fmt.Sprintf("revoked %d api key(s) for %s", res.Revoked, res.Sub)}, nil
	case "revoked":
		if err := expectArgs(args, 0, "api-keys revoked"); err != nil {
			return commandResult{}, err
		}
		limit, err := positiveIntFlag(values, "limit", config.MaxLimit)
		if err != nil {
			return commandResult{}, err
		}
		since, hasSince, err := nonNegativeInt64Flag(values, "since")
		if err != nil {
			return commandResult{}, err
		}
		list, err := api.ListRevokedAPIKeys(ctx, client.RevokedAPIKeyListOptions{
			Limit:    limit,
			Cursor:   values["cursor"],
			Order:    values["order"],
			Since:    since,
			HasSince: hasSince,
			Audience: values["audience"],
		})
		if err != nil {
			return commandResult{}, err
		}
		lines := []string{fmt.Sprintf("revoked api keys: %d", len(list.Revoked))}
		for _, entry := range list.Revoked {
			lines = append(lines, fmt.Sprintf("%s\t%s\t%d\t%d", entry.JTI, entry.Audience, entry.RevokedAt, entry.ExpiresAt))
		}
		if len(list.Revoked) == 0 {
			lines = []string{"no revoked unexpired API keys"}
		}
		return commandResult{payload: list, human: appendNextCursor(strings.Join(lines, "\n"), nextCursorValue(list.NextCursor))}, nil
	}
	return commandResult{}, &usageError{"unknown api-keys action; expected list, get, create, rotate, revoke, revoke-user, or revoked"}
}

func auditCommand(ctx context.Context, api client.OperatorAPI, action string, args []string, values map[string]string, bools map[string]bool) (commandResult, error) {
	switch action {
	case "list":
		if err := expectArgs(args, 0, "audit list"); err != nil {
			return commandResult{}, err
		}
		opts, err := auditOptions(values)
		if err != nil {
			return commandResult{}, err
		}
		audit, err := api.ListAudit(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		return commandResult{payload: audit, human: appendNextCursor(auditHuman(audit.Events), nextCursorValue(audit.NextCursor))}, nil
	case "verify":
		if err := expectArgs(args, 0, "audit verify [--anchor-seq seq --anchor-mac mac] [--strict]"); err != nil {
			return commandResult{}, err
		}
		hasSeq := values["anchor-seq"] != ""
		hasMac := values["anchor-mac"] != ""
		if hasSeq != hasMac {
			return commandResult{}, &usageError{"supply both --anchor-seq and --anchor-mac, or neither"}
		}
		opts := client.AuditVerifyOptions{AnchorMac: values["anchor-mac"]}
		if hasSeq {
			seq, err := strconv.ParseInt(values["anchor-seq"], 10, 64)
			if err != nil || seq <= 0 {
				return commandResult{}, &usageError{"--anchor-seq must be a positive integer"}
			}
			opts.AnchorSeq = seq
		}
		result, err := api.VerifyAudit(ctx, opts)
		if err != nil {
			return commandResult{}, err
		}
		parts := []string{
			fmt.Sprintf("audit chain: %s (checked:%d unchained:%d otherKey:%d breaks:%d)", result.Status, result.Checked, result.Unchained, result.OtherKey, len(result.Breaks)),
		}
		if result.TailSeq != nil {
			tailLine := fmt.Sprintf("tailSeq: %d", *result.TailSeq)
			if result.TailMac != nil {
				tailLine += " tailMac: " + *result.TailMac
			}
			parts = append(parts, tailLine)
		}
		if result.CurrentKeyStartSeq != nil {
			parts = append(parts, fmt.Sprintf("currentKeyStartSeq: %d", *result.CurrentKeyStartSeq))
		}
		if result.OtherKey > 0 && result.OtherKeyFromSeq != nil && result.OtherKeyToSeq != nil {
			parts = append(parts, fmt.Sprintf("otherKeySeqs: %d..%d", *result.OtherKeyFromSeq, *result.OtherKeyToSeq))
		}
		if result.AnchorStatus != nil {
			parts = append(parts, "anchorStatus: "+*result.AnchorStatus)
		}
		human := strings.Join(parts, "\n")
		res := commandResult{payload: result, human: human}
		if result.Status == "broken" || (bools["strict"] && (result.Status == "other_key" || result.Status == "partial")) {
			res.failure = human
		}
		return res, nil
	}
	return commandResult{}, &usageError{"unknown audit action; expected list or verify"}
}

func execute(ctx context.Context, api client.OperatorAPI, confirm confirmFunc, parsed parsedArgs, getenv func(string) string) (commandResult, error) {
	positionals := parsed.positionals
	resource := positionals[0]
	action := ""
	args := []string{}
	if len(positionals) > 1 {
		action = positionals[1]
	}
	if len(positionals) > 2 {
		args = positionals[2:]
	}
	switch resource {
	case "status":
		if len(positionals) != 1 {
			return commandResult{}, &usageError{"invalid arguments; expected: status"}
		}
		return statusCommand(ctx, api)
	case "discovery":
		if len(positionals) != 1 {
			return commandResult{}, &usageError{"invalid arguments; expected: discovery"}
		}
		return discoveryCommand(ctx, api)
	case "jwks":
		return jwksCommand(ctx, api, confirm, action, args, parsed.bools)
	case "api-keys":
		return apiKeysCommand(ctx, api, confirm, action, args, parsed.values, parsed.bools)
	case "metrics":
		if len(positionals) != 1 {
			return commandResult{}, &usageError{"invalid arguments; expected: metrics"}
		}
		return metricsCommand(ctx, api)
	case "stats":
		if len(positionals) != 1 {
			return commandResult{}, &usageError{"invalid arguments; expected: stats"}
		}
		return statsCommand(ctx, api)
	case "users":
		return usersCommand(ctx, api, confirm, action, args, parsed.values, parsed.bools, getenv)
	case "account":
		return accountCommand(ctx, api, confirm, action, args, parsed.values, getenv)
	case "roles":
		return rolesCommand(ctx, api, confirm, action, args, parsed.values)
	case "groups":
		return groupsCommand(ctx, api, confirm, action, args, parsed.values)
	case "invites":
		return invitesCommand(ctx, api, confirm, action, args, parsed.values)
	case "email":
		return emailCommand(ctx, api, action, args, parsed.values)
	case "webhooks":
		return webhooksCommand(ctx, api, action, args, parsed.values, parsed.bools["all"])
	case "audit":
		return auditCommand(ctx, api, action, args, parsed.values, parsed.bools)
	}
	return commandResult{}, &usageError{"unknown resource; expected status, stats, discovery, jwks, metrics, users, api-keys, account, roles, groups, invites, email, webhooks, audit, config, or tui"}
}
