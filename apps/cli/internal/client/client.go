// Package client implements headlessauthctl's complete HTTP operator and
// relying-party-management API client. It talks only to the public HTTP API.
package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const userAgent = "headlessauthctl/0.1 (+https://github.com/EpicQuest-Studios/headless-auth)"

// OperatorAPI is the complete operator/RP-management surface consumed by both
// the non-interactive CLI and the interactive TUI.
type OperatorAPI interface {
	Health(ctx context.Context) (Health, error)
	Ready(ctx context.Context) (Readiness, error)
	Discovery(ctx context.Context) (Discovery, error)
	JWKS(ctx context.Context) (JWKS, error)
	ListJWKSKeys(ctx context.Context) (JWKSKeyList, error)
	RotateJWKSKey(ctx context.Context) (JWKSRotateResult, error)
	RetireJWKSKey(ctx context.Context, kid string, force bool) error
	Stats(ctx context.Context) (StatsResponse, error)
	Metrics(ctx context.Context) (string, error)

	ListUsers(ctx context.Context, opts PageOptions) (UserList, error)
	ResolveUser(ctx context.Context, identifier string) (UserResolve, error)
	GetUser(ctx context.Context, sub string) (User, error)
	ListCredentials(ctx context.Context, sub string) (CredentialList, error)
	RevokeCredential(ctx context.Context, sub, credentialID string) (CredentialRevokeResponse, error)
	SetPassword(ctx context.Context, req PasswordSetRequest) (PasswordSetResponse, error)
	StartEmailVerification(ctx context.Context, req EmailVerifyStartRequest) error
	ResetTotp(ctx context.Context, sub string) error
	CreateUser(ctx context.Context, req UserCreateRequest) (UserCreated, error)
	ImportUsers(ctx context.Context, rows []json.RawMessage) (UserImportReport, error)
	SuspendUser(ctx context.Context, sub string) (UserStatus, error)
	ReactivateUser(ctx context.Context, sub string) (UserStatus, error)
	EraseUser(ctx context.Context, sub string) error

	// End-user self-service endpoints. These authenticate with the account's
	// own bearer account token, never the operator token or RP client credentials.
	AccountCredentials(ctx context.Context, accountToken string) (AccountCredentials, error)
	RevokeOwnCredential(ctx context.Context, accountToken, credentialID string) (CredentialRevokeResponse, error)
	RotateRecoveryCodes(ctx context.Context, accountToken string) (RecoveryCodeRotation, error)
	DeleteOwnAccount(ctx context.Context, accountToken string) error

	ListRoles(ctx context.Context, opts PageOptions) (RoleList, error)
	CreateRole(ctx context.Context, name, description string) (Role, error)
	DeleteRole(ctx context.Context, name string) error
	ListGroups(ctx context.Context, opts PageOptions) (GroupList, error)
	CreateGroup(ctx context.Context, name, description string) (Group, error)
	DeleteGroup(ctx context.Context, name string) error
	ListGroupRoles(ctx context.Context, group string) (GroupRoles, error)
	AssignGroupRole(ctx context.Context, group, role string) error
	RemoveGroupRole(ctx context.Context, group, role string) error
	GetUserRoles(ctx context.Context, sub string) (UserRoles, error)
	AssignUserRole(ctx context.Context, sub, role string) error
	RevokeUserRole(ctx context.Context, sub, role string) error
	GetUserGroups(ctx context.Context, sub string) (UserGroups, error)
	AddUserGroup(ctx context.Context, sub, group string) error
	RemoveUserGroup(ctx context.Context, sub, group string) error

	ListInvites(ctx context.Context, opts PageOptions) (InviteList, error)
	CreateInvite(ctx context.Context, req InviteCreateRequest) (InviteCreateResponse, error)
	RevokeInvite(ctx context.Context, inviteID string) error
	SendTestEmail(ctx context.Context, to string) (EmailTestResult, error)

	ListFailedWebhooks(ctx context.Context, opts PageOptions) (FailedWebhookList, error)
	// ResendFailedWebhooks queues one failed event again, or all of them for an empty id.
	ResendFailedWebhooks(ctx context.Context, eventID string) (WebhookResend, error)

	ListAudit(ctx context.Context, opts AuditListOptions) (AuditList, error)
	VerifyAudit(ctx context.Context, opts AuditVerifyOptions) (AuditVerifyResult, error)

	ListAPIKeys(ctx context.Context, opts APIKeyListOptions) (APIKeyList, error)
	GetAPIKey(ctx context.Context, id string) (APIKey, error)
	CreateAPIKey(ctx context.Context, req APIKeyCreateRequest) (APIKeyCreateResponse, error)
	RotateAPIKey(ctx context.Context, id string, req APIKeyRotateRequest) (APIKeyRotateResponse, error)
	RevokeAPIKey(ctx context.Context, id string) (APIKeyRevokeResponse, error)
	RevokeUserAPIKeys(ctx context.Context, sub string) (UserAPIKeysRevokeResponse, error)
	ListRevokedAPIKeys(ctx context.Context, opts RevokedAPIKeyListOptions) (RevokedAPIKeyList, error)
}

// Client is an HTTP OperatorAPI implementation. The management surface
// authenticates with the operator bearer token; only the relying-party
// on-behalf-of inline endpoints (/v1/inline/*) still authenticate with the
// RP client_id/client_secret pair.
type Client struct {
	BaseURL       string
	ClientID      string
	ClientSecret  string
	OperatorToken string
	HTTPClient    *http.Client
}

// APIError is a sanitized server-side error. Message and Code are redacted
// before construction is complete, so stringifying this error cannot expose
// configured credentials even if a broken upstream echoes them.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RequestID  string
}

func (e *APIError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("http %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// New constructs a client. baseURL must already be a valid absolute HTTP(S)
// URL; NormalizeBaseURL is exported for callers that accept raw user input.
// operatorToken is sent as a Bearer credential on the operator endpoints while
// clientID/clientSecret continue to authorize the RP inline endpoints. allowHTTP lifts
// CheckEncrypted.
func New(baseURL, clientID, clientSecret, operatorToken string, allowHTTP bool) (*Client, error) {
	normalized, err := NormalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	if err := CheckEncrypted(normalized, allowHTTP); err != nil {
		return nil, err
	}
	return &Client{
		BaseURL:       normalized,
		ClientID:      clientID,
		ClientSecret:  clientSecret,
		OperatorToken: operatorToken,
		HTTPClient:    &http.Client{Timeout: 15 * time.Second, CheckRedirect: stayEncrypted(allowHTTP)},
	}, nil
}

// CheckEncrypted refuses an http:// address on another computer unless allowed: others on the
// network could read the credentials that nearly every request carries.
func CheckEncrypted(address string, allowed bool) error {
	target, err := url.Parse(address)
	if err != nil {
		return errors.New("invalid URL; expected an absolute http(s) URL")
	}
	if allowed || target.Scheme != "http" || isThisComputer(target.Hostname()) {
		return nil
	}
	return errors.New(address + " is not encrypted, so others on the network could read the operator token and passwords. Use https, or add --allow-http if you trust the network")
}

func isThisComputer(host string) bool {
	host = strings.ToLower(host)
	ip := net.ParseIP(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback())
}

// stayEncrypted refuses redirects from https to http, and to addresses New would refuse. Go
// would send the credentials along if the host stays the same, and a password in the body
// wherever a 307 or 308 leads.
func stayEncrypted(allowHTTP bool) func(*http.Request, []*http.Request) error {
	return func(next *http.Request, via []*http.Request) error {
		if via[0].URL.Scheme == "https" && next.URL.Scheme != "https" {
			return errors.New("refused a redirect to an unencrypted address")
		}
		if CheckEncrypted(next.URL.String(), allowHTTP) != nil {
			return errors.New("refused a redirect to an unencrypted address")
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
}

// NormalizeBaseURL validates an API base URL and strips trailing slashes.
func NormalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid URL; expected an absolute http(s) URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("invalid URL; only http and https URLs are supported")
	}
	if u.User != nil {
		return "", errors.New("invalid URL; embedded credentials are not supported")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid URL; query strings and fragments are not supported")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// encodeURIComponent matches JavaScript's encodeURIComponent closely enough
// for the service's historical Basic-auth convention. In particular spaces are
// %20 rather than '+' because the server applies decodeURIComponent.
func encodeURIComponent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// basicAuthorization implements the API's documented Basic compatibility
// convention: percent-encoded client_id and client_secret joined by ':' and
// then base64 encoded. Keeping this in one place is important for passwords or
// client secrets containing ':' or '%'.
func basicAuthorization(clientID, clientSecret string) string {
	encoded := encodeURIComponent(clientID) + ":" + encodeURIComponent(clientSecret)
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(encoded))
}

func (c *Client) redact(text string, sensitive ...string) string {
	if text == "" {
		return text
	}
	secrets := []string{c.ClientSecret, c.OperatorToken}
	secrets = append(secrets, sensitive...)
	out := text
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		variants := []string{
			secret,
			encodeURIComponent(secret),
			url.QueryEscape(secret),
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.StdEncoding.EncodeToString([]byte(c.ClientID + ":" + secret)),
			base64.StdEncoding.EncodeToString([]byte(encodeURIComponent(c.ClientID) + ":" + encodeURIComponent(secret))),
		}
		for _, variant := range variants {
			if variant != "" {
				out = strings.ReplaceAll(out, variant, "<redacted>")
			}
		}
	}
	return out
}

func (c *Client) endpoint(path string, query url.Values) string {
	if len(query) == 0 {
		return c.BaseURL + path
	}
	return c.BaseURL + path + "?" + query.Encode()
}

func (c *Client) newRequest(ctx context.Context, method, path string, query url.Values, body any) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode request body: %w", err)
		}
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint(path, query), reader)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("accept", "application/json")
	req.Header.Set("user-agent", userAgent)
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	// RP on-behalf-of inline endpoints keep client_credentials authentication;
	// every other route (including unauthenticated discovery endpoints) carries
	// the operator bearer token when one is configured.
	if strings.HasPrefix(path, "/v1/inline/") {
		if c.ClientID != "" && c.ClientSecret != "" {
			req.Header.Set("authorization", basicAuthorization(c.ClientID, c.ClientSecret))
		}
	} else if c.OperatorToken != "" {
		req.Header.Set("authorization", "Bearer "+c.OperatorToken)
	}
	return req, nil
}

type errorEnvelope struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"requestId"`
	} `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func limitedBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, 4<<20))
}

func (c *Client) decodeError(resp *http.Response, sensitive ...string) error {
	data, _ := limitedBody(resp.Body)
	message := fmt.Sprintf("request failed with HTTP %d", resp.StatusCode)
	var envelope errorEnvelope
	if len(bytes.TrimSpace(data)) > 0 && json.Unmarshal(data, &envelope) == nil {
		if envelope.Error.Message != "" {
			message = envelope.Error.Message
		} else if envelope.ErrorDescription != "" {
			message = envelope.ErrorDescription
		}
	}
	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Code:       c.redact(envelope.Error.Code, sensitive...),
		Message:    c.redact(message, sensitive...),
		RequestID:  c.redact(envelope.Error.RequestID, sensitive...),
	}
	if apiErr.Code == "" {
		apiErr.Code = "http_error"
	}
	return apiErr
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body, out any, sensitive ...string) error {
	_, err := c.doJSONStatus(ctx, method, path, query, body, out, false, sensitive...)
	return err
}

func (c *Client) doJSONStatus(ctx context.Context, method, path string, query url.Values, body, out any, acceptNon2xx bool, sensitive ...string) (int, error) {
	req, err := c.newRequest(ctx, method, path, query, body)
	if err != nil {
		return 0, errors.New(c.redact(err.Error(), sensitive...))
	}
	return c.doRequest(req, out, acceptNon2xx, sensitive...)
}

func (c *Client) doRequest(req *http.Request, out any, acceptNon2xx bool, sensitive ...string) (int, error) {
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, errors.New("request failed: " + c.redact(err.Error(), sensitive...))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if acceptNon2xx && out != nil && resp.StatusCode == http.StatusServiceUnavailable {
			data, readErr := limitedBody(resp.Body)
			if readErr != nil {
				return resp.StatusCode, fmt.Errorf("read response: %w", readErr)
			}
			if len(bytes.TrimSpace(data)) == 0 {
				return resp.StatusCode, errors.New("server returned an empty response")
			}
			if err := json.Unmarshal(data, out); err != nil {
				return resp.StatusCode, errors.New("server returned non-JSON response")
			}
			return resp.StatusCode, nil
		}
		return resp.StatusCode, c.decodeError(resp, sensitive...)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	data, err := limitedBody(resp.Body)
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return resp.StatusCode, errors.New("server returned an empty response")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return resp.StatusCode, errors.New("server returned non-JSON response")
	}
	return resp.StatusCode, nil
}

// doAccountJSON issues /v1/inline/account/* calls. Those self-service
// endpoints authenticate the end user with Authorization: Bearer <account token>;
// the RP client credentials that newRequest attaches to every other
// /v1/inline/* path must never be sent there. The account token is registered as a
// sensitive value so transport and server errors are redacted before return.
func (c *Client) doAccountJSON(ctx context.Context, method, path string, out any, accountToken string) error {
	req, err := c.newRequest(ctx, method, path, nil, nil)
	if err != nil {
		return errors.New(c.redact(err.Error(), accountToken))
	}
	req.Header.Set("authorization", "Bearer "+accountToken)
	_, err = c.doRequest(req, out, false, accountToken)
	return err
}

func pageQuery(opts PageOptions) url.Values {
	q := url.Values{}
	if opts.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", opts.Limit))
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	if opts.Order != "" {
		q.Set("order", opts.Order)
	}
	if opts.Q != "" {
		q.Set("q", opts.Q)
	}
	if opts.Status != "" {
		q.Set("status", opts.Status)
	}
	if opts.Kind != "" {
		q.Set("kind", opts.Kind)
	}
	return q
}

func segment(value string) string { return url.PathEscape(value) }

// System, discovery, and metrics endpoints.

func (c *Client) Health(ctx context.Context) (Health, error) {
	var out Health
	err := c.doJSON(ctx, http.MethodGet, "/healthz", nil, nil, &out)
	return out, err
}

func (c *Client) Ready(ctx context.Context) (Readiness, error) {
	var out Readiness
	status, err := c.doJSONStatus(ctx, http.MethodGet, "/readyz", nil, nil, &out, true)
	out.StatusCode = status
	return out, err
}

func (c *Client) Discovery(ctx context.Context) (Discovery, error) {
	var out Discovery
	err := c.doJSON(ctx, http.MethodGet, "/.well-known/openid-configuration", nil, nil, &out)
	return out, err
}

func (c *Client) JWKS(ctx context.Context) (JWKS, error) {
	var out JWKS
	err := c.doJSON(ctx, http.MethodGet, "/.well-known/jwks.json", nil, nil, &out)
	return out, err
}

func (c *Client) ListJWKSKeys(ctx context.Context) (JWKSKeyList, error) {
	var out JWKSKeyList
	err := c.doJSON(ctx, http.MethodGet, "/v1/jwks/keys", nil, nil, &out)
	return out, err
}

func (c *Client) RotateJWKSKey(ctx context.Context) (JWKSRotateResult, error) {
	var out JWKSRotateResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/jwks/rotate", nil, nil, &out)
	return out, err
}

func (c *Client) RetireJWKSKey(ctx context.Context, kid string, force bool) error {
	var q url.Values
	if force {
		q = url.Values{"force": []string{"true"}}
	}
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/jwks/keys/"+segment(kid), q, nil, &out)
}

func (c *Client) Stats(ctx context.Context) (StatsResponse, error) {
	var out StatsResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/stats", nil, nil, &out)
	return out, err
}

func (c *Client) Metrics(ctx context.Context) (string, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/metrics", nil, nil)
	if err != nil {
		return "", errors.New(c.redact(err.Error()))
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", errors.New("request failed: " + c.redact(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", c.decodeError(resp)
	}
	data, err := limitedBody(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	return string(data), nil
}

// Users, credentials, and passwords.

func (c *Client) ListUsers(ctx context.Context, opts PageOptions) (UserList, error) {
	var out UserList
	err := c.doJSON(ctx, http.MethodGet, "/v1/users", pageQuery(opts), nil, &out)
	return out, err
}

func (c *Client) ResolveUser(ctx context.Context, identifier string) (UserResolve, error) {
	q := url.Values{"identifier": []string{identifier}}
	var out UserResolve
	err := c.doJSON(ctx, http.MethodGet, "/v1/users/resolve", q, nil, &out)
	return out, err
}

func (c *Client) GetUser(ctx context.Context, sub string) (User, error) {
	var out User
	err := c.doJSON(ctx, http.MethodGet, "/v1/users/"+segment(sub), nil, nil, &out)
	return out, err
}

func (c *Client) ListCredentials(ctx context.Context, sub string) (CredentialList, error) {
	var out CredentialList
	err := c.doJSON(ctx, http.MethodGet, "/v1/users/"+segment(sub)+"/credentials", nil, nil, &out)
	return out, err
}

func (c *Client) RevokeCredential(ctx context.Context, sub, credentialID string) (CredentialRevokeResponse, error) {
	var out CredentialRevokeResponse
	err := c.doJSON(ctx, http.MethodDelete, "/v1/users/"+segment(sub)+"/credentials/"+segment(credentialID), nil, nil, &out)
	return out, err
}

func (c *Client) SetPassword(ctx context.Context, req PasswordSetRequest) (PasswordSetResponse, error) {
	var out PasswordSetResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/inline/password/set", nil, req, &out, req.Password)
	return out, err
}

func (c *Client) StartEmailVerification(ctx context.Context, req EmailVerifyStartRequest) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodPost, "/v1/inline/email/verify/start", nil, req, &out, req.ClientSecret)
}

func (c *Client) ResetTotp(ctx context.Context, sub string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/users/"+segment(sub)+"/totp", nil, nil, &out)
}

func (c *Client) CreateUser(ctx context.Context, req UserCreateRequest) (UserCreated, error) {
	var out UserCreated
	err := c.doJSON(ctx, http.MethodPost, "/v1/users", nil, req, &out, req.Password)
	return out, err
}

// ImportUsers sends one batch of JSON user rows, at most 500 rows and 1 MiB.
func (c *Client) ImportUsers(ctx context.Context, rows []json.RawMessage) (UserImportReport, error) {
	var out UserImportReport
	err := c.doJSON(ctx, http.MethodPost, "/v1/users/import", nil, map[string]any{"users": rows}, &out)
	return out, err
}

func (c *Client) SuspendUser(ctx context.Context, sub string) (UserStatus, error) {
	var out UserStatus
	err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+segment(sub)+"/suspend", nil, nil, &out)
	return out, err
}

func (c *Client) ReactivateUser(ctx context.Context, sub string) (UserStatus, error) {
	var out UserStatus
	err := c.doJSON(ctx, http.MethodPost, "/v1/users/"+segment(sub)+"/reactivate", nil, nil, &out)
	return out, err
}

func (c *Client) EraseUser(ctx context.Context, sub string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/users/"+segment(sub), nil, nil, &out)
}

// End-user self-service: bearer account token authenticated account endpoints.

func (c *Client) AccountCredentials(ctx context.Context, accountToken string) (AccountCredentials, error) {
	var out AccountCredentials
	err := c.doAccountJSON(ctx, http.MethodGet, "/v1/inline/account/credentials", &out, accountToken)
	return out, err
}

func (c *Client) RevokeOwnCredential(ctx context.Context, accountToken, credentialID string) (CredentialRevokeResponse, error) {
	var out CredentialRevokeResponse
	err := c.doAccountJSON(ctx, http.MethodDelete, "/v1/inline/account/credentials/"+segment(credentialID), &out, accountToken)
	return out, err
}

func (c *Client) RotateRecoveryCodes(ctx context.Context, accountToken string) (RecoveryCodeRotation, error) {
	var out RecoveryCodeRotation
	err := c.doAccountJSON(ctx, http.MethodPost, "/v1/inline/account/recovery-codes/rotate", &out, accountToken)
	return out, err
}

func (c *Client) DeleteOwnAccount(ctx context.Context, accountToken string) error {
	var out okResponse
	return c.doAccountJSON(ctx, http.MethodDelete, "/v1/inline/account", &out, accountToken)
}

// RBAC roles, groups, and assignments.

func (c *Client) ListRoles(ctx context.Context, opts PageOptions) (RoleList, error) {
	var out RoleList
	err := c.doJSON(ctx, http.MethodGet, "/v1/roles", pageQuery(opts), nil, &out)
	return out, err
}

func (c *Client) CreateRole(ctx context.Context, name, description string) (Role, error) {
	var out Role
	body := map[string]string{"name": name}
	if description != "" {
		body["description"] = description
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/roles", nil, body, &out)
	return out, err
}

func (c *Client) DeleteRole(ctx context.Context, name string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/roles/"+segment(name), nil, nil, &out)
}

func (c *Client) ListGroups(ctx context.Context, opts PageOptions) (GroupList, error) {
	var out GroupList
	err := c.doJSON(ctx, http.MethodGet, "/v1/groups", pageQuery(opts), nil, &out)
	return out, err
}

func (c *Client) CreateGroup(ctx context.Context, name, description string) (Group, error) {
	var out Group
	body := map[string]string{"name": name}
	if description != "" {
		body["description"] = description
	}
	err := c.doJSON(ctx, http.MethodPost, "/v1/groups", nil, body, &out)
	return out, err
}

func (c *Client) DeleteGroup(ctx context.Context, name string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/groups/"+segment(name), nil, nil, &out)
}

func (c *Client) ListGroupRoles(ctx context.Context, group string) (GroupRoles, error) {
	var out GroupRoles
	err := c.doJSON(ctx, http.MethodGet, "/v1/groups/"+segment(group)+"/roles", nil, nil, &out)
	return out, err
}

func (c *Client) AssignGroupRole(ctx context.Context, group, role string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodPut, "/v1/groups/"+segment(group)+"/roles/"+segment(role), nil, nil, &out)
}

func (c *Client) RemoveGroupRole(ctx context.Context, group, role string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/groups/"+segment(group)+"/roles/"+segment(role), nil, nil, &out)
}

func (c *Client) GetUserRoles(ctx context.Context, sub string) (UserRoles, error) {
	var out UserRoles
	err := c.doJSON(ctx, http.MethodGet, "/v1/users/"+segment(sub)+"/roles", nil, nil, &out)
	return out, err
}

func (c *Client) AssignUserRole(ctx context.Context, sub, role string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodPut, "/v1/users/"+segment(sub)+"/roles/"+segment(role), nil, nil, &out)
}

func (c *Client) RevokeUserRole(ctx context.Context, sub, role string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/users/"+segment(sub)+"/roles/"+segment(role), nil, nil, &out)
}

func (c *Client) GetUserGroups(ctx context.Context, sub string) (UserGroups, error) {
	var out UserGroups
	err := c.doJSON(ctx, http.MethodGet, "/v1/users/"+segment(sub)+"/groups", nil, nil, &out)
	return out, err
}

func (c *Client) AddUserGroup(ctx context.Context, sub, group string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodPut, "/v1/users/"+segment(sub)+"/groups/"+segment(group), nil, nil, &out)
}

func (c *Client) RemoveUserGroup(ctx context.Context, sub, group string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/users/"+segment(sub)+"/groups/"+segment(group), nil, nil, &out)
}

// Registration invites.

func (c *Client) ListInvites(ctx context.Context, opts PageOptions) (InviteList, error) {
	var out InviteList
	err := c.doJSON(ctx, http.MethodGet, "/v1/invites", pageQuery(opts), nil, &out)
	return out, err
}

func (c *Client) CreateInvite(ctx context.Context, create InviteCreateRequest) (InviteCreateResponse, error) {
	var out InviteCreateResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/invites", nil, create, &out)
	return out, err
}

func (c *Client) RevokeInvite(ctx context.Context, inviteID string) error {
	var out okResponse
	return c.doJSON(ctx, http.MethodDelete, "/v1/invites/"+segment(inviteID), nil, nil, &out)
}

// Email.

// SendTestEmail asks the API to send one sample email through its configured provider.
// The address is sent in the request body only; the result carries a reason code, never
// the provider's reply.
func (c *Client) SendTestEmail(ctx context.Context, to string) (EmailTestResult, error) {
	var out EmailTestResult
	err := c.doJSON(ctx, http.MethodPost, "/v1/email/test", nil, EmailTestRequest{To: to}, &out)
	return out, err
}

// Failed webhook events.

func (c *Client) ListFailedWebhooks(ctx context.Context, opts PageOptions) (FailedWebhookList, error) {
	var out FailedWebhookList
	err := c.doJSON(ctx, http.MethodGet, "/v1/webhooks/failed", pageQuery(opts), nil, &out)
	return out, err
}

func (c *Client) ResendFailedWebhooks(ctx context.Context, eventID string) (WebhookResend, error) {
	path := "/v1/webhooks/failed/resend"
	if eventID != "" {
		path = "/v1/webhooks/failed/" + segment(eventID) + "/resend"
	}
	var out WebhookResend
	err := c.doJSON(ctx, http.MethodPost, path, nil, nil, &out)
	return out, err
}

// Audit log.

func (c *Client) ListAudit(ctx context.Context, opts AuditListOptions) (AuditList, error) {
	q := url.Values{}
	if opts.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", opts.Limit))
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	if opts.Order != "" {
		q.Set("order", opts.Order)
	}
	if opts.Action != "" {
		q.Set("action", opts.Action)
	}
	if opts.Actor != "" {
		q.Set("actor", opts.Actor)
	}
	if opts.Target != "" {
		q.Set("target", opts.Target)
	}
	if opts.HasFrom {
		q.Set("from", fmt.Sprintf("%d", opts.From))
	}
	if opts.HasTo {
		q.Set("to", fmt.Sprintf("%d", opts.To))
	}
	var out AuditList
	err := c.doJSON(ctx, http.MethodGet, "/v1/audit", q, nil, &out)
	return out, err
}

func (c *Client) VerifyAudit(ctx context.Context, opts AuditVerifyOptions) (AuditVerifyResult, error) {
	q := url.Values{}
	if opts.AnchorSeq > 0 {
		q.Set("anchor_seq", fmt.Sprintf("%d", opts.AnchorSeq))
	}
	if opts.AnchorMac != "" {
		q.Set("anchor_mac", opts.AnchorMac)
	}
	var out AuditVerifyResult
	err := c.doJSON(ctx, http.MethodGet, "/v1/audit/verify", q, nil, &out)
	return out, err
}

// Stateless API keys.

func (c *Client) ListAPIKeys(ctx context.Context, opts APIKeyListOptions) (APIKeyList, error) {
	q := url.Values{}
	if opts.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", opts.Limit))
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	if opts.Order != "" {
		q.Set("order", opts.Order)
	}
	if opts.Sub != "" {
		q.Set("sub", opts.Sub)
	}
	if opts.Status != "" {
		q.Set("status", opts.Status)
	}
	if opts.Audience != "" {
		q.Set("audience", opts.Audience)
	}
	if opts.Origin != "" {
		q.Set("origin", opts.Origin)
	}
	if opts.SigningKid != "" {
		q.Set("signing_kid", opts.SigningKid)
	}
	if opts.ExpiringWithinSeconds > 0 {
		q.Set("expiring_within_seconds", fmt.Sprintf("%d", opts.ExpiringWithinSeconds))
	}
	var out APIKeyList
	err := c.doJSON(ctx, http.MethodGet, "/v1/api-keys", q, nil, &out)
	return out, err
}

func (c *Client) GetAPIKey(ctx context.Context, id string) (APIKey, error) {
	var out APIKey
	err := c.doJSON(ctx, http.MethodGet, "/v1/api-keys/"+segment(id), nil, nil, &out)
	return out, err
}

func (c *Client) CreateAPIKey(ctx context.Context, req APIKeyCreateRequest) (APIKeyCreateResponse, error) {
	var out APIKeyCreateResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/api-keys", nil, req, &out)
	return out, err
}

func (c *Client) RotateAPIKey(ctx context.Context, id string, req APIKeyRotateRequest) (APIKeyRotateResponse, error) {
	var out APIKeyRotateResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/api-keys/"+segment(id)+"/rotate", nil, req, &out)
	return out, err
}

func (c *Client) RevokeAPIKey(ctx context.Context, id string) (APIKeyRevokeResponse, error) {
	var out APIKeyRevokeResponse
	err := c.doJSON(ctx, http.MethodDelete, "/v1/api-keys/"+segment(id), nil, nil, &out)
	return out, err
}

func (c *Client) RevokeUserAPIKeys(ctx context.Context, sub string) (UserAPIKeysRevokeResponse, error) {
	var out UserAPIKeysRevokeResponse
	err := c.doJSON(ctx, http.MethodDelete, "/v1/users/"+segment(sub)+"/api-keys", nil, nil, &out)
	return out, err
}

func (c *Client) ListRevokedAPIKeys(ctx context.Context, opts RevokedAPIKeyListOptions) (RevokedAPIKeyList, error) {
	q := url.Values{}
	if opts.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", opts.Limit))
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	if opts.Order != "" {
		q.Set("order", opts.Order)
	}
	if opts.HasSince {
		q.Set("since", fmt.Sprintf("%d", opts.Since))
	}
	if opts.Audience != "" {
		q.Set("audience", opts.Audience)
	}
	var out RevokedAPIKeyList
	err := c.doJSON(ctx, http.MethodGet, "/v1/api-keys/revoked", q, nil, &out)
	return out, err
}
