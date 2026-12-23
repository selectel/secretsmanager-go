package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/selectel/secretsmanager-go/internal/httpstatus"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const (
	// tokenRefreshMargin is how long before expires_at a token stops being reused.
	tokenRefreshMargin = 5 * time.Minute

	// tokenIssueTimeout bounds a token request, which is detached from the contexts of its callers.
	tokenIssueTimeout = 120 * time.Second

	subjectTokenHeader = "X-Subject-Token" //nolint:gosec
	publicInterface    = "public"
)

// Credentials of a service user for a project scoped Keystone token.
type Credentials struct {
	AuthURL   string
	AccountID string
	ProjectID string
	Username  string
	Password  string
}

// NewServiceUserAuth returns an auth that issues Keystone tokens with the password grant.
// http.DefaultClient is used if httpClient is nil.
func NewServiceUserAuth(creds Credentials, httpClient *http.Client) (Type, error) {
	for _, value := range []string{creds.AuthURL, creds.AccountID, creds.ProjectID, creds.Username, creds.Password} {
		if value == "" {
			return nil, secretsmanagererrors.Error{
				Err:  secretsmanagererrors.ErrClientNoAuthOpts,
				Desc: "auth URL, account ID, project ID, username and password of a service user are required",
			}
		}
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	return &serviceUserAuth{creds: creds, client: httpClient}, nil
}

// session is the result of one token request. It is never modified.
type session struct {
	token     string
	expiresAt time.Time
	catalog   []catalogService
}

// flight is a token request in progress. session and err are set before done is closed.
type flight struct {
	done    chan struct{}
	session *session
	err     error
}

type serviceUserAuth struct {
	creds  Credentials
	client *http.Client

	mu      sync.Mutex // guards the fields below
	current *session
	pending *flight
}

func (a *serviceUserAuth) Token(ctx context.Context) (string, error) {
	s, err := a.session(ctx)
	if err != nil {
		return "", err
	}
	return s.token, nil
}

func (a *serviceUserAuth) Invalidate(rejected string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != nil && a.current.token == rejected {
		a.current = nil
	}
	// Either the rejected token is dropped or another caller has already replaced it.
	return true
}

func (a *serviceUserAuth) Endpoint(ctx context.Context, serviceType string) (string, error) {
	s, err := a.session(ctx)
	if err != nil {
		return "", err
	}
	return findEndpoint(s.catalog, serviceType)
}

// session returns the current session or waits for a new one. Only one token request
// runs at a time, and every caller stops waiting when its own ctx is done.
func (a *serviceUserAuth) session(ctx context.Context) (*session, error) {
	a.mu.Lock()
	if a.current != nil && time.Until(a.current.expiresAt) > tokenRefreshMargin {
		defer a.mu.Unlock()
		return a.current, nil
	}
	f := a.pending
	if f == nil {
		f = &flight{done: make(chan struct{})}
		a.pending = f
		go a.run(context.WithoutCancel(ctx), f)
	}
	a.mu.Unlock()

	select {
	case <-f.done:
		return f.session, f.err
	case <-ctx.Done():
		return nil, requestError(ctx.Err())
	}
}

func (a *serviceUserAuth) run(ctx context.Context, f *flight) {
	ctx, cancel := context.WithTimeout(ctx, tokenIssueTimeout)
	defer cancel()

	f.session, f.err = a.issue(ctx)

	a.mu.Lock()
	defer a.mu.Unlock()
	if f.err == nil {
		a.current = f.session
	}
	a.pending = nil
	close(f.done)
}

type tokenRequest struct {
	Auth struct {
		Identity struct {
			Methods  []string `json:"methods"`
			Password struct {
				User struct {
					Name     string `json:"name"`
					Password string `json:"password"`
					Domain   struct {
						Name string `json:"name"`
					} `json:"domain"`
				} `json:"user"`
			} `json:"password"`
		} `json:"identity"`
		Scope struct {
			Project struct {
				ID string `json:"id"`
			} `json:"project"`
		} `json:"scope"`
	} `json:"auth"`
}

type tokenResponse struct {
	Token struct {
		ExpiresAt time.Time        `json:"expires_at"`
		Catalog   []catalogService `json:"catalog"`
	} `json:"token"`
}

type catalogService struct {
	Type      string `json:"type"`
	Endpoints []struct {
		Interface string `json:"interface"`
		URL       string `json:"url"`
	} `json:"endpoints"`
}

// issue requests a new token. The error descriptions never include the response of Keystone,
// which may echo the password or a token.
func (a *serviceUserAuth) issue(ctx context.Context) (*session, error) {
	var body tokenRequest
	body.Auth.Identity.Methods = []string{"password"}
	user := &body.Auth.Identity.Password.User
	user.Name, user.Password, user.Domain.Name = a.creds.Username, a.creds.Password, a.creds.AccountID
	body.Auth.Scope.Project.ID = a.creds.ProjectID

	payload, err := json.Marshal(body)
	if err != nil {
		return nil, requestError(err)
	}
	tokensURL := strings.TrimRight(a.creds.AuthURL, "/") + "/auth/tokens"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokensURL, bytes.NewReader(payload))
	if err != nil {
		return nil, requestError(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, requestError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return nil, statusError(resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, requestError(err)
	}

	token := resp.Header.Get(subjectTokenHeader)
	var parsed tokenResponse
	if err := json.Unmarshal(raw, &parsed); err != nil ||
		token == "" || parsed.Token.ExpiresAt.IsZero() {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: "keystone: the response has no valid token and expiration time",
		}
	}

	return &session{token: token, expiresAt: parsed.Token.ExpiresAt, catalog: parsed.Token.Catalog}, nil
}

func statusError(statusCode int) error {
	sentinel := httpstatus.Sentinel(statusCode)
	if statusCode == http.StatusUnauthorized {
		sentinel = secretsmanagererrors.ErrInvalidCredentials
	}
	return secretsmanagererrors.Error{Err: sentinel, Desc: fmt.Sprintf("keystone: HTTP status %d", statusCode)}
}

// causedError is a sentinel that keeps the original error available for errors.Is and errors.As.
type causedError struct {
	sentinel error
	cause    error
}

func (e causedError) Error() string { return e.sentinel.Error() }

func (e causedError) Unwrap() []error { return []error{e.sentinel, e.cause} }

func requestError(cause error) error {
	return secretsmanagererrors.Error{
		Err:  causedError{sentinel: secretsmanagererrors.ErrInternalAppError, cause: cause},
		Desc: "keystone: " + cause.Error(),
	}
}

// findEndpoint returns the only public URL of the service type in the catalog.
// The catalog lists the URL once per region, so equal URLs are expected.
func findEndpoint(catalog []catalogService, serviceType string) (string, error) {
	found := ""
	for _, service := range catalog {
		if service.Type != serviceType {
			continue
		}
		for _, endpoint := range service.Endpoints {
			if endpoint.Interface != publicInterface {
				continue
			}
			normalized, err := normalizeURL(endpoint.URL)
			if err != nil {
				return "", endpointError(serviceType, "has an invalid public URL")
			}
			if found != "" && found != normalized {
				return "", endpointError(serviceType, "has different public URLs")
			}
			found = normalized
		}
	}
	if found == "" {
		return "", endpointError(serviceType, "has no public URL")
	}
	return found, nil
}

// normalizeURL collapses repeated slashes in the path of an absolute URL.
func normalizeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", secretsmanagererrors.ErrCannotFormatEndpoint
	}
	for strings.Contains(u.Path, "//") {
		u.Path = strings.ReplaceAll(u.Path, "//", "/")
	}
	u.RawPath = ""
	return u.String(), nil
}

func endpointError(serviceType, problem string) error {
	return secretsmanagererrors.Error{
		Err: secretsmanagererrors.ErrCannotFormatEndpoint,
		Desc: fmt.Sprintf("service %q %s in the Keystone catalog, "+
			"set the URL with WithCustomURLSecrets or WithCustomURLCertificates", serviceType, problem),
	}
}
