package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

// tokenRefreshMargin is how long before expires_at a token stops being reused.
const tokenRefreshMargin = 5 * time.Minute

// Credentials of a service user for a project scoped Keystone token.
type Credentials struct {
	AuthURL   string
	AccountID string
	ProjectID string
	Username  string
	Password  string
}

// NewServiceUserAuth returns an auth that issues Keystone tokens with the password grant.
// The token requests are sent with httpClient, which must not be nil.
func NewServiceUserAuth(creds Credentials, httpClient *http.Client) (Type, error) {
	for _, value := range []string{creds.AuthURL, creds.AccountID, creds.ProjectID, creds.Username, creds.Password} {
		if value == "" {
			return nil, secretsmanagererrors.Error{
				Err:  secretsmanagererrors.ErrClientNoAuthOpts,
				Desc: "account ID, project ID, username and password of a service user are required",
			}
		}
	}
	return &serviceUserAuth{creds: creds, client: httpClient}, nil
}

type serviceUserAuth struct {
	creds    Credentials
	client   *http.Client
	sessions sessionCache
}

func (a *serviceUserAuth) Token(ctx context.Context) (string, error) {
	s, err := a.session(ctx)
	if err != nil {
		return "", err
	}
	return s.token, nil
}

func (a *serviceUserAuth) Invalidate(rejected string) bool {
	a.sessions.drop(rejected)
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

// session returns the current session or a new one if the token expires soon.
func (a *serviceUserAuth) session(ctx context.Context) (*session, error) {
	return a.sessions.get(ctx, func(s *session) bool {
		return time.Until(s.expiresAt) > tokenRefreshMargin
	}, a.issue)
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

// issue requests a new token.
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
	req, err := newTokensRequest(ctx, http.MethodPost, a.creds.AuthURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	header, raw, err := exchange(a.client, req, http.StatusCreated, secretsmanagererrors.ErrInvalidCredentials)
	if err != nil {
		return nil, err
	}

	token := header.Get(subjectTokenHeader)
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
