package auth

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

// NewKeystoneTokenAuth returns an auth with a ready token. The catalog of the token is requested
// from Keystone at authURL with httpClient, only when an address is looked up in it.
func NewKeystoneTokenAuth(kst, authURL string, httpClient *http.Client) (Type, error) {
	if len(kst) == 0 {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrClientNoAuthOpts,
			Desc: "provided KeystoneToken is empty",
		}
	}

	return &keystoneTokenAuth{kst: kst, authURL: authURL, client: httpClient}, nil
}

// KeystoneTokenAuth represents Keystone token authentication method.
// It conforms to Type interface.
type keystoneTokenAuth struct {
	kst      string
	authURL  string
	client   *http.Client
	sessions sessionCache
}

func (ksa *keystoneTokenAuth) Token(context.Context) (string, error) {
	return ksa.kst, nil
}

// Invalidate always reports false: there is no way to get a new token instead of the given one.
func (ksa *keystoneTokenAuth) Invalidate(string) bool {
	return false
}

// Endpoint looks the service up in the catalog of the token, which is requested once.
func (ksa *keystoneTokenAuth) Endpoint(ctx context.Context, serviceType string) (string, error) {
	// The catalog is kept for the whole life of the client: the token cannot be replaced.
	s, err := ksa.sessions.get(ctx, func(*session) bool { return true }, ksa.describe)
	if err != nil {
		return "", err
	}
	return findEndpoint(s.catalog, serviceType)
}

// describe asks Keystone about the token to get its catalog.
func (ksa *keystoneTokenAuth) describe(ctx context.Context) (*session, error) {
	req, err := newTokensRequest(ctx, http.MethodGet, ksa.authURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(authTokenHeader, ksa.kst)
	req.Header.Set(subjectTokenHeader, ksa.kst)

	_, raw, err := exchange(ksa.client, req, http.StatusOK, secretsmanagererrors.ErrAuthTokenUnathorized)
	if err != nil {
		return nil, err
	}

	var parsed tokenResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: "keystone: the response is not a valid token description",
		}
	}

	return &session{token: ksa.kst, catalog: parsed.Token.Catalog}, nil
}
