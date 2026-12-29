package auth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/selectel/secretsmanager-go/internal/httpstatus"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const subjectTokenHeader = "X-Subject-Token"

type tokenResponse struct {
	Token struct {
		ExpiresAt time.Time        `json:"expires_at"`
		Catalog   []catalogService `json:"catalog"`
	} `json:"token"`
}

// newTokensRequest builds a request to the tokens resource of Keystone.
func newTokensRequest(ctx context.Context, method, authURL string, body io.Reader) (*http.Request, error) {
	tokensURL := strings.TrimRight(authURL, "/") + "/auth/tokens"
	req, err := http.NewRequestWithContext(ctx, method, tokensURL, body)
	if err != nil {
		return nil, requestError(err)
	}
	return req, nil
}

// exchange sends a request to Keystone and returns the headers and the body of a response
// with the wanted status. The error descriptions never include the response of Keystone,
// which may echo the password or a token.
func exchange(client *http.Client, req *http.Request, want int) (http.Header, []byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, requestError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != want {
		return nil, nil, statusError(resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, requestError(err)
	}
	return resp.Header, raw, nil
}

func statusError(statusCode int) error {
	sentinel := httpstatus.Sentinel(statusCode)
	switch statusCode {
	case http.StatusUnauthorized:
		sentinel = secretsmanagererrors.ErrInvalidCredentials
	case http.StatusNotFound:
		// Not ErrNotFoundStatusText: a wrong Keystone URL must not read as a missing secret.
		sentinel = secretsmanagererrors.ErrUnexpectedResponse
	}
	return secretsmanagererrors.Error{Err: sentinel, Desc: fmt.Sprintf("keystone: HTTP status %d", statusCode)}
}

func requestError(cause error) error {
	return secretsmanagererrors.Error{
		Err:   secretsmanagererrors.ErrInternalAppError,
		Desc:  "keystone: " + cause.Error(),
		Cause: cause,
	}
}
