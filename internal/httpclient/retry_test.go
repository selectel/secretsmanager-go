package httpclient_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/internal/retry"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const (
	apiURL      = "http://api.test/v1/"
	maxRetries  = 2
	allAttempts = maxRetries + 1
)

// answer is a scripted result of one API request.
type answer struct {
	status    int
	body      string
	err       error // no response at all
	truncated bool  // the body breaks off
}

var (
	success        = answer{status: http.StatusOK, body: "done"}
	serverError    = answer{status: http.StatusInternalServerError}
	throttled      = answer{status: http.StatusTooManyRequests}
	notFound       = answer{status: http.StatusNotFound}
	unauthorized   = answer{status: http.StatusUnauthorized}
	reset          = answer{err: syscall.ECONNRESET}
	truncated      = answer{status: http.StatusOK, truncated: true}
	truncatedError = answer{status: http.StatusBadGateway, truncated: true}
	badCertificate = answer{err: x509.UnknownAuthorityError{}}
)

// scriptedAPI is a transport that answers in order and repeats the last answer.
type scriptedAPI struct {
	answers []answer
	tokens  []string
	bodies  []string
}

func (s *scriptedAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	next := s.answers[min(len(s.tokens), len(s.answers)-1)]
	s.tokens = append(s.tokens, req.Header.Get("X-Auth-Token"))
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, fmt.Errorf("read the request: %w", err)
		}
	}
	s.bodies = append(s.bodies, string(body))

	if next.err != nil {
		return nil, next.err
	}
	var respBody io.Reader = strings.NewReader(next.body)
	if next.truncated {
		respBody = iotest.ErrReader(io.ErrUnexpectedEOF)
	}
	return &http.Response{StatusCode: next.status, Body: io.NopCloser(respBody), Request: req}, nil
}

// renewableAuth issues a new token after the current one is invalidated.
type renewableAuth struct {
	tokenErrs    []error // results of the first token requests
	tokenCalls   int
	invalidated  []string
	endpoint     string
	endpointErrs []error // results of the first catalog lookups
	lookups      []string
}

func (a *renewableAuth) Token(context.Context) (string, error) {
	a.tokenCalls++
	if a.tokenCalls <= len(a.tokenErrs) {
		return "", a.tokenErrs[a.tokenCalls-1]
	}
	return fmt.Sprintf("token-%d", len(a.invalidated)+1), nil
}

func (a *renewableAuth) Invalidate(rejected string) bool {
	a.invalidated = append(a.invalidated, rejected)
	return true
}

func (a *renewableAuth) Endpoint(_ context.Context, serviceType string) (string, error) {
	a.lookups = append(a.lookups, serviceType)
	if len(a.lookups) <= len(a.endpointErrs) {
		return "", a.endpointErrs[len(a.lookups)-1]
	}
	return a.endpoint, nil
}

func newClient(a auth.Type, api http.RoundTripper) *httpclient.HTTPClient {
	cl := httpclient.New(a, &http.Client{Transport: api})
	cl.Retry = retry.Policy{MaxRetries: maxRetries}
	return cl
}

func TestDoRequestRepeatsTransientErrors(t *testing.T) {
	idempotent := []string{http.MethodGet, http.MethodPut, http.MethodDelete}
	unsafe := []string{http.MethodPost, http.MethodPatch}
	all := append(append([]string{}, idempotent...), unsafe...)
	var (
		internal = secretsmanagererrors.ErrInternalErrorStatusText
		network  = secretsmanagererrors.ErrInternalAppError
		noBody   = secretsmanagererrors.ErrCannotReadBody
	)

	tests := map[string]struct {
		answer   answer
		methods  []string
		attempts int
		expErr   error
	}{
		"Server error":            {serverError, idempotent, allAttempts, internal},
		"Server error, unsafe":    {serverError, unsafe, 1, internal},
		"Network error":           {reset, idempotent, allAttempts, network},
		"Network error, unsafe":   {reset, unsafe, 1, network},
		"Truncated body":          {truncated, idempotent, allAttempts, noBody},
		"Truncated body, unsafe":  {truncated, unsafe, 1, noBody},
		"Truncated error":         {truncatedError, idempotent, allAttempts, noBody},
		"Truncated error, unsafe": {truncatedError, unsafe, 1, noBody},
		"Throttling":              {throttled, all, allAttempts, secretsmanagererrors.ErrTooManyRequestsText},
		"Not found":               {notFound, all, 1, secretsmanagererrors.ErrNotFoundStatusText},
		"Certificate":             {badCertificate, all, 1, network},
	}
	for name, test := range tests {
		for _, method := range test.methods {
			t.Run(name+" "+method, func(t *testing.T) {
				api := &scriptedAPI{answers: []answer{test.answer}}

				resp, err := newClient(&renewableAuth{}, api).DoRequest(context.Background(), method, apiURL, nil)

				require.ErrorIs(t, err, test.expErr)
				assert.Nil(t, resp)
				assert.Len(t, api.tokens, test.attempts)
			})
		}
	}
}

func TestDoRequestSendsTheWholeBodyOnEveryAttempt(t *testing.T) {
	api := &scriptedAPI{answers: []answer{unauthorized, serverError, reset, success}}

	resp, err := newClient(&renewableAuth{}, api).
		DoRequest(context.Background(), http.MethodPut, apiURL, strings.NewReader("payload"))

	require.NoError(t, err)
	assert.Equal(t, "done", string(resp))
	assert.Equal(t, []string{"payload", "payload", "payload", "payload"}, api.bodies)
}

func TestDoRequestRepeatsARejectedTokenOnce(t *testing.T) {
	rejections := map[string]struct {
		answer answer
		expErr error
	}{
		"HTTP 401": {unauthorized, secretsmanagererrors.ErrAuthTokenUnathorized},
		"UNAUTHORIZED status text": {
			answer{status: http.StatusForbidden, body: `{"status_text":"UNAUTHORIZED"}`},
			secretsmanagererrors.ErrUnauthorizedStatusText,
		},
	}
	for name, test := range rejections {
		// A rejected request is not processed, so even a POST is repeated with a new token.
		t.Run(name+", new token works", func(t *testing.T) {
			a := &renewableAuth{}
			api := &scriptedAPI{answers: []answer{test.answer, success}}
			cl := newClient(a, api)
			cl.Retry = retry.Policy{} // the repeat does not depend on the retry policy

			resp, err := cl.DoRequest(context.Background(), http.MethodPost, apiURL, nil)

			require.NoError(t, err)
			assert.Equal(t, "done", string(resp))
			assert.Equal(t, []string{"token-1", "token-2"}, api.tokens)
			assert.Equal(t, []string{"token-1"}, a.invalidated)
		})

		t.Run(name+", new token is rejected too", func(t *testing.T) {
			a := &renewableAuth{}
			api := &scriptedAPI{answers: []answer{test.answer}}

			_, err := newClient(a, api).DoRequest(context.Background(), http.MethodGet, apiURL, nil)

			require.ErrorIs(t, err, test.expErr)
			assert.Equal(t, []string{"token-1", "token-2"}, api.tokens)
		})
	}
}

func TestDoRequestDoesNotRepeatAStaticToken(t *testing.T) {
	a, err := auth.NewKeystoneTokenAuth("static")
	require.NoError(t, err)
	api := &scriptedAPI{answers: []answer{unauthorized, success}}

	_, err = newClient(a, api).DoRequest(context.Background(), http.MethodGet, apiURL, nil)

	require.ErrorIs(t, err, secretsmanagererrors.ErrAuthTokenUnathorized)
	assert.Equal(t, []string{"static"}, api.tokens)
}

func TestDoRequestTokenErrors(t *testing.T) {
	unavailable := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalErrorStatusText}
	invalid := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInvalidCredentials}

	// Nothing is sent to the API without a token, so a POST is repeated too.
	t.Run("transient", func(t *testing.T) {
		a := &renewableAuth{tokenErrs: []error{unavailable, unavailable}}
		api := &scriptedAPI{answers: []answer{success}}

		_, err := newClient(a, api).DoRequest(context.Background(), http.MethodPost, apiURL, nil)

		require.NoError(t, err)
		assert.Equal(t, 3, a.tokenCalls)
		assert.Len(t, api.tokens, 1)
	})

	t.Run("final", func(t *testing.T) {
		a := &renewableAuth{tokenErrs: []error{invalid}}
		api := &scriptedAPI{answers: []answer{success}}

		_, err := newClient(a, api).DoRequest(context.Background(), http.MethodGet, apiURL, nil)

		require.ErrorIs(t, err, secretsmanagererrors.ErrInvalidCredentials)
		assert.Equal(t, 1, a.tokenCalls)
		assert.Empty(t, api.tokens)
	})
}

func TestDoRequestUnusableArguments(t *testing.T) {
	broken := errors.New("broken reader")
	tests := map[string]struct {
		url     string
		body    io.Reader
		expDesc string
	}{
		"Body cannot be read": {apiURL, iotest.ErrReader(broken), "broken reader"},
		"Invalid URL":         {"://bad", nil, "missing protocol scheme"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			a := &renewableAuth{}
			api := &scriptedAPI{answers: []answer{success}}

			_, err := newClient(a, api).DoRequest(context.Background(), http.MethodPost, test.url, test.body)

			require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
			var smErr secretsmanagererrors.Error
			require.ErrorAs(t, err, &smErr)
			assert.Contains(t, smErr.Desc, test.expDesc)
			assert.Zero(t, a.tokenCalls)
			assert.Empty(t, api.tokens)
		})
	}
}

func TestServiceURL(t *testing.T) {
	unavailable := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrInternalErrorStatusText}
	missing := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrCannotFormatEndpoint}

	tests := map[string]struct {
		configured  string
		fromCatalog bool
		lookupErrs  []error
		want        string
		wantLookups int
		expErr      error
	}{
		"Configured URL":           {"http://own.test/", true, nil, "http://own.test/", 0, nil},
		"No catalog to look in":    {"", false, nil, "", 0, nil},
		"From the catalog":         {"", true, nil, "http://catalog.test/", 1, nil},
		"Lookup is repeated":       {"", true, []error{unavailable}, "http://catalog.test/", 2, nil},
		"Lookup retries are spent": {"", true, []error{unavailable, unavailable, unavailable}, "", 3, unavailable.Err},
		"Lookup fails for good":    {"", true, []error{missing}, "", 1, missing.Err},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			a := &renewableAuth{endpoint: "http://catalog.test/", endpointErrs: test.lookupErrs}
			cl := newClient(a, &scriptedAPI{})
			cl.URLsFromCatalog = test.fromCatalog

			got, err := cl.ServiceURL(context.Background(), test.configured, "secrets-manager")

			require.ErrorIs(t, err, test.expErr)
			assert.Equal(t, test.want, got)
			require.Len(t, a.lookups, test.wantLookups)
			for _, serviceType := range a.lookups {
				assert.Equal(t, "secrets-manager", serviceType)
			}
		})
	}
}
