package secretsmanager_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
)

const (
	maxRetries = 2
	allCalls   = maxRetries + 1
	apiPath    = "/api/"
)

// reply is a scripted answer of the fake server. The zero value is a successful answer.
type reply struct {
	status   int
	body     string
	drop     bool // close the connection without an answer
	truncate bool // close the connection in the middle of the body
}

var (
	ok           = reply{}
	throttled    = reply{status: http.StatusTooManyRequests}
	serverError  = reply{status: http.StatusInternalServerError}
	unknownError = reply{status: http.StatusServiceUnavailable, body: `{"status_text":"SOMETHING_NEW"}`}
	unauthorized = reply{status: http.StatusUnauthorized}
	dropped      = reply{drop: true}
	truncated    = reply{truncate: true}
	// Keystone issues a token with 201.
	truncatedToken = reply{truncate: true, status: http.StatusCreated}
)

// flakyCloud serves Keystone and the API. Each queue of replies is consumed in order
// and its last reply is repeated, an empty queue answers successfully.
type flakyCloud struct {
	server *httptest.Server

	mu        sync.Mutex
	keystone  []reply
	api       []reply
	received  seen
	onAPICall func()
}

func newFlakyCloud(t *testing.T) *flakyCloud {
	t.Helper()
	c := &flakyCloud{}
	c.server = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.server.Close)
	return c
}

// seen is what the fake cloud has received since the last reset.
type seen struct {
	issued  int // token requests
	methods []string
	tokens  []string // tokens of the API requests
	bodies  []string // bodies of the API requests
}

// seen returns the received requests: a dropped connection does not synchronize with the handler.
func (c *flakyCloud) seen() seen {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.received
}

func (c *flakyCloud) reset(keystone, api []reply) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keystone, c.api = keystone, api
	c.received = seen{}
}

func (c *flakyCloud) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	c.mu.Lock()
	defer c.mu.Unlock()

	if r.URL.Path == "/v3/auth/tokens" {
		c.received.issued++
		next := pop(&c.keystone)
		if next == ok {
			c.issueToken(w)
			return
		}
		next.write(w)
		return
	}

	c.received.methods = append(c.received.methods, r.Method)
	c.received.tokens = append(c.received.tokens, r.Header.Get("X-Auth-Token"))
	c.received.bodies = append(c.received.bodies, string(body))
	if c.onAPICall != nil {
		c.onAPICall()
	}
	next := pop(&c.api)
	if next == ok {
		answer := "{}"
		if r.URL.Path == "/api/v1/certs" && r.Method == http.MethodGet {
			answer = "[]"
		}
		_, _ = io.WriteString(w, answer)
		return
	}
	next.write(w)
}

func (c *flakyCloud) issueToken(w http.ResponseWriter) {
	endpoint := []map[string]string{{"interface": "public", "url": c.server.URL + apiPath}}
	w.Header().Set("X-Subject-Token", fmt.Sprintf("token-%d", c.received.issued))
	w.WriteHeader(http.StatusCreated)
	err := json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
		"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
		"catalog": []map[string]any{
			{"type": "secrets-manager", "endpoints": endpoint},
			{"type": "certificate-manager", "endpoints": endpoint},
		},
	}})
	if err != nil {
		panic(err)
	}
}

func pop(queue *[]reply) reply {
	if len(*queue) == 0 {
		return ok
	}
	next := (*queue)[0]
	if len(*queue) > 1 {
		*queue = (*queue)[1:]
	}
	return next
}

func (r reply) write(w http.ResponseWriter) {
	switch {
	case r.drop:
		panic(http.ErrAbortHandler)
	case r.truncate:
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(max(r.status, http.StatusOK))
		_, _ = io.WriteString(w, "{")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	default:
		w.WriteHeader(r.status)
		_, _ = io.WriteString(w, r.body)
	}
}

// client returns a service user client of the fake cloud.
func (c *flakyCloud) client(t *testing.T, options ...secretsmanager.ClientOption) *secretsmanager.Client {
	t.Helper()
	options = append(options, secretsmanager.WithAuthURL(c.server.URL+"/v3"))
	return c.clientWith(t, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()}, options...)
}

func (c *flakyCloud) clientWith(
	t *testing.T, authOpts *secretsmanager.AuthOpts, options ...secretsmanager.ClientOption,
) *secretsmanager.Client {
	t.Helper()
	// Without keep-alives the transport never repeats a request on its own.
	options = append(options,
		secretsmanager.WithAuthOpts(authOpts),
		secretsmanager.WithCustomHTTPClient(&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}),
	)
	cl, err := secretsmanager.New(options...)
	require.NoError(t, err)
	return cl
}

func (c *flakyCloud) customURLs() []secretsmanager.ClientOption {
	return []secretsmanager.ClientOption{
		secretsmanager.WithCustomURLSecrets(c.server.URL + apiPath),
		secretsmanager.WithCustomURLCertificates(c.server.URL + apiPath),
	}
}

func withRetries() secretsmanager.ClientOption {
	return secretsmanager.WithRetryPolicy(
		secretsmanager.RetryPolicy{MaxRetries: maxRetries, Interval: time.Millisecond},
	)
}

func allOperations() []operation {
	return append(secretOperations(), certificateOperations()...)
}

func TestNewNegativeRetryPolicy(t *testing.T) {
	tests := map[string]secretsmanager.RetryPolicy{
		"Retries":  {MaxRetries: -1},
		"Interval": {Interval: -time.Second},
	}
	for name, policy := range tests {
		t.Run(name, func(t *testing.T) {
			cl, err := secretsmanager.New(
				secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: "token"}),
				secretsmanager.WithRetryPolicy(policy),
			)

			require.ErrorIs(t, err, secretsmanagererrors.ErrBadRequestStatusText)
			require.Nil(t, cl)
		})
	}
}

// Every operation against every failure: POST and PATCH are repeated only when throttled.
func TestRetryByMethod(t *testing.T) {
	failures := map[string]struct {
		reply  reply
		unsafe bool // whether POST and PATCH are repeated too
		err    error
	}{
		"429":                {throttled, true, secretsmanagererrors.ErrTooManyRequestsText},
		"500":                {serverError, false, secretsmanagererrors.ErrInternalErrorStatusText},
		"5xx unknown status": {unknownError, false, secretsmanagererrors.ErrUnknown},
		"Dropped connection": {dropped, false, secretsmanagererrors.ErrInternalAppError},
		"Truncated body":     {truncated, false, secretsmanagererrors.ErrCannotReadBody},
	}

	for name, failure := range failures {
		t.Run(name, func(t *testing.T) {
			cloud := newFlakyCloud(t)
			cl := cloud.client(t, withRetries())

			for _, op := range allOperations() {
				cloud.reset(nil, []reply{failure.reply})

				err := op.call(context.Background(), cl)

				require.ErrorIs(t, err, failure.err, op.name)
				require.NotEmpty(t, cloud.seen().methods, op.name)
				want := allCalls
				if method := cloud.seen().methods[0]; !failure.unsafe &&
					(method == http.MethodPost || method == http.MethodPatch) {
					want = 1
				}
				assert.Len(t, cloud.seen().methods, want, op.name)
				for _, body := range cloud.seen().bodies {
					assert.Equal(t, cloud.seen().bodies[0], body, op.name)
				}
			}
		})
	}
}

func TestRetrySucceeds(t *testing.T) {
	cloud := newFlakyCloud(t)
	cl := cloud.client(t, withRetries())
	cloud.reset(nil, []reply{serverError, dropped, ok})

	err := cl.Secrets.Update(context.Background(), secrets.UserSecret{Key: "key", Description: "new"})

	require.NoError(t, err)

	require.Len(t, cloud.seen().bodies, allCalls)
	assert.NotEmpty(t, cloud.seen().bodies[0])
	assert.Equal(t, cloud.seen().bodies[0], cloud.seen().bodies[2])
}

func TestNoRetryOfFinalErrors(t *testing.T) {
	cloud := newFlakyCloud(t)
	cl := cloud.client(t, withRetries())

	for _, status := range []int{
		http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound,
		http.StatusConflict, http.StatusTeapot,
	} {
		cloud.reset(nil, []reply{{status: status, body: `{"status_text":"SOMETHING_NEW"}`}})

		_, err := cl.Secrets.Get(context.Background(), "key")

		require.Error(t, err, status)
		assert.Len(t, cloud.seen().methods, 1, status)
	}
}

func TestNoRetryWithoutPolicy(t *testing.T) {
	cloud := newFlakyCloud(t)
	cl := cloud.client(t)

	for _, failure := range []reply{throttled, serverError, dropped, truncated} {
		cloud.reset(nil, []reply{failure})
		_, err := cl.Secrets.Get(context.Background(), "key")
		require.Error(t, err)
		assert.Len(t, cloud.seen().methods, 1)
	}

	other := newFlakyCloud(t)
	other.reset([]reply{serverError}, nil)
	_, err := other.client(t).Secrets.List(context.Background())
	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalErrorStatusText)
	assert.Equal(t, 1, other.seen().issued)
}

// A rejected token is replaced once, for any method and without a retry policy.
func TestUnauthorizedIsRepeatedWithANewToken(t *testing.T) {
	replies := map[string]reply{
		"HTTP 401":    unauthorized,
		"Status text": {status: http.StatusForbidden, body: `{"status_text":"UNAUTHORIZED"}`},
	}
	for name, rejection := range replies {
		t.Run(name, func(t *testing.T) {
			cloud := newFlakyCloud(t)
			for _, op := range allOperations() {
				cloud.reset(nil, []reply{rejection, ok})

				require.NoError(t, op.call(context.Background(), cloud.client(t)), op.name)

				assert.Equal(t, []string{"token-1", "token-2"}, cloud.seen().tokens, op.name)
				assert.Equal(t, cloud.seen().bodies[0], cloud.seen().bodies[1], op.name)

				cloud.reset(nil, []reply{rejection})

				err := op.call(context.Background(), cloud.client(t, withRetries()))

				require.Error(t, err, op.name)
				assert.Len(t, cloud.seen().methods, 2, op.name)
			}
		})
	}
}

func TestUnauthorizedDoesNotSpendRetries(t *testing.T) {
	cloud := newFlakyCloud(t)
	cloud.reset(nil, []reply{serverError, unauthorized, serverError, ok})

	_, err := cloud.client(t, withRetries()).Secrets.Get(context.Background(), "key")

	require.NoError(t, err)
	assert.Len(t, cloud.seen().methods, 4)
}

func TestKeystoneTokenIsNotReplaced(t *testing.T) {
	cloud := newFlakyCloud(t)
	cl := cloud.clientWith(t, &secretsmanager.AuthOpts{KeystoneToken: "token"},
		append(cloud.customURLs(), withRetries())...)
	cloud.reset(nil, []reply{unauthorized})

	_, err := cl.Secrets.Get(context.Background(), "key")

	require.ErrorIs(t, err, secretsmanagererrors.ErrAuthTokenUnathorized)
	assert.Len(t, cloud.seen().methods, 1)
	assert.Zero(t, cloud.seen().issued)
}

// The token is issued while looking up the address in the catalog or, with custom URLs,
// for the request itself. Both follow the policy, for any method.
func TestRetryTokenIssue(t *testing.T) {
	tests := map[string]struct {
		reply reply
		calls int
		err   error
	}{
		"429":                {throttled, allCalls, secretsmanagererrors.ErrTooManyRequestsText},
		"500":                {serverError, allCalls, secretsmanagererrors.ErrInternalErrorStatusText},
		"Dropped connection": {dropped, allCalls, secretsmanagererrors.ErrInternalAppError},
		"Truncated body":     {truncatedToken, allCalls, secretsmanagererrors.ErrInternalAppError},
		"401":                {unauthorized, 1, secretsmanagererrors.ErrInvalidCredentials},
		"400":                {reply{status: http.StatusBadRequest}, 1, secretsmanagererrors.ErrBadRequestStatusText},
		"403":                {reply{status: http.StatusForbidden}, 1, secretsmanagererrors.ErrForbiddenStatusText},
		"404":                {reply{status: http.StatusNotFound}, 1, secretsmanagererrors.ErrUnexpectedResponse},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cloud := newFlakyCloud(t)
			for path, options := range map[string][]secretsmanager.ClientOption{
				"catalog": nil, "custom URL": cloud.customURLs(),
			} {
				for _, op := range allOperations() {
					cloud.reset([]reply{test.reply}, nil)
					cl := cloud.client(t, append(options, withRetries())...)

					err := op.call(context.Background(), cl)

					require.ErrorIs(t, err, test.err, path+" "+op.name)
					assert.Equal(t, test.calls, cloud.seen().issued, path+" "+op.name)
					assert.Empty(t, cloud.seen().methods, path+" "+op.name)
				}
			}
		})
	}
}

func TestRetryTokenIssueSucceeds(t *testing.T) {
	cloud := newFlakyCloud(t)
	for name, options := range map[string][]secretsmanager.ClientOption{
		"catalog": nil, "custom URL": cloud.customURLs(),
	} {
		cloud.reset([]reply{throttled, dropped, ok}, nil)

		_, err := cloud.client(t, append(options, withRetries())...).
			Secrets.CreateVersion(context.Background(), "key", "value", true)

		require.NoError(t, err, name)
		assert.Equal(t, allCalls, cloud.seen().issued, name)
		assert.Len(t, cloud.seen().methods, 1, name)
	}
}

// countingTransport counts round trips of the default transport.
type countingTransport struct {
	mu    sync.Mutex
	calls int
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return (&http.Transport{DisableKeepAlives: true}).RoundTrip(r) //nolint:wrapcheck // Forward the error unchanged.
}

func TestNoRetryOfCertificateErrors(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	for name, authOpts := range map[string]*secretsmanager.AuthOpts{
		"API":      {KeystoneToken: "token"},
		"Keystone": {ServiceUserCredentials: serviceUser()},
	} {
		transport := &countingTransport{}
		cl, err := secretsmanager.New(
			secretsmanager.WithAuthOpts(authOpts),
			secretsmanager.WithCustomHTTPClient(&http.Client{Transport: transport}),
			secretsmanager.WithCustomURLSecrets(server.URL),
			secretsmanager.WithAuthURL(server.URL+"/v3"),
			withRetries(),
		)
		require.NoError(t, err)

		_, err = cl.Secrets.Get(context.Background(), "key")

		require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError, name)
		assert.Equal(t, 1, transport.calls, name)
	}
}

func TestDoneContextStopsRetries(t *testing.T) {
	hourly := secretsmanager.WithRetryPolicy(
		secretsmanager.RetryPolicy{MaxRetries: maxRetries, Interval: time.Hour},
	)

	t.Run("During the pause", func(t *testing.T) {
		for name, script := range map[string][2][]reply{
			"API":      {nil, {serverError}},
			"Keystone": {{serverError}, nil},
		} {
			cloud := newFlakyCloud(t)
			cloud.reset(script[0], script[1])
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()

			_, err := cloud.client(t, hourly).Secrets.Get(ctx, "key")

			require.ErrorIs(t, err, context.DeadlineExceeded, name)
			require.ErrorIs(t, err, secretsmanagererrors.ErrInternalErrorStatusText, name)
		}
	})
	t.Run("Before the retry", func(t *testing.T) {
		cloud := newFlakyCloud(t)
		ctx, cancel := context.WithCancel(context.Background())
		cloud.reset(nil, []reply{serverError})
		cloud.onAPICall = cancel

		_, err := cloud.client(t, withRetries()).Secrets.Get(ctx, "key")

		require.Error(t, err)
		assert.Len(t, cloud.seen().methods, 1)
	})
}

func TestNoRetryOfUnparsableAuthURL(t *testing.T) {
	for name, options := range map[string][]secretsmanager.ClientOption{
		"catalog": nil, "custom URL": {secretsmanager.WithCustomURLSecrets("https://custom.test/")},
	} {
		cl, err := secretsmanager.New(append(options,
			secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()}),
			secretsmanager.WithAuthURL("://keystone"),
			secretsmanager.WithRetryPolicy(secretsmanager.RetryPolicy{MaxRetries: maxRetries, Interval: time.Hour}),
		)...)
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		_, err = cl.Secrets.Get(ctx, "key")

		require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError, name)
		require.NotErrorIs(t, err, context.DeadlineExceeded, name)
	}
}
