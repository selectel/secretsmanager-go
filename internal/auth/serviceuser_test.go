package auth_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const password = "s3cr3t-password"

type catalogEntry struct {
	Type      string            `json:"type"`
	Endpoints []catalogEndpoint `json:"endpoints"`
}

type catalogEndpoint struct {
	Interface string `json:"interface"`
	Region    string `json:"region"`
	URL       string `json:"url"`
}

// fakeKeystone answers POST /v3/auth/tokens like Keystone. Its fields are set before the first request.
type fakeKeystone struct {
	server  *httptest.Server
	calls   atomic.Int32
	ttl     time.Duration
	status  int
	catalog []catalogEntry
	gate    chan struct{} // when set, answers wait until it is closed
	request atomic.Value
}

func newFakeKeystone(t *testing.T) *fakeKeystone {
	t.Helper()
	ks := &fakeKeystone{ttl: time.Hour, status: http.StatusCreated}
	ks.server = httptest.NewServer(http.HandlerFunc(ks.serve))
	t.Cleanup(ks.server.Close)
	return ks
}

func (k *fakeKeystone) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v3/auth/tokens" {
		http.NotFound(w, r)
		return
	}
	n := k.calls.Add(1)
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	k.request.Store(body)
	if k.gate != nil {
		<-k.gate
	}
	if k.status != http.StatusCreated {
		w.WriteHeader(k.status)
		_, _ = w.Write([]byte("echo: " + password))
		return
	}
	w.Header().Set("X-Subject-Token", fmt.Sprintf("token-%d", n))
	w.WriteHeader(http.StatusCreated)
	err := json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
		"expires_at": time.Now().Add(k.ttl).UTC().Format("2006-01-02T15:04:05.000000Z"),
		"catalog":    k.catalog,
	}})
	if err != nil {
		panic(err)
	}
}

func (k *fakeKeystone) credentials() auth.Credentials {
	return auth.Credentials{
		AuthURL:   k.server.URL + "/v3/",
		AccountID: "123456",
		ProjectID: "project-1",
		Username:  "svc",
		Password:  password,
	}
}

func newServiceUser(t *testing.T, creds auth.Credentials, client *http.Client) auth.Type {
	t.Helper()
	a, err := auth.NewServiceUserAuth(creds, client)
	require.NoError(t, err)
	return a
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestServiceUserTokenRequest(t *testing.T) {
	ks := newFakeKeystone(t)

	token, err := newServiceUser(t, ks.credentials(), http.DefaultClient).Token(context.Background())

	require.NoError(t, err)
	assert.Equal(t, "token-1", token)
	body, err := json.Marshal(ks.request.Load())
	require.NoError(t, err)
	assert.JSONEq(t, `{"auth":{
		"identity":{"methods":["password"],"password":{"user":{
			"name":"svc","password":"s3cr3t-password","domain":{"name":"123456"}}}},
		"scope":{"project":{"id":"project-1"}}}}`, string(body))
}

func TestServiceUserRequiresAllCredentials(t *testing.T) {
	full := auth.Credentials{AuthURL: "a", AccountID: "b", ProjectID: "c", Username: "d", Password: "e"}
	for name, reset := range map[string]func(*auth.Credentials){
		"auth url": func(c *auth.Credentials) { c.AuthURL = "" },
		"account":  func(c *auth.Credentials) { c.AccountID = "" },
		"project":  func(c *auth.Credentials) { c.ProjectID = "" },
		"username": func(c *auth.Credentials) { c.Username = "" },
		"password": func(c *auth.Credentials) { c.Password = "" },
	} {
		t.Run(name, func(t *testing.T) {
			creds := full
			reset(&creds)

			_, err := auth.NewServiceUserAuth(creds, http.DefaultClient)

			require.ErrorIs(t, err, secretsmanagererrors.ErrClientNoAuthOpts)
		})
	}
}

func TestServiceUserTokenReuse(t *testing.T) {
	for name, test := range map[string]struct {
		ttl   time.Duration
		calls int32
	}{
		"more than five minutes left": {ttl: 6 * time.Minute, calls: 1},
		"five minutes or less left":   {ttl: 5 * time.Minute, calls: 2},
	} {
		t.Run(name, func(t *testing.T) {
			ks := newFakeKeystone(t)
			ks.ttl = test.ttl
			a := newServiceUser(t, ks.credentials(), http.DefaultClient)

			_, err := a.Token(context.Background())
			require.NoError(t, err)
			_, err = a.Token(context.Background())
			require.NoError(t, err)

			assert.Equal(t, test.calls, ks.calls.Load())
		})
	}
}

func TestServiceUserConcurrentCallsIssueOnce(t *testing.T) {
	ks := newFakeKeystone(t)
	ks.gate = make(chan struct{})
	a := newServiceUser(t, ks.credentials(), http.DefaultClient)

	var wg sync.WaitGroup
	tokens := make([]string, 20)
	errs := make([]error, len(tokens))
	for i := range tokens {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tokens[i], errs[i] = a.Token(context.Background())
		}(i)
	}
	require.Eventually(t, func() bool { return ks.calls.Load() == 1 }, time.Second, time.Millisecond)
	close(ks.gate)
	wg.Wait()

	for i := range tokens {
		require.NoError(t, errs[i])
		assert.Equal(t, "token-1", tokens[i])
	}
	assert.Equal(t, int32(1), ks.calls.Load())
}

func TestServiceUserCanceledCallerDoesNotAbortTheIssue(t *testing.T) {
	ks := newFakeKeystone(t)
	ks.gate = make(chan struct{})
	a := newServiceUser(t, ks.credentials(), http.DefaultClient)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := a.Token(ctx)
		first <- err
	}()
	require.Eventually(t, func() bool { return ks.calls.Load() == 1 }, time.Second, time.Millisecond)

	cancel()
	err := <-first
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)

	close(ks.gate)
	token, err := a.Token(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "token-1", token)
	assert.Equal(t, int32(1), ks.calls.Load())
}

func TestServiceUserIssueIsBounded(t *testing.T) {
	ks := newFakeKeystone(t)
	var left time.Duration
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if deadline, ok := r.Context().Deadline(); ok {
			left = time.Until(deadline)
		}
		return http.DefaultTransport.RoundTrip(r) //nolint:wrapcheck // Forward the transport error unchanged.
	})}

	_, err := newServiceUser(t, ks.credentials(), client).Token(context.Background())

	require.NoError(t, err)
	assert.InDelta(t, 120*time.Second, left, float64(5*time.Second))
}

func TestServiceUserInvalidate(t *testing.T) {
	ks := newFakeKeystone(t)
	a := newServiceUser(t, ks.credentials(), http.DefaultClient)

	old, err := a.Token(context.Background())
	require.NoError(t, err)

	assert.True(t, a.Invalidate(old))
	current, err := a.Token(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "token-2", current)

	// Another caller has already refreshed the token: a retry makes sense, the new token is kept.
	assert.True(t, a.Invalidate(old))
	token, err := a.Token(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "token-2", token)
	assert.Equal(t, int32(2), ks.calls.Load())
}

func TestServiceUserKeystoneStatus(t *testing.T) {
	for status, expErr := range map[int]error{
		http.StatusUnauthorized:       secretsmanagererrors.ErrInvalidCredentials,
		http.StatusForbidden:          secretsmanagererrors.ErrForbiddenStatusText,
		http.StatusNotFound:           secretsmanagererrors.ErrUnexpectedResponse,
		http.StatusTooManyRequests:    secretsmanagererrors.ErrTooManyRequestsText,
		http.StatusBadGateway:         secretsmanagererrors.ErrInternalErrorStatusText,
		http.StatusServiceUnavailable: secretsmanagererrors.ErrInternalErrorStatusText,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			ks := newFakeKeystone(t)
			ks.status = status
			a := newServiceUser(t, ks.credentials(), http.DefaultClient)

			_, err := a.Token(context.Background())

			require.ErrorIs(t, err, expErr)
			require.NotErrorIs(t, err, secretsmanagererrors.ErrAuthTokenUnathorized)
			// A 404 of Keystone must not read as a missing secret.
			require.NotErrorIs(t, err, secretsmanagererrors.ErrNotFoundStatusText)
			var smErr secretsmanagererrors.Error
			require.ErrorAs(t, err, &smErr)
			assert.Equal(t, expErr, smErr.Err)
			require.NoError(t, smErr.Cause)
			assert.Contains(t, smErr.Desc, fmt.Sprintf("HTTP status %d", status))
			assert.NotContains(t, err.Error(), password)

			// A failure is not cached and not retried by itself.
			_, err = a.Token(context.Background())
			require.Error(t, err)
			assert.Equal(t, int32(2), ks.calls.Load())
		})
	}
}

func TestServiceUserMalformedResponse(t *testing.T) {
	for name, test := range map[string]struct {
		token string
		body  string
	}{
		"no token header": {body: `{"token":{"expires_at":"2100-01-01T00:00:00Z"}}`},
		"not json":        {token: "leaked-token", body: "leaked-token"},
		"no expiry":       {token: "leaked-token", body: `{"token":{}}`},
		"bad expiry":      {token: "leaked-token", body: `{"token":{"expires_at":"leaked-token"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			ks := newFakeKeystone(t)
			ks.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Subject-Token", test.token)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(test.body))
			})

			_, err := newServiceUser(t, ks.credentials(), http.DefaultClient).Token(context.Background())

			require.ErrorIs(t, err, secretsmanagererrors.ErrCannotUnmarshalBody)
			assert.NotContains(t, err.Error(), "leaked-token")
		})
	}
}

func TestServiceUserBrokenResponseBody(t *testing.T) {
	ks := newFakeKeystone(t)
	ks.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The connection is closed before the announced length is sent.
		w.Header().Set("Content-Length", "1024")
		w.Header().Set("X-Subject-Token", "leaked-token")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":{`))
	})

	_, err := newServiceUser(t, ks.credentials(), http.DefaultClient).Token(context.Background())

	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	var smErr secretsmanagererrors.Error
	require.ErrorAs(t, err, &smErr)
	assert.Equal(t, secretsmanagererrors.ErrInternalAppError, smErr.Err)
	assert.Equal(t, io.ErrUnexpectedEOF, smErr.Cause)
	require.NotErrorIs(t, err, secretsmanagererrors.ErrCannotUnmarshalBody)
	assert.NotContains(t, err.Error(), "leaked-token")
}

func TestServiceUserCertificateError(t *testing.T) {
	ks := newFakeKeystone(t)
	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(ks.serve))
	tlsServer.StartTLS()
	t.Cleanup(tlsServer.Close)
	creds := ks.credentials()
	creds.AuthURL = tlsServer.URL + "/v3"

	_, err := newServiceUser(t, creds, &http.Client{}).Token(context.Background())

	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
	var certErr *tls.CertificateVerificationError
	require.ErrorAs(t, err, &certErr)
	assert.NotContains(t, err.Error(), password)

	// The client given to the constructor is the one that is used.
	_, err = newServiceUser(t, creds, tlsServer.Client()).Token(context.Background())
	require.NoError(t, err)
}

func publicEndpoints(serviceType string, urls ...string) catalogEntry {
	entry := catalogEntry{Type: serviceType}
	for i, u := range urls {
		entry.Endpoints = append(entry.Endpoints,
			catalogEndpoint{Interface: "public", Region: fmt.Sprintf("ru-%d", i), URL: u})
	}
	return entry
}

func TestServiceUserEndpoint(t *testing.T) {
	regions := make([]string, 13)
	for i := range regions {
		regions[i] = "https://cloud.api.selcloud.ru//secrets-manager/"
	}
	internal := publicEndpoints("certificate-manager", "https://example.com/certificate-manager")
	internal.Endpoints = append(internal.Endpoints,
		catalogEndpoint{Interface: "internal", Region: "ru-1", URL: "http://internal.local/"})

	ks := newFakeKeystone(t)
	ks.catalog = []catalogEntry{publicEndpoints("secrets-manager", regions...), internal}
	a := newServiceUser(t, ks.credentials(), http.DefaultClient)

	_, err := a.Token(context.Background())
	require.NoError(t, err)
	got, err := a.Endpoint(context.Background(), "secrets-manager")
	require.NoError(t, err)
	assert.Equal(t, "https://cloud.api.selcloud.ru/secrets-manager/", got)

	got, err = a.Endpoint(context.Background(), "certificate-manager")
	require.NoError(t, err)
	assert.Equal(t, "https://example.com/certificate-manager", got)
	assert.Equal(t, int32(1), ks.calls.Load())
}

func TestServiceUserEndpointError(t *testing.T) {
	for name, catalog := range map[string][]catalogEntry{
		"no entry": {publicEndpoints("other", "https://example.com/")},
		"no public url": {{
			Type:      "secrets-manager",
			Endpoints: []catalogEndpoint{{Interface: "admin", URL: "https://a/"}},
		}},
		"different urls": {publicEndpoints("secrets-manager",
			"https://a.example.com/", "https://b.example.com/")},
		"not an absolute url": {publicEndpoints("secrets-manager", "/secrets-manager/")},
	} {
		t.Run(name, func(t *testing.T) {
			ks := newFakeKeystone(t)
			ks.catalog = catalog

			a := newServiceUser(t, ks.credentials(), http.DefaultClient)

			_, err := a.Endpoint(context.Background(), "secrets-manager")

			require.ErrorIs(t, err, secretsmanagererrors.ErrCannotFormatEndpoint)
			assert.Contains(t, err.Error(), "secrets-manager")
			// Users of integrations cannot set the SDK options.
			assert.NotContains(t, err.Error(), "WithCustomURL")
		})
	}
}

func TestServiceUserEndpointKeystoneError(t *testing.T) {
	ks := newFakeKeystone(t)
	ks.status = http.StatusUnauthorized

	_, err := newServiceUser(t, ks.credentials(), http.DefaultClient).Endpoint(context.Background(), "secrets-manager")

	require.ErrorIs(t, err, secretsmanagererrors.ErrInvalidCredentials)
	assert.NotContains(t, err.Error(), password)
}

func TestKeystoneTokenAuth(t *testing.T) {
	a, err := auth.NewKeystoneTokenAuth("ready-token")
	require.NoError(t, err)

	token, err := a.Token(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ready-token", token)
	assert.False(t, a.Invalidate("ready-token"))

	_, err = a.Endpoint(context.Background(), "secrets-manager")
	require.ErrorIs(t, err, secretsmanagererrors.ErrCannotFormatEndpoint)
	assert.NotContains(t, err.Error(), "ready-token")
}

func TestTokenUnparsableAuthURL(t *testing.T) {
	a, err := auth.NewServiceUserAuth(auth.Credentials{
		AuthURL: "://keystone", AccountID: "1", ProjectID: "2", Username: "3", Password: password,
	}, http.DefaultClient)
	require.NoError(t, err)

	token, err := a.Token(context.Background())

	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
	// The url.Error tells the retries that another attempt cannot help.
	var urlErr *url.Error
	require.ErrorAs(t, err, &urlErr)
	assert.Equal(t, "parse", urlErr.Op)
	assert.NotContains(t, err.Error(), password)
	assert.Empty(t, token)
}
