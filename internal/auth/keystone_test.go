package auth_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const readyToken = "r3ady-token"

// authMethod is one way to make Keystone return the catalog.
type authMethod struct {
	new func(t *testing.T, creds auth.Credentials, client *http.Client) auth.Type
	// ask makes the request to Keystone, unless its answer is already kept.
	ask      func(ctx context.Context, a auth.Type) (string, error)
	answer   string // what ask returns on success
	rejected error  // the error when Keystone answers 401
}

func newReadyToken(t *testing.T, creds auth.Credentials, client *http.Client) auth.Type {
	t.Helper()
	a, err := auth.NewKeystoneTokenAuth(readyToken, creds.AuthURL, client)
	require.NoError(t, err)
	return a
}

func authMethods() map[string]authMethod {
	return map[string]authMethod{
		"service user": {
			new: newServiceUser,
			ask: func(ctx context.Context, a auth.Type) (string, error) {
				return a.Token(ctx) //nolint:wrapcheck // Forward the error under test unchanged.
			},
			answer:   "token-1",
			rejected: secretsmanagererrors.ErrInvalidCredentials,
		},
		"ready token": {
			new: newReadyToken,
			ask: func(ctx context.Context, a auth.Type) (string, error) {
				return a.Endpoint(ctx, "secrets-manager") //nolint:wrapcheck // Forward the error under test unchanged.
			},
			answer:   "https://example.com/secrets-manager/",
			rejected: secretsmanagererrors.ErrAuthTokenUnathorized,
		},
	}
}

// newKeystoneWithCatalog returns a fake that knows the address of the secrets.
func newKeystoneWithCatalog(t *testing.T) *fakeKeystone {
	t.Helper()
	ks := newFakeKeystone(t)
	ks.catalog = []catalogEntry{publicEndpoints("secrets-manager", "https://example.com/secrets-manager/")}
	return ks
}

func requireNoSecrets(t *testing.T, err error) {
	t.Helper()
	assert.NotContains(t, err.Error(), password)
	assert.NotContains(t, err.Error(), readyToken)
}

func TestConcurrentCallsAskKeystoneOnce(t *testing.T) {
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			ks := newKeystoneWithCatalog(t)
			ks.gate = make(chan struct{})
			a := method.new(t, ks.credentials(), http.DefaultClient)

			var wg sync.WaitGroup
			answers := make([]string, 20)
			errs := make([]error, len(answers))
			for i := range answers {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					answers[i], errs[i] = method.ask(context.Background(), a)
				}(i)
			}
			require.Eventually(t, func() bool { return ks.calls.Load() == 1 }, time.Second, time.Millisecond)
			close(ks.gate)
			wg.Wait()

			for i := range answers {
				require.NoError(t, errs[i])
				assert.Equal(t, method.answer, answers[i])
			}
			assert.Equal(t, int32(1), ks.calls.Load())
		})
	}
}

func TestCanceledCallerDoesNotAbortTheRequest(t *testing.T) {
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			ks := newKeystoneWithCatalog(t)
			ks.gate = make(chan struct{})
			a := method.new(t, ks.credentials(), http.DefaultClient)

			ctx, cancel := context.WithCancel(context.Background())
			first := make(chan error, 1)
			go func() {
				_, err := method.ask(ctx, a)
				first <- err
			}()
			require.Eventually(t, func() bool { return ks.calls.Load() == 1 }, time.Second, time.Millisecond)

			cancel()
			err := <-first
			require.ErrorIs(t, err, context.Canceled)
			require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)

			close(ks.gate)
			answer, err := method.ask(context.Background(), a)
			require.NoError(t, err)
			assert.Equal(t, method.answer, answer)
			assert.Equal(t, int32(1), ks.calls.Load())
		})
	}
}

func TestKeystoneRequestIsBounded(t *testing.T) {
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			ks := newKeystoneWithCatalog(t)
			var left time.Duration
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if deadline, ok := r.Context().Deadline(); ok {
					left = time.Until(deadline)
				}
				return http.DefaultTransport.RoundTrip(r) //nolint:wrapcheck // Forward the transport error unchanged.
			})}

			_, err := method.ask(context.Background(), method.new(t, ks.credentials(), client))

			require.NoError(t, err)

			assert.InDelta(t, 120*time.Second, left, float64(5*time.Second))
		})
	}
}

func TestKeystoneStatus(t *testing.T) {
	for methodName, method := range authMethods() {
		for status, expErr := range map[int]error{
			http.StatusUnauthorized:       method.rejected,
			http.StatusForbidden:          secretsmanagererrors.ErrForbiddenStatusText,
			http.StatusNotFound:           secretsmanagererrors.ErrUnexpectedResponse,
			http.StatusTooManyRequests:    secretsmanagererrors.ErrTooManyRequestsText,
			http.StatusBadGateway:         secretsmanagererrors.ErrInternalErrorStatusText,
			http.StatusServiceUnavailable: secretsmanagererrors.ErrInternalErrorStatusText,
		} {
			t.Run(methodName+", "+http.StatusText(status), func(t *testing.T) {
				ks := newFakeKeystone(t)
				ks.status = status
				a := method.new(t, ks.credentials(), http.DefaultClient)

				_, err := method.ask(context.Background(), a)

				require.ErrorIs(t, err, expErr)
				// A 404 of Keystone must not read as a missing secret.
				require.NotErrorIs(t, err, secretsmanagererrors.ErrNotFoundStatusText)
				var smErr secretsmanagererrors.Error
				require.ErrorAs(t, err, &smErr)
				assert.Equal(t, expErr, smErr.Err)
				require.NoError(t, smErr.Cause)
				assert.Contains(t, smErr.Desc, fmt.Sprintf("HTTP status %d", status))
				requireNoSecrets(t, err)

				// A failure is not cached and not retried by itself.
				_, err = method.ask(context.Background(), a)
				require.Error(t, err)
				assert.Equal(t, int32(2), ks.calls.Load())
			})
		}
	}
}

func TestKeystoneBrokenResponseBody(t *testing.T) {
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			ks := newFakeKeystone(t)
			ks.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// The connection is closed before the announced length is sent.
				w.Header().Set("Content-Length", "1024")
				w.Header().Set("X-Subject-Token", "leaked-token")
				if r.Method == http.MethodPost {
					w.WriteHeader(http.StatusCreated)
				}
				_, _ = w.Write([]byte(`{"token":{`))
			})

			_, err := method.ask(context.Background(), method.new(t, ks.credentials(), http.DefaultClient))

			require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			var smErr secretsmanagererrors.Error
			require.ErrorAs(t, err, &smErr)
			assert.Equal(t, secretsmanagererrors.ErrInternalAppError, smErr.Err)
			assert.Equal(t, io.ErrUnexpectedEOF, smErr.Cause)
			require.NotErrorIs(t, err, secretsmanagererrors.ErrCannotUnmarshalBody)
			assert.NotContains(t, err.Error(), "leaked-token")
			requireNoSecrets(t, err)
		})
	}
}

func TestUnparsableAuthURL(t *testing.T) {
	creds := auth.Credentials{
		AuthURL: "://keystone", AccountID: "1", ProjectID: "2", Username: "3", Password: password,
	}
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			answer, err := method.ask(context.Background(), method.new(t, creds, http.DefaultClient))

			require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
			// The url.Error tells the retries that another attempt cannot help.
			var urlErr *url.Error
			require.ErrorAs(t, err, &urlErr)
			assert.Equal(t, "parse", urlErr.Op)
			requireNoSecrets(t, err)
			assert.Empty(t, answer)
		})
	}
}

func TestReadyTokenRequiresToken(t *testing.T) {
	_, err := auth.NewKeystoneTokenAuth("", "https://keystone.test/v3", http.DefaultClient)

	require.ErrorIs(t, err, secretsmanagererrors.ErrClientNoAuthOpts)
}

func TestReadyTokenCatalog(t *testing.T) {
	ks := newKeystoneWithCatalog(t)
	a := newReadyToken(t, ks.credentials(), http.DefaultClient)

	token, err := a.Token(context.Background())
	require.NoError(t, err)
	assert.Equal(t, readyToken, token)
	assert.Zero(t, ks.calls.Load(), "the token itself needs no request")

	for range [3]struct{}{} {
		got, err := a.Endpoint(context.Background(), "secrets-manager")
		require.NoError(t, err)
		assert.Equal(t, "https://example.com/secrets-manager/", got)
	}
	_, err = a.Endpoint(context.Background(), "certificate-manager")
	require.ErrorIs(t, err, secretsmanagererrors.ErrCannotFormatEndpoint)
	assert.Equal(t, int32(1), ks.calls.Load())

	headers, ok := ks.headers.Load().(http.Header)
	require.True(t, ok)
	assert.Equal(t, readyToken, headers.Get("X-Auth-Token"))
	assert.Equal(t, readyToken, headers.Get("X-Subject-Token"))

	assert.False(t, a.Invalidate(readyToken))
}

func TestReadyTokenWithoutCatalog(t *testing.T) {
	ks := newFakeKeystone(t)

	_, err := newReadyToken(t, ks.credentials(), http.DefaultClient).Endpoint(context.Background(), "secrets-manager")

	require.ErrorIs(t, err, secretsmanagererrors.ErrCannotFormatEndpoint)
	requireNoSecrets(t, err)
}

func TestReadyTokenMalformedResponse(t *testing.T) {
	ks := newFakeKeystone(t)
	ks.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(readyToken))
	})

	_, err := newReadyToken(t, ks.credentials(), http.DefaultClient).Endpoint(context.Background(), "secrets-manager")

	require.ErrorIs(t, err, secretsmanagererrors.ErrCannotUnmarshalBody)
	requireNoSecrets(t, err)
}

// The transport rejects such a token, and its error must not repeat it.
func TestReadyTokenUnusableAsHeader(t *testing.T) {
	ks := newFakeKeystone(t)
	a, err := auth.NewKeystoneTokenAuth(readyToken+"\n", ks.credentials().AuthURL, http.DefaultClient)
	require.NoError(t, err)

	_, err = a.Endpoint(context.Background(), "secrets-manager")

	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
	requireNoSecrets(t, err)
}
