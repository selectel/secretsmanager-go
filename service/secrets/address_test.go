package secrets_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// serviceWithoutAddress has to look up the address in the catalog, and the catalog is empty.
func serviceWithoutAddress(t *testing.T) *secrets.Service {
	t.Helper()
	httpClient := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != "http://keystone.test/v3/auth/tokens" {
			t.Errorf("unexpected request %s %s", req.Method, req.URL)
			return nil, errors.New("unexpected request")
		}
		body := io.NopCloser(strings.NewReader(`{"token":{}}`))
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	a, err := auth.NewKeystoneTokenAuth("dummy", "http://keystone.test/v3", httpClient)
	require.NoError(t, err)
	return secrets.New("", httpclient.New(a, httpClient))
}

func TestAddressError(t *testing.T) {
	ctx := context.Background()
	s := serviceWithoutAddress(t)
	secret := secrets.UserSecret{Key: testDummyKey, Value: "value"}

	var err error
	calls := map[string]func(){
		"List":            func() { _, err = s.List(ctx) },
		"Get":             func() { _, err = s.Get(ctx, testDummyKey) },
		"Create":          func() { err = s.Create(ctx, secret) },
		"Update":          func() { err = s.Update(ctx, secret) },
		"Delete":          func() { err = s.Delete(ctx, testDummyKey) },
		"CreateVersion":   func() { _, err = s.CreateVersion(ctx, testDummyKey, "value", true) },
		"ActivateVersion": func() { _, err = s.ActivateVersion(ctx, testDummyKey, 1) },
		"GetVersion":      func() { _, err = s.GetVersion(ctx, testDummyKey, 1) },
		"ListVersions":    func() { _, err = s.ListVersions(ctx, testDummyKey) },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err = nil

			call()

			require.ErrorIs(t, err, secretsmanagererrors.ErrCannotFormatEndpoint)
			assert.Contains(t, err.Error(), `service "secrets-manager"`)
		})
	}
}
