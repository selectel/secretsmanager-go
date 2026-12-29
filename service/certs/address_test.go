package certs_test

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
	"github.com/selectel/secretsmanager-go/service/certs"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// serviceWithoutAddress has to look up the address in the catalog, and the catalog is empty.
func serviceWithoutAddress(t *testing.T) *certs.Service {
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
	return certs.New("", httpclient.New(a, httpClient))
}

func TestAddressError(t *testing.T) {
	ctx := context.Background()
	s := serviceWithoutAddress(t)
	id := testDummyID
	pem := certs.Pem{Certificates: []string{testDummyPEMCert}, PrivateKey: testDummyPEMPrivateKey}
	version := certs.UpdateCertificateVersionRequest{Pem: pem}

	var err error
	calls := map[string]func(){
		"List": func() { _, err = s.List(ctx) },
		"Get":  func() { _, err = s.Get(ctx, id) },
		"Create": func() {
			_, err = s.Create(ctx, certs.CreateCertificateRequest{Name: "name", Pem: pem})
		},
		"Delete":          func() { err = s.Delete(ctx, id) },
		"UpdateVersion":   func() { err = s.UpdateVersion(ctx, id, version) },
		"UpdateName":      func() { err = s.UpdateName(ctx, id, "name") },
		"GetPublicCerts":  func() { _, err = s.GetPublicCerts(ctx, id) },
		"GetPrivateKey":   func() { _, err = s.GetPrivateKey(ctx, id) },
		"GetPKCS12Bundle": func() { _, err = s.GetPKCS12Bundle(ctx, id) },
		"AddConsumers":    func() { err = s.AddConsumers(ctx, id, certs.AddConsumersRequest{}) },
		"RemoveConsumers": func() { err = s.RemoveConsumers(ctx, id, certs.RemoveConsumersRequest{}) },
		"UpdateConsumerMetadata": func() {
			err = s.UpdateConsumerMetadata(ctx, id, "type", "region", "consumer", nil)
		},
		"CreateVersion":         func() { _, err = s.CreateVersion(ctx, id, version, true) },
		"ActivateVersion":       func() { _, err = s.ActivateVersion(ctx, id, 1) },
		"GetVersion":            func() { _, err = s.GetVersion(ctx, id, 1) },
		"ListVersions":          func() { _, err = s.ListVersions(ctx, id) },
		"GetVersionPrivateKey":  func() { _, err = s.GetVersionPrivateKey(ctx, id, 1) },
		"GetVersionPublicCerts": func() { _, err = s.GetVersionPublicCerts(ctx, id, 1) },
		"GetVersionPKCS12Bundle": func() {
			_, err = s.GetVersionPKCS12Bundle(ctx, id, 1)
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err = nil

			call()

			require.ErrorIs(t, err, secretsmanagererrors.ErrCannotFormatEndpoint)
			assert.Contains(t, err.Error(), `service "certificate-manager"`)
		})
	}
}
