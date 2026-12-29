package secretsmanager_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/certs"
	"github.com/selectel/secretsmanager-go/service/secrets"
)

const testPassword = "s3cr3t-password"

// fakeCloud is a transport that answers for both Keystone and the API without the network.
type fakeCloud struct {
	catalog        map[string]string // service type to public URL
	keystoneStatus int
	tokenRequests  []string // method and URL of the Keystone requests
	apiRequests    []string
}

func (f *fakeCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	if strings.HasSuffix(r.URL.Path, "/auth/tokens") {
		f.tokenRequests = append(f.tokenRequests, r.Method+" "+r.URL.String())
		f.answerKeystone(w, r)
	} else {
		f.apiRequests = append(f.apiRequests, r.Method+" "+r.URL.String())
		body := "{}"
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v1/certs") {
			body = "[]"
		}
		_, _ = io.WriteString(w, body)
	}
	return w.Result(), nil
}

// answerKeystone issues a token or, for a GET request, describes the token of the request.
func (f *fakeCloud) answerKeystone(w http.ResponseWriter, r *http.Request) {
	status := http.StatusCreated
	if r.Method == http.MethodGet {
		status = http.StatusOK
		if r.Header.Get("X-Auth-Token") != "token" || r.Header.Get("X-Subject-Token") != "token" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	if f.keystoneStatus != 0 {
		w.WriteHeader(f.keystoneStatus)
		return
	}
	catalog := []map[string]any{}
	for serviceType, url := range f.catalog {
		catalog = append(catalog, map[string]any{
			"type":      serviceType,
			"endpoints": []map[string]string{{"interface": "public", "url": url}},
		})
	}
	if r.Method == http.MethodPost {
		w.Header().Set("X-Subject-Token", "token")
	}
	w.WriteHeader(status)
	err := json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
		"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
		"catalog":    catalog,
	}})
	if err != nil {
		panic(err)
	}
}

func newFakeCloud() *fakeCloud {
	return &fakeCloud{catalog: map[string]string{
		"secrets-manager":     "https://catalog.test/secrets-manager/",
		"certificate-manager": "https://catalog.test/certificate-manager/",
	}}
}

func serviceUser() *secretsmanager.ServiceUserCredentials {
	return &secretsmanager.ServiceUserCredentials{
		AccountID: "123456",
		ProjectID: "project",
		Username:  "user",
		Password:  testPassword,
	}
}

func newClient(
	t *testing.T, cloud *fakeCloud, authOpts *secretsmanager.AuthOpts, options ...secretsmanager.ClientOption,
) *secretsmanager.Client {
	t.Helper()
	options = append(options,
		secretsmanager.WithAuthOpts(authOpts),
		secretsmanager.WithCustomHTTPClient(&http.Client{Transport: cloud}),
	)
	cl, err := secretsmanager.New(options...)
	require.NoError(t, err)
	return cl
}

type operation struct {
	name string
	call func(context.Context, *secretsmanager.Client) error
}

//nolint:wrapcheck // The operations forward the SDK errors under test unchanged.
func secretOperations() []operation {
	type cl = *secretsmanager.Client
	type ctx = context.Context
	usc := secrets.UserSecret{Key: "key", Value: "value"}
	return []operation{
		{"List", func(c ctx, s cl) error { _, err := s.Secrets.List(c); return err }},
		{"Get", func(c ctx, s cl) error { _, err := s.Secrets.Get(c, "key"); return err }},
		{"Create", func(c ctx, s cl) error { return s.Secrets.Create(c, usc) }},
		{"Update", func(c ctx, s cl) error { return s.Secrets.Update(c, usc) }},
		{"Delete", func(c ctx, s cl) error { return s.Secrets.Delete(c, "key") }},
		{"CreateVersion", func(c ctx, s cl) error {
			_, err := s.Secrets.CreateVersion(c, "key", "v", true)
			return err
		}},
		{"ActivateVersion", func(c ctx, s cl) error { _, err := s.Secrets.ActivateVersion(c, "key", 1); return err }},
		{"GetVersion", func(c ctx, s cl) error { _, err := s.Secrets.GetVersion(c, "key", 1); return err }},
		{"ListVersions", func(c ctx, s cl) error { _, err := s.Secrets.ListVersions(c, "key"); return err }},
	}
}

//nolint:wrapcheck // The operations forward the SDK errors under test unchanged.
func certificateOperations() []operation {
	type cl = *secretsmanager.Client
	type ctx = context.Context
	pem := certs.Pem{Certificates: []string{"cert"}, PrivateKey: "key"}
	version := certs.UpdateCertificateVersionRequest{Pem: pem}
	create := certs.CreateCertificateRequest{Name: "name", Pem: pem}
	add := certs.AddConsumersRequest{}
	remove := certs.RemoveConsumersRequest{}
	return []operation{
		{"List", func(c ctx, s cl) error { _, err := s.Certificates.List(c); return err }},
		{"Get", func(c ctx, s cl) error { _, err := s.Certificates.Get(c, "id"); return err }},
		{"Create", func(c ctx, s cl) error { _, err := s.Certificates.Create(c, create); return err }},
		{"Delete", func(c ctx, s cl) error { return s.Certificates.Delete(c, "id") }},
		{"UpdateVersion", func(c ctx, s cl) error { return s.Certificates.UpdateVersion(c, "id", version) }},
		{"UpdateName", func(c ctx, s cl) error { return s.Certificates.UpdateName(c, "id", "name") }},
		{"GetPublicCerts", func(c ctx, s cl) error { _, err := s.Certificates.GetPublicCerts(c, "id"); return err }},
		{"GetPrivateKey", func(c ctx, s cl) error { _, err := s.Certificates.GetPrivateKey(c, "id"); return err }},
		{"GetPKCS12Bundle", func(c ctx, s cl) error { _, err := s.Certificates.GetPKCS12Bundle(c, "id"); return err }},
		{"AddConsumers", func(c ctx, s cl) error { return s.Certificates.AddConsumers(c, "id", add) }},
		{"RemoveConsumers", func(c ctx, s cl) error { return s.Certificates.RemoveConsumers(c, "id", remove) }},
		{"UpdateConsumerMetadata", func(c ctx, s cl) error {
			return s.Certificates.UpdateConsumerMetadata(c, "id", "type", "region", "consumer", nil)
		}},
		{"CreateVersion", func(c ctx, s cl) error {
			_, err := s.Certificates.CreateVersion(c, "id", version, true)
			return err
		}},
		{"ActivateVersion", func(c ctx, s cl) error {
			_, err := s.Certificates.ActivateVersion(c, "id", 1)
			return err
		}},
		{"GetVersion", func(c ctx, s cl) error { _, err := s.Certificates.GetVersion(c, "id", 1); return err }},
		{"ListVersions", func(c ctx, s cl) error { _, err := s.Certificates.ListVersions(c, "id"); return err }},
		{"GetVersionPrivateKey", func(c ctx, s cl) error {
			_, err := s.Certificates.GetVersionPrivateKey(c, "id", 1)
			return err
		}},
		{"GetVersionPublicCerts", func(c ctx, s cl) error {
			_, err := s.Certificates.GetVersionPublicCerts(c, "id", 1)
			return err
		}},
		{"GetVersionPKCS12Bundle", func(c ctx, s cl) error {
			_, err := s.Certificates.GetVersionPKCS12Bundle(c, "id", 1)
			return err
		}},
	}
}

func TestNewInvalidServiceUser(t *testing.T) {
	with := func(change func(*secretsmanager.ServiceUserCredentials)) *secretsmanager.AuthOpts {
		user := serviceUser()
		change(user)
		return &secretsmanager.AuthOpts{ServiceUserCredentials: user}
	}
	tests := map[string]*secretsmanager.AuthOpts{
		"Both methods": {KeystoneToken: "token", ServiceUserCredentials: serviceUser()},
		"Token and empty": {
			KeystoneToken: "token", ServiceUserCredentials: &secretsmanager.ServiceUserCredentials{},
		},
		"Empty service user": {ServiceUserCredentials: &secretsmanager.ServiceUserCredentials{}},
		"No account ID":      with(func(u *secretsmanager.ServiceUserCredentials) { u.AccountID = "" }),
		"No project ID":      with(func(u *secretsmanager.ServiceUserCredentials) { u.ProjectID = "" }),
		"No username":        with(func(u *secretsmanager.ServiceUserCredentials) { u.Username = "" }),
		"No password":        with(func(u *secretsmanager.ServiceUserCredentials) { u.Password = "" }),
	}

	for name, authOpts := range tests {
		t.Run(name, func(t *testing.T) {
			cloud := newFakeCloud()

			cl, err := secretsmanager.New(
				secretsmanager.WithAuthOpts(authOpts),
				secretsmanager.WithCustomHTTPClient(&http.Client{Transport: cloud}),
			)

			require.ErrorIs(t, err, secretsmanagererrors.ErrClientNoAuthOpts)
			require.Nil(t, cl)
			var smErr secretsmanagererrors.Error
			require.ErrorAs(t, err, &smErr)
			require.NotEmpty(t, smErr.Desc)
			require.NotContains(t, err.Error(), testPassword)
			require.Empty(t, cloud.tokenRequests)
		})
	}
}
