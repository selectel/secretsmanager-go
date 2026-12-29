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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/certs"
	"github.com/selectel/secretsmanager-go/service/secrets"
)

const (
	defaultTokensURL = "https://cloud.api.selcloud.ru/identity/v3/auth/tokens" //nolint:gosec // Not a credential.
	testPassword     = "s3cr3t-password"
)

// fakeCloud is a transport that answers for both Keystone and the API without the network.
type fakeCloud struct {
	catalog        map[string]string // service type to public URL
	keystoneStatus int
	tokenRequests  []string
	apiRequests    []string
}

func (f *fakeCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	if r.Method == http.MethodPost && r.Header.Get("X-Auth-Token") == "" {
		f.tokenRequests = append(f.tokenRequests, r.URL.String())
		f.issueToken(w)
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

func (f *fakeCloud) issueToken(w http.ResponseWriter) {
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
	w.Header().Set("X-Subject-Token", "token")
	w.WriteHeader(http.StatusCreated)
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

// requireRequestsTo runs every operation and checks the URL prefix of the API request it sends.
func requireRequestsTo(
	t *testing.T, cloud *fakeCloud, cl *secretsmanager.Client, operations []operation, prefix string,
) {
	t.Helper()
	for _, op := range operations {
		cloud.apiRequests = nil
		require.NoError(t, op.call(context.Background(), cl), op.name)
		require.Len(t, cloud.apiRequests, 1, op.name)
		assert.Contains(t, cloud.apiRequests[0], " "+prefix, op.name)
	}
}

func TestNewServiceUserDoesNotUseNetwork(t *testing.T) {
	cloud := newFakeCloud()

	newClient(t, cloud, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()})

	require.Empty(t, cloud.tokenRequests)
	require.Empty(t, cloud.apiRequests)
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

func TestServiceUserAddressFromCatalog(t *testing.T) {
	cloud := newFakeCloud()
	cl := newClient(t, cloud, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()})

	requireRequestsTo(t, cloud, cl, secretOperations(), "https://catalog.test/secrets-manager/v1/")
	requireRequestsTo(t, cloud, cl, certificateOperations(), "https://catalog.test/certificate-manager/v1/cert")

	require.Equal(t, []string{defaultTokensURL}, cloud.tokenRequests)
}

func TestServiceUserAuthURL(t *testing.T) {
	for name, test := range map[string]struct {
		authURL string
		want    string
	}{
		"Custom": {authURL: "https://keystone.test/v3", want: "https://keystone.test/v3/auth/tokens"},
		"Empty":  {authURL: "", want: defaultTokensURL},
	} {
		t.Run(name, func(t *testing.T) {
			cloud := newFakeCloud()
			cl := newClient(t, cloud, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()},
				secretsmanager.WithAuthURL(test.authURL))

			_, err := cl.Secrets.List(context.Background())

			require.NoError(t, err)
			require.Equal(t, []string{test.want}, cloud.tokenRequests)
		})
	}
}

func TestCustomURLWinsOverCatalog(t *testing.T) {
	cloud := newFakeCloud()
	cl := newClient(t, cloud, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()},
		secretsmanager.WithCustomURLSecrets("https://custom.test/secrets/"),
		secretsmanager.WithCustomURLCertificates("https://custom.test/certificates/"),
	)

	requireRequestsTo(t, cloud, cl, secretOperations(), "https://custom.test/secrets/v1/")
	requireRequestsTo(t, cloud, cl, certificateOperations(), "https://custom.test/certificates/v1/cert")
}

func TestCustomURLOfOneService(t *testing.T) {
	cloud := newFakeCloud()
	cl := newClient(t, cloud, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()},
		secretsmanager.WithCustomURLSecrets("https://custom.test/secrets/"),
	)

	requireRequestsTo(t, cloud, cl, secretOperations(), "https://custom.test/secrets/v1/")
	requireRequestsTo(t, cloud, cl, certificateOperations(), "https://catalog.test/certificate-manager/v1/cert")
}

func TestKeystoneTokenDefaultURLs(t *testing.T) {
	cloud := newFakeCloud()
	cl := newClient(t, cloud, &secretsmanager.AuthOpts{KeystoneToken: "token"})

	requireRequestsTo(t, cloud, cl, secretOperations(), "https://cloud.api.selcloud.ru/secrets-manager/v1/")
	requireRequestsTo(t, cloud, cl, certificateOperations(),
		"https://cloud.api.selcloud.ru/certificate-manager/v1/cert")

	require.Empty(t, cloud.tokenRequests)
}

// An explicitly empty URL with a ready token keeps failing on the request itself.
func TestKeystoneTokenEmptyCustomURL(t *testing.T) {
	cl, err := secretsmanager.New(
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: "token"}),
		secretsmanager.WithCustomURLSecrets(""),
	)
	require.NoError(t, err)

	_, err = cl.Secrets.List(context.Background())

	require.ErrorIs(t, err, secretsmanagererrors.ErrInternalAppError)
}

func TestServiceUserAddressErrors(t *testing.T) {
	tests := map[string]struct {
		cloud *fakeCloud
		err   error
	}{
		"No service in the catalog": {
			cloud: &fakeCloud{},
			err:   secretsmanagererrors.ErrCannotFormatEndpoint,
		},
		"Rejected credentials": {
			cloud: &fakeCloud{keystoneStatus: http.StatusUnauthorized},
			err:   secretsmanagererrors.ErrInvalidCredentials,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cl := newClient(t, test.cloud, &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()})

			for _, op := range append(secretOperations(), certificateOperations()...) {
				err := op.call(context.Background(), cl)
				require.ErrorIs(t, err, test.err, op.name)
				assert.NotContains(t, err.Error(), testPassword, op.name)
			}

			require.Empty(t, test.cloud.apiRequests)
		})
	}
}
