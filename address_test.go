package secretsmanager_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const defaultTokensURL = "https://cloud.api.selcloud.ru/identity/v3/auth/tokens" //nolint:gosec // Not a credential.

// authMethod is what differs between the authentication methods.
type authMethod struct {
	authOpts       func() *secretsmanager.AuthOpts
	keystoneMethod string // method of the request that returns the catalog
	rejected       error  // the error when Keystone answers 401
}

func authMethods() map[string]authMethod {
	return map[string]authMethod{
		"Service user": {
			authOpts: func() *secretsmanager.AuthOpts {
				return &secretsmanager.AuthOpts{ServiceUserCredentials: serviceUser()}
			},
			keystoneMethod: http.MethodPost,
			rejected:       secretsmanagererrors.ErrInvalidCredentials,
		},
		"Keystone token": {
			authOpts: func() *secretsmanager.AuthOpts {
				return &secretsmanager.AuthOpts{KeystoneToken: "token"}
			},
			keystoneMethod: http.MethodGet,
			rejected:       secretsmanagererrors.ErrAuthTokenUnathorized,
		},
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

func TestNewDoesNotUseNetwork(t *testing.T) {
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			cloud := newFakeCloud()

			newClient(t, cloud, method.authOpts())

			require.Empty(t, cloud.tokenRequests)
			require.Empty(t, cloud.apiRequests)
		})
	}
}

// Every address comes from the option, if it is set, and from the catalog otherwise.
// The catalog takes one Keystone request.
func TestAddresses(t *testing.T) {
	const (
		catalogSecrets      = "https://catalog.test/secrets-manager/v1/" //nolint:gosec // Not a credential.
		catalogCertificates = "https://catalog.test/certificate-manager/v1/cert"
		customSecrets       = "https://custom.test/secrets/v1/" //nolint:gosec // Not a credential.
		customCertificates  = "https://custom.test/certificates/v1/cert"
	)
	withSecrets := secretsmanager.WithCustomURLSecrets("https://custom.test/secrets/")
	withCertificates := secretsmanager.WithCustomURLCertificates("https://custom.test/certificates/")

	tests := map[string]struct {
		options      []secretsmanager.ClientOption
		secrets      string
		certificates string
		tokensURL    string // where the catalog is asked for
	}{
		"Catalog": {
			secrets: catalogSecrets, certificates: catalogCertificates, tokensURL: defaultTokensURL,
		},
		"Empty custom URLs": {
			options: []secretsmanager.ClientOption{
				secretsmanager.WithCustomURLSecrets(""), secretsmanager.WithCustomURLCertificates(""),
			},
			secrets: catalogSecrets, certificates: catalogCertificates, tokensURL: defaultTokensURL,
		},
		"Custom secrets URL": {
			options: []secretsmanager.ClientOption{withSecrets},
			secrets: customSecrets, certificates: catalogCertificates, tokensURL: defaultTokensURL,
		},
		"Custom certificates URL": {
			options: []secretsmanager.ClientOption{withCertificates},
			secrets: catalogSecrets, certificates: customCertificates, tokensURL: defaultTokensURL,
		},
		"Custom Keystone URL": {
			options: []secretsmanager.ClientOption{secretsmanager.WithAuthURL("https://keystone.test/v3/")},
			secrets: catalogSecrets, certificates: catalogCertificates,
			tokensURL: "https://keystone.test/v3/auth/tokens",
		},
		"Empty Keystone URL": {
			options: []secretsmanager.ClientOption{secretsmanager.WithAuthURL("")},
			secrets: catalogSecrets, certificates: catalogCertificates, tokensURL: defaultTokensURL,
		},
	}

	for methodName, method := range authMethods() {
		for name, test := range tests {
			t.Run(methodName+", "+name, func(t *testing.T) {
				cloud := newFakeCloud()
				cl := newClient(t, cloud, method.authOpts(), test.options...)

				requireRequestsTo(t, cloud, cl, secretOperations(), test.secrets)
				requireRequestsTo(t, cloud, cl, certificateOperations(), test.certificates)

				require.Equal(t, []string{method.keystoneMethod + " " + test.tokensURL}, cloud.tokenRequests)
			})
		}
	}
}

// With both custom URLs the catalog is not needed, so a ready token never goes to Keystone.
func TestBothCustomURLs(t *testing.T) {
	for name, method := range authMethods() {
		t.Run(name, func(t *testing.T) {
			cloud := newFakeCloud()
			cl := newClient(t, cloud, method.authOpts(),
				secretsmanager.WithCustomURLSecrets("https://custom.test/secrets/"),
				secretsmanager.WithCustomURLCertificates("https://custom.test/certificates/"),
			)

			requireRequestsTo(t, cloud, cl, secretOperations(), "https://custom.test/secrets/v1/")
			requireRequestsTo(t, cloud, cl, certificateOperations(), "https://custom.test/certificates/v1/cert")

			if method.keystoneMethod == http.MethodGet {
				require.Empty(t, cloud.tokenRequests)
				return
			}
			// A service user still needs a token.
			require.Equal(t, []string{"POST " + defaultTokensURL}, cloud.tokenRequests)
		})
	}
}

func TestAddressErrors(t *testing.T) {
	for methodName, method := range authMethods() {
		tests := map[string]struct {
			cloud *fakeCloud
			err   error
		}{
			"No service in the catalog": {
				cloud: &fakeCloud{},
				err:   secretsmanagererrors.ErrCannotFormatEndpoint,
			},
			"Rejected by Keystone": {
				cloud: &fakeCloud{keystoneStatus: http.StatusUnauthorized},
				err:   method.rejected,
			},
		}

		for name, test := range tests {
			t.Run(methodName+", "+name, func(t *testing.T) {
				cl := newClient(t, test.cloud, method.authOpts())

				for _, op := range append(secretOperations(), certificateOperations()...) {
					err := op.call(context.Background(), cl)
					require.ErrorIs(t, err, test.err, op.name)
					assert.NotContains(t, err.Error(), testPassword, op.name)
				}

				require.Empty(t, test.cloud.apiRequests)
			})
		}
	}
}
