package secretsmanager

import (
	"net/http"
	"time"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/internal/retry"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/certs"
	"github.com/selectel/secretsmanager-go/service/secrets"
)

const (
	// URL for working with secrets.
	defaultAPIURLSecrets = "https://cloud.api.selcloud.ru/secrets-manager/" //nolint:gosec

	// URL for working with certificates.
	defaultAPIURLUserCertificates = "https://cloud.api.selcloud.ru/certificate-manager/"

	// Keystone URL that issues tokens for a service user.
	defaultAuthURL = "https://cloud.api.selcloud.ru/identity/v3"
)

// Client — implements operations to work with the Secrets Manager API.
type Client struct {
	Secrets      *secrets.Service
	Certificates *certs.Service
	cfg          *config
}

type ClientOption func(*Client)

// ServiceUserCredentials are the credentials of a service user. The client issues
// project scoped Keystone tokens for it and renews them before they expire.
type ServiceUserCredentials struct {
	AccountID string
	ProjectID string
	Username  string
	Password  string
}

// AuthOpts is a helper structure used during client initialization.
// Exactly one of the authentication methods must be set.
type AuthOpts struct {
	// KeystoneToken is a ready token, the client cannot renew it.
	KeystoneToken string
	// ServiceUserCredentials makes the client issue tokens itself and take the addresses
	// of the services from the Keystone catalog.
	ServiceUserCredentials *ServiceUserCredentials
}

// WithAuthOpts is a functional parameter for SecretsManagerClient, used to set on of implementations of AuthType.
func WithAuthOpts(authOpts *AuthOpts) ClientOption {
	return func(c *Client) {
		c.cfg.authOpts = authOpts
	}
}

// WithAuthURL sets the Keystone URL instead of https://cloud.api.selcloud.ru/identity/v3.
// An empty URL is the same as no option.
func WithAuthURL(url string) ClientOption {
	return func(c *Client) {
		c.cfg.authURL = url
	}
}

// WithCustomURLSecrets sets the URL of the secrets API instead of the one
// from the Keystone catalog (ServiceUserCredentials) or the default one (KeystoneToken).
// With ServiceUserCredentials an empty URL is the same as no option: the catalog is used.
func WithCustomURLSecrets(url string) ClientOption {
	return func(c *Client) {
		c.cfg.customURLSecrets = &url
	}
}

// WithCustomURLCertificates sets the URL of the certificates API instead of the one
// from the Keystone catalog (ServiceUserCredentials) or the default one (KeystoneToken).
// With ServiceUserCredentials an empty URL is the same as no option: the catalog is used.
func WithCustomURLCertificates(url string) ClientOption {
	return func(c *Client) {
		c.cfg.customURLCertificates = &url
	}
}

func WithCustomHTTPClient(customHTTPClient *http.Client) ClientOption {
	return func(c *Client) {
		c.cfg.customHTTPClient = customHTTPClient
	}
}

// RetryPolicy tells how to repeat what failed with a transient error.
type RetryPolicy struct {
	// MaxRetries is the number of retries after the first attempt, separately for the lookup
	// of an address in the Keystone catalog and for the request itself,
	// so one call may make up to MaxRetries retries for each.
	MaxRetries int
	// Interval is the pause before a retry.
	Interval time.Duration
}

// WithRetryPolicy makes the client repeat token and API requests that failed with a transient
// error: throttling, a server error or a network error, except certificate errors and any TLS alert
// sent by the server. A POST or PATCH API request is repeated only when it is throttled. There are
// no such retries without this option.
func WithRetryPolicy(policy RetryPolicy) ClientOption {
	return func(c *Client) {
		c.cfg.retryPolicy = policy
	}
}

type config struct {
	retryPolicy RetryPolicy

	// Keystone URL set by the option, empty if not set.
	authURL string

	// URLs set by the options, nil if not set.
	customURLSecrets      *string
	customURLCertificates *string

	// AuthOpts contains data to authenticate against Selectel Secrets Manager API.
	authOpts         *AuthOpts
	customHTTPClient *http.Client
}

// apiURL returns the custom URL if it is set and the fallback otherwise.
func apiURL(custom *string, fallback string) string {
	if custom != nil {
		return *custom
	}
	return fallback
}

func New(options ...ClientOption) (*Client, error) {
	cl := &Client{
		cfg: &config{},
	}

	for _, option := range options {
		option(cl)
	}

	policy := cl.cfg.retryPolicy
	if policy.MaxRetries < 0 || policy.Interval < 0 {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrBadRequestStatusText,
			Desc: "MaxRetries and Interval of RetryPolicy must not be negative",
		}
	}

	// Tokens of a service user are requested with the same HTTP client as the API.
	client := cl.cfg.customHTTPClient
	if client == nil {
		client = httpclient.NewDefaultClient()
	}

	authURL := cl.cfg.authURL
	if authURL == "" {
		authURL = defaultAuthURL
	}
	auth, err := newAuth(cl.cfg.authOpts, authURL, client)
	if err != nil {
		return nil, err
	}
	httpClient := httpclient.New(auth, client)
	httpClient.Retry = retry.Policy(cl.cfg.retryPolicy)

	fallbackSecrets, fallbackCertificates := defaultAPIURLSecrets, defaultAPIURLUserCertificates
	if cl.cfg.authOpts.ServiceUserCredentials != nil {
		// An empty URL is looked up in the catalog when a request is made.
		httpClient.URLsFromCatalog = true
		fallbackSecrets, fallbackCertificates = "", ""
	}

	cl.Secrets = secrets.New(apiURL(cl.cfg.customURLSecrets, fallbackSecrets), httpClient)
	cl.Certificates = certs.New(apiURL(cl.cfg.customURLCertificates, fallbackCertificates), httpClient)

	return cl, nil
}

// newAuth — is a helper func, that checks if any of AuthOpts are passed into client
// and depending on given smcl.authOpts, decide which independent supported auth.Type to set.
func newAuth(authOpts *AuthOpts, authURL string, httpClient *http.Client) (auth.Type, error) {
	if authOpts == nil {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrClientNoAuthOpts,
			Desc: "provided AuthOpts is empty",
		}
	}

	if authOpts.ServiceUserCredentials != nil {
		if authOpts.KeystoneToken != "" {
			return nil, secretsmanagererrors.Error{
				Err:  secretsmanagererrors.ErrClientNoAuthOpts,
				Desc: "set either KeystoneToken or ServiceUserCredentials in AuthOpts, not both",
			}
		}
		return newServiceUserAuth(*authOpts.ServiceUserCredentials, authURL, httpClient)
	}

	var authType auth.Type
	if len(authOpts.KeystoneToken) > 0 {
		ksta, err := auth.NewKeystoneTokenAuth(authOpts.KeystoneToken)
		if err != nil {
			return nil, secretsmanagererrors.Error{
				Err:  err,
				Desc: err.Error(),
			}
		}
		authType = ksta
	}

	if authType == nil {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrClientNoAuthOpts,
			Desc: "no supported authentication option is set in AuthOpts",
		}
	}

	return authType, nil
}

func newServiceUserAuth(
	user ServiceUserCredentials, authURL string, httpClient *http.Client,
) (auth.Type, error) {
	authType, err := auth.NewServiceUserAuth(auth.Credentials{
		AuthURL:   authURL,
		AccountID: user.AccountID,
		ProjectID: user.ProjectID,
		Username:  user.Username,
		Password:  user.Password,
	}, httpClient)
	if err != nil {
		return nil, err //nolint:wrapcheck // NewServiceUserAuth already returns the SDK error.
	}
	return authType, nil
}
