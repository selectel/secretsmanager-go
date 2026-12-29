package secrets_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
)

const (
	testDummyEndpoint = "http://example.com/"
	testDummyKey      = "dummy-secret"
)

// Define the suite, and absorb the built-in basic suite
// functionality from testify - including a T() method which
// returns the current testing context.
type SecretsSuite struct {
	suite.Suite
	service *secrets.Service
}

// Executes before each test case
// Make sure that same HTTPClient is set in both
// service & service mock before each test.
func (suite *SecretsSuite) SetupTest() {
	auth, err := auth.NewKeystoneTokenAuth("dummy", "", nil)
	suite.Require().NoError(err)

	httpClient := &http.Client{Timeout: 10 * time.Second}
	suite.service = secrets.New(
		testDummyEndpoint,
		httpclient.New(auth, httpClient),
	)
	// http client, on the basis of which
	// we will perform mocks during gock initialization.
	gock.InterceptClient(httpClient)
}

// Executes after each test case.
func (suite *SecretsSuite) TearDownTest() {
	// Verify that we don't have pending mocks
	suite.Require().True(gock.IsDone())
	// Flush pending mocks after test execution.
	gock.Off()

	suite.service = nil
}

// TestSuiteSecrets runs all suite tests.
func TestSuiteSecrets(t *testing.T) {
	suite.Run(t, new(SecretsSuite))
}

func (suite *SecretsSuite) TestList() {
	expectedSecrets := secrets.Secrets{
		Keys: []secrets.Key{
			{
				Metadata: secrets.SecretMetadata{
					CreatedAt:   "2023-12-26T09:48:01Z",
					Description: "Bla",
				},
				Name: "Bla",
				Type: "Secret",
			},
			{
				Metadata: secrets.SecretMetadata{
					CreatedAt:   "2007-12-26T09:48:01Z",
					Description: "IAM",
				},
				Name: "IAM",
				Type: "Secret",
			},
		},
	}

	// The API answers 404 for /v1 without a trailing slash, so it must be exact.
	gock.New(testDummyEndpoint).
		Get("/v1/$").
		MatchParam("list", "").
		Reply(http.StatusOK).
		File("./fixtures/secrets-response-data.json")

	ctx := context.Background()
	res, err := suite.service.List(ctx)
	suite.Require().NoError(err)

	suite.Equal(expectedSecrets, res)
}

func (suite *SecretsSuite) TestDelete() {
	tests := map[string]struct {
		key    string
		code   int
		expErr error
	}{
		"Successful deletion": {testDummyKey, http.StatusNoContent, nil},
		"Empty secret":        {"", http.StatusBadRequest, secretsmanagererrors.ErrEmptySecretName},
	}

	gock.New(testDummyEndpoint).
		Delete(testDummyKey).
		Reply(http.StatusOK)

	for name, test := range tests {
		suite.T().Run(name, func(t *testing.T) {
			ctx := context.Background()
			err := suite.service.Delete(ctx, test.key)

			suite.Require().ErrorIs(err, test.expErr)
		})
	}
}

func (suite *SecretsSuite) TestGet() {
	tests := map[string]struct {
		key       string
		expSecret secrets.Secret
		code      int
		expErr    error
	}{
		"Successful Get": {
			testDummyKey,
			secrets.Secret{
				Description: "dummy-description",
				Name:        testDummyKey,
				Version: secrets.SecretVersion{
					CreatedAt: "2023-12-26T09:48:01Z",
					Value:     "dmFsdWU=",
					VersionID: 0,
				},
			},
			http.StatusOK,
			nil,
		},
		"Empty Key": {
			"",
			secrets.Secret{},
			http.StatusInternalServerError,
			secretsmanagererrors.ErrEmptySecretName,
		},
	}

	gock.New(testDummyEndpoint).
		Get(testDummyKey).
		Reply(http.StatusOK).
		File("./fixtures/secret-response-data.json")

	for name, test := range tests {
		suite.T().Run(name, func(t *testing.T) {
			ctx := context.Background()
			got, err := suite.service.Get(ctx, test.key)

			suite.Require().ErrorIs(err, test.expErr)
			suite.Equal(test.expSecret, got)
		})
	}
}

func (suite *SecretsSuite) TestUpdate() {
	tests := map[string]struct {
		key       string
		expSecret secrets.UserSecret
		code      int
		expErr    error
	}{
		"Successful Update": {
			testDummyKey,
			secrets.UserSecret{
				Key:         testDummyKey,
				Description: "dummy-description",
			},
			http.StatusOK,
			nil,
		},
		"Empty Description": {
			testDummyKey,
			secrets.UserSecret{
				Key: testDummyKey,
			},
			http.StatusOK,
			nil,
		},
		"Empty Key": {
			"",
			secrets.UserSecret{
				Key:         "",
				Description: "dummy-description",
			},
			http.StatusInternalServerError,
			secretsmanagererrors.ErrEmptySecretName,
		},
	}

	gock.New(testDummyEndpoint).
		Put(testDummyKey).
		Reply(http.StatusOK)

	gock.New(testDummyEndpoint).
		Put("").
		Reply(http.StatusOK)

	for name, test := range tests {
		suite.T().Run(name, func(t *testing.T) {
			ctx := context.Background()
			err := suite.service.Update(ctx, test.expSecret)

			suite.Require().ErrorIs(err, test.expErr)
		})
	}
}

func (suite *SecretsSuite) TestCreate() {
	tests := map[string]struct {
		key       string
		expSecret secrets.UserSecret
		code      int
		expErr    error
	}{
		"Successful Create": {
			testDummyKey,
			secrets.UserSecret{
				Key:         testDummyKey,
				Description: "dummy-description",
				Value:       "dmFsdWU=",
			},
			http.StatusOK,
			nil,
		},
		"Empty Description": {
			testDummyKey,
			secrets.UserSecret{
				Key:   testDummyKey,
				Value: "dmFsdWU=",
			},
			http.StatusOK,
			nil,
		},
		"Empty Name": {
			"",
			secrets.UserSecret{
				Key:   "",
				Value: "dmFsdWU=",
			},
			http.StatusInternalServerError,
			secretsmanagererrors.ErrEmptySecretName,
		},
		"Empty Value": {
			testDummyKey,
			secrets.UserSecret{
				Key:   testDummyKey,
				Value: "",
			},
			http.StatusInternalServerError,
			secretsmanagererrors.ErrEmptySecretValue,
		},
	}

	gock.New(testDummyEndpoint).
		Post(testDummyKey).
		Reply(http.StatusOK)

	gock.New(testDummyEndpoint).
		Post("").
		Reply(http.StatusOK)

	for name, test := range tests {
		suite.T().Run(name, func(t *testing.T) {
			ctx := context.Background()
			err := suite.service.Create(ctx, test.expSecret)

			suite.Require().ErrorIs(err, test.expErr)
		})
	}
}

// newRecordingService returns a service that sends requests to a test server,
// which records them and replies with an empty JSON object.
func newRecordingService(t *testing.T, reqs *[]*http.Request, bodies *[]string) *secrets.Service {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		*reqs = append(*reqs, r)
		*bodies = append(*bodies, string(body))
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)

	a, err := auth.NewKeystoneTokenAuth("dummy", "", nil)
	require.NoError(t, err)

	return secrets.New(srv.URL+"/secrets-manager/", httpclient.New(a, srv.Client()))
}

func TestKeyIsEscapedInPath(t *testing.T) {
	tests := map[string]struct {
		key     string
		expPath string
	}{
		"Slash":            {"a/b", "/secrets-manager/v1/a%2Fb"},
		"Parent directory": {"../x", "/secrets-manager/v1/..%2Fx"},
		"Question mark":    {"a?b", "/secrets-manager/v1/a%3Fb"},
		"Space":            {"a b", "/secrets-manager/v1/a%20b"},
		"Regular name":     {"my-secret", "/secrets-manager/v1/my-secret"},
		"Percent sign":     {"100%", "/secrets-manager/v1/100%25"},
		"Escape sequence":  {"a%2Fb", "/secrets-manager/v1/a%252Fb"},
		"Hash":             {"a#b", "/secrets-manager/v1/a%23b"},
		"Non-ASCII":        {"секрет", "/secrets-manager/v1/%D1%81%D0%B5%D0%BA%D1%80%D0%B5%D1%82"},
	}

	methods := map[string]struct {
		httpMethod string
		call       func(s *secrets.Service, key string) error
	}{
		"Get": {http.MethodGet, func(s *secrets.Service, key string) error {
			return forwardErr2(s.Get(context.Background(), key))
		}},
		"Delete": {http.MethodDelete, func(s *secrets.Service, key string) error {
			return forwardErr(s.Delete(context.Background(), key))
		}},
		"Update": {http.MethodPut, func(s *secrets.Service, key string) error {
			return forwardErr(s.Update(context.Background(), secrets.UserSecret{Key: key, Description: "d"}))
		}},
		"Create": {http.MethodPost, func(s *secrets.Service, key string) error {
			return forwardErr(s.Create(context.Background(), secrets.UserSecret{Key: key, Value: "v"}))
		}},
	}

	for methodName, method := range methods {
		for name, test := range tests {
			t.Run(methodName+"/"+name, func(t *testing.T) {
				var reqs []*http.Request
				var bodies []string
				svc := newRecordingService(t, &reqs, &bodies)

				_ = method.call(svc, test.key)

				require.Len(t, reqs, 1)
				require.Equal(t, method.httpMethod, reqs[0].Method)
				require.Equal(t, test.expPath, reqs[0].URL.EscapedPath())
			})
		}
	}
}

func TestUpdateSendsOnlyDescription(t *testing.T) {
	tests := map[string]struct {
		usc     secrets.UserSecret
		expBody string
	}{
		"Description": {
			secrets.UserSecret{Key: testDummyKey, Description: "new description"},
			`{"description":"new description"}`,
		},
		"Value is ignored": {
			secrets.UserSecret{Key: testDummyKey, Description: "new description", Value: "dmFsdWU="},
			`{"description":"new description"}`,
		},
		"Empty description": {
			secrets.UserSecret{Key: testDummyKey},
			`{"description":""}`,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var reqs []*http.Request
			var bodies []string
			svc := newRecordingService(t, &reqs, &bodies)

			err := svc.Update(context.Background(), test.usc)

			require.NoError(t, err)
			require.Len(t, bodies, 1)
			require.JSONEq(t, test.expBody, bodies[0])
		})
	}
}

func TestDotSegmentKeysAreRejected(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(s *secrets.Service, key string) error{
		"Get": func(s *secrets.Service, key string) error {
			return forwardErr2(s.Get(ctx, key))
		},
		"Delete": func(s *secrets.Service, key string) error {
			return forwardErr(s.Delete(ctx, key))
		},
		"Update": func(s *secrets.Service, key string) error {
			return forwardErr(s.Update(ctx, secrets.UserSecret{Key: key, Description: "d"}))
		},
		"Create": func(s *secrets.Service, key string) error {
			return forwardErr(s.Create(ctx, secrets.UserSecret{Key: key, Value: "v"}))
		},
		"CreateVersion": func(s *secrets.Service, key string) error {
			return forwardErr2(s.CreateVersion(ctx, key, "v", false))
		},
		"ActivateVersion": func(s *secrets.Service, key string) error {
			return forwardErr2(s.ActivateVersion(ctx, key, 1))
		},
		"GetVersion": func(s *secrets.Service, key string) error {
			return forwardErr2(s.GetVersion(ctx, key, 1))
		},
		"ListVersions": func(s *secrets.Service, key string) error {
			return forwardErr2(s.ListVersions(ctx, key))
		},
	}

	for callName, call := range calls {
		for _, key := range []string{".", ".."} {
			t.Run(callName+"/"+key, func(t *testing.T) {
				var reqs []*http.Request
				var bodies []string
				svc := newRecordingService(t, &reqs, &bodies)

				err := call(svc, key)

				require.ErrorIs(t, err, secretsmanagererrors.ErrEmptySecretName)
				require.Empty(t, reqs)
			})
		}
	}
}

// forwardErr returns the error of a call under test so that errors.Is and errors.As still work on it.
func forwardErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("call under test: %w", err)
}

// forwardErr2 is forwardErr for calls that also return a value.
func forwardErr2[T any](_ T, err error) error {
	return forwardErr(err)
}
