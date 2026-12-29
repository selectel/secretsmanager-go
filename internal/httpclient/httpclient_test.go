package httpclient_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

type backendErrorTest struct {
	code        int
	contentType string
	body        string
	expErr      error
	expDesc     []string
	// unexpected marks a response that is not an answer of the API.
	unexpected bool
}

var backendErrorTests = map[string]backendErrorTest{
	"Known status text": {
		code:        http.StatusNotFound,
		contentType: "application/json",
		body:        `{"status_text":"NOT_FOUND","error_text":"secret not found"}`,
		expErr:      secretsmanagererrors.ErrNotFoundStatusText,
		expDesc:     []string{"secret not found"},
	},
	"Unauthorized status text": {
		code:        http.StatusForbidden,
		contentType: "application/json",
		body:        `{"status_text":"UNAUTHORIZED","error_text":"no access"}`,
		expErr:      secretsmanagererrors.ErrUnauthorizedStatusText,
		expDesc:     []string{"no access"},
	},
	"Unknown status text": {
		code:        http.StatusTeapot,
		contentType: "application/json",
		body:        `{"status_text":"SOME_NEW_STATUS","error_text":"some details"}`,
		expErr:      secretsmanagererrors.ErrUnknown,
		expDesc:     []string{"SOME_NEW_STATUS", "some details"},
	},
	"Plain text not found": {
		unexpected:  true,
		code:        http.StatusNotFound,
		contentType: "text/plain",
		body:        "404 page not found\n",
		expErr:      secretsmanagererrors.ErrNotFoundStatusText,
		expDesc:     []string{"404", "404 page not found"},
	},
	"Plain text bad gateway": {
		unexpected:  true,
		code:        http.StatusBadGateway,
		contentType: "text/html",
		body:        "<html>Bad Gateway</html>",
		expErr:      secretsmanagererrors.ErrInternalErrorStatusText,
		expDesc:     []string{"502", "Bad Gateway"},
	},
	"Plain text service unavailable": {
		unexpected: true,
		code:       http.StatusServiceUnavailable,
		expErr:     secretsmanagererrors.ErrInternalErrorStatusText,
		expDesc:    []string{"503"},
	},
	"Plain text too many requests": {
		unexpected: true,
		code:       http.StatusTooManyRequests,
		body:       "slow down",
		expErr:     secretsmanagererrors.ErrTooManyRequestsText,
		expDesc:    []string{"429", "slow down"},
	},
	"Plain text forbidden": {
		unexpected: true,
		code:       http.StatusForbidden,
		body:       "denied",
		expErr:     secretsmanagererrors.ErrForbiddenStatusText,
		expDesc:    []string{"403", "denied"},
	},
	"Plain text conflict": {
		unexpected: true,
		code:       http.StatusConflict,
		body:       "exists",
		expErr:     secretsmanagererrors.ErrConflictStatusText,
		expDesc:    []string{"409", "exists"},
	},
	"Plain text bad request": {
		unexpected: true,
		code:       http.StatusBadRequest,
		body:       "bad",
		expErr:     secretsmanagererrors.ErrBadRequestStatusText,
		expDesc:    []string{"400", "bad"},
	},
	"Plain text method not allowed": {
		unexpected: true,
		code:       http.StatusMethodNotAllowed,
		body:       "no",
		expErr:     secretsmanagererrors.ErrMethodNotAllowed,
		expDesc:    []string{"405", "no"},
	},
	"Plain text unmapped code": {
		unexpected: true,
		code:       http.StatusTeapot,
		body:       "tea",
		expErr:     secretsmanagererrors.ErrUnknown,
		expDesc:    []string{"418", "tea"},
	},
	"JSON of another schema": {
		unexpected:  true,
		code:        http.StatusNotFound,
		contentType: "application/json",
		body:        `{"message":"no such route"}`,
		expErr:      secretsmanagererrors.ErrNotFoundStatusText,
		expDesc:     []string{"404", "no such route"},
	},
	"Long body is truncated": {
		unexpected: true,
		code:       http.StatusBadGateway,
		body:       strings.Repeat("x", 10000),
		expErr:     secretsmanagererrors.ErrInternalErrorStatusText,
		expDesc:    []string{"502"},
	},
	"Empty not found": {
		unexpected: true,
		code:       http.StatusNotFound,
		expErr:     secretsmanagererrors.ErrNotFoundStatusText,
		expDesc:    []string{"404"},
	},
	"Unauthorized token": {
		code:    http.StatusUnauthorized,
		body:    "unauthorized",
		expErr:  secretsmanagererrors.ErrAuthTokenUnathorized,
		expDesc: []string{secretsmanagererrors.AuthErrorCode},
	},
}

func doBackendRequest(t *testing.T, test backendErrorTest) error {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if test.contentType != "" {
			w.Header().Set("Content-Type", test.contentType)
		}
		w.WriteHeader(test.code)
		_, _ = w.Write([]byte(test.body))
	}))
	defer srv.Close()

	a, err := auth.NewKeystoneTokenAuth("dummy", "", nil)
	require.NoError(t, err)
	cl := httpclient.New(a, srv.Client())

	_, err = cl.DoRequest(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		return fmt.Errorf("do request: %w", err)
	}
	return nil
}

func TestDoRequestBackendError(t *testing.T) {
	for name, test := range backendErrorTests {
		t.Run(name, func(t *testing.T) {
			err := doBackendRequest(t, test)

			require.ErrorIs(t, err, test.expErr)
			require.Equal(t, test.unexpected, errors.Is(err, secretsmanagererrors.ErrUnexpectedResponse))
			var smErr secretsmanagererrors.Error
			require.ErrorAs(t, err, &smErr)
			// Comparing Err with == or switching on it works as in v0.4.0.
			require.Same(t, test.expErr, smErr.Err)
			if test.unexpected {
				require.Equal(t, secretsmanagererrors.ErrUnexpectedResponse, smErr.Cause)
			} else {
				require.NoError(t, smErr.Cause)
			}
			for _, s := range test.expDesc {
				require.Contains(t, smErr.Desc, s)
			}
			require.Less(t, len(smErr.Desc), 1000)
		})
	}
}

// The text of the error is what v0.4.0 returned: the unexpected response is seen
// only in Cause and by errors.Is and errors.As.
func TestDoRequestUnexpectedResponseKeepsErrorText(t *testing.T) {
	err := doBackendRequest(t, backendErrorTests["Plain text not found"])

	require.EqualError(t, err,
		"do request: secretsmanager-go: error — NOT_FOUND: HTTP status 404: 404 page not found")
}

func TestDoRequestBackendErrorKeepsValidUTF8(t *testing.T) {
	// "ы" takes two bytes, so with an odd number of leading ASCII bytes
	// the byte limit falls in the middle of a rune.
	for _, prefix := range []string{"", "x", "xx", "xxx"} {
		t.Run("prefix "+strconv.Itoa(len(prefix)), func(t *testing.T) {
			err := doBackendRequest(t, backendErrorTest{
				code: http.StatusBadGateway,
				body: prefix + strings.Repeat("ы", 1000),
			})

			var smErr secretsmanagererrors.Error
			require.ErrorAs(t, err, &smErr)
			require.True(t, utf8.ValidString(smErr.Desc), smErr.Desc)
			require.True(t, strings.HasSuffix(smErr.Desc, "ы..."), smErr.Desc)
		})
	}
}

func TestDoRequestAuthError(t *testing.T) {
	var apiCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			apiCalls++
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	a, err := auth.NewServiceUserAuth(auth.Credentials{
		AuthURL: srv.URL, AccountID: "1", ProjectID: "2", Username: "3", Password: "4",
	}, srv.Client())
	require.NoError(t, err)

	_, err = httpclient.New(a, srv.Client()).DoRequest(context.Background(), http.MethodGet, srv.URL, nil)

	require.ErrorIs(t, err, secretsmanagererrors.ErrInvalidCredentials)
	require.Zero(t, apiCalls)
}
