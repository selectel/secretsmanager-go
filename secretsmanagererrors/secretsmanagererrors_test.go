package secretsmanagererrors_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

func TestGetError(t *testing.T) {
	tests := map[string]error{
		"bad request":             secretsmanagererrors.ErrBadRequestStatusText,
		"internal server":         secretsmanagererrors.ErrInternalErrorStatusText,
		"unauthorized":            secretsmanagererrors.ErrUnauthorizedStatusText,
		"forbidden":               secretsmanagererrors.ErrForbiddenStatusText,
		"over quotas":             secretsmanagererrors.ErrOverQuotasStatusText,
		"not found":               secretsmanagererrors.ErrNotFoundStatusText,
		"conflict":                secretsmanagererrors.ErrConflictStatusText,
		"too many requests":       secretsmanagererrors.ErrTooManyRequestsText,
		"method not allowed":      secretsmanagererrors.ErrMethodNotAllowed,
		"unknown":                 secretsmanagererrors.ErrUnknown,
		"unexpected response":     secretsmanagererrors.ErrUnexpectedResponse,
		"client has no auth":      secretsmanagererrors.ErrClientNoAuthOpts,
		"auth token unauthorized": secretsmanagererrors.ErrAuthTokenUnathorized,
		"invalid credentials":     secretsmanagererrors.ErrInvalidCredentials,
	}

	for name, expErr := range tests {
		t.Run(name, func(t *testing.T) {
			got := secretsmanagererrors.GetError(expErr.Error())

			require.Equal(t, expErr, got)
		})
	}

	t.Run("unregistered status text", func(t *testing.T) {
		require.NoError(t, secretsmanagererrors.GetError("SOMETHING_ELSE"))
	})
}
