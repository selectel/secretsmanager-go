package secretsmanagererrors_test

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

func TestErrorUnwrap(t *testing.T) {
	cause := &net.OpError{Op: "dial", Err: net.UnknownNetworkError("boom")}
	sentinel := secretsmanagererrors.ErrInternalAppError

	for name, smErr := range map[string]secretsmanagererrors.Error{
		"Err":   {Err: cause, Desc: "details"},
		"Cause": {Err: sentinel, Desc: "details", Cause: cause},
	} {
		t.Run(name, func(t *testing.T) {
			var err error = smErr

			require.ErrorIs(t, err, smErr.Err)
			require.ErrorIs(t, err, cause)
			var opErr *net.OpError
			require.ErrorAs(t, err, &opErr)
			assert.Same(t, cause, opErr)
			assert.NotContains(t, smErr.Unwrap(), nil)
		})
	}
}

func TestErrorTextIgnoresCause(t *testing.T) {
	err := secretsmanagererrors.Error{
		Err:   secretsmanagererrors.ErrNotFoundStatusText,
		Desc:  "details",
		Cause: secretsmanagererrors.ErrUnexpectedResponse,
	}

	require.EqualError(t, err, "secretsmanager-go: error — NOT_FOUND: details")
}

func TestErrorIsNotNil(t *testing.T) {
	err := secretsmanagererrors.Error{Err: secretsmanagererrors.ErrNotFoundStatusText}

	assert.False(t, err.Is(nil))
}
