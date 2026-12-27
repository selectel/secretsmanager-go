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
	var err error = secretsmanagererrors.Error{Err: cause, Desc: "details"}

	var opErr *net.OpError
	require.ErrorAs(t, err, &opErr)
	assert.Same(t, cause, opErr)
}
