package secretsmanager_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

func TestNewAuthOpts(t *testing.T) {
	tests := map[string]struct {
		opts []secretsmanager.ClientOption
		err  error
	}{
		"Valid token": {
			opts: []secretsmanager.ClientOption{
				secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: "dummy"}),
			},
		},
		"No AuthOpts": {
			err: secretsmanagererrors.ErrClientNoAuthOpts,
		},
		"Empty token": {
			opts: []secretsmanager.ClientOption{
				secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{}),
			},
			err: secretsmanagererrors.ErrClientNoAuthOpts,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cl, err := secretsmanager.New(test.opts...)

			if test.err != nil {
				require.ErrorIs(t, err, test.err)
				require.Nil(t, cl)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, cl)
		})
	}
}
