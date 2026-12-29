package auth

import (
	"context"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

func NewKeystoneTokenAuth(kst string) (Type, error) {
	if len(kst) == 0 {
		return nil, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrClientNoAuthOpts,
			Desc: "provided KeystoneToken is empty",
		}
	}

	return &keystoneTokenAuth{kst: kst}, nil
}

// KeystoneTokenAuth represents Keystone token authentication method.
// It conforms to Type interface.
type keystoneTokenAuth struct {
	kst string
}

func (ksa *keystoneTokenAuth) Token(context.Context) (string, error) {
	return ksa.kst, nil
}

// Invalidate always reports false: there is no way to get a new token instead of the given one.
func (ksa *keystoneTokenAuth) Invalidate(string) bool {
	return false
}

// Endpoint is not supported: a ready token comes without the catalog.
func (ksa *keystoneTokenAuth) Endpoint(_ context.Context, serviceType string) (string, error) {
	return "", secretsmanagererrors.Error{
		Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
		Desc: "no service catalog for a ready Keystone token to find " + serviceType,
	}
}
