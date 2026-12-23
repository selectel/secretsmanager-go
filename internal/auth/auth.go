package auth

import (
	"context"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

// Type — provides a general behaviour for all availbale Auth types;
// it is a bridge from AuthOpts, provided by user
// to the token that authorizes the API requests.
type Type interface {
	// Token returns a Keystone token for an API request.
	Token(ctx context.Context) (string, error)
	// Invalidate drops the token rejected by the API if it is still the current one
	// and reports whether repeating the request with a new token makes sense.
	Invalidate(rejected string) bool
	// Endpoint returns the public URL of the service from the Keystone catalog.
	Endpoint(ctx context.Context, serviceType string) (string, error)
}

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
