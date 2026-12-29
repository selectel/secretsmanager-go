package auth

import "context"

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
