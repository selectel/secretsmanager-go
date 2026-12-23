// Package retry repeats what failed with a transient error.
package retry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

// Policy tells how many times and how often to retry. The zero value does not retry.
type Policy struct {
	// MaxRetries is the number of retries after the first attempt.
	MaxRetries int
	// Interval is the pause before a retry.
	Interval time.Duration
}

// Verdict tells what to do after a failed attempt.
type Verdict int

const (
	// Stop means that the failure is final.
	Stop Verdict = iota
	// Later means a transient failure: retry after the pause, if the policy has retries left.
	Later
	// Now means retry at once without spending a retry of the policy.
	// The attempt is responsible for not returning it endlessly.
	Now
)

// Do runs attempt until it succeeds, fails for good, the retries are spent or ctx is done.
// It returns the error of the last attempt.
func (p Policy) Do(ctx context.Context, attempt func() (Verdict, error)) error {
	retries := 0
	for {
		verdict, err := attempt()
		switch {
		case err == nil, verdict == Stop, ctx.Err() != nil:
			return err
		case verdict == Now:
			continue
		case retries >= p.MaxRetries:
			return err
		}
		retries++
		if ctxErr := pause(ctx, p.Interval); ctxErr != nil {
			return fmt.Errorf("%w: last error: %w", ctxErr, err)
		}
	}
}

// pause waits for the interval or until ctx is done, and returns the error of ctx.
func pause(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	return ctx.Err()
}

// TokenVerdict tells whether a failed token request is worth repeating: throttling,
// a server error or a network error. Nothing is sent to the API before a token is issued,
// so this does not depend on the method of the API request.
func TokenVerdict(err error) Verdict {
	if IsCertificateError(err) || isURLParseError(err) {
		return Stop
	}
	for _, transient := range []error{
		secretsmanagererrors.ErrTooManyRequestsText,
		secretsmanagererrors.ErrInternalErrorStatusText,
		secretsmanagererrors.ErrInternalAppError,
	} {
		if errors.Is(err, transient) {
			return Later
		}
	}
	return Stop
}

// isURLParseError reports whether a request could not be built because of its URL.
func isURLParseError(err error) bool {
	var urlErr *url.Error
	return errors.As(err, &urlErr) && urlErr.Op == "parse"
}

// IsCertificateError reports whether a connection failed because of a certificate,
// which does not change on the next attempt. It also reports true for any TLS alert
// sent by the server, not only for an alert about a certificate.
func IsCertificateError(err error) bool {
	var (
		verifyErr *tls.CertificateVerificationError
		authErr   x509.UnknownAuthorityError
		hostErr   x509.HostnameError
		certErr   x509.CertificateInvalidError
		opErr     *net.OpError
	)
	if errors.As(err, &verifyErr) || errors.As(err, &authErr) || errors.As(err, &hostErr) || errors.As(err, &certErr) {
		return true
	}
	// A TLS alert of the server, e.g. it rejects the client certificate. crypto/tls does not
	// export the type of the alert, so any of them is final.
	return errors.As(err, &opErr) && opErr.Op == "remote error"
}
