package retry_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/retry"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

var errAttempt = errors.New("attempt failed")

func TestDo(t *testing.T) {
	type outcome struct {
		verdict retry.Verdict
		err     error
	}
	var (
		success = outcome{retry.Stop, nil}
		final   = outcome{retry.Stop, errAttempt}
		later   = outcome{retry.Later, errAttempt}
		now     = outcome{retry.Now, errAttempt}
	)
	tests := map[string]struct {
		maxRetries int
		outcomes   []outcome // the last one is repeated
		wantCalls  int
		wantErr    error
	}{
		"Success":                      {2, []outcome{success}, 1, nil},
		"Success despite the verdict":  {2, []outcome{{retry.Later, nil}}, 1, nil},
		"Final failure":                {2, []outcome{final}, 1, errAttempt},
		"Success after retries":        {2, []outcome{later, later, success}, 3, nil},
		"Final failure after a retry":  {2, []outcome{later, final}, 2, errAttempt},
		"Retries are spent":            {2, []outcome{later}, 3, errAttempt},
		"Zero policy does not retry":   {0, []outcome{later}, 1, errAttempt},
		"Now needs no retry of policy": {0, []outcome{now, success}, 2, nil},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			calls := 0

			err := retry.Policy{MaxRetries: test.maxRetries}.Do(context.Background(), func() (retry.Verdict, error) {
				next := test.outcomes[min(calls, len(test.outcomes)-1)]
				calls++
				return next.verdict, next.err
			})

			require.ErrorIs(t, err, test.wantErr)
			assert.Equal(t, test.wantCalls, calls)
		})
	}
}

func TestDoStopsWhenContextIsDoneDuringAttempt(t *testing.T) {
	for name, verdict := range map[string]retry.Verdict{"Later": retry.Later, "Now": retry.Now} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0

			err := retry.Policy{MaxRetries: 2}.Do(ctx, func() (retry.Verdict, error) {
				calls++
				cancel()
				return verdict, errAttempt
			})

			require.Equal(t, errAttempt, err)
			assert.Equal(t, 1, calls)
		})
	}
}

// canceledOnWait is canceled as soon as somebody starts to wait for it.
type canceledOnWait struct {
	context.Context //nolint:containedctx // The type is a context itself.
	cancel          context.CancelFunc
}

func (c canceledOnWait) Done() <-chan struct{} {
	c.cancel()
	return c.Context.Done()
}

func TestDoStopsWhenContextIsDoneDuringPause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0

	// The pause is endless, only the cancellation during it can end it.
	policy := retry.Policy{MaxRetries: 2, Interval: time.Hour}
	err := policy.Do(canceledOnWait{ctx, cancel}, func() (retry.Verdict, error) {
		calls++
		return retry.Later, errAttempt
	})

	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, errAttempt)
	assert.Equal(t, 1, calls)
}

func TestTokenVerdict(t *testing.T) {
	sdkError := func(sentinel error) error {
		return secretsmanagererrors.Error{Err: sentinel, Desc: "keystone"}
	}
	parseErr := &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")}
	postErr := &url.Error{Op: "Post", URL: "https://keystone.test", Err: errors.New("connection reset")}

	tests := map[string]struct {
		err  error
		want retry.Verdict
	}{
		"Throttling":   {sdkError(secretsmanagererrors.ErrTooManyRequestsText), retry.Later},
		"Server error": {sdkError(secretsmanagererrors.ErrInternalErrorStatusText), retry.Later},
		"Network error": {
			fmt.Errorf("%w: %w", secretsmanagererrors.ErrInternalAppError, postErr), retry.Later,
		},
		"Wrapped": {
			fmt.Errorf("token: %w", sdkError(secretsmanagererrors.ErrInternalAppError)), retry.Later,
		},
		"Invalid credentials": {sdkError(secretsmanagererrors.ErrInvalidCredentials), retry.Stop},
		"Forbidden":           {sdkError(secretsmanagererrors.ErrForbiddenStatusText), retry.Stop},
		"Broken answer":       {sdkError(secretsmanagererrors.ErrCannotUnmarshalBody), retry.Stop},
		"Certificate":         {sdkError(certificateError()), retry.Stop},
		"Unparsable URL": {
			fmt.Errorf("%w: %w", secretsmanagererrors.ErrInternalAppError, parseErr), retry.Stop,
		},
		"No error": {nil, retry.Stop},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.want, retry.TokenVerdict(test.err))
		})
	}
}

// certificateError is a network error that is final because of a certificate.
func certificateError() error {
	return fmt.Errorf("%w: %w", secretsmanagererrors.ErrInternalAppError, x509.UnknownAuthorityError{})
}
