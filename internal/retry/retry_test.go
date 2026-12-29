package retry_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secretsmanager-go/internal/retry"
)

func TestIsCertificateError(t *testing.T) {
	tests := map[string]struct {
		err  error
		want bool
	}{
		"Verification":      {&tls.CertificateVerificationError{Err: errors.New("boom")}, true},
		"Unknown authority": {&net.OpError{Op: "dial", Err: x509.UnknownAuthorityError{}}, true},
		"Hostname":          {x509.HostnameError{}, true},
		"Invalid":           {x509.CertificateInvalidError{Reason: x509.Expired}, true},
		"Server TLS alert":  {&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, true},
		"Connection reset":  {&net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
		"Certificate text":  {errors.New("x509: certificate signed by unknown authority"), false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, test.want, retry.IsCertificateError(test.err))
		})
	}
}

func TestDoRetriesNowWithoutSpendingRetries(t *testing.T) {
	calls := 0
	verdicts := []retry.Verdict{retry.Now, retry.Later, retry.Later}

	err := retry.Policy{MaxRetries: 1, Interval: time.Millisecond}.Do(context.Background(),
		func() (retry.Verdict, error) {
			calls++
			return verdicts[calls-1], errors.New("boom")
		})

	require.Error(t, err)
	assert.Equal(t, 3, calls)
}
