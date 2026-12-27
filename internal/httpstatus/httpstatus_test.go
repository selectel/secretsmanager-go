package httpstatus_test

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/selectel/secretsmanager-go/internal/httpstatus"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

func TestSentinel(t *testing.T) {
	tests := map[int]error{
		http.StatusBadRequest:          secretsmanagererrors.ErrBadRequestStatusText,
		http.StatusForbidden:           secretsmanagererrors.ErrForbiddenStatusText,
		http.StatusNotFound:            secretsmanagererrors.ErrNotFoundStatusText,
		http.StatusMethodNotAllowed:    secretsmanagererrors.ErrMethodNotAllowed,
		http.StatusConflict:            secretsmanagererrors.ErrConflictStatusText,
		http.StatusTooManyRequests:     secretsmanagererrors.ErrTooManyRequestsText,
		http.StatusInternalServerError: secretsmanagererrors.ErrInternalErrorStatusText,
		http.StatusBadGateway:          secretsmanagererrors.ErrInternalErrorStatusText,
		http.StatusServiceUnavailable:  secretsmanagererrors.ErrInternalErrorStatusText,
		http.StatusUnauthorized:        secretsmanagererrors.ErrUnknown,
		http.StatusTeapot:              secretsmanagererrors.ErrUnknown,
		http.StatusOK:                  secretsmanagererrors.ErrUnknown,
		http.StatusMovedPermanently:    secretsmanagererrors.ErrUnknown,
	}
	for code, want := range tests {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			assert.Equal(t, want, httpstatus.Sentinel(code))
		})
	}
}
