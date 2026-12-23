// Package httpstatus classifies HTTP status codes with the SDK sentinel errors.
package httpstatus

import (
	"net/http"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

// Sentinel returns the SDK error that corresponds to an unsuccessful HTTP status code.
func Sentinel(statusCode int) error {
	sentinels := map[int]error{
		http.StatusBadRequest:       secretsmanagererrors.ErrBadRequestStatusText,
		http.StatusForbidden:        secretsmanagererrors.ErrForbiddenStatusText,
		http.StatusNotFound:         secretsmanagererrors.ErrNotFoundStatusText,
		http.StatusMethodNotAllowed: secretsmanagererrors.ErrMethodNotAllowed,
		http.StatusConflict:         secretsmanagererrors.ErrConflictStatusText,
		http.StatusTooManyRequests:  secretsmanagererrors.ErrTooManyRequestsText,
	}

	if sentinel, ok := sentinels[statusCode]; ok {
		return sentinel
	}
	if statusCode >= http.StatusInternalServerError {
		return secretsmanagererrors.ErrInternalErrorStatusText
	}
	return secretsmanagererrors.ErrUnknown
}
