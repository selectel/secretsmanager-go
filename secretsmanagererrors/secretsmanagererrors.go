package secretsmanagererrors

import (
	"errors"
	"fmt"
)

const (
	// X-Auth-Token error code.
	AuthErrorCode = "X-Auth-Token is unauthorized"
)

var (
	// Errors for Auth.
	// ErrClientNoAuthOpts is returned by New when AuthOpts is empty, has both
	// authentication methods or ServiceUserCredentials lacks a required field.
	ErrClientNoAuthOpts = errors.New("CLIENT_NO_AUTH_METHOD")
	// ErrAuthTokenUnathorized means that the API rejected the token of a request.
	// With ServiceUserCredentials it is returned after one repeat with a new token. With a ready
	// token Keystone may reject it too, when the client asks for the catalog.
	ErrAuthTokenUnathorized = errors.New("AUTH_TOKEN_UNAUTHORIZED")
	// ErrInvalidCredentials means that Keystone rejected the credentials
	// of a service user (401) when a request needed a token.
	ErrInvalidCredentials = errors.New("INVALID_CREDENTIALS")

	// Errors for Secrets Service.
	ErrEmptySecretName         = errors.New("EMPTY_SECRET_NAME")
	ErrEmptySecretValue        = errors.New("EMPTY_SECRET_DESC")
	ErrCannotMarshalSecretBody = errors.New("CANNOT_MARSHAL_SECRET")

	// Errors for Certificates Service.
	ErrEmptyCertificateID           = errors.New("EMPTY_CERT_ID")
	ErrEmptyCertificateName         = errors.New("EMPTY_CERT_NAME")
	ErrEmptyPEMCertificate          = errors.New("EMPTY_CERT_PEM_CERT")
	ErrEmptyPEMPrivateKey           = errors.New("EMPTY_CERT_PEM_PK")
	ErrCannotMarshalCertificateBody = errors.New("CANNOT_MARSHAL_CERT")

	// SDK Common Errors.
	ErrInternalAppError = errors.New("INTERNAL_APP_ERROR")
	ErrCannotDoRequest  = errors.New("CANNOT_DO_REQUEST")
	// ErrCannotFormatEndpoint means that the address of a request cannot be built,
	// e.g. the Keystone catalog has no single valid public URL of the service.
	ErrCannotFormatEndpoint = errors.New("CANNOT_FORMAT_ENDPOINT")
	ErrCannotReadBody       = errors.New("CANNOT_READ_RESPONSE_BODY")
	ErrCannotUnmarshalBody  = errors.New("CANNOT_UNMARSHAL_JSON")

	// Errors from Backend.
	// ErrBadRequestStatusText means that a request is incorrect. The API reports it,
	// and so does the SDK itself: New for a RetryPolicy with a negative value
	// and the version methods for a zero version.
	ErrBadRequestStatusText    = errors.New("INCORRECT_REQUEST")
	ErrInternalErrorStatusText = errors.New("INTERNAL_SERVER_ERROR")
	ErrUnauthorizedStatusText  = errors.New("UNAUTHORIZED")
	ErrForbiddenStatusText     = errors.New("FORBIDDEN")
	ErrOverQuotasStatusText    = errors.New("OVER_QUOTAS")
	ErrNotFoundStatusText      = errors.New("NOT_FOUND")
	ErrConflictStatusText      = errors.New("CONFLICT")
	ErrTooManyRequestsText     = errors.New("TOO_MANY_REQUESTS")
	ErrMethodNotAllowed        = errors.New("NOT_ALLOWED")

	ErrUnknown = errors.New("UNKNOWN_ERROR")
	// ErrUnexpectedResponse means that the response is not an answer of the Secrets Manager API
	// in its format, e.g. it comes from a gateway or from a wrong address.
	ErrUnexpectedResponse = errors.New("UNEXPECTED_RESPONSE")

	//nolint:gochecknoglobals
	stringToError = map[string]error{
		ErrClientNoAuthOpts.Error():     ErrClientNoAuthOpts,
		ErrAuthTokenUnathorized.Error(): ErrAuthTokenUnathorized,
		ErrInvalidCredentials.Error():   ErrInvalidCredentials,

		ErrEmptySecretName.Error():         ErrEmptySecretName,
		ErrEmptySecretValue.Error():        ErrEmptySecretValue,
		ErrCannotMarshalSecretBody.Error(): ErrCannotMarshalSecretBody,

		ErrEmptyCertificateID.Error():           ErrEmptyCertificateID,
		ErrEmptyCertificateName.Error():         ErrEmptyCertificateName,
		ErrEmptyPEMCertificate.Error():          ErrEmptyPEMCertificate,
		ErrEmptyPEMPrivateKey.Error():           ErrEmptyPEMPrivateKey,
		ErrCannotMarshalCertificateBody.Error(): ErrCannotMarshalCertificateBody,

		ErrInternalAppError.Error():     ErrInternalAppError,
		ErrCannotDoRequest.Error():      ErrCannotDoRequest,
		ErrCannotFormatEndpoint.Error(): ErrCannotFormatEndpoint,
		ErrCannotReadBody.Error():       ErrCannotReadBody,
		ErrCannotUnmarshalBody.Error():  ErrCannotUnmarshalBody,

		ErrBadRequestStatusText.Error():    ErrBadRequestStatusText,
		ErrInternalErrorStatusText.Error(): ErrInternalErrorStatusText,
		ErrUnauthorizedStatusText.Error():  ErrUnauthorizedStatusText,
		ErrForbiddenStatusText.Error():     ErrForbiddenStatusText,
		ErrOverQuotasStatusText.Error():    ErrOverQuotasStatusText,
		ErrNotFoundStatusText.Error():      ErrNotFoundStatusText,
		ErrConflictStatusText.Error():      ErrConflictStatusText,
		ErrTooManyRequestsText.Error():     ErrTooManyRequestsText,
		ErrMethodNotAllowed.Error():        ErrMethodNotAllowed,

		ErrUnknown.Error():            ErrUnknown,
		ErrUnexpectedResponse.Error(): ErrUnexpectedResponse,
	}
)

// ErrResponse — represents error returned from Backend responsible
// for Secrets & Certs services.
type ErrResponse struct {
	HTTPStatusCode int    `json:"-"`
	ErrorText      string `json:"error_text,omitempty"`
	StatusText     string `json:"status_text"`
}

func GetError(errorString string) error {
	err, ok := stringToError[errorString]
	if !ok {
		return nil
	}
	return err
}

// Error — an error returned by the Secrets Manager SDK to user.
type Error struct {
	// Err is one of the errors of this package.
	Err  error
	Desc string
	// Cause is optional: what else is known about the failure, e.g. the network error
	// or ErrUnexpectedResponse. errors.Is and errors.As see it, the text of the error does not.
	Cause error
}

func (e Error) Error() string {
	return fmt.Sprintf("secretsmanager-go: error — %s: %s", e.Err.Error(), e.Desc)
}

func (e Error) Is(err error) bool {
	return errors.Is(e.Err, err) || (e.Cause != nil && errors.Is(e.Cause, err))
}

// Unwrap gives errors.As access to Err and Cause.
func (e Error) Unwrap() []error {
	if e.Cause == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.Cause}
}
