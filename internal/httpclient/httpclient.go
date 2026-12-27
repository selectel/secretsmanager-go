package httpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/selectel/secretsmanager-go/internal/auth"
	"github.com/selectel/secretsmanager-go/internal/httpstatus"
	"github.com/selectel/secretsmanager-go/internal/retry"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const (
	// appName represents an application name.
	appName = "knox-go"

	// appVersion represents an application version.
	appVersion = "0.1.0"

	// userAgent contains a basic User-Agent that will be used in all requests.
	userAgent = appName + "/" + appVersion

	// maxErrorBodyLen limits the part of a non-API error body that is put into an error description.
	maxErrorBodyLen = 512
)

const ( // defaultHTTPTimeout represents the default timeout (in seconds) for HTTP requests.
	defaultHTTPTimeout = 120

	// defaultMaxIdleConns represents the maximum number of idle (keep-alive) connections.
	defaultMaxIdleConns = 100

	// defaultIdleConnTimeout represents the maximum amount of time an idle (keep-alive) connection will remain
	// idle before closing itself.
	defaultIdleConnTimeout = 100

	// defaultTLSHandshakeTimeout represents the default timeout (in seconds) for TLS handshake.
	defaultTLSHandshakeTimeout = 60

	// defaultExpectContinueTimeout represents the default amount of time to wait for a server's first
	// response headers.
	defaultExpectContinueTimeout = 1
)

type HTTPClient struct {
	*http.Client
	Auth auth.Type
	// URLsFromCatalog tells to look up in the Keystone catalog the URL of a service
	// that has no URL of its own.
	URLsFromCatalog bool
	// Retry is the policy of retries after transient errors.
	Retry retry.Policy
}

func New(auth auth.Type, httpClient *http.Client) *HTTPClient {
	if httpClient == nil {
		httpClient = newHTTPClient()
	}

	return &HTTPClient{
		Client: httpClient,
		Auth:   auth,
	}
}

// ServiceURL returns the configured URL of a service or the one from the Keystone catalog.
func (cl *HTTPClient) ServiceURL(ctx context.Context, configured, serviceType string) (string, error) {
	if configured != "" || !cl.URLsFromCatalog {
		return configured, nil
	}
	var found string
	err := cl.Retry.Do(ctx, func() (retry.Verdict, error) {
		var err error
		found, err = cl.Auth.Endpoint(ctx, serviceType)
		return retry.TokenVerdict(err), err
	})
	return found, err //nolint:wrapcheck // Auth returns the SDK errors.
}

// DoRequest — is a helper method, to reduce repeated code.
// It retries by the Retry policy and, once, with a new token if the API rejects the current one.
func (cl *HTTPClient) DoRequest(ctx context.Context, method, url string, body io.Reader) ([]byte, error) {
	var payload []byte
	if body != nil {
		// Every attempt needs the body from the start.
		var err error
		if payload, err = io.ReadAll(body); err != nil {
			return nil, secretsmanagererrors.Error{
				Err:  secretsmanagererrors.ErrInternalAppError,
				Desc: err.Error(),
			}
		}
	}

	call := &apiCall{method: method, url: url, payload: payload}
	err := cl.Retry.Do(ctx, func() (retry.Verdict, error) { return cl.attempt(ctx, call) })
	if err != nil {
		return nil, err //nolint:wrapcheck // the attempts return the SDK errors.
	}
	return call.response, nil
}

// apiCall is an API request and what its attempts leave behind.
type apiCall struct {
	method, url  string
	payload      []byte
	reauthorized bool // the one repeat with a new token is used
	response     []byte
}

// attempt sends the request once with the current token.
func (cl *HTTPClient) attempt(ctx context.Context, call *apiCall) (retry.Verdict, error) {
	req, err := http.NewRequestWithContext(ctx, call.method, call.url, bytes.NewReader(call.payload))
	if err != nil {
		return retry.Stop, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrInternalAppError,
			Desc: err.Error(),
		}
	}

	token, err := cl.Auth.Token(ctx)
	if err != nil {
		return retry.TokenVerdict(err), err
	}

	res := cl.send(req, token)
	switch {
	case res.err == nil:
		call.response = res.body
		return retry.Stop, nil
	case res.unauthorized() && !call.reauthorized && cl.Auth.Invalidate(token):
		call.reauthorized = true
		return retry.Now, res.err
	case res.transient(call.method):
		return retry.Later, res.err
	}
	return retry.Stop, res.err
}

// result of one API request.
type result struct {
	body   []byte
	status int   // zero if there is no response
	cause  error // why there is no response
	err    error // the SDK error to return
}

func (r result) unauthorized() bool {
	return r.status == http.StatusUnauthorized ||
		errors.Is(r.err, secretsmanagererrors.ErrUnauthorizedStatusText)
}

// transient reports whether the failed request is worth repeating.
func (r result) transient(method string) bool {
	throttled := r.status == http.StatusTooManyRequests
	// A repeated POST or PATCH may apply the change twice,
	// unless it is known that the API has not processed it.
	if method == http.MethodPost || method == http.MethodPatch {
		return throttled
	}
	if r.cause != nil {
		return !retry.IsCertificateError(r.cause)
	}
	return throttled || r.status >= http.StatusInternalServerError ||
		errors.Is(r.err, secretsmanagererrors.ErrCannotReadBody)
}

func (cl *HTTPClient) send(req *http.Request, token string) result {
	req.Header.Set("X-Auth-Token", token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := cl.Do(req)
	if err != nil {
		return result{cause: err, err: secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrInternalAppError,
			Desc: err.Error(),
		}}
	}
	defer resp.Body.Close()

	if err := hasBackendError(resp); err != nil {
		return result{status: resp.StatusCode, err: err}
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return result{status: resp.StatusCode, err: secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotReadBody,
			Desc: err.Error(),
		}}
	}
	return result{body: respBody, status: resp.StatusCode}
}

// hasBackendError is a helper function to returning an error from backend
// if StatusCode is either StatusUnauthorized or >= 400.
func hasBackendError(resp *http.Response) error {
	if resp.StatusCode == http.StatusUnauthorized {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrAuthTokenUnathorized,
			Desc: secretsmanagererrors.AuthErrorCode,
		}
	}

	if resp.StatusCode >= 400 {
		errBodyText, err := io.ReadAll(resp.Body)
		if err != nil {
			return secretsmanagererrors.Error{
				Err:  secretsmanagererrors.ErrCannotReadBody,
				Desc: err.Error(),
			}
		}

		var er secretsmanagererrors.ErrResponse
		err = json.Unmarshal(errBodyText, &er)
		if err != nil || er.StatusText == "" {
			// The body is not an error of the Secrets Manager API,
			// e.g. a plain text response of a gateway or a router.
			return statusCodeError(resp.StatusCode, errBodyText)
		}

		if e := secretsmanagererrors.GetError(er.StatusText); e != nil {
			return secretsmanagererrors.Error{Err: e, Desc: er.ErrorText}
		}

		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrUnknown,
			Desc: fmt.Sprintf("%s -- %s", er.StatusText, er.ErrorText),
		}
	}
	return nil
}

// statusCodeError classifies a response by its HTTP status code
// and keeps the (truncated) raw body in the description.
func statusCodeError(statusCode int, body []byte) error {
	desc := fmt.Sprintf("HTTP status %d", statusCode)
	if text := strings.TrimSpace(string(body)); text != "" {
		if len(text) > maxErrorBodyLen {
			text = truncateAtRuneBoundary(text, maxErrorBodyLen) + "..."
		}
		desc += ": " + text
	}

	// The sentinel of the status stays for compatibility: a 404 of a gateway still matches
	// ErrNotFoundStatusText, and ErrUnexpectedResponse tells it from a 404 of the API.
	return secretsmanagererrors.Error{
		Err:   httpstatus.Sentinel(statusCode),
		Desc:  desc,
		Cause: secretsmanagererrors.ErrUnexpectedResponse,
	}
}

// truncateAtRuneBoundary cuts text to at most limit bytes without splitting a UTF-8 rune.
func truncateAtRuneBoundary(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

// newHTTPClient returns a reference to an initialized and configured HTTP client.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   defaultHTTPTimeout * time.Second,
		Transport: newHTTPTransport(),
	}
}

// newHTTPTransport returns a reference to an initialized and configured HTTP transport.
func newHTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          defaultMaxIdleConns,
		IdleConnTimeout:       defaultIdleConnTimeout * time.Second,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout * time.Second,
		ExpectContinueTimeout: defaultExpectContinueTimeout * time.Second,
	}
}
