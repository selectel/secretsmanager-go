package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const (
	apiVersion = "v1"

	// serviceType of the API in the Keystone catalog.
	serviceType = "secrets-manager"
)

// Service implements Secrets Manager part that is responsible for handling secrets operations.
type Service struct {
	apiURLSecrets string
	httpClient    *httpclient.HTTPClient
}

func New(url string, client *httpclient.HTTPClient) *Service {
	return &Service{
		apiURLSecrets: url,
		httpClient:    client,
	}
}

func (s Service) baseURL(ctx context.Context) (string, error) {
	return s.httpClient.ServiceURL(ctx, s.apiURLSecrets, serviceType) //nolint:wrapcheck // already the SDK error.
}

func (s Service) List(ctx context.Context) (Secrets, error) {
	// The API serves the list at "/v1/": without the trailing slash it answers 404.
	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return Secrets{}, err
	}

	rawEndpoint, err := url.JoinPath(baseURL, apiVersion+"/")
	if err != nil {
		return Secrets{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	endpoint, err := url.Parse(rawEndpoint)
	if err != nil {
		return Secrets{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	q := endpoint.Query()
	q.Add("list", "")
	endpoint.RawQuery = q.Encode()

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return Secrets{}, err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	var sc Secrets
	err = json.Unmarshal(respBody, &sc)
	if err != nil {
		return Secrets{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: err.Error(),
		}
	}
	return sc, nil
}

func (s Service) Delete(ctx context.Context, key string) error {
	if err := validateKey(key); err != nil {
		return err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, url.PathEscape(key))
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrInternalAppError,
			Desc: err.Error(),
		}
	}
	_, err = s.httpClient.DoRequest(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return nil
}

func (s Service) Get(ctx context.Context, key string) (Secret, error) {
	if err := validateKey(key); err != nil {
		return Secret{}, err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return Secret{}, err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, url.PathEscape(key))
	if err != nil {
		return Secret{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Secret{}, err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	var sc Secret
	err = json.Unmarshal(respBody, &sc)
	if err != nil {
		return Secret{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: err.Error(),
		}
	}

	return sc, nil
}

// Update changes the description of the secret with the given Key.
// An empty usc.Description clears the description of the secret.
// The API does not update the value of a secret, so usc.Value is ignored;
// use CreateVersion to change the value.
func (s Service) Update(ctx context.Context, usc UserSecret) error {
	if err := validateKey(usc.Key); err != nil {
		return err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, url.PathEscape(usc.Key))
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	marshalled, err := json.Marshal(struct {
		Description string `json:"description"`
	}{Description: usc.Description})
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalSecretBody,
			Desc: err.Error(),
		}
	}

	reqBody := bytes.NewReader(marshalled)

	_, err = s.httpClient.DoRequest(ctx, http.MethodPut, endpoint, reqBody)
	if err != nil {
		return err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return nil
}

func (s Service) Create(ctx context.Context, usc UserSecret) error {
	if err := validateKey(usc.Key); err != nil {
		return err
	}

	if len(usc.Value) == 0 {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptySecretValue,
			Desc: "field value in secret is empty",
		}
	}
	usc.Value = base64.StdEncoding.EncodeToString([]byte(usc.Value))

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, url.PathEscape(usc.Key))
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	marshalled, err := json.Marshal(usc)
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalSecretBody,
			Desc: err.Error(),
		}
	}

	reqBody := bytes.NewReader(marshalled)
	_, err = s.httpClient.DoRequest(ctx, http.MethodPost, endpoint, reqBody)
	if err != nil {
		return err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return nil
}

// validateKey rejects keys that cannot be sent as a single path segment:
// url.JoinPath collapses "." and ".." even when they are the only content of an escaped segment.
func validateKey(key string) error {
	switch key {
	case "":
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptySecretName,
			Desc: "field name in secret is empty",
		}
	case ".", "..":
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptySecretName,
			Desc: `secret name must not be "." or ".."`,
		}
	}
	return nil
}
