package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/selectel/secretsmanager-go/internal/httpclient"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const (
	apiVersion = "v1"

	// serviceType of the API in the Keystone catalog.
	serviceType = "certificate-manager"
)

// Service implements Secrets Manager that is responsible for handling certificates operations.
type Service struct {
	apiURLUserCertificates string
	httpClient             *httpclient.HTTPClient
}

func New(url string, client *httpclient.HTTPClient) *Service {
	return &Service{
		apiURLUserCertificates: url,
		httpClient:             client,
	}
}

func (s Service) baseURL(ctx context.Context) (string, error) {
	configured := s.apiURLUserCertificates
	return s.httpClient.ServiceURL(ctx, configured, serviceType) //nolint:wrapcheck // already the SDK error.
}

func (s Service) Delete(ctx context.Context, id string) error {
	if err := validateID(id); err != nil {
		return err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id))
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	_, err = s.httpClient.DoRequest(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return nil
}

func (s Service) Get(ctx context.Context, id string) (Certificate, error) {
	if err := validateID(id); err != nil {
		return Certificate{}, err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return Certificate{}, err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id))
	if err != nil {
		return Certificate{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Certificate{}, err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	var crt Certificate
	err = json.Unmarshal(respBody, &crt)
	if err != nil {
		return Certificate{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: err.Error(),
		}
	}
	return crt, nil
}

func (s Service) UpdateVersion(ctx context.Context, id string, pem UpdateCertificateVersionRequest) error {
	if err := validateID(id); err != nil {
		return err
	}

	err := validatePEM(pem.Pem)
	if err != nil {
		return err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id))
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	marshalled, err := json.Marshal(pem)
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalCertificateBody,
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

func (s Service) UpdateName(ctx context.Context, id, name string) error {
	if err := validateID(id); err != nil {
		return err
	}

	if len(name) == 0 {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptyCertificateName,
			Desc: "trying to update a certificate with empty name",
		}
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id))
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	nn := UpdateCertificateNameRequest{
		Name: name,
	}

	marshalled, err := json.Marshal(nn)
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalCertificateBody,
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

func (s Service) GetPublicCerts(ctx context.Context, id string) (string, error) {
	if err := validateID(id); err != nil {
		return "", err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return "", err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id), "ca_chain")
	if err != nil {
		return "", secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return string(respBody), nil
}

func (s Service) RemoveConsumers(ctx context.Context, id string, consumers RemoveConsumersRequest) error {
	if err := validateID(id); err != nil {
		return err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id), "consumers")
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	marshalled, err := json.Marshal(consumers)
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalCertificateBody,
			Desc: err.Error(),
		}
	}

	reqBody := bytes.NewReader(marshalled)

	_, err = s.httpClient.DoRequest(ctx, http.MethodDelete, endpoint, reqBody)
	if err != nil {
		return err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return nil
}

func (s Service) AddConsumers(ctx context.Context, id string, consumers AddConsumersRequest) error {
	if err := validateID(id); err != nil {
		return err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id), "consumers")
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	marshalled, err := json.Marshal(consumers)
	if err != nil {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalCertificateBody,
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

func (s Service) GetPKCS12Bundle(ctx context.Context, id string) ([]byte, error) {
	if err := validateID(id); err != nil {
		return []byte{}, err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return []byte{}, err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id), "p12")
	if err != nil {
		return []byte{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return []byte{}, err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return respBody, nil
}

func (s Service) GetPrivateKey(ctx context.Context, id string) (string, error) {
	if err := validateID(id); err != nil {
		return "", err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return "", err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "cert", url.PathEscape(id), "private_key")
	if err != nil {
		return "", secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	return string(respBody), nil
}

func (s Service) List(ctx context.Context) (GetCertificatesResponse, error) {
	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return GetCertificatesResponse{}, err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "certs")
	if err != nil {
		return GetCertificatesResponse{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return GetCertificatesResponse{}, err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	var crts GetCertificatesResponse
	err = json.Unmarshal(respBody, &crts)
	if err != nil {
		return GetCertificatesResponse{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: err.Error(),
		}
	}
	return crts, nil
}

func (s Service) Create(ctx context.Context, ucr CreateCertificateRequest) (Certificate, error) {
	err := validateCertificate(ucr)
	if err != nil {
		return Certificate{}, err
	}

	baseURL, err := s.baseURL(ctx)
	if err != nil {
		return Certificate{}, err
	}

	endpoint, err := url.JoinPath(baseURL, apiVersion, "certs")
	if err != nil {
		return Certificate{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
			Desc: err.Error(),
		}
	}

	marshalled, err := json.Marshal(ucr)
	if err != nil {
		return Certificate{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotMarshalCertificateBody,
			Desc: err.Error(),
		}
	}
	reqBody := bytes.NewReader(marshalled)

	respBody, err := s.httpClient.DoRequest(ctx, http.MethodPost, endpoint, reqBody)
	if err != nil {
		return Certificate{}, err //nolint:wrapcheck // DoRequest already wraps the error.
	}

	var crt Certificate
	err = json.Unmarshal(respBody, &crt)
	if err != nil {
		return Certificate{}, secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrCannotUnmarshalBody,
			Desc: err.Error(),
		}
	}
	return crt, nil
}

func validateCertificate(ucr CreateCertificateRequest) error {
	if len(ucr.Name) == 0 {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptyCertificateName,
			Desc: "trying to create a certificate with empty name",
		}
	}

	err := validatePEM(ucr.Pem)
	if err != nil {
		return err
	}

	return nil
}

func validatePEM(pem Pem) error {
	if len(pem.Certificates) == 0 {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptyPEMCertificate,
			Desc: "trying to create a certificate with empty PEM certificate(s)",
		}
	}

	if len(pem.PrivateKey) == 0 {
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptyPEMPrivateKey,
			Desc: "trying to create a certificate with empty PEM private key",
		}
	}

	return nil
}

// validateID rejects IDs that cannot be sent as a single path segment:
// url.JoinPath collapses "." and ".." even when they are the only content of an escaped segment.
func validateID(id string) error {
	switch id {
	case "":
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptyCertificateID,
			Desc: "empty certificate id",
		}
	case ".", "..":
		return secretsmanagererrors.Error{
			Err:  secretsmanagererrors.ErrEmptyCertificateID,
			Desc: `certificate id must not be "." or ".."`,
		}
	}
	return nil
}
