package auth

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
)

const publicInterface = "public"

type catalogService struct {
	Type      string `json:"type"`
	Endpoints []struct {
		Interface string `json:"interface"`
		URL       string `json:"url"`
	} `json:"endpoints"`
}

// findEndpoint returns the only public URL of the service type in the catalog.
// The catalog lists the URL once per region, so equal URLs are expected.
func findEndpoint(catalog []catalogService, serviceType string) (string, error) {
	found := ""
	for _, service := range catalog {
		if service.Type != serviceType {
			continue
		}
		for _, endpoint := range service.Endpoints {
			if endpoint.Interface != publicInterface {
				continue
			}
			normalized, err := normalizeURL(endpoint.URL)
			if err != nil {
				return "", endpointError(serviceType, "has an invalid public URL")
			}
			if found != "" && found != normalized {
				return "", endpointError(serviceType, "has different public URLs")
			}
			found = normalized
		}
	}
	if found == "" {
		return "", endpointError(serviceType, "has no public URL")
	}
	return found, nil
}

// normalizeURL collapses repeated slashes in the path of an absolute URL.
func normalizeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", secretsmanagererrors.ErrCannotFormatEndpoint
	}
	for strings.Contains(u.Path, "//") {
		u.Path = strings.ReplaceAll(u.Path, "//", "/")
	}
	u.RawPath = ""
	return u.String(), nil
}

func endpointError(serviceType, problem string) error {
	return secretsmanagererrors.Error{
		Err:  secretsmanagererrors.ErrCannotFormatEndpoint,
		Desc: fmt.Sprintf("service %q %s in the Keystone catalog", serviceType, problem),
	}
}
