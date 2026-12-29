# secretsmanager-go: Go SDK for Secrets Manager API
[![Go.dev reference](https://img.shields.io/badge/go.dev-reference-007d9c?logo=go&logoColor=white&style=flat-square)](https://pkg.go.dev/github.com/selectel/secretsmanager-go/)
[![Go Report Card](https://goreportcard.com/badge/github.com/selectel/secretsmanager-go)](https://goreportcard.com/report/github.com/selectel/secretsmanager-go/)
[![codecov](https://codecov.io/gh/selectel/secretsmanager-go/branch/main/graph/badge.svg)](https://codecov.io/gh/selectel/secretsmanager-go)


> [!NOTE]
> Secrets Manager SDK implements the Secrets Manager API facilitating the tasks of storing, managing and revoking secrets/certificates.

## Documentation
> [!IMPORTANT]
> The Go library documentation is available at [go.dev](https://pkg.go.dev/github.com/selectel/secretsmanager-go/).

## Getting started
### Install
```sh
go get github.com/selectel/secretsmanager-go
```

## Authentication

To work with Selectel API you're gonna need a Selectel account and one of the two authentication methods.
Exactly one of them must be set in `AuthOpts`:

| | `ServiceUserCredentials` | `KeystoneToken` |
|---|---|---|
| What you pass | Credentials of a service user | A ready [Keystone Token](https://developers.selectel.com/docs/control-panel/authorization/#keystone-token) |
| Token | Issued and renewed by the client | Used as is, the client cannot renew it |
| API addresses | Taken from the Keystone service catalog | Taken from the Keystone service catalog |

The token in `KeystoneToken` must be scoped to a project. A token without a project has no catalog,
then set both `WithCustomURLSecrets` and `WithCustomURLCertificates`.

### Service user

```go
cl, err := secretsmanager.New(
	secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{
		ServiceUserCredentials: &secretsmanager.ServiceUserCredentials{
			AccountID: os.Getenv("SELECTEL_ACCOUNT_ID"),
			ProjectID: os.Getenv("SELECTEL_PROJECT_ID"),
			Username:  os.Getenv("SELECTEL_USERNAME"),
			Password:  os.Getenv("SELECTEL_PASSWORD"),
		},
	}),
)
```

- The client issues a project scoped token on the first request, shares it between requests
  and renews it 5 minutes before it expires.
- If the API rejects the token, the client gets a new one and repeats the request once.

A full program is in [📄 examples/list-with-service-user](./examples/list-with-service-user/main.go).

### API addresses

The address of each API is chosen in the same way for both authentication methods:

1. The URL set with `WithCustomURLSecrets` or `WithCustomURLCertificates`, if it is not empty.
2. Otherwise the public URL of the `secrets-manager` or `certificate-manager` service in the
   Keystone catalog. If the catalog has no such URL or has different ones, requests fail with
   `ErrCannotFormatEndpoint`, then set the URL with the option.

With `ServiceUserCredentials` the catalog comes with the token. With `KeystoneToken` the client asks
Keystone for it once, when it first needs an address, and keeps it while the client lives. If both
custom URLs are set, the client does not ask Keystone about a ready token.

Keystone is at `https://cloud.api.selcloud.ru/identity/v3`, `WithAuthURL` sets another URL.

### Retries

There are no retries after transient errors by default. Turn them on with `WithRetryPolicy`:

```go
secretsmanager.WithRetryPolicy(secretsmanager.RetryPolicy{MaxRetries: 3, Interval: time.Second})
```

- Keystone and API requests are repeated on throttling (429), server errors (5xx) and network errors.
- Certificate errors and TLS alerts sent by the server are not retried.
- `POST` and `PATCH` API requests may apply a change twice, so they are repeated only when
  throttled (429).
- A `DELETE` repeated after a lost response may return `ErrNotFoundStatusText`,
  although the deletion succeeded.
- The lookup of an address in the Keystone catalog and the request itself count their retries
  separately, so one call may make up to `MaxRetries` retries for each.
- The one repeat with a new token after a rejected one (401, `ServiceUserCredentials` only)
  does not depend on the policy, applies to any method and does not count towards `MaxRetries`.

## Usage
> [!NOTE]
> The example below uses a ready Keystone Token, which must be **valid** for the whole time the client is used.

```go
package main

import (
	"context"
	"log"
	"fmt"

	"github.com/selectel/secretsmanager-go"
)

// Setting Up your project KeystoneToken, it must be scoped to a project
const KeystoneToken = "gAAAAAB..."

func main() {
	// Setting Up Client
	cl, err := secretsmanager.New(
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: KeystoneToken}),
	)
	if err != nil {
		log.Fatal(err)
	}
	
	// Prepare an empty context, for future requests.
	ctx := context.Background()

	sc, err := cl.Secrets.List(ctx)
	if err != nil {
		    log.Fatal(err)
	}
	fmt.Printf("Retrived secrets: %+v\n", sc)
	// ...
}
```

## Additional info
> [!NOTE]
>
> More examples available in [📁 examples](./examples) section.
>
> For advanced topics and guides [📁 docs](./docs) section.