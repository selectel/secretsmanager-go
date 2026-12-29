# Error Handling
In generall, `secretsmanager-go` errors can be divided into two types:
- Server Errors: returned by the Secret Manager Service itself
- Client Errors: returned by the `secretsmanager-go` (this package)

Any of these can be handled as a special type [secretsmanagererrors.Error](../secretsmanagererrors/secretsmanagererrors.go).

## Authentication and address errors

Each error is described in the comment of its variable in the package
[secretsmanagererrors](../secretsmanagererrors/secretsmanagererrors.go).

The client asks Keystone for a token of a service user or, with `KeystoneToken`, for the catalog of
the ready token. If Keystone answers 401, the error is `ErrInvalidCredentials` for a service user and
`ErrAuthTokenUnathorized` for a ready token.

Other failures of a Keystone request are reported with the same errors as failures of the API, for example
`ErrTooManyRequestsText` or `ErrInternalErrorStatusText`, and their description starts with `keystone:`.
The exception is 404, which is reported as `ErrUnexpectedResponse`, see below.

`ErrCannotFormatEndpoint` means that the Keystone catalog has no single public URL of the service.
If you use a ready token, first check that it is scoped to a project: a token without a project has no
catalog. Otherwise set the URL with `WithCustomURLSecrets` or `WithCustomURLCertificates`.

## Unexpected responses

`ErrUnexpectedResponse` means that the response is not an answer of the Secrets Manager API in its format:

- Keystone answered a request with 404, for example because of a wrong URL in `WithAuthURL`. This error
  is not `ErrNotFoundStatusText`.
- A failed API request got a body that is not an error of the API, for example a plain text or empty
  response of a gateway. `Err` of such an error is the sentinel of the HTTP status, such as
  `ErrNotFoundStatusText` or `ErrInternalErrorStatusText`, and `Cause` is
  `ErrUnexpectedResponse`. A rejected token (401) is reported
  as `ErrAuthTokenUnathorized` only.

So a secret or a certificate is missing only if the error is `ErrNotFoundStatusText` and not
`ErrUnexpectedResponse`:

```go
missing := errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) &&
    !errors.Is(err, secretsmanagererrors.ErrUnexpectedResponse)
```

## Err and Cause

`Err` of `secretsmanagererrors.Error` is always one of the errors of this package, so it can be
compared with `==` or used in a `switch`. The optional `Cause` holds what else is known about the failure:

| Failure | `Err` | `Cause` |
|---|---|---|
| A response that is not an error of the API | The sentinel of the HTTP status | `ErrUnexpectedResponse` |
| A Keystone request got no response or could not read it | `ErrInternalAppError` | The network error |

`errors.Is` and `errors.As` look at both fields, the text of the error does not include `Cause`.

## Handling errors

Below there's an example on how to handle these errors:

> [!NOTE]
> You can use `errors.Is` to identify the type > of an error:
> 
>   ```go
>   if err != nil {
>       switch {
>       case errors.Is(err, secretsmanagererrors.ErrClientNoAuthOpts):
>           log.Fatalf("No rights: %s", err.Error())
>    }
>    // ...
>   }
>   ```

> [!IMPORTANT]
> You can cast a returned error to `secretsmanagererrors.Error` with `errors.As` and get the specific info (description of an error, for example):
> ```go
>   if err != nil {
>       var smError secretsmanagererrors.Error
>       if errors.As(err, &smError) {
>           log.Fatalf("SecretsManager Error! Description: %s", smError.Desc)
>       }
>       // ...
>   }
> ```