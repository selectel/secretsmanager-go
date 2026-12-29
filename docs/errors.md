# Error Handling
In generall, `secretsmanager-go` errors can be divided into two types:
- Server Errors: returned by the Secret Manager Service itself
- Client Errors: returned by the `secretsmanager-go` (this package)

Any of these can be handled as a special type [secretsmanagererrors.Error](../secretsmanagererrors/secretsmanagererrors.go).

## Authentication and address errors

| Error | When it is returned |
|---|---|
| `ErrClientNoAuthOpts` | `New`: `AuthOpts` is empty, has both methods or `ServiceUserCredentials` lacks a required field |
| `ErrBadRequestStatusText` | `New`: `RetryPolicy` has a negative value |
| `ErrInvalidCredentials` | A request: Keystone rejected the credentials of the service user (401) |
| `ErrAuthTokenUnathorized` | A request: the API rejected the token. With `ServiceUserCredentials` it is returned after one repeat with a new token |
| `ErrCannotFormatEndpoint` | A request: the Keystone catalog has no single valid public URL of the service |

Other failures of a token request are reported with the same errors as failures of the API, for example
`ErrTooManyRequestsText` or `ErrInternalErrorStatusText`, and their description starts with `keystone:`.
The exception is 404, which is reported as `ErrUnexpectedResponse`, see below.

## Unexpected responses

`ErrUnexpectedResponse` means that the response is not an answer of the Secrets Manager API in its format:

- Keystone answered a token request with 404, for example because of a wrong `AuthURL`. This error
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
| A token request got no response or could not read it | `ErrInternalAppError` | The network error |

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