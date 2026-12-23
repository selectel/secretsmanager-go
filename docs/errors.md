# Error Handling
In generall, `secretsmanager-go` errors can be divided into two types:
- Server Errors: returned by the Secret Manager Service itself
- Client Errors: returned by the `secretsmanager-go` (this package)

Any of these can be handled as a special type [secretsmanagererrors.Error](../secretsmanagererrors/secretsmanagererrors.go).

## Authentication and address errors

| Error | When it is returned |
|---|---|
| `ErrClientNoAuthOpts` | `New`: `AuthOpts` is empty, has both methods or `ServiceUser` lacks a required field |
| `ErrBadRequestStatusText` | `New`: `RetryPolicy` has a negative value |
| `ErrInvalidCredentials` | A request: Keystone rejected the credentials of the service user (401) |
| `ErrAuthTokenUnathorized` | A request: the API rejected the token. With `ServiceUser` it is returned after one repeat with a new token |
| `ErrCannotFormatEndpoint` | A request: the Keystone catalog has no single valid public URL of the service |

Other failures of a token request are reported with the same errors as failures of the API, for example
`ErrTooManyRequestsText` or `ErrInternalErrorStatusText`, and their description starts with `keystone:`.

`secretsmanagererrors.Error` implements `Unwrap`, so `errors.As` also reaches the error it holds.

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