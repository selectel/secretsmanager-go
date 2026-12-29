# Service User Usage

When working with a service user, you have to import the following modules:
```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/selectel/secretsmanager-go"
)
```

> <picture>
>   <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Mqxx/GitHub-Markdown/main/blockquotes/badge/light-theme/example.svg">
>   <img alt="Example" src="https://raw.githubusercontent.com/Mqxx/GitHub-Markdown/main/blockquotes/badge/dark-theme/example.svg">
> </picture><br>
>
> <details>
>  <summary>Basic Flow with a Service User</summary>
>
>   ```go
>	// Setting up the credentials of your service user from the environment.
>	user := &secretsmanager.ServiceUserCredentials{
>		AccountID: os.Getenv("SELECTEL_ACCOUNT_ID"),
>		ProjectID: os.Getenv("SELECTEL_PROJECT_ID"),
>		Username:  os.Getenv("SELECTEL_USERNAME"),
>		Password:  os.Getenv("SELECTEL_PASSWORD"),
>	}
>
>	// Setting Up Client. It issues tokens itself and takes API addresses from the Keystone catalog.
>	cl, err := secretsmanager.New(
>		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{ServiceUserCredentials: user}),
>		secretsmanager.WithRetryPolicy(secretsmanager.RetryPolicy{MaxRetries: 3, Interval: time.Second}),
>	)
>	if err != nil {
>		log.Fatal(err)
>	}
>
>	// Prepare an empty context, for future requests.
>	ctx := context.Background()
>
>	// Receive all secrets and certificates from Secrets Manager.
>	gotSecrets, err := cl.Secrets.List(ctx)
>	if err != nil {
>		log.Fatal(err)
>	}
>	fmt.Printf("%+v\n", gotSecrets)
>
>	gotCerts, err := cl.Certificates.List(ctx)
>	if err != nil {
>		log.Fatal(err)
>	}
>	fmt.Printf("%+v\n", gotCerts)
>   ```
> </details>

Expanded flow with a service user can be found in [📄 main.go](./main.go)
