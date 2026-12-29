package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/selectel/secretsmanager-go"
)

func main() {
	// Setting up the credentials of your service user from the environment.
	user := &secretsmanager.ServiceUserCredentials{
		AccountID: os.Getenv("SELECTEL_ACCOUNT_ID"),
		ProjectID: os.Getenv("SELECTEL_PROJECT_ID"),
		Username:  os.Getenv("SELECTEL_USERNAME"),
		Password:  os.Getenv("SELECTEL_PASSWORD"),
	}

	// Setting Up Client. It issues tokens itself and takes API addresses from the Keystone catalog.
	cl, err := secretsmanager.New(
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{ServiceUserCredentials: user}),
		secretsmanager.WithRetryPolicy(secretsmanager.RetryPolicy{MaxRetries: 3, Interval: time.Second}),
	)
	if err != nil {
		log.Fatal(err)
	}

	// Prepare an empty context, for future requests.
	ctx := context.Background()

	// Recieve all secrets from Secret Manager.
	gotSecrets, err := cl.Secrets.List(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%+v\n", gotSecrets)

	// Recieve all certificates from Secret Manager.
	gotCerts, err := cl.Certificates.List(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%+v\n", gotCerts)
}
