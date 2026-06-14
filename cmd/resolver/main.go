package main

import (
	"context"
	"os"

	"xray-utils/internal/resolver"
)

func main() {
	os.Exit(resolver.Run(context.Background(), os.Args[0], os.Args[1:], os.Stdout, os.Stderr))
}
