# xray-utils

CLI resolver and TUI for managing Xray subscriptions, resolving share links, and testing connections against Remnanode VPS.

## Quick Start

```bash
# Build CLI
go build ./cmd/resolver

# Run tests
go test ./...

# Run linter
golangci-lint run

# Run CLI
go run ./cmd/resolver -o output.json https://example.com/subscription
```

## Package Structure

```
internal/resolver/
├── vless.go          # VLESS URL parsing, alias normalization, validation warnings
├── sharelink.go      # HTTP fetch, base64 decoding, link extraction
├── run.go            # CLI orchestration
├── convert.go        # JSON mapping, dial target printing
├── normalize.go      # Outbound name normalization
├── merge.go          # Outbound merging
└── resolver_test.go  # Tests
```

## Requirements

- Go 1.26.3+
- `golangci-lint` for static analysis

## License

GPL-3.0 — see [LICENSE](LICENSE)
