# xray-utils — Agent Instructions

Repository for Xray subscription management, config resolution, and TUI testing tools.

## Stack

- **Language**: Go 1.26.3
- **Module**: `xray-utils`
- **TUI Framework**: Bubble Tea (charm.sh) — when TUI is implemented
- **Core Dependency**: `github.com/xtls/libxray` — config conversion, process management
- **Storage**: JSON file persistence (human-readable, debuggable)

## Structure

```
xray-utils/
├── cmd/
│   ├── resolver/          # CLI entrypoint (existing behavior)
│   └── tui/               # TUI entrypoint (future)
├── internal/
│   ├── resolver/          # URL parsing, VLESS normalization, config conversion
│   ├── storage/           # JSON persistence (subscriptions, results, settings)
│   ├── xray/              # Process lifecycle, config builder
│   ├── checker/           # TSPU checks (IP/CIDR, TLS fingerprint, connection count)
│   └── tui/               # Bubble Tea application (future)
├── assets/                # Xray config templates
└── scripts/               # Integration tests
```

## Key Files

- `internal/resolver/vless.go` — VLESS URL parsing, alias normalization, validation warnings
- `internal/resolver/sharelink.go` — Share link extraction, base64 decoding, HTTP fetching
- `internal/resolver/run.go` — CLI orchestration (the old main loop)
- `internal/resolver/convert.go` — JSON mapping, dial target printing
- `internal/resolver/normalize.go` — Outbound name normalization
- `internal/resolver/merge.go` — Outbound merging

## Commands

```bash
go test ./...                    # run all tests
go build ./cmd/resolver          # build CLI binary
go run ./cmd/resolver --help     # run CLI with help
```

## Non-Negotiables

- All exported identifiers must have doc comments
- All packages must have package-level doc comments
- No `panic` in TUI code — errors bubble up to modal dialogs
- Error wrapping: `fmt.Errorf("...: %w", err)` everywhere
- Use `context.Context` for all I/O operations
- No global state — all state in structs
- Test coverage: 80% for `resolver`, `storage`, `checker`, `xray`
- Never commit generated JSON files (already in `.gitignore`)

## Testing

- `go test ./...` must pass before any commit
- `golangci-lint run` must pass before any commit
- Integration tests: mock Xray binary, temp directories for storage
- Golden files for JSON output comparisons in `testdata/`

## Module Rename

This module was renamed from `xray-config-resolver` to `xray-utils`. All imports should use `xray-utils`.

## Conventions

- Package naming: short, lowercase, no underscores (`resolver`, not `xray_resolver`)
- Interface naming: `-er` suffix (`Runner`, `Store`, `Checker`)
- Constructor pattern: `NewXxx()` returns `(T, error)`
- File I/O: atomic writes (temp file + rename) for JSON persistence
