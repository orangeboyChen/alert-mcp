# Contributing

- Work on a branch, use English Conventional Commits and submit a pull request.
- Keep transport, alert normalization, source adapters and persistence separate.
- Treat incoming alerts as untrusted data. Never log bodies, callback URLs or credentials. Use synthetic fixtures.
- Use PostgreSQL, GORM migrations and ORM operations only. Do not introduce handwritten SQL.
- Run `gofmt`, `go vet ./...`, `golangci-lint run ./...` and `python3 -B -m unittest discover -s scripts`.
- Set `TEST_DATABASE_URL` to an isolated, disposable PostgreSQL database. Run `go test -p 1 -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...` followed by `./scripts/check-coverage.sh`. Packages share the database, so run them serially. Overall statement coverage must exceed 90%.
- Use Gomega assertions and regenerate the callback mock with `mockgen` from go.uber.org/mock v0.6.0 and `go generate ./internal/storage`.
- Run the signed end-to-end scenario against disposable PostgreSQL with `go test -race -count=1 -v -run "^TestSignedPipeline$" ./internal/events`. CI requires an explicit pass.
- Keep releases manual. Smoke-test both native Linux images before publishing a versioned manifest.
