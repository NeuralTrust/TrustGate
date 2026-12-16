# Evidence

Run in the reviewed tree, from the module root that owns the changed files (one
run per module in a multi-module repo). Save each output under the context
directory. A missing tool is reported as "not run", never as a pass. Run one PR
at a time.

`<pkgs>` is the list of changed packages: `go list ./...` filtered by the
directories in `files.txt`. When an exported signature changed, add the packages
that import them.

| Check | Command | Feeds axis |
|---|---|---|
| Go version | `go list -m -f '{{.GoVersion}}'` and `go version` | all |
| Format | `gofmt -l <changed .go files>` | 3 |
| Build | `go build ./...` | 1 |
| Vet | `go vet ./...`, then once per build tag the repo's tests use (`grep -rh '^//go:build' --include='*_test.go'`) | 1, 10 |
| Race tests | `go test -race -count=1 <pkgs>`; `-count=3` when the diff adds or changes a goroutine, lock, channel or shared type | 1, 2, 10 |
| Coverage of the change | `go test -count=1 -coverprofile=cover.out <pkgs>`; the axis 10 reviewer maps `cover.out` to the changed lines | 10 |
| Layer imports | `go list -f '{{.ImportPath}}: {{join .Imports " "}}' <pkgs>`, run at base and head and saved as `imports.txt`, to list the import edges the PR adds | 6 |
| Third-party imports | The `go.mod` diff plus, from `imports.txt`, every import outside the module and the standard library that the PR adds to a package | 6 |
| SQL inventory (diff touches SQL) | The changed `.sql` and migration files, and the query strings changed in Go files, saved as `sql.txt`; `EXPLAIN (ANALYZE, BUFFERS)` output when the PR provides it or a disposable database is reachable | 12 |
| Route inventory (diff touches HTTP) | The routes registered at base and head, saved as `routes.txt`; the API description diff when the repo generates one | 13 |
| Lint, new issues only | `golangci-lint run --new-from-rev=origin/<base> ./...` | 3, 5 |
| Module hygiene (if `go.mod` or `go.sum` changed) | `go mod tidy -diff` (Go 1.23+), `go mod verify` | 3 |
| Vulnerabilities (if dependencies changed) | `govulncheck ./...` | 9 |
| Benchmarks (if changed packages have any, or the diff touches a hot path) | `go test -run '^$' -bench . -benchmem -count=6 <pkgs>` at base and head, then `benchstat base.txt head.txt` | 7, 8 |
| Escape analysis (diff touches a hot path) | `go build -gcflags='-m' <pkgs> 2>&1 \| grep -E 'escapes to heap\|moved to heap'` at base and head, filtered to the changed files and saved as `escape.txt` | 7 |
| Contention (diff adds or changes a lock on a hot path) | `go test -run '^$' -bench <parallel benchmarks> -cpu 1,4,8 -mutexprofile mutex.out <pkgs>` | 2, 8 |
| API diff (module imported by other repos) | `apidiff` from `golang.org/x/exp/cmd/apidiff`, base versus head | 5 |

Rules:

- A check that fails because of the PR is a gate failure and goes in the verdict. A check that already fails on the base is recorded as pre-existing.
- Use the repo's own targets (`make test`, `make lint`) when they add flags or tags the plain command lacks. The profile names them.
- Do not install tools into the reviewed repo. `go run <module>@latest` or a scratch `GOBIN` is fine.
- Timing-sensitive tests that fail once are re-run alone before being reported.
