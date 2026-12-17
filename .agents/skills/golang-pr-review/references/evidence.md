# Evidence

Three absolute paths are used throughout: `$CTX` (the context directory, where
every output is saved), `$HEAD_TREE` (a worktree of the PR head) and `$BASE_TREE`
(a worktree of the merge-base). The checks in the table run in `$HEAD_TREE`, from
the module root that owns the changed files (one run per module when a `go.mod`
sits in a subdirectory). The recipes below run from any directory. A missing tool
is reported as "not run", never as a pass. Run one PR at a time.

## Setup

For a PR, from any clone of the repository. Nothing here switches the branch of
the user's checkout:

```bash
CTX="$SCRATCH/go-review-<n>"; HEAD_TREE="$SCRATCH/pr<n>-head"; BASE_TREE="$SCRATCH/pr<n>-base"
mkdir -p "$CTX"
gh pr view <n> --json title,body,baseRefName,headRefName,headRefOid
gh repo view --json visibility
git fetch origin <base> pull/<n>/head:refs/remotes/origin/pr-<n>
git worktree add --detach "$HEAD_TREE" origin/pr-<n>
MB=$(git -C "$HEAD_TREE" merge-base origin/<base> HEAD)
git worktree add --detach "$BASE_TREE" "$MB"
git -C "$HEAD_TREE" diff "$MB" HEAD > "$CTX/diff.patch"
git -C "$HEAD_TREE" diff --name-only "$MB" HEAD > "$CTX/files.txt"
```

"Base" always means `$MB`, never the tip of `origin/<base>`, which keeps moving:
comparing against the tip charges the PR with other people's commits.

For a local branch, `HEAD_TREE` is the current checkout
(`git rev-parse --show-toplevel`), no ref is fetched and only the base worktree
is created. Uncommitted changes are not part of the review; name them in the
report.

When the review ends, remove what you created. The worktrees and the fetched ref
live in the clone's shared `.git`:

```bash
git worktree remove --force "$HEAD_TREE"; git worktree remove --force "$BASE_TREE"
git update-ref -d refs/remotes/origin/pr-<n>
```

## Packages

`pkgs.txt` lists the changed packages. `pkgs <tree>` loads the ones that exist in
that tree into the `PKGS` array: a package the PR adds is missing at the base, one
it deletes is missing at the head, and `go` aborts on a directory that is not
there.

```bash
awk -F/ '/\.go$/ { if (NF == 1) print "."; else { sub("/[^/]*$", ""); print "./" $0 "/..." } }' \
  "$CTX/files.txt" | sort -u > "$CTX/pkgs.txt"
pkgs() { PKGS=(); while IFS= read -r p; do [ -d "$1/${p%/...}" ] && PKGS+=("$p"); done < "$CTX/pkgs.txt"; }
pkgs "$HEAD_TREE"
```

`PKGS` is an array on purpose: a string such as `PKGS="./a/... ./b/..."` reaches
`go` as one argument and fails with "matched no packages". When an exported
signature changed, add the packages that import it to `pkgs.txt`.

## Checks

| Check | Command (details below) | Feeds axis |
|---|---|---|
| Go version | `go list -m -f '{{.GoVersion}}'` and `go version` | all |
| Format | `gofmt -l` on the changed `.go` files | 3 |
| Build | `go build ./...` | 1 |
| Vet | `go vet ./...`, then once per build tag the repo's tests use | 1, 10 |
| Race tests | `pkgs "$HEAD_TREE"; go test -race -count=1 "${PKGS[@]}"`; `-count=3` when the diff adds or changes a goroutine, lock, channel or shared type | 1, 2, 10 |
| Coverage of the change | The coverage recipe below, saved as `uncovered.txt` | 10 |
| Layer imports | The import recipe below, saved as `imports.txt` (only the edges the PR adds) | 6 |
| Third-party imports | The `go.mod` diff plus, from `imports.txt`, every import outside the module and the standard library that the PR adds to a package | 6 |
| SQL inventory (diff touches SQL) | The changed `.sql` and migration files, and the query strings changed in Go files, saved as `sql.txt`; `EXPLAIN (ANALYZE, BUFFERS)` output when the PR provides it or a disposable database is reachable | 12 |
| Route inventory (diff touches HTTP) | The routes registered at base and head, saved as `routes.txt`; the API description diff when the repo generates one | 13 |
| Lint, new issues only | `golangci-lint run --new-from-rev="$MB" ./...` | 3, 5 |
| Module hygiene (if `go.mod` or `go.sum` changed) | `go mod tidy -diff` (Go 1.23+), `go mod verify` | 3 |
| Vulnerabilities (if dependencies changed) | `govulncheck ./...` | 9 |
| Benchmarks (if changed packages have any, or the diff touches a hot path) | The benchmark recipe below, at base and head, then `benchstat` | 7, 8 |
| Escape analysis (diff touches a hot path) | The escape recipe below, saved as `escape.txt` | 7 |
| Contention (diff adds or changes a lock on a hot path) | The contention recipe below | 2, 8 |
| API diff (module imported by other repos) | `apidiff` from `golang.org/x/exp/cmd/apidiff`, base versus head | 5 |
| Integration and functional suites | Optional. Run the repo's targets only when their services are reachable; otherwise report "not run: needs <service>". Always run `go vet -tags <tag> ./...` for each tag so the suites still compile | 10 |

## Recipes

Vet per build tag:

```bash
grep -rh '^//go:build' --include='*_test.go' "$HEAD_TREE" | sort | uniq -c
(cd "$HEAD_TREE" && go vet -tags <tag> ./...)
```

Lint: `./...` is the default. A scope narrowed to the directories of `files.txt`
is allowed when the full run exceeds the time budget; say so in the evidence
table.

Coverage of the change. List the zero-count blocks of the coverage profile and
keep the ones that overlap a line the diff adds:

```bash
pkgs "$HEAD_TREE"
(cd "$HEAD_TREE" && go test -count=1 -coverprofile="$CTX/cover.out" "${PKGS[@]}")
git -C "$HEAD_TREE" diff -U0 "$MB" HEAD -- '*.go' | awk '
  /^\+\+\+ b\// { f = substr($2, 3) }
  /^@@/ { split($3, a, ","); s = substr(a[1], 2); n = (a[2] == "" ? 1 : a[2]); if (n > 0) print f, s, s + n - 1 }' > "$CTX/added.txt"
awk '$NF == 0 { split($1, p, ":"); split(p[2], r, ","); split(r[1], s, "."); split(r[2], e, "."); print p[1], s[1], e[1] }' \
  "$CTX/cover.out" > "$CTX/zero.txt"
awk -v mod="$(cd "$HEAD_TREE" && go list -m)/" '
  NR == FNR { a[$1] = a[$1] " " $2 ":" $3; next }
  { f = $1; if (index(f, mod) == 1) f = substr(f, length(mod) + 1)
    n = split(a[f], r, " ")
    for (i = 1; i <= n; i++) { split(r[i], x, ":"); if ($2 <= x[2] && $3 >= x[1]) { print f, $2, $3; break } } }' \
  "$CTX/added.txt" "$CTX/zero.txt" > "$CTX/uncovered.txt"
```

`uncovered.txt` holds `file startLine endLine` for every changed block no test
executed; the axis 10 reviewer reads it. An empty file means every changed block
ran. A package without tests shows up whole.

Layer imports. Save the full lists at base and head, then keep the added edges:

```bash
imports() { pkgs "$1"; (cd "$1" && go list -f '{{.ImportPath}} {{join .Imports " "}}' "${PKGS[@]}" \
  | awk '{ for (i = 2; i <= NF; i++) print $1 " -> " $i }' | sort -u); }
imports "$BASE_TREE" > "$CTX/imports-base.txt"; imports "$HEAD_TREE" > "$CTX/imports-head.txt"
comm -13 "$CTX/imports-base.txt" "$CTX/imports-head.txt" > "$CTX/imports.txt"   # edges the PR adds
```

Escape analysis, filtered to the changed non-test files. The pattern carries a
bare `|` (a `\|` is a literal bar under `grep -E`). Line and column numbers are
stripped, or every shifted line shows up as a difference:

```bash
grep '\.go$' "$CTX/files.txt" | grep -v '_test\.go$' > "$CTX/files-go.txt"
esc() { pkgs "$1"; (cd "$1" && go build -gcflags='-m' "${PKGS[@]}" 2>&1 \
  | grep -E 'escapes to heap|moved to heap' | grep -F -f "$CTX/files-go.txt" \
  | sed -E 's/:[0-9]+:[0-9]+:/:/' | sort | uniq -c); }
esc "$BASE_TREE" > "$CTX/escape-base.txt"; esc "$HEAD_TREE" > "$CTX/escape-head.txt"
diff "$CTX/escape-base.txt" "$CTX/escape-head.txt" > "$CTX/escape.txt"   # lines starting with > are new escapes
```

Benchmarks, for the changed packages that have any:

```bash
bench() { pkgs "$1"; (cd "$1" && go test -run '^$' -bench . -benchmem -count=6 "${PKGS[@]}"); }
bench "$BASE_TREE" > "$CTX/bench-base.txt"; bench "$HEAD_TREE" > "$CTX/bench-head.txt"
benchstat "$CTX/bench-base.txt" "$CTX/bench-head.txt"
```

Contention:

```bash
pkgs "$HEAD_TREE"
(cd "$HEAD_TREE" && go test -run '^$' -bench <parallel benchmarks> -cpu 1,4,8 -mutexprofile "$CTX/mutex.out" "${PKGS[@]}")
```

Changed lines without generated files, for the report header:

```bash
git -C "$HEAD_TREE" diff --numstat "$MB" HEAD -- . ':!**/mocks/**' ':!*.pb.go' ':!*_gen.go' ':!*_mock.go' ':!docs/' \
  | awk '{ a += $1; r += $2 } END { print "+" a "/-" r }'
```

The setup, packages, coverage, imports and escape recipes run as written in
bash 3.2 (macOS) and zsh, including a PR that adds one package and deletes
another. `mapfile` does not exist in bash 3.2, hence the `while read` loop.

## Rules

- A check that fails because of the PR is a gate failure and goes in the verdict. A check that already fails on the base is recorded as pre-existing.
- Use the repo's own targets (`make test`, `make lint`) when they add flags or tags the plain command lacks. The profile names them.
- Do not install tools into the reviewed repo. `go run <module>@latest` or a scratch `GOBIN` is fine.
- Timing-sensitive tests that fail once are re-run alone before being reported.
- Never read `.env*` to make a suite run. A suite that needs one is "not run".
