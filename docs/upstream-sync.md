# Syncing with upstream

Gideon is derived from an upstream open-source project (its author is credited
in `NOTICE`). This page describes how to bring upstream changes into Gideon
while keeping Gideon's name and module path.

The `Verify / Project Name Check` CI job fails if the upstream project name
appears in any tracked file other than `LICENSE`, or in any tracked file name.
It also finds the misspelling that the Helm chart once used. A sync PR must pass
it like any other PR. Run it yourself with `./scripts/check-project-name.sh`.

The check has one exception, for the credit to the upstream project. `README.md`
and each `docs/readme/README.*.md` may have a single line with the exact link to
the upstream repository. That line may also name the upstream team once. A
second mention fails, on the same line or on another one, and so do the
misspelling, another link target and a credit in any other file.
`scripts/check_project_name_test.go` tests these cases.

The same job fails if `LICENSE` is not the verbatim GPL-3.0 text, so keep
Gideon's `LICENSE` and `NOTICE` when you merge.

The commands below use bash and GNU sed (on macOS, use `gsed` or run them in
a Linux container).

## 1. Add the upstream remote and fetch

```sh
UPSTREAM_URL=<clone URL of the upstream repository>
git remote add upstream "$UPSTREAM_URL"   # once per clone
git fetch upstream
UPSTREAM_BRANCH=$(git remote show upstream | sed -n 's/.*HEAD branch: //p')
```

## 2. Merge upstream into a sync branch

```sh
git fetch origin
git switch -c sync/upstream-$(date +%Y%m%d) origin/main
git merge --no-ff "upstream/$UPSTREAM_BRANCH"
```

Resolve conflicts in favour of Gideon's names and paths, keeping upstream's
functional changes. Files that upstream added or renamed will still carry the
upstream name; step 3 handles them.

## 3. Re-apply the name mapping

Read the upstream module path and project name from upstream's `go.mod`, so
they never need to be typed into this repository:

```sh
OLD_MODULE=$(git show "upstream/$UPSTREAM_BRANCH:go.mod" | sed -n 's/^module //p')
OLD=$(printf '%s\n' "$OLD_MODULE" | sed -E 's|/v[0-9]+$||; s|.*/||')
[ -n "$OLD_MODULE" ] && [ -n "$OLD" ] || echo "could not read the upstream module path; stop here"
OLD_TITLE="$(printf '%s' "${OLD:0:1}" | tr '[:lower:]' '[:upper:]')${OLD:1}"
OLD_UPPER=$(printf '%s' "$OLD" | tr '[:lower:]' '[:upper:]')
```

Then, outside `LICENSE`, `NOTICE` and the READMEs. Keep Gideon's `README.md` and
`docs/readme/` in the merge: the mapping would rewrite their credit link.

1. Module path: replace the upstream module path with
   `github.com/harperaa/gideon/v3`.

   ```sh
   git grep -l -F "$OLD_MODULE" -- . ':!LICENSE' ':!NOTICE' ':!README.md' ':!docs/readme' \
     | xargs -r sed -i "s|$OLD_MODULE|github.com/harperaa/gideon/v3|g"
   ```

2. Names, case-preserving: `$OLD` → `gideon`, `$OLD_TITLE` → `Gideon`,
   `$OLD_UPPER` → `GIDEON` (this also maps upstream environment variable
   prefixes to `GIDEON_`).

   ```sh
   git grep -l -i -e "$OLD" -- . ':!LICENSE' ':!NOTICE' ':!README.md' ':!docs/readme' \
     | xargs -r sed -i -e "s/$OLD/gideon/g" -e "s/$OLD_TITLE/Gideon/g" -e "s/$OLD_UPPER/GIDEON/g"
   ```

3. File names:

   ```sh
   git ls-files | grep -i -e "$OLD" | while read -r f; do
     new=$(printf '%s' "$f" | sed -e "s/$OLD/gideon/g" -e "s/$OLD_TITLE/Gideon/g" -e "s/$OLD_UPPER/GIDEON/g")
     mkdir -p "$(dirname "$new")"
     git mv "$f" "$new"
   done
   ```

4. Review what the mapping produced. Links to upstream's own websites,
   organisation or product pages should be removed rather than renamed.
   Check for anything left over with the script that CI runs:

   ```sh
   ./scripts/check-project-name.sh
   ```

   It must print nothing.

## 4. Test

Use the Go version from `go.mod`:

```sh
gofmt -l $(git ls-files '*.go')   # must print nothing
go build ./...
go vet ./...
go test ./...
```

## 5. Open a pull request

Commit the merge and the mapping, push the sync branch and open a PR against
`main`. Merge it with a merge commit (not squash or rebase) so upstream's
history stays an ancestor of `main` and the next sync only brings in newer
upstream commits.
