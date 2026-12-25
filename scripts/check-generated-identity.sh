#!/bin/sh
# Fails when a file that Git tracks holds the seed, the names or a key of an
# installation. Whoever finds them here can recognize the decoys that use them.
# It prints the names of the files and never their content.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

status=0
report() {
  echo "::error::$1:"
  echo "$2"
  status=1
}

files=$(git ls-files -z | tr '\0' '\n' |
  grep -E '(^|/)(install\.seed|identity\.json|install\.lock|[^/]*\.identity\.pem)$|^state/|(^|/)state/identity/')
if [ -n "$files" ]; then
  report "Files of an install identity are tracked" "$files"
fi

# The content of a seed file and of an identity file, a value for the seed
# variable, and the output of "gideon identity show". No pattern matches itself.
files=$(git grep --cached -l -a -E \
  -e 'v1:[0-9a-f]{64}' \
  -e '"format":[[:space:]]*"gideon-identity' \
  -e 'GIDEON_INSTALL_SEED["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[A-Za-z0-9+/_-]{43}' \
  -e 'Names from:[[:space:]]+(language model|derived from|your persona)')
code=$?
if [ "$code" -gt 1 ]; then
  echo "::error::git grep failed with exit code $code."
  exit 2
fi
if [ -n "$files" ]; then
  report "Content that looks like an install seed or a generated identity is tracked" "$files"
fi

exit "$status"
