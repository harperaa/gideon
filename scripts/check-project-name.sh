#!/bin/sh
# Fails when a file that Git tracks, or its name, has the former name of the
# project in one of its two spellings. Only LICENSE may contain it. This also
# finds the former key of the Helm chart, which had the misspelled one.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

# Joined when the script runs, so this file does not match itself.
legacy="beel""[sz]ebub"

status=0
git grep -n -i -e "$legacy" -- . ':!/LICENSE'
code=$?
case "$code" in
  0)
    echo "::error::The former project name is in tracked files (only LICENSE may contain it)."
    status=1
    ;;
  1) ;;
  *)
    echo "::error::git grep failed with exit code $code."
    exit 2
    ;;
esac

if git ls-files | grep -i -e "$legacy"; then
  echo "::error::The former project name is in the names of tracked files."
  status=1
fi

exit "$status"
