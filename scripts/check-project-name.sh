#!/bin/sh
# Fails when a file that Git tracks, or its name, has the former name of the
# project in one of its two spellings. Only LICENSE may contain it. This also
# finds the former key of the Helm chart, which had the misspelled one.
#
# The one exception is the credit to the upstream project: a single line in
# README.md and in each docs/readme/README.*.md that has the exact link below.
# Besides the link, that line may name the upstream team once and nothing else.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 2

# Joined when the script runs, so this file does not match itself.
legacy="beel""[sz]ebub"
title="Beel""zebub"
slug="beel""zebub"
link="[$title](https://github.com/$slug-labs/$slug)"

# Drops the first allowed credit line of each README from the matches.
without_credit() {
  awk -v link="$link" -v team="$title Labs" -v legacy="$legacy" '
    # Removes the first occurrence of part from text.
    function cut(text, part,    at) {
      at = index(text, part)
      return at ? substr(text, 1, at - 1) substr(text, at + length(part)) : text
    }
    /^(README\.md|docs\/readme\/README\.[^\/:]*\.md):[0-9]+:/ && index($0, link) {
      file = substr($0, 1, index($0, ":") - 1)
      rest = tolower(cut(cut($0, link), team))
      if (rest !~ legacy && !credited[file]++) next
    }
    { print }'
}

status=0
matches=$(git grep -n -i -e "$legacy" -- . ':!/LICENSE')
code=$?
case "$code" in
  0)
    matches=$(printf '%s\n' "$matches" | without_credit) || exit 2
    if [ -n "$matches" ]; then
      printf '%s\n' "$matches"
      echo "::error::The former project name is in tracked files (only LICENSE and the credit line of a README may contain it)."
      status=1
    fi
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
