#!/bin/sh
# Fails when a translated README has other headings or links than README.md, or
# when a relative link in one of them leads to a file that Git does not track.
# It compares the number of headings per level and the set of link and image
# targets. It never opens a URL. Links within a page are skipped, because their
# anchors are translated.
set -u
LC_ALL=C
export LC_ALL
cd "$(git rev-parse --show-toplevel)" || exit 2
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT

status=0
fail() {
  echo "::error::$1"
  status=1
}

# The Markdown in file $1 without code blocks and one-line comments.
prose() {
  awk '/^```/ { code = !code; next } !code' "$1" | sed 's/<!--.*-->//g'
}

headings() {
  prose "$1" | awk '
    /^# / { one++ }
    /^## / { two++ }
    /^### / { three++ }
    END { printf "%d of #, %d of ##, %d of ###\n", one, two, three }'
}

targets() {
  prose "$1" | grep -o ']([^)]*)' | sed -e 's/^](//' -e 's/)$//' | grep -v '^#'
}

# Rewrites targets that are relative to docs/readme/ to paths from the root.
from_root() {
  sed -e '/^https*:/b' \
    -e 's|^\.\./\.\./||' -e t \
    -e 's|^\.\./|docs/|' -e t \
    -e 's|^|docs/readme/|'
}

# Reports the relative targets of file $1, listed in file $2, that are missing.
check_exist() {
  if ! grep -v '^https*:' "$2" | sed 's/#.*//' |
    xargs git ls-files --error-unmatch -- >/dev/null; then
    fail "$1 links to files that are not in the repository (listed above)."
  fi
}

check_translation() {
  file="docs/readme/README.$1.md"
  if [ ! -f "$file" ]; then
    fail "$file is missing."
    return
  fi

  found=$(headings "$file")
  if [ "$found" != "$expected" ]; then
    fail "$file has other headings than README.md: found $found; expected $expected."
  fi

  targets "$file" | from_root | sort -u >"$work/translation"
  if ! diff "$work/english" "$work/translation" >"$work/diff"; then
    grep '^[<>]' "$work/diff"
    fail "$file has other links than README.md (< is missing, > is extra; paths are from the root)."
  fi
  check_exist "$file" "$work/translation"
}

expected=$(headings README.md)
targets README.md | sort -u >"$work/english"
check_exist README.md "$work/english"

check_translation de
check_translation es
check_translation fr
check_translation it
check_translation ja
check_translation ko
check_translation pt-BR
check_translation ru
check_translation zh-CN

# A new translation needs a line above.
if [ "$(git ls-files 'docs/readme/README.*.md' | grep -c .)" -ne 9 ]; then
  fail "docs/readme/ does not have the 9 translations that this script checks. Update the list in it."
fi

if [ "$status" -eq 0 ]; then
  echo "All 9 translations match README.md: $expected, $(grep -c . "$work/english") link targets."
fi
exit "$status"
