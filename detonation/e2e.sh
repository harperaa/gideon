#!/bin/sh
# Proves that an installed wrapper works on this host, with a harmless script as
# the sample. Run it by hand, as the user that runs "gideon detonate":
#
#   ./detonation/e2e.sh /usr/local/libexec/detonation-wrapper
#
# It needs the sandbox runtime you configure. CI never runs it: a CI machine has
# no such runtime, and nothing may run a sample on a kernel that is shared with
# the host.
set -u
umask 077

die() {
  printf 'e2e: FAIL: %s\n' "$1" >&2
  exit 1
}

if [ -n "${CI:-}" ]; then
  die "this must not run in CI"
fi
[ "$#" -eq 1 ] || die "usage: $0 <absolute path of the installed wrapper>"
wrapper=$1

base=$(mktemp -d) || die "no temporary directory"
trap 'rm -rf "$base"' EXIT
mkdir "$base/input" "$base/output"

# The sample checks the sandbox from the inside. Its exit code is in the report.
cat >"$base/script" <<'EOF'
#!/bin/sh
echo "hello from the sandbox"
[ "$(id -u)" != 0 ] || exit 10
if (: >/written) 2>/dev/null; then exit 11; fi
if (: >>/input/sample) 2>/dev/null; then exit 12; fi
grep -q '^CapEff:[[:space:]]*0*$' /proc/self/status || exit 13
python3 -c 'print("python")' || exit 14
perl -e 'print "perl\n"' || exit 15
python3 -c '
import socket, sys
try:
    socket.create_connection(("192.0.2.1", 80), 2)
except OSError:
    sys.exit(0)
sys.exit(1)' || exit 16
printf 'gideon e2e\n' >"$TMPDIR/e2e.txt" || exit 17
EOF
sha=$(sha256sum "$base/script" | cut -d ' ' -f 1)
written=$(printf 'gideon e2e\n' | sha256sum | cut -d ' ' -f 1)
sample=$base/input/$sha
mv "$base/script" "$sample"
chmod 400 "$sample"
job=$(cat /proc/sys/kernel/random/uuid) || die "no job ID"

# The environment and the working directory are those that Gideon uses.
(cd / && exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C \
  "$wrapper" "$job" "$sample" "$base/output" 20)
code=$?
[ "$code" -eq 0 ] || die "the wrapper exited with code $code"

report=$base/output/report.json
[ -s "$report" ] || die "there is no report.json"
expect() {
  grep -q -F -e "$1" "$report" || {
    cat "$report" >&2
    die "report.json lacks $1"
  }
}
expect "\"sha256\":\"$sha\""
expect '"execution":"started"'
expect '"method":"shell"'
expect '"exitCode":0'
expect "\"sha256\":\"$written\",\"collected\":true"
[ "$(sha256sum <"$base/output/files/$written" | cut -d ' ' -f 1)" = "$written" ] || die "the written file was not collected"

echo "e2e: PASS"
