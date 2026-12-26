#!/bin/sh
# Tests sandbox-wrapper against fake-cli. No container and no sample is started.
# Run it once as an ordinary user and once as root: the wrapper hands the files
# of a job to the container user only when it is root.
set -u

here=$(cd "$(dirname "$0")" && pwd)
base=$(mktemp -d)
trap 'chmod -R u+rwx "$base"; rm -rf "$base"' EXIT

self=$(id -u)
if [ "$self" = 0 ]; then
  user=65532:65532
else
  user=$self:$(id -g)
fi
job=7f1c2a52-0d1e-4f0b-9a55-3f1f5d0f7a11
digest=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
image=registry.example/sandbox@sha256:$digest
container=gideon-detonation-$job

count=0
failures=0
case_name=''

problem() {
  failures=$((failures + 1))
  printf 'FAIL %s: %s\n' "$case_name" "$1"
  sed 's/^/    /' "$dir/log" 2>/dev/null
}

# Prepares a job, a configuration and a daemon that work.
setup() {
  case_name=$1
  count=$((count + 1))
  dir=$base/$count
  state=$dir/state
  wrapper=$dir/wrapper
  config=$wrapper.conf
  sample=$dir/input/sample
  output=$dir/output
  mkdir -p "$state" "$dir/input" "$output"
  chmod 700 "$dir" "$dir/input" "$output"
  cp "$here/../sandbox-wrapper" "$wrapper"
  cp "$here/fake-cli" "$dir/cli"
  cp "$here/../seccomp.json" "$dir/seccomp.json"
  chmod 700 "$wrapper" "$dir/cli"
  chmod 644 "$dir/seccomp.json"
  printf 'not executed\n' >"$sample"
  chmod 400 "$sample"
  echo shared-default >"$state/default-runtime"
  echo test-sandbox >"$state/actual-runtime"
  echo report >"$state/agent"
  cat >"$config" <<EOF
# comment
cli=$dir/cli

runtime=test-sandbox
image=$image
user=$user
memory=512m
cpus=0.5
pids=128
tmpfs=64m
seccomp=$dir/seccomp.json
EOF
  chmod 600 "$config"
}

# Replaces the line of a key. An empty second argument removes it.
configure() {
  grep -v "^$1=" "$config" >"$dir/new"
  if [ -n "$2" ]; then printf '%s\n' "$2" >>"$dir/new"; fi
  cat "$dir/new" >"$config"
}

# Calls the wrapper the way Gideon does.
run() {
  (cd / && exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C \
    "$wrapper" "$job" "$sample" "$output" "${1:-5}") >"$dir/log" 2>&1
  code=$?
}

expect_code() {
  [ "$code" -eq "$1" ] || problem "exit code $code instead of $1"
}

expect_log() {
  grep -q -F -e "$1" "$dir/log" || problem "the log lacks: $1"
  [ "$(wc -c <"$dir/log")" -lt 1024 ] || problem "the log is too long"
}

expect_gone() {
  [ ! -e "$state/container" ] || problem "the container still exists"
  [ ! -e "$state/unexpected" ] || problem "$(cat "$state/unexpected")"
}

# The refusal has to come before a container exists.
expect_refusal() {
  run
  expect_code 2
  expect_log "refused: $1"
  [ ! -e "$state/create.argv" ] || problem "a container was created"
}

# --- The normal case ---------------------------------------------------------

setup "complete run"
run
expect_code 0
expect_gone
expect_log completed
[ -s "$output/report.json" ] || problem "the report is missing"
[ -s "$output/files/x" ] || problem "the collected file is missing"
if grep -q "text of the sample" "$dir/log"; then problem "the log has text of the container"; fi
# The whole argument list, so that nothing can be added unnoticed: no other
# mount, network, variable, device or namespace of the host.
cat >"$dir/want" <<EOF
create
--name
$container
--rm
--pull
never
--runtime
test-sandbox
--init
--network
none
--ipc
none
--read-only
--cap-drop
ALL
--security-opt
no-new-privileges
--security-opt
seccomp=$dir/seccomp.json
--user
$user
--pids-limit
128
--memory
512m
--memory-swap
512m
--cpus
0.5
--log-driver
none
--tmpfs
/tmp:rw,exec,nosuid,nodev,size=64m,mode=0700,uid=${user%:*},gid=${user#*:}
--mount
type=bind,source=$sample,target=/input/sample,readonly
--mount
type=bind,source=$output,target=/output
$image
--timeout
5
--all-processes
EOF
diff "$dir/want" "$state/create.argv" >"$dir/log" || problem "the arguments of create differ"
[ "$(grep -c '^create ' "$state/calls")" -eq 1 ] || problem "not exactly one container was created"
grep -q '^DOCKER_CONFIG=/nonexistent$' "$state/env" || problem "the client reads settings of the user"
# The container user owns both files, and their modes are as tight as before.
for file in sample output; do
  read -r mode _ uid gid _ <"$state/$file.owner"
  case $mode in
    -r-------- | -r--------. | drwx------ | drwx------.) ;;
    *) problem "$file has mode $mode" ;;
  esac
  [ "$uid" = "${user%:*}" ] || problem "$file belongs to $uid"
  if [ "$self" = 0 ] && [ "$gid" != "${user#*:}" ]; then problem "$file has group $gid"; fi
done

setup "dedicated daemon"
configure socket "socket=/run/sandbox/daemon.sock"
run
expect_code 0
[ "$(cat "$state/host")" = unix:///run/sandbox/daemon.sock ] || problem "another daemon was used"
if grep -q -v '^--host ' "$state/calls"; then problem "a call went to the default daemon"; fi

setup "probe accepts"
printf '#!/bin/sh\necho "$@" >%s\n' "$state/probed" >"$dir/probe"
chmod 700 "$dir/probe"
configure probe "probe=$dir/probe"
run
expect_code 0
[ "$(cat "$state/probed")" = test-sandbox ] || problem "the probe did not get the runtime"

setup "configuration without a final newline and with mode 0400"
printf 'probe=%s' "$dir/cli" >>"$config"
chmod 400 "$config"
run
# The fake client does not know this call, so this proves that the line is read.
expect_code 2
expect_log "the probe did not accept"

# --- Refused before a container exists ---------------------------------------

for value in '' runc RunC io.containerd.runc.v2 '<your-sandbox-runtime>' 'a b' '--privileged' "\$(id)"; do
  setup "runtime '$value'"
  configure runtime "runtime=$value"
  expect_refusal "the configuration has an invalid value for runtime"
done

setup "default runtime"
echo test-sandbox >"$state/default-runtime"
expect_refusal "the configured runtime is the default"

setup "unknown default runtime"
: >"$state/default-runtime"
expect_refusal "the default runtime of the daemon is not known"

setup "silent daemon"
rm "$state/default-runtime"
expect_refusal "the container daemon does not answer"

setup "probe refuses"
printf '#!/bin/sh\nexit 1\n' >"$dir/probe"
chmod 700 "$dir/probe"
configure probe "probe=$dir/probe"
expect_refusal "the probe did not accept"

for value in '' sandbox sandbox:latest "sandbox:latest@sha256:abc" "@sha256:$digest" "-x@sha256:$digest" \
  "a@b@sha256:$digest" "sandbox@sha256:${digest}0" "sandbox@sha256:${digest%?}G" "sandbox@sha256:<digest>"; do
  setup "image '$value'"
  configure image "image=$value"
  expect_refusal "the configuration has an invalid value for image"
done

for line in user=0:0 user=0:5 user=5:0 user=5 user=a:b user=1:2:3 memory=0m memory=512 memory=-1 memory=5mm \
  cpus=0 cpus=0.0 cpus=0.00 cpus=1.234 cpus=. cpus=1. cpus=x pids=0 pids=-1 pids=1e3 tmpfs=0 "tmpfs=1m,mode=0777" \
  seccomp=unconfined seccomp=/a/../b seccomp=relative.json "seccomp=/a b" cli=docker "cli=/bin/sh -c" socket=tcp://host; do
  setup "value $line"
  configure "${line%%=*}" "$line"
  expect_refusal "the configuration has an invalid value for ${line%%=*}"
done

for key in cli runtime image user memory cpus pids tmpfs seccomp; do
  setup "missing $key"
  configure "$key" ''
  expect_refusal "the configuration lacks a required key"
done

setup "unknown key"
echo "network=host" >>"$config"
expect_refusal "the configuration has an unknown key"

setup "repeated key"
echo "runtime=test-sandbox" >>"$config"
expect_refusal "the configuration has a key twice"

setup "line that is not key=value"
echo "touch $dir/executed" >>"$config"
expect_refusal "the configuration has a line that is not key=value"

setup "configuration is not executed"
configure pids "pids=\$(touch $dir/executed)"
expect_refusal "the configuration has an invalid value for pids"
[ ! -e "$dir/executed" ] || problem "the configuration was executed"

for mode in 640 604 620 602 644 666 700; do
  setup "configuration with mode $mode"
  chmod "$mode" "$config"
  expect_refusal "the configuration must"
done

setup "configuration is a link"
mv "$config" "$dir/real.conf"
ln -s "$dir/real.conf" "$config"
expect_refusal "the configuration must be a regular file"

setup "configuration is a directory"
rm "$config"
mkdir "$config"
expect_refusal "the configuration must be a regular file"

setup "no configuration"
rm "$config"
expect_refusal "the configuration must be a regular file"

setup "seccomp profile that others can change"
chmod 666 "$dir/seccomp.json"
expect_refusal "seccomp is not a file"

setup "client that others can change"
chmod 777 "$dir/cli"
expect_refusal "cli is not a program"

if [ "$self" = 0 ]; then
  setup "configuration of another user"
  chown 12345 "$config"
  expect_refusal "the configuration must be a regular file"
else
  setup "container user that is another one"
  configure user "user=$((self + 1)):5"
  expect_refusal "user must have the ID"
fi

setup "output directory is not empty"
: >"$output/old"
expect_refusal "the output directory is not empty"

setup "output directory is open to others"
chmod 755 "$output"
expect_refusal "the output directory is not private"

setup "sample is open to others"
chmod 444 "$sample"
expect_refusal "the sample is not private"

setup "sample is a link"
mv "$sample" "$dir/real"
ln -s "$dir/real" "$sample"
expect_refusal "the sample is not a regular file"

setup "path with a comma"
output=$dir/output,readonly
mkdir -m 700 "$output"
expect_refusal "a path has characters"

setup "timeout is not a number"
run -1
expect_code 2
expect_log "the timeout is not valid"

setup "job ID is not a UUID"
good=$job
job=--privileged
expect_refusal "the job ID is not a UUID"
job=$good

# --- Failures of the container -----------------------------------------------

for actual in runc shared-default ''; do
  setup "container got the runtime '$actual'"
  echo "$actual" >"$state/actual-runtime"
  run
  expect_code 1
  expect_gone
  expect_log "another runtime"
  [ ! -e "$state/started" ] || problem "the container was started"
done

setup "container cannot be created"
: >"$state/create-fails"
run
expect_code 1
expect_gone
expect_log "not created: no such runtime"
[ ! -e "$state/started" ] || problem "the container was started"

setup "agent fails"
echo exit-3 >"$state/agent"
run
expect_code 1
expect_gone
expect_log "ended with code 3"

for agent in empty link files-link extra; do
  setup "output: $agent"
  echo "$agent" >"$state/agent"
  run
  expect_code 1
  expect_gone
  expect_log "failed: the "
done

setup "locked directory in the output"
echo locked >"$state/agent"
run
expect_code 0
rm -rf "$output/files" || problem "the output cannot be removed"

setup "container outlives the client"
echo 2 >"$state/rm-failures"
run
expect_code 0
expect_gone
[ "$(grep -c '^rm --force ' "$state/calls")" -eq 3 ] || problem "removal was not repeated until it worked"

# --- Time limit and signals --------------------------------------------------

setup "time limit"
echo hang >"$state/agent"
run 1
expect_code 1
expect_gone
expect_log "the time limit is reached"

# Starts the wrapper as the leader of a process group, as Gideon does.
start() {
  (cd / && exec setsid env -i PATH=/usr/bin:/bin LANG=C "$wrapper" "$job" "$sample" "$output" 60) >"$dir/log" 2>&1 &
  pid=$!
  waited=0
  until [ -e "$state/started" ] || [ "$waited" -ge 100 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  [ -e "$state/started" ] || problem "the container was not started"
}

for signal in TERM HUP; do
  for target in process group; do
    setup "$signal to the $target"
    echo hang >"$state/agent"
    echo 1 >"$state/rm-failures"
    start
    if [ "$target" = group ]; then
      kill -s "$signal" -- "-$pid"
    else
      kill -s "$signal" "$pid"
    fi
    wait "$pid"
    code=$?
    expect_code 1
    expect_gone
    expect_log "stopped by a signal"
  done
done

setup "waits for a daemon that does not answer"
echo hang >"$state/agent"
start
: >"$state/silent"
kill -s TERM "$pid"
sleep 3
kill -0 "$pid" 2>/dev/null || problem "it ended without knowing that the container is gone"
rm "$state/silent"
wait "$pid"
code=$?
expect_code 1
expect_gone

printf '%s cases as user %s, %s failures\n' "$count" "$self" "$failures"
[ "$failures" -eq 0 ]
