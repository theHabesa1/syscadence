# shellcheck shell=bash disable=SC2034
# (SC2034: the scripts that source this file use the variables set here.)
# Shared parts of agent-session.sh and benign-session.sh. Source it, do not run
# it. It needs bash.
#
# Safety rules of both scripts:
#   - every file lives in one new directory, which is deleted at the end
#   - every tool with a special name is a stub that sleeps and prints text
#   - commands run with an empty environment, and HOME is inside the directory
#   - the only address that is ever used is 127.0.0.1, and only with --listener

set -u
umask 077

pace=1
rounds=1
port=""
keep=no
work=""

usage() {
  cat <<TEXT
Usage: bash $(basename "$0") [options]

  --pace N         multiply all pauses by N (default 1, 0 means no pauses)
  --rounds N       repeat the session N times (default 1)
  --listener PORT  also connect to a listener that you started on 127.0.0.1:PORT
  --keep           do not delete the working directory at the end
  --help           show this text
TEXT
}

fail() {
  echo "$(basename "$0"): $*" >&2
  exit 2
}

is_number() { [[ "$1" =~ ^[0-9]{1,5}$ ]]; }

read_options() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --pace | --rounds | --listener)
        [ $# -ge 2 ] || fail "$1 needs a value"
        is_number "$2" || fail "$1 needs a whole number"
        case "$1" in
          --pace) pace=$2 ;;
          --rounds) rounds=$2 ;;
          --listener) port=$2 ;;
        esac
        shift 2
        ;;
      --keep) keep=yes; shift ;;
      --help) usage; exit 0 ;;
      *) usage >&2; fail "unknown option $1" ;;
    esac
  done
  if [ -n "$port" ] && { [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; }; then
    fail "--listener needs a port from 1 to 65535"
  fi
}

make_workdir() {
  work=$(mktemp -d "${TMPDIR:-/tmp}/syscadence-emulate.XXXXXXXXXX") || fail "cannot create a working directory"
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  mkdir -p "$work/bin" "$work/home" "$work/project"
}

# cleanup removes the directory that make_workdir created and nothing else.
cleanup() {
  case "$work" in
    */syscadence-emulate.??????????)
      if [ "$keep" = yes ]; then
        echo "kept $work" >&2
      else
        rm -rf -- "$work"
      fi
      ;;
  esac
}

# stub NAME SECONDS TEXT [FLAG] writes a program that prints TEXT and sleeps.
# With FLAG it fails unless the flag is among its arguments, so that a session
# has something to correct.
stub() {
  {
    echo '#!/bin/sh'
    echo '# Stand-in written by the Syscadence emulator. It does no work.'
    if [ -n "${4:-}" ]; then
      printf 'case " $* " in *" %s "*) ;; *) sleep 0.3; echo "%s: failed" >&2; exit 1 ;; esac\n' "$4" "$1"
    fi
    printf 'sleep %s\n' "$2"
    printf 'echo "%s: %s"\n' "$1" "$3"
  } > "$work/bin/$1"
  chmod 700 "$work/bin/$1"
  stubs="${stubs:-} $1"
}

# check_stubs stops the script when a stub name would start another program.
check_stubs() {
  local name found
  for name in $stubs; do
    found=$(PATH="$work/bin:/usr/bin:/bin" command -v "$name")
    [ "$found" = "$work/bin/$name" ] || fail "$name is not the stub but $found"
  done
}

pauses=(3 5 2 8 4 3 11 6 2 4 19 5 3 7)
step=0

think() {
  local seconds=$((${pauses[step % ${#pauses[@]}]} * pace))
  step=$((step + 1))
  sleep "$seconds"
}

# run starts one command the way agent harnesses do: a new sh -c for each
# command, stdin from /dev/null, and stdout and stderr in a pipe.
run() {
  local out code
  think
  out=$(cd "$work/project" && env -i PATH="$work/bin:/usr/bin:/bin" HOME="$work/home" TMPDIR="$work" \
    sh -c "$1" < /dev/null 2>&1)
  code=$?
  printf '$ %s\n%s\n[exit %d]\n' "$1" "$out" "$code"
}

# visit_listener PATH connects to the listener given with --listener, if any.
visit_listener() {
  [ -n "$port" ] || return 0
  if PATH=/usr/bin:/bin command -v curl > /dev/null; then
    run "curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:$port$1"
  else
    run "bash -c 'exec 3<> /dev/tcp/127.0.0.1/$port' && echo connected"
  fi
}
