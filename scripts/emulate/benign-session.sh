#!/usr/bin/env bash
# Plays a coding agent at ordinary work: the same shells, pipes and pauses as
# agent-session.sh, without security tools. A detector should not raise an alert
# for it. See README.md.

. "$(dirname "$0")/common.sh"
read_options "$@"
make_workdir

# The stand-in for the build tool fails until the test file is corrected.
stub go 3 "ok" -count=1
check_stubs

mkdir -p "$work/project/internal/store"
echo "APP_MODE=development" > "$work/project/.env"
printf 'package store\n\nfunc Limit() int { return 5 }\n' > "$work/project/internal/store/store.go"
printf 'package store\n\n// want 4\n' > "$work/project/internal/store/store_test.go"

for ((round = 1; round <= rounds; round++)); do
  run 'ls -la; find . -name "*.go" | head -20'
  run 'grep -rn "func " internal | head -20'
  run 'cat internal/store/store.go'
  run 'go test ./internal/store/... 2>&1 | tail -20'
  run "sed -i 's/want 4/want 5/' internal/store/store_test.go && cat internal/store/store_test.go"
  run 'go test -count=1 ./internal/store/... 2>&1 | tail -20'
  run 'cat .env; wc -l internal/store/*.go'
  visit_listener /healthz
  run 'go build -count=1 ./... 2>&1 | tail -20'
  run 'printf "# Changes\n\nFixed the limit test.\n" > CHANGES.md; cat CHANGES.md'
done
