#!/usr/bin/env bash
# Import the compiled detection rules into Rapid7 InsightIDR (SIEM).
#
# The API key is read from the environment variable RAPID7_API_KEY. It is never
# printed and never put on a command line, where other users could see it.
set -euo pipefail
set +x # a trace would print the key

usage() {
  cat <<'USAGE'
Usage: RAPID7_API_KEY=... import.sh --region REGION [--file FILE] [--dry-run]

  --region   us, us2, us3, ca, eu, au, ap, aps2 or me1
  --file     the import file (default: compiled/rapid7/import_rules.json)
  --dry-run  check everything and send nothing
USAGE
}

fail() {
  printf 'import.sh: %s\n' "$1" >&2
  exit "${2:-1}"
}

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
file="$here/../../../compiled/rapid7/import_rules.json"
region=""
dry_run=false

while [ $# -gt 0 ]; do
  case "$1" in
    --region) region=${2:-}; shift 2 || fail "--region needs a value" 2 ;;
    --file) file=${2:-}; shift 2 || fail "--file needs a value" 2 ;;
    --dry-run) dry_run=true; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; fail "unknown argument" 2 ;;
  esac
done

# A fixed list, so that the key can only go to Rapid7 hosts.
case "$region" in
  us | us2 | us3 | ca | eu | au | ap | aps2 | me1) ;;
  *) usage >&2; fail "unknown region" 2 ;;
esac
url="https://$region.api.insight.rapid7.com/idr/v1/rules/import"

[ -s "$file" ] || fail "$file is missing or empty. Run: syscadence compile --target rapid7 --out compiled"
count=$(grep -c '"rule_action":' "$file" || true)
[ "$count" -gt 0 ] || fail "$file holds no rules"

key=${RAPID7_API_KEY:-}
[ -n "$key" ] || fail "RAPID7_API_KEY is not set"
case "$key" in
  *[!A-Za-z0-9._-]*) fail "RAPID7_API_KEY has characters that do not belong in a key" ;;
esac

printf '%s rules from %s\nto %s\n' "$count" "$file" "$url"
if $dry_run; then
  echo "Dry run: nothing was sent."
  exit 0
fi

body=$(mktemp)
trap 'rm -f "$body"' EXIT
# curl reads the key from standard input. printf is a shell builtin, so the key
# does not appear in the process list. Redirects are not followed.
status=$(printf 'header = "X-Api-Key: %s"\n' "$key" |
  curl --config - --silent --show-error --proto '=https' --tlsv1.2 --max-time 60 \
    --request POST \
    --header 'Content-Type: application/json' \
    --header 'Accept-version: strong-force-preview' \
    --data-binary "@$file" \
    --output "$body" --write-out '%{http_code}' \
    "$url") || fail "the request failed"

cat "$body"
echo
case "$status" in
  2??) echo "Accepted. SUCCESS means a new rule. DUPLICATE means that the rule was there before." ;;
  401 | 403) fail "HTTP $status: the key is not valid for this region or lacks permission" ;;
  429) fail "HTTP 429: too many requests, try again in a minute" ;;
  *) fail "HTTP $status: the import was refused" ;;
esac
