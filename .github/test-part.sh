#!/bin/bash
# test-part.sh PART FLAGS…: go test for one of three parts of all packages, so that each job takes half the time.
# Part 1 is everything but ./vaydns-server, parts 2 and 3 share its tests: every other one, in their order.
# With PACKAGES, part 1 is only these packages.
set -euo pipefail
part=$1
shift
if [ "$part" = 1 ]; then
  [ -n "${PACKAGES:-}" ] || PACKAGES=$(go list ./... | grep -v '/vaydns-server$')
  # shellcheck disable=SC2086 # several packages
  exec go test "$@" $PACKAGES
fi
tests=$(go test "$@" -list . ./vaydns-server | grep -E '^(Test|Example|Fuzz)' | awk -v part="$part" 'NR % 2 == part % 2' | tr -d '\r' | paste -sd '|' -)
[ -n "$tests" ]
exec go test "$@" -run "^($tests)\$" ./vaydns-server
