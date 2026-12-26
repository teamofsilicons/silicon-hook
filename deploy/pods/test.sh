#!/usr/bin/env bash
# All backend tests against a finished image. The deploy runs it before anything
# goes live:
#
#   bash deploy/pods/test.sh IMAGE
#
# First what must hold for several copies, then every call of openapi.yaml
# (api-test.py). It ends with 0 only if every check ran and passed.
# two-copies.sh says what it needs.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: bash deploy/pods/test.sh IMAGE" >&2; exit 2; }
exec bash "$(dirname "$0")/two-copies.sh" "$1" --with-api-test
