#!/usr/bin/env bash
# Proves that several copies of Hook's image work next to each other.
#
#   bash deploy/pods/two-copies.sh [IMAGE]     # without IMAGE it builds one
#
# Needs Docker, python3 and openssl, and no fixed port. Everything it starts is
# called tos-hook-..., and is removed at the end, also after a failure.
#
#   HOOK_NEIGHBOURS_IMAGE=...  stand-ins for Accounts and Ting, already built
#   HOOK_TEST_POSTGRES=...     another PostgreSQL image (default postgres:18-alpine)
set -euo pipefail
cd "$(dirname "$0")/../.."

image="${1:-}"
if [ -z "$image" ]; then
  image=tos-hook-server
  docker build --tag "$image" .
fi
neighbours="${HOOK_NEIGHBOURS_IMAGE:-}"
if [ -z "$neighbours" ]; then
  neighbours=tos-hook-neighbours
  docker build --tag "$neighbours" --file deploy/pods/neighbours.Dockerfile .
fi
exec python3 -I deploy/pods/two_copies.py "$image" "$neighbours" "${@:2}"
