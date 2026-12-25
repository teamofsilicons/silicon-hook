#!/bin/sh
# Daily Hook database copy: dump, check it can be read back, upload.
set -eu
umask 077
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cd /
runuser -u postgres -- pg_dump -Fc -d hook_accounts > "$T/hook.dump"
test "$(pg_restore --list "$T/hook.dump" | grep -c 'TABLE DATA')" -ge 25
/usr/local/bin/aws s3 cp "$T/hook.dump" "s3://silicon-hook-standalone-artifacts-lxpfsbc0jpuk/parallel-accounts-20261010/hook/backups/$(date -u +%Y%m%dT%H%M%SZ).dump" --region us-east-1 --sse AES256 --only-show-errors
echo "hook backup uploaded"
