#!/usr/bin/env bash
# Does the demo start and answer, without any rights and without a writable disk?
#
#   .github/smoke-test-demo.sh IMAGE
set -euo pipefail
image=$1

container=$(docker run --detach --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::8080 "$image")
trap 'docker rm --force "$container" > /dev/null' EXIT
address=$(docker port "$container" 8080)
answer=$(curl --silent --show-error --fail --max-time 5 --retry 8 --retry-delay 1 \
  --retry-all-errors "http://$address/") || { docker logs --tail 20 "$container"; exit 1; }
[ "$answer" = "Hello from the Sentinel demo." ] || { echo "it says: $answer" >&2; exit 1; }
echo "The demo answers."
