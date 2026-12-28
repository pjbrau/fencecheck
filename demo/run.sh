#!/usr/bin/env bash
# One well configured container and one badly configured one, same policy.
set -euo pipefail
cd "$(dirname "$0")/.."
CGO_ENABLED=0 go build -trimpath -o demo/fencecheck .
id=fencecheck-demo-$$
cleanup() {
  docker rm -f "$id" >/dev/null 2>&1 || true
  docker network rm "$id-in" "$id-out" >/dev/null 2>&1 || true
}
trap cleanup EXIT
# Explicit ranges, for hosts whose default pool is used up. Change them if they clash.
docker network create --internal --subnet "${SUBNET_IN:-10.213.71.0/24}" "$id-in" >/dev/null
docker network create --subnet "${SUBNET_OUT:-10.213.72.0/24}" "$id-out" >/dev/null
docker create --name "$id" --network "$id-out" -v "$PWD/demo/squid.conf:/etc/squid/squid.conf:ro" ubuntu/squid:latest >/dev/null
docker network connect --alias proxy "$id-in" "$id"
docker start "$id" >/dev/null
sleep 5
common=(--rm -v "$PWD/demo/fencecheck:/fencecheck:ro" -v "$PWD/example.yaml:/policy.yaml:ro" --entrypoint /fencecheck)

echo "== good container"
good=0
docker run "${common[@]}" --network "$id-in" --user 10001 --read-only --cap-drop ALL \
  --security-opt no-new-privileges alpine:3.20 -policy /policy.yaml || good=$?
echo "exit $good"

echo "== bad container: default settings, plus a token"
bad=0
docker run "${common[@]}" --network "$id-out" --add-host proxy:127.0.0.1 -e GITHUB_TOKEN=not-a-real-token \
  alpine:3.20 -policy /policy.yaml || bad=$?
echo "exit $bad"
[ "$good" = 0 ] && [ "$bad" = 1 ]
