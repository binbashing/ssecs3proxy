#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
compose_file="$root/tests/integration/compose.yaml"
project=ssecs3proxy-integration

compose() {
  docker compose -p "$project" -f "$compose_file" "$@"
}

cleanup() {
  result=$?
  trap - EXIT
  if [ "$result" -ne 0 ]; then
    compose logs || true
  fi
  compose down --volumes --remove-orphans
  exit "$result"
}
trap cleanup EXIT

compose up -d garage
node_id=
attempt=0
while [ "$attempt" -lt 30 ]; do
  status=$(compose exec -T garage /garage status 2>/dev/null || true)
  node_id=$(printf '%s\n' "$status" | awk 'length($1) == 16 && $1 ~ /^[0-9a-f]+$/ { print $1; exit }')
  if [ -n "$node_id" ]; then
    break
  fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ -z "$node_id" ]; then
  echo "Garage did not become ready" >&2
  exit 1
fi

compose exec -T garage /garage layout assign -z dc1 -c 1G "$node_id"
compose exec -T garage /garage layout apply --version 1
compose exec -T garage /garage key import --yes -n ssecs3proxy \
  GK0123456789abcdef01234567 \
  0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
compose exec -T garage /garage bucket create integration-bucket
compose exec -T garage /garage bucket allow --read --write --owner \
  integration-bucket --key GK0123456789abcdef01234567

compose up -d --build proxy
attempt=0
until curl --fail --silent http://127.0.0.1:19090/readyz >/dev/null; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "ssecs3proxy did not become ready" >&2
    exit 1
  fi
  sleep 1
done
compose run --rm client
logs=$(compose logs proxy)
if printf '%s' "$logs" | grep -Fq 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=' || \
   printf '%s' "$logs" | grep -Fq '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; then
  echo "Proxy logs expose an integration secret" >&2
  exit 1
fi
