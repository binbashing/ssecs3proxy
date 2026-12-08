#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
compose_file="$root/tests/s3tests/compose.yaml"
project="ssecs3proxy-s3tests-$$"

compose() {
  docker compose -p "$project" -f "$compose_file" "$@"
}

cleanup() {
  result=$?
  trap - EXIT
  if [ "$result" -ne 0 ]; then
    compose logs || true
  fi
  compose down --volumes --remove-orphans || true
  exit "$result"
}
trap cleanup EXIT

extract_nodes() {
  awk '/^[[:space:]]*#/ || /^[[:space:]]*$/ { next } { print }' "$root/tests/s3tests/allowlist.txt"
}

wait_http() {
  service=$1
  url=$2
  allowed=$3
  attempt=0
  while [ "$attempt" -lt 90 ]; do
    code=$(compose exec -T "$service" python -c "import urllib.parse,http.client; u=urllib.parse.urlparse('$url'); c=http.client.HTTPConnection(u.hostname,u.port,timeout=2); c.request('GET',u.path); r=c.getresponse(); print(r.status)" 2>/dev/null | tail -1 || true)
    case " $allowed " in
      *" $code "*) return 0 ;;
    esac
    attempt=$((attempt + 1))
    sleep 1
  done
  echo "$url did not become ready (last status $code)" >&2
  return 1
}

compose up -d rgw
# The runner image is available at this point only to perform in-network probes.
compose up -d --build --no-deps s3tests
wait_http s3tests http://rgw:8000/ "200 403"

if [ "${DISCOVER_RGW:-0}" != "1" ]; then
  compose up -d --build proxy
  wait_http s3tests http://proxy:9090/readyz "200"
fi

nodes=$(extract_nodes)
if [ -z "$nodes" ]; then
  echo "allowlist.txt contains no tests" >&2
  exit 1
fi

if [ "${DISCOVER_RGW:-0}" = "1" ]; then
  compose exec -T s3tests sh -c "sed -e 's/^host = proxy$/host = rgw/' -e 's/^port = 8080$/port = 8000/' /tests/s3tests.conf > /tmp/s3tests-rgw.conf"
  compose exec -T -e S3TEST_CONF=/tmp/s3tests-rgw.conf s3tests \
    python -m pytest -vv $nodes
else
  compose exec -T s3tests python -m pytest -vv $nodes

  compose exec -T s3tests python -c '
import base64, boto3
from botocore.exceptions import ClientError
endpoint_args = {"region_name": "us-east-1", "aws_access_key_id": "GK0123456789abcdef01234567", "aws_secret_access_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
proxy = boto3.client("s3", endpoint_url="http://proxy:8080", **endpoint_args)
rgw = boto3.client("s3", endpoint_url="http://rgw:8000", **endpoint_args)
bucket, key = "ssecs3-direct-verification", "encrypted-object"
proxy.create_bucket(Bucket=bucket)
proxy.put_object(Bucket=bucket, Key=key, Body=b"encrypted")
try:
    rgw.get_object(Bucket=bucket, Key=key)
    raise SystemExit("direct plaintext read unexpectedly succeeded")
except ClientError as exc:
    code = exc.response.get("Error", {}).get("Code")
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    if code not in ("InvalidArgument", "InvalidRequest") or status != 400:
        raise
customer_key = base64.b64decode("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
response = rgw.get_object(Bucket=bucket, Key=key, SSECustomerAlgorithm="AES256", SSECustomerKey=customer_key)
if response["Body"].read() != b"encrypted":
    raise SystemExit("SSE-C direct read returned wrong content")
proxy.delete_object(Bucket=bucket, Key=key)
proxy.delete_bucket(Bucket=bucket)
'
fi

if [ "${DISCOVER_RGW:-0}" != "1" ]; then
  logs=$(compose logs proxy)
  if printf '%s' "$logs" | grep -Fq 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=' || \
     printf '%s' "$logs" | grep -Fq 'SSECS3PROXY_SSEC_KEY_BASE64' || \
     printf '%s' "$logs" | grep -Fq '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'; then
    echo "Proxy logs expose a test secret" >&2
    exit 1
  fi
fi
