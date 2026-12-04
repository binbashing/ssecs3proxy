#!/bin/sh
set -eu

bucket=integration-bucket
key=roundtrip.txt
source=/tmp/ssecs3proxy-source
through_proxy=/tmp/ssecs3proxy-through-proxy
direct_from_garage=/tmp/ssecs3proxy-direct-from-garage
printf '%s' 'SSE-C integration round trip' > "$source"

aws --endpoint-url "$PROXY_ENDPOINT" s3api create-bucket --bucket "$bucket"
aws --endpoint-url "$PROXY_ENDPOINT" s3api put-object \
  --bucket "$bucket" --key "$key" --body "$source" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api head-object \
  --bucket "$bucket" --key "$key" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$key" "$through_proxy" >/dev/null
cmp "$source" "$through_proxy"

count=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api list-objects-v2 \
  --bucket "$bucket" --query 'length(Contents)' --output text)
test "$count" = 1

# The client request above carried no SSE-C flags; confirm the proxy-encrypted
# object is only readable directly from Garage when the customer key is supplied.
if AWS_ACCESS_KEY_ID="$UPSTREAM_ACCESS_KEY_ID" \
  AWS_SECRET_ACCESS_KEY="$UPSTREAM_SECRET_ACCESS_KEY" \
  aws --endpoint-url "$GARAGE_ENDPOINT" s3api get-object \
    --bucket "$bucket" --key "$key" /tmp/ssecs3proxy-without-key >/dev/null 2>&1; then
  echo "Garage unexpectedly returned the encrypted object without an SSE-C key" >&2
  exit 1
fi

printf '%s' "$CUSTOMER_KEY_BASE64" | base64 --decode > /tmp/customer-key.bin

AWS_ACCESS_KEY_ID="$UPSTREAM_ACCESS_KEY_ID" \
AWS_SECRET_ACCESS_KEY="$UPSTREAM_SECRET_ACCESS_KEY" \
aws --endpoint-url "$GARAGE_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$key" --sse-customer-algorithm AES256 \
  --sse-customer-key fileb:///tmp/customer-key.bin "$direct_from_garage" >/dev/null
cmp "$source" "$direct_from_garage"

aws --endpoint-url "$PROXY_ENDPOINT" s3api delete-object \
  --bucket "$bucket" --key "$key" >/dev/null
echo "Garage SSE-C integration test passed"
