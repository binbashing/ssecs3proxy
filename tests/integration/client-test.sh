#!/bin/sh
# Live Garage/SSE-C integration smoke test.
#
# Runs inside the AWS CLI container from compose.yaml. Normal operations use
# the proxy; upstream credentials are used only for direct-storage encryption
# checks. The proxy is expected to inject and manage SSE-C headers transparently.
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

# CopyObject: destination and copy-source SSE-C headers must both be injected.
copy_key=roundtrip-copy.txt
aws --endpoint-url "$PROXY_ENDPOINT" s3api copy-object \
  --bucket "$bucket" --key "$copy_key" --copy-source "$bucket/$key" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$copy_key" /tmp/ssecs3proxy-copy-through-proxy >/dev/null
cmp "$source" /tmp/ssecs3proxy-copy-through-proxy

# Multipart lifecycle: create/part/complete operations must be SSE-C aware,
# while list-parts and completion classification must not inject stray headers.
mpu_key=multipart.bin
mpu_source=/tmp/ssecs3proxy-mpu-source
mpu_result=/tmp/ssecs3proxy-mpu-result
head -c 5M /dev/zero | tr '\0' 'A' > /tmp/ssecs3proxy-mpu-part1
printf 'part-two' > /tmp/ssecs3proxy-mpu-part2
mpu_upload_id=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api create-multipart-upload \
  --bucket "$bucket" --key "$mpu_key" --query 'UploadId' --output text)
e_tag1=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api upload-part \
  --bucket "$bucket" --key "$mpu_key" --part-number 1 --upload-id "$mpu_upload_id" \
  --body /tmp/ssecs3proxy-mpu-part1 --query 'ETag' --output text)
e_tag2=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api upload-part \
  --bucket "$bucket" --key "$mpu_key" --part-number 2 --upload-id "$mpu_upload_id" \
  --body /tmp/ssecs3proxy-mpu-part2 --query 'ETag' --output text)
e_tag1=$(printf '%s' "$e_tag1" | tr -d '"')
e_tag2=$(printf '%s' "$e_tag2" | tr -d '"')
aws --endpoint-url "$PROXY_ENDPOINT" s3api list-parts \
  --bucket "$bucket" --key "$mpu_key" --upload-id "$mpu_upload_id" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api complete-multipart-upload \
  --bucket "$bucket" --key "$mpu_key" --upload-id "$mpu_upload_id" \
  --multipart-upload '{"Parts":[{"PartNumber":1,"ETag":"'"$e_tag1"'"},{"PartNumber":2,"ETag":"'"$e_tag2"'"}]}' >/dev/null
cat /tmp/ssecs3proxy-mpu-part1 /tmp/ssecs3proxy-mpu-part2 > "$mpu_source"
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$mpu_key" "$mpu_result" >/dev/null
cmp "$mpu_source" "$mpu_result"

# Multipart abort/listing: list operations and abort must remain SSE-C-free.
abort_key=aborted-multipart.bin
abort_upload_id=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api create-multipart-upload \
  --bucket "$bucket" --key "$abort_key" --query 'UploadId' --output text)
aws --endpoint-url "$PROXY_ENDPOINT" s3api upload-part \
  --bucket "$bucket" --key "$abort_key" --part-number 1 --upload-id "$abort_upload_id" \
  --body /tmp/ssecs3proxy-mpu-part1 >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api list-multipart-uploads \
  --bucket "$bucket" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api abort-multipart-upload \
  --bucket "$bucket" --key "$abort_key" --upload-id "$abort_upload_id" >/dev/null

# Special keys, range GET, metadata, and prefix encoding.
spaced_key='dir with space/a+b (1).txt'
printf '0123456789abcdefghij' > /tmp/ssecs3proxy-range-source
aws --endpoint-url "$PROXY_ENDPOINT" s3api put-object \
  --bucket "$bucket" --key "$spaced_key" --body /tmp/ssecs3proxy-range-source \
  --metadata 'note=hello  world' >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$spaced_key" --range bytes=0-9 /tmp/ssecs3proxy-range >/dev/null
printf '0123456789' > /tmp/ssecs3proxy-range-expected
cmp /tmp/ssecs3proxy-range-expected /tmp/ssecs3proxy-range
aws --endpoint-url "$PROXY_ENDPOINT" s3api head-object \
  --bucket "$bucket" --key "$spaced_key" >/dev/null

if AWS_ACCESS_KEY_ID="$UPSTREAM_ACCESS_KEY_ID" \
  AWS_SECRET_ACCESS_KEY="$UPSTREAM_SECRET_ACCESS_KEY" \
  aws --endpoint-url "$GARAGE_ENDPOINT" s3api get-object \
    --bucket "$bucket" --key "$copy_key" /tmp/ssecs3proxy-copy-unkeyed >/dev/null 2>&1; then
  echo "Copy unexpectedly readable without SSE-C key" >&2
  exit 1
fi

if AWS_ACCESS_KEY_ID="$UPSTREAM_ACCESS_KEY_ID" \
  AWS_SECRET_ACCESS_KEY="$UPSTREAM_SECRET_ACCESS_KEY" \
  aws --endpoint-url "$GARAGE_ENDPOINT" s3api get-object \
    --bucket "$bucket" --key "$mpu_key" /tmp/ssecs3proxy-mpu-unkeyed >/dev/null 2>&1; then
  echo "Multipart object unexpectedly readable without SSE-C key" >&2
  exit 1
fi

count=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api list-objects-v2 \
  --bucket "$bucket" --prefix 'dir with space/' --query 'length(Contents)' --output text)
test "$count" = 1

# Authentication, presigned URLs, and client-supplied PASSTHROUGH SSE-C keys.
if AWS_SECRET_ACCESS_KEY=wrong-secret aws --endpoint-url "$PROXY_ENDPOINT" \
  s3api get-object --bucket "$bucket" --key "$key" /tmp/ssecs3proxy-bad-auth >/dev/null 2>&1; then
  echo "Bad credential unexpectedly authenticated" >&2
  exit 1
fi

presigned_url=$(aws --endpoint-url "$PROXY_ENDPOINT" s3 presign \
  "s3://$bucket/$key" --expires-in 60)
curl --fail --silent --output /tmp/ssecs3proxy-presigned "$presigned_url" >/dev/null
cmp "$source" /tmp/ssecs3proxy-presigned

passthrough_key=passthrough-key.txt
printf '0123456789abcdef0123456789abcdef' > /tmp/ssecs3proxy-custom-key.bin
aws --endpoint-url "$PROXY_ENDPOINT" s3api put-object \
  --bucket "$bucket" --key "$passthrough_key" --body "$source" \
  --sse-customer-algorithm AES256 --sse-customer-key fileb:///tmp/ssecs3proxy-custom-key.bin >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$passthrough_key" \
  --sse-customer-algorithm AES256 --sse-customer-key fileb:///tmp/ssecs3proxy-custom-key.bin \
  /tmp/ssecs3proxy-passthrough >/dev/null
cmp "$source" /tmp/ssecs3proxy-passthrough

part_copy_key=part-copy.bin
part_copy_upload_id=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api create-multipart-upload \
  --bucket "$bucket" --key "$part_copy_key" --query 'UploadId' --output text)
part_copy_etag=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api upload-part-copy \
  --bucket "$bucket" --key "$part_copy_key" --part-number 1 --upload-id "$part_copy_upload_id" \
  --copy-source "$bucket/$mpu_key" --query 'CopyPartResult.ETag' --output text)
part_copy_etag=$(printf '%s' "$part_copy_etag" | tr -d '"')
aws --endpoint-url "$PROXY_ENDPOINT" s3api complete-multipart-upload \
  --bucket "$bucket" --key "$part_copy_key" --upload-id "$part_copy_upload_id" \
  --multipart-upload '{"Parts":[{"PartNumber":1,"ETag":"'"$part_copy_etag"'"}]}' >/dev/null

# Cleanup: batch delete must remove every test object and report no failures.
aws --endpoint-url "$PROXY_ENDPOINT" s3api delete-objects \
  --bucket "$bucket" --delete '{"Objects":[{"Key":"'"$key"'"},{"Key":"'"$copy_key"'"},{"Key":"'"$spaced_key"'"},{"Key":"'"$mpu_key"'"},{"Key":"'"$part_copy_key"'"},{"Key":"'"$passthrough_key"'"}],"Quiet":true}' >/dev/null

remaining=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api list-objects-v2 \
  --bucket "$bucket" --query 'length(Contents || `[]`)' --output text)
test "$remaining" = 0

aws --endpoint-url "$PROXY_ENDPOINT" s3api put-object \
  --bucket "$bucket" --key single-delete.txt --body "$source" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api delete-object \
  --bucket "$bucket" --key single-delete.txt >/dev/null

# Admin and metric assertions confirm readiness and both injected/non-injected request labels.
curl --fail --silent http://proxy:9090/readyz >/dev/null
metrics=$(curl --fail --silent http://proxy:9090/metrics)
printf '%s' "$metrics" | grep -q 'ssec_injected="true"'
printf '%s' "$metrics" | grep -q 'ssec_injected="false"'

echo "Garage SSE-C integration test passed"
