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
aws --endpoint-url "$PROXY_ENDPOINT" s3api list-parts \
  --bucket "$bucket" --key "$mpu_key" --upload-id "$mpu_upload_id" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api complete-multipart-upload \
  --bucket "$bucket" --key "$mpu_key" --upload-id "$mpu_upload_id" \
  --multipart-upload '{"Parts":[{"PartNumber":1,"ETag":"'"$e_tag1"'"},{"PartNumber":2,"ETag":"'"$e_tag2"'"}]}' >/dev/null
cat /tmp/ssecs3proxy-mpu-part1 /tmp/ssecs3proxy-mpu-part2 > "$mpu_source"
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$mpu_key" "$mpu_result" >/dev/null
cmp "$mpu_source" "$mpu_result"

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

copy_key=roundtrip-copy.txt
aws --endpoint-url "$PROXY_ENDPOINT" s3api copy-object \
  --bucket "$bucket" --key "$copy_key" --copy-source "$bucket/$key" >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$copy_key" /tmp/ssecs3proxy-copy-through-proxy >/dev/null
cmp "$source" /tmp/ssecs3proxy-copy-through-proxy

spaced_key='dir with space/a+b (1).txt'
printf '0123456789abcdefghij' > /tmp/ssecs3proxy-range-source
aws --endpoint-url "$PROXY_ENDPOINT" s3api put-object \
  --bucket "$bucket" --key "$spaced_key" --body /tmp/ssecs3proxy-range-source \
  --metadata 'note=hello  world' >/dev/null
aws --endpoint-url "$PROXY_ENDPOINT" s3api get-object \
  --bucket "$bucket" --key "$spaced_key" --range bytes=0-9 /tmp/ssecs3proxy-range >/dev/null
printf '0123456789' > /tmp/ssecs3proxy-range-expected
cmp /tmp/ssecs3proxy-range-expected /tmp/ssecs3proxy-range

count=$(aws --endpoint-url "$PROXY_ENDPOINT" s3api list-objects-v2 \
  --bucket "$bucket" --prefix 'dir with space/' --query 'length(Contents)' --output text)
test "$count" = 1

aws --endpoint-url "$PROXY_ENDPOINT" s3api delete-objects \
  --bucket "$bucket" --delete '{"Objects":[{"Key":"'"$key"'"},{"Key":"'"$copy_key"'"},{"Key":"'"$spaced_key"'"},{"Key":"'"$mpu_key"'"}],"Quiet":true}' >/dev/null

curl --fail --silent http://proxy:9090/readyz >/dev/null
curl --fail --silent http://proxy:9090/metrics | grep -q 'ssecs3proxy_requests_total'

echo "Garage SSE-C integration test passed"
