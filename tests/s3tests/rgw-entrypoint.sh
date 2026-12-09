#!/bin/sh
set -eu

mkdir -p /var/lib/ceph/radosgw/dbstore

if ! radosgw-admin --no-mon-config -c /etc/ceph/ceph.conf user info --uid=testuser >/dev/null 2>&1; then
  radosgw-admin --no-mon-config -c /etc/ceph/ceph.conf user create \
    --uid=testuser --display-name="Test User" \
    --access-key="$RGW_ACCESS_KEY" --secret-key="$RGW_SECRET_KEY"
fi

radosgw --version

exec radosgw -f --no-mon-config -c /etc/ceph/ceph.conf -n client.rgw
