FROM python:3.12-slim

ARG S3_TESTS_COMMIT=5b39871

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/s3-tests
RUN git clone https://github.com/ceph/s3-tests.git . \
    && git checkout "${S3_TESTS_COMMIT}" \
    && test "$(git rev-parse HEAD | cut -c1-7)" = "${S3_TESTS_COMMIT}" \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip install --no-cache-dir --no-deps .

COPY s3tests.conf /tests/s3tests.conf
COPY allowlist.txt /tests/allowlist.txt

ENTRYPOINT ["/bin/sleep", "infinity"]
