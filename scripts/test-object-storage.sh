#!/usr/bin/env bash
# Copyright 2026 DataToGo Limited
# SPDX-License-Identifier: Apache-2.0
#
# Run the object-storage and AWS KMS tests against local emulators:
# RustFS (S3-compatible) and local-kms. Needs Docker. Test credentials only;
# never point this at real data.
#
#   scripts/test-object-storage.sh          start services, run tests
#   scripts/test-object-storage.sh up       start services and print the env
#   scripts/test-object-storage.sh down     stop and remove the services
set -euo pipefail

RUSTFS_IMAGE=rustfs/rustfs:1.1.0
KMS_IMAGE=nsmithuk/local-kms:3.12.0
AWSCLI_IMAGE=amazon/aws-cli:2.27.0
NET=keyshred-test
S3=keyshred-test-s3
KMS=keyshred-test-kms
S3_PORT=${KEYSHRED_TEST_S3_PORT:-9000}
KMS_PORT=${KEYSHRED_TEST_KMS_PORT:-4599}
ACCESS=keyshredtest
SECRET=keyshredtest-secret   # emulator credential, not a real secret
REGION=eu-west-2

down() {
  docker rm -f "$S3" "$KMS" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}

aws_cli() {
  docker run --rm --network "$NET" \
    -e AWS_ACCESS_KEY_ID="$ACCESS" -e AWS_SECRET_ACCESS_KEY="$SECRET" \
    -e AWS_REGION="$REGION" "$AWSCLI_IMAGE" "$@"
}

up() {
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
  if ! docker inspect "$S3" >/dev/null 2>&1; then
    docker run -d --name "$S3" --network "$NET" -p "127.0.0.1:$S3_PORT:9000" \
      -e RUSTFS_ACCESS_KEY="$ACCESS" -e RUSTFS_SECRET_KEY="$SECRET" \
      "$RUSTFS_IMAGE" >/dev/null
  fi
  if ! docker inspect "$KMS" >/dev/null 2>&1; then
    docker run -d --name "$KMS" --network "$NET" -p "127.0.0.1:$KMS_PORT:8080" \
      -e KMS_REGION="$REGION" -e KMS_ACCOUNT_ID=111122223333 "$KMS_IMAGE" >/dev/null
  fi
  for _ in $(seq 1 60); do
    if curl -s -o /dev/null "http://127.0.0.1:$S3_PORT/" && \
       curl -s -o /dev/null "http://127.0.0.1:$KMS_PORT/"; then break; fi
    sleep 1
  done
  local s3="--endpoint-url http://$S3:9000"
  for b in keyshred-keys keyshred-versioned; do
    aws_cli s3api head-bucket $s3 --bucket "$b" >/dev/null 2>&1 || \
      aws_cli s3api create-bucket $s3 --bucket "$b" >/dev/null
  done
  # The audit bucket is write-once, as in production (Object Lock).
  if ! aws_cli s3api head-bucket $s3 --bucket keyshred-audit >/dev/null 2>&1; then
    aws_cli s3api create-bucket $s3 --bucket keyshred-audit \
      --object-lock-enabled-for-bucket >/dev/null
    aws_cli s3api put-object-lock-configuration $s3 --bucket keyshred-audit \
      --object-lock-configuration \
      '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":1}}}'
  fi
  aws_cli s3api put-bucket-versioning $s3 --bucket keyshred-versioned \
    --versioning-configuration Status=Enabled
  KMS_KEY=$(aws_cli kms create-key --endpoint-url "http://$KMS:8080" \
    --description keyshred-test --query KeyMetadata.Arn --output text | tr -d '\r')

  export AWS_ACCESS_KEY_ID="$ACCESS" AWS_SECRET_ACCESS_KEY="$SECRET" AWS_REGION="$REGION"
  export AWS_ENDPOINT="http://127.0.0.1:$S3_PORT" AWS_ALLOW_HTTP=true
  export AWS_ENDPOINT_URL_KMS="http://127.0.0.1:$KMS_PORT"
  export KEYSHRED_TEST_S3_URL=s3://keyshred-keys/test
  export KEYSHRED_TEST_S3_AUDIT_URL=s3://keyshred-audit/test
  export KEYSHRED_TEST_S3_VERSIONED_URL=s3://keyshred-versioned/test
  export KEYSHRED_TEST_AWS_KMS_KEY="$KMS_KEY"
}

print_env() {
  for v in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_REGION AWS_ENDPOINT AWS_ALLOW_HTTP \
           AWS_ENDPOINT_URL_KMS KEYSHRED_TEST_S3_URL KEYSHRED_TEST_S3_AUDIT_URL \
           KEYSHRED_TEST_S3_VERSIONED_URL KEYSHRED_TEST_AWS_KMS_KEY; do
    printf 'export %s=%q\n' "$v" "${!v}"
  done
}

case "${1:-test}" in
  down) down ;;
  up) up; print_env ;;
  test)
    up
    cargo test -p keyshred-kms --features aws --test live_aws_kms -- --nocapture
    cargo test -p keyshred --features aws --test live_object_storage -- --nocapture
    ;;
  *) echo "usage: $0 [test|up|down]" >&2; exit 2 ;;
esac
