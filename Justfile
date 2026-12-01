set dotenv-load
set positional-arguments

pnpm := "npx --yes pnpm@9.15.0"

default:
    @just --list

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

check:
    cargo check --workspace --all-targets --all-features --locked

lint:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

test:
    cargo test --workspace --all-targets --all-features --locked

# Times one transfer, one indexer page, and one max-size Quorum envelope. Not part of `just ci`.
bench:
    cargo bench -p spr-decryption-service --bench decrypt --features bench

# Release-build TVC capacity and Helius credit pricing benchmark CLI (`just tvc-bench --help`).
tvc-bench *args:
    cargo run --release --locked -p xtask -- bench {{args}}

regenerate-wire-fixtures:
    cargo test --locked -p spr-decryption-wire --test conformance regenerate_content_addressed_fixtures -- --ignored --exact

setup:
    {{pnpm}} install --frozen-lockfile

build-ts:
    {{pnpm}} build:ts

# Send, claim and sweep on a fresh localnet. See tests/README.md.
headless-e2e port_offset="200": setup build-ts
    bash tests/localnet.sh "$1" bash tests/with-local-decryption.sh {{pnpm}} --filter decryption-service-typescript-client-example example

ci: fmt-check lint test setup
    bash tests/with-local-decryption.sh bash -c '{{pnpm}} ci:ts && cargo test -p spr-decryption-client --features local-dev --test loopback --locked -- --nocapture'

image *args:
    docker build --platform linux/amd64 --provenance=false --sbom=false -f decryption-service/Dockerfile {{args}} .

# Build /tvc_app twice without cache and assert byte-for-byte identical SHA-256.
image-reproducible:
    #!/usr/bin/env bash
    set -euo pipefail
    docker buildx build --no-cache --load --platform linux/amd64 --provenance=false --sbom=false -t decryption-service-repro:1 -f decryption-service/Dockerfile .
    docker buildx build --no-cache --load --platform linux/amd64 --provenance=false --sbom=false -t decryption-service-repro:2 -f decryption-service/Dockerfile .
    h1="$(docker run --rm --platform linux/amd64 --entrypoint sha256sum decryption-service-repro:1 /tvc_app | awk '{print $1}')"
    h2="$(docker run --rm --platform linux/amd64 --entrypoint sha256sum decryption-service-repro:2 /tvc_app | awk '{print $1}')"
    echo "build 1: $h1"
    echo "build 2: $h2"
    test "$h1" = "$h2"

decryption-e2e: setup build-ts
    bash tests/with-local-decryption.sh bash -c '{{pnpm}} --filter @heliuslabs/spr-decryption-service exec vitest run tests/client/loopback.test.ts && {{pnpm}} --filter decryption-service-typescript-client-example test && for example in service_address open_note open_batch nullifier_secret; do {{pnpm}} --filter decryption-service-typescript-sdk-example example examples/$example.ts && cargo run -p decryption-service-rust-example --locked --quiet --example $example; done && cargo test -p spr-decryption-client --features local-dev --test loopback --locked -- --nocapture'
