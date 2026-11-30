set dotenv-load
set positional-arguments

pnpm := "npx --yes pnpm@9.15.0"

default:
    @just --list

fmt:
    cargo fmt --all
    cargo fmt --manifest-path gateway/Cargo.toml --all
    cargo fmt --manifest-path qos-host/Cargo.toml --all

fmt-check:
    cargo fmt --all -- --check
    cargo fmt --manifest-path gateway/Cargo.toml --all -- --check
    cargo fmt --manifest-path qos-host/Cargo.toml --all -- --check

check:
    cargo check --workspace --all-targets --all-features --locked
    cargo check --manifest-path gateway/Cargo.toml --all-targets --locked
    cargo check --manifest-path qos-host/Cargo.toml --all-targets --locked

lint:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo clippy --manifest-path gateway/Cargo.toml --all-targets --locked -- -D warnings
    cargo clippy --manifest-path qos-host/Cargo.toml --all-targets --locked -- -D warnings

test:
    cargo test --workspace --all-targets --all-features --locked
    cargo test --manifest-path gateway/Cargo.toml --all-targets --locked
    cargo test --manifest-path qos-host/Cargo.toml --all-targets --locked

# Times one transfer, one indexer page, and one max-size Quorum envelope. Not part of `just ci`.
bench:
    cargo bench -p spr-tvc-decryption-service --bench decrypt --features bench

regenerate-wire-fixtures:
    cargo test --locked -p spr-tvc-wire --test conformance regenerate_content_addressed_fixtures -- --ignored --exact

setup:
    {{pnpm}} install --frozen-lockfile

build-ts:
    {{pnpm}} build:ts

# Send, claim and sweep on a fresh localnet. See tests/README.md.
headless-e2e port_offset="200": setup build-ts
    bash tests/localnet.sh "$1" bash tests/with-local-decryption.sh {{pnpm}} --filter spr-tvc-typescript-client-example example

ci: fmt-check lint test setup
    bash tests/with-local-decryption.sh bash -c '{{pnpm}} ci:ts && cargo test -p spr-tvc-client --features local-dev --test loopback --locked -- --nocapture'

image *args:
    docker build --platform linux/amd64 --provenance=false --sbom=false -f decryption-service/Dockerfile {{args}} .

# Build /tvc_app twice without cache and assert byte-for-byte identical SHA-256.
image-reproducible:
    #!/usr/bin/env bash
    set -euo pipefail
    docker buildx build --no-cache --load --platform linux/amd64 --provenance=false --sbom=false -t spr-tvc-repro:1 -f decryption-service/Dockerfile .
    docker buildx build --no-cache --load --platform linux/amd64 --provenance=false --sbom=false -t spr-tvc-repro:2 -f decryption-service/Dockerfile .
    h1="$(docker run --rm --platform linux/amd64 --entrypoint sha256sum spr-tvc-repro:1 /tvc_app | awk '{print $1}')"
    h2="$(docker run --rm --platform linux/amd64 --entrypoint sha256sum spr-tvc-repro:2 /tvc_app | awk '{print $1}')"
    echo "build 1: $h1"
    echo "build 2: $h2"
    test "$h1" = "$h2"

decryption-e2e: setup build-ts
    bash tests/with-local-decryption.sh bash -c '{{pnpm}} --filter @heliuslabs/spr-decryption-service exec vitest run tests/client/loopback.test.ts && {{pnpm}} --filter spr-tvc-typescript-client-example test && for example in service_address open_note open_batch nullifier_secret; do {{pnpm}} --filter spr-tvc-typescript-sdk-example example examples/$example.ts && cargo run -p spr-tvc-rust-example --locked --quiet --example $example; done && cargo test -p spr-tvc-client --features local-dev --test loopback --locked -- --nocapture'
