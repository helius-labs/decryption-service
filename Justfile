set dotenv-load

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

# Fails if a production `src/` directory holds test code. The only `#[cfg(test)]` allowed there
# is the hook that mounts a file from the crate's `tests/` directory.
test-isolation:
    #!/usr/bin/env bash
    set -euo pipefail
    src=(wire/src decryption-service/src client/rust/src xtask/src client/sdk/src)
    bad="$(git grep --untracked -n -E '#\[(tokio::)?test|(^|[^.A-Za-z0-9_])(describe|it|test)\(' -- "${src[@]}" || true)"
    bad+="$(git ls-files -co --exclude-standard -- "${src[@]}" | grep -E '\.(test|spec)\.ts$' || true)"
    bad+="$(git grep --untracked -n -A1 -E 'cfg\((any\()?test' -- "${src[@]}" \
      | grep -v -E 'cfg\(test\)\]$|#\[path = "(\.\./)+tests/|^--$' || true)"
    if [ -n "$bad" ]; then echo "test code in src/:"; echo "$bad"; exit 1; fi

# Times one transfer, one indexer page, and one max-size request frame. Not part of `just ci`.
bench:
    cargo bench -p spr-decryption-service --bench decrypt --features bench

# A private transfer on chain; `network` is `localnet` or `devnet`. Not part of `just ci`:
# tests/README.md says what each network needs.
test-e2e network="localnet":
    cargo test --locked --manifest-path tests/e2e/Cargo.toml --test transfer {{network}} -- --ignored --nocapture

regenerate-wire-fixtures:
    cargo test --locked -p spr-decryption-wire --test conformance regenerate_content_addressed_fixtures -- --ignored --exact

setup:
    {{pnpm}} install --frozen-lockfile

build-ts:
    {{pnpm}} build:ts

ci: fmt-check test-isolation lint test setup
    {{pnpm}} ci:ts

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
