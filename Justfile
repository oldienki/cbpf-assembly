# cbpf_assembly_rs task runner — https://github.com/casey/just

default:
    @just --list

# Run the full verification suite (unit, macro, kernel-diff, proptest, cross-builds)
test:
    ./run-tests.sh

# Dry-run publish: package the crate and verify it builds as published, without uploading
check:
    cargo package --allow-dirty
    git-cargo-publish --dry-run --allow-dirty

# Publish to crates.io: build, test, validate packaging, then upload
# NOTE: requires a clean git tree (commit first) and `cargo login` credentials
publish: test
    cargo build --release --all-features
    git-cargo-publish --dry-run
    git-cargo-publish
