#!/usr/bin/env bash
# Packages the crates of the preview as `cargo publish` would, and builds
# each package on its own, without publishing anything.
#
# The workspace sets `publish = false` so that nothing is published by
# accident. Cargo will not resolve one unpublishable crate from another
# when packaging, so this lifts the guard for the length of the run and
# puts it back, whatever happens.
set -euo pipefail
cd "$(dirname "$0")/.."

CRATES=(sag-authority sag-ir sag-model sag-evidence sag-runtime sag-compiler sag-cli)

cp Cargo.toml Cargo.toml.dry-run-backup
trap 'mv Cargo.toml.dry-run-backup Cargo.toml' EXIT
sed -i 's/^publish = false$/publish = true/' Cargo.toml

args=()
for crate in "${CRATES[@]}"; do args+=(-p "$crate"); done
cargo package --allow-dirty "${args[@]}"
echo "packaged and verified: ${CRATES[*]}"
