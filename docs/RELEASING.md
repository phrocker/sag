# Releasing

Everything up to the last section can be done, and undone, by anyone.
The last section cannot be undone and is the owner's.

## Before a release

1. `docs/SHIP.md` has nothing open under "To do before the preview", and
   every line under "Needs the owner" is decided.
2. CI is green on `main`: workspace, mutation testing for every crate,
   proofs, the guide and the example.
3. `scripts/package_dry_run.sh` succeeds. It packages the seven crates as
   `cargo publish` would and builds each from its package.
4. `CHANGELOG.md` says what is in the release, and its heading carries the
   date instead of "not yet released".
5. The version in `Cargo.toml` (`[workspace.package]` and each line of
   `[workspace.dependencies]`) is the one being released.

## What is published

`sag-authority`, `sag-ir`, `sag-model`, `sag-evidence`, `sag-runtime`,
`sag-compiler`, `sag-cli`, in that order: each depends only on those
before it.

Not published: `sag-arena` (a tool for attacking the model),
`sag-isolation` (cloud runners; its Google Cloud backend has not been run
against a real project), and
`sag-syntax`, `sag-protocol`, `sag-system`, `sag-analysis`, `sag-wasm`,
which are places kept for later milestones and hold nothing yet.

## The steps that cannot be undone

A version published to crates.io can be yanked and never replaced. A
crate name, once taken, is taken.

1. Check that the seven names are free on crates.io, or choose others.
2. In `Cargo.toml`, set `publish = true` for the seven crates only. The
   simplest way is to leave the workspace default at `false` and add
   `publish = true` to each of the seven manifests in place of
   `publish.workspace = true`.
3. `cargo publish -p <crate>` for each, in the order above.
4. Tag the commit `v0.1.0-preview.1` and push the tag.
5. Put the date in `CHANGELOG.md`.
