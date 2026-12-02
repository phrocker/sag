#!/usr/bin/env bash
# Build the Lean proofs under formal/ and refuse anything that is not a proof.
#
# A Lean file can compile while proving nothing: `sorry` and `admit` close any
# goal with a warning, and `axiom` adds an unproved assumption. This script
# fails if any of those appear in the sources or in the build log, and if any
# audited theorem depends on an axiom at all.
#
# Run from the repository root:  scripts/check_proofs.sh
# Extra arguments are passed to lake before `build`, for example `+sag-lean`
# to select a locally linked toolchain.
set -euo pipefail

cd "$(dirname "$0")/../formal"

if grep -rnE '\b(sorry|admit)\b|^\s*axiom\b' --include='*.lean' Sag Sag.lean; then
  echo "error: the proofs contain sorry, admit or an axiom" >&2
  exit 1
fi

log=$(mktemp)
# Force a full rebuild so every `#print axioms` line is in the log.
rm -rf .lake/build
lake "$@" build 2>&1 | tee "$log"

if grep -qiE 'sorry|declaration uses' "$log"; then
  echo "error: the build log mentions sorry" >&2
  exit 1
fi

audited=$(grep -c "#print axioms" Sag/Audit.lean)
clean=$(grep -c "does not depend on any axioms" "$log" || true)
if [ "$audited" -ne "$clean" ]; then
  echo "error: $audited theorems are audited but only $clean are axiom-free" >&2
  grep "depends on axioms" "$log" >&2 || true
  exit 1
fi
echo "proofs ok: $clean audited theorems, none depends on an axiom"
