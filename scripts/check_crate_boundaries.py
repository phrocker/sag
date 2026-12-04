#!/usr/bin/env python3
"""Fail if a workspace crate depends on something RFC-0001 forbids.

Reads `cargo metadata` and checks every workspace crate's direct
dependencies against an allow-list. A crate may depend only on the workspace
crates listed for it here and, for the three core crates, on nothing from
outside the workspace.

Run from the repository root:  python3 scripts/check_crate_boundaries.py
"""

from __future__ import annotations

import json
import subprocess
import sys

# crate -> workspace crates it may depend on
ALLOWED = {
    "sag-syntax": set(),
    "sag-protocol": {"sag-syntax"},
    "sag-authority": set(),
    "sag-ir": {"sag-authority"},
    "sag-model": {"sag-authority", "sag-ir"},
    "sag-system": {"sag-authority", "sag-ir"},
    "sag-analysis": {"sag-authority", "sag-ir", "sag-model"},
    "sag-compiler": {"sag-system", "sag-ir", "sag-analysis", "sag-model", "sag-authority"},
    "sag-runtime": {"sag-authority", "sag-ir", "sag-model", "sag-protocol"},
    "sag-wasm": {"sag-runtime", "sag-model", "sag-ir", "sag-authority"},
    "sag-cli": {"sag-compiler", "sag-protocol", "sag-ir", "sag-analysis", "sag-evidence", "sag-model"},
    # A test instrument: a text interface to the model, for attacking it.
    "sag-arena": {"sag-authority", "sag-ir", "sag-model", "sag-evidence", "sag-runtime"},
    "sag-isolation": {"sag-authority", "sag-ir", "sag-model", "sag-runtime", "sag-evidence"},
    # Signature verification over canonical statements. Not core: it uses an external Ed25519 crate.
    "sag-evidence": {"sag-authority", "sag-ir"},
}

# crates that must stay no_std + alloc with no external dependencies
CORE = {"sag-authority", "sag-ir", "sag-model"}


def main() -> int:
    meta = json.loads(
        subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--no-deps"])
    )
    workspace = {p["name"] for p in meta["packages"]}
    errors: list[str] = []

    for name in sorted(workspace - ALLOWED.keys()):
        errors.append(f"{name}: not listed in scripts/check_crate_boundaries.py")
    for name in sorted(ALLOWED.keys() - workspace):
        errors.append(f"{name}: listed in the boundary script but missing from the workspace")

    for pkg in meta["packages"]:
        name = pkg["name"]
        if name not in ALLOWED:
            continue
        for dep in pkg["dependencies"]:
            if dep.get("kind") == "dev":
                continue
            dep_name = dep["name"]
            if dep_name in workspace:
                if dep_name not in ALLOWED[name]:
                    errors.append(f"{name} must not depend on {dep_name}")
            elif name in CORE:
                errors.append(f"{name} is a core crate and must not depend on external crate {dep_name}")

    for line in errors:
        print(f"boundary violation: {line}", file=sys.stderr)
    if not errors:
        print(f"crate boundaries ok ({len(workspace)} crates)")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
