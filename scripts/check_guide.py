#!/usr/bin/env python3
"""Runs the commands in docs/guide.md, so the guide cannot go stale.

Every fenced block tagged `sh` is run with bash, in order, in one scratch
directory that has the repository's `examples/` in it and `sagc` on the
path. A variable named ROOT set in one block is seen in the next. A block
tagged `sh fails` must exit with a failure and say why; one tagged
`sh skip` is not run. Any other block is text.

Usage: python3 scripts/check_guide.py [path/to/sagc]
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDE = ROOT / "docs" / "guide.md"


def blocks(text: str) -> list[tuple[str, str]]:
    return re.findall(r"^```(sh[^\n]*)\n(.*?)^```$", text, flags=re.S | re.M)


def build() -> pathlib.Path | None:
    built = subprocess.run(
        ["cargo", "build", "-q", "-p", "sag-cli", "--message-format=json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    found = re.findall(r'"executable":"([^"]*sagc[^"]*)"', built.stdout)
    return pathlib.Path(found[-1]) if found else None


def main() -> int:
    sagc = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else build()
    if sagc is None or not sagc.exists():
        print("could not find or build sagc")
        return 1
    ran = 0
    with tempfile.TemporaryDirectory() as scratch:
        work = pathlib.Path(scratch)
        shutil.copytree(ROOT / "examples", work / "examples")
        carried = work / ".carried"
        carried.write_text("")
        for tag, body in blocks(GUIDE.read_text()):
            words = tag.split()
            if "skip" in words:
                continue
            script = (
                f'export PATH="{sagc.parent}:$PATH"\n'
                f". {carried}\n"
                "set -e -o pipefail\n"
                f"{body}\n"
                f'printf \'ROOT="%s"\\n\' "${{ROOT:-}}" > {carried}\n'
            )
            result = subprocess.run(
                ["bash", "-c", script],
                cwd=work,
                capture_output=True,
                text=True,
                check=False,
                stdin=subprocess.DEVNULL,
                timeout=300,
            )
            ran += 1
            should_fail = "fails" in words
            if (result.returncode != 0) != should_fail:
                print(f"block {ran} of the guide {'succeeded' if should_fail else 'failed'}:")
                print(body)
                print(result.stdout[-2000:])
                print(result.stderr[-2000:])
                return 1
            if should_fail and not result.stderr.strip():
                print(f"block {ran} failed without saying why:\n{body}")
                return 1
    if ran < 9:
        print(f"only {ran} blocks found in the guide; the checker may be broken")
        return 1
    print(f"guide ok ({ran} blocks run)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
