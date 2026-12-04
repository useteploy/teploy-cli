#!/usr/bin/env python3
"""Run the archive policy shared by the staging gate and offline co-signer."""
import pathlib
import subprocess
import sys

if len(sys.argv) not in (2, 3):
    raise SystemExit("usage: gate-release-archives.py ARTIFACT-DIR [teploy-release]")

repo = pathlib.Path(__file__).resolve().parent.parent
command = (
    [str(pathlib.Path(sys.argv[2]).resolve())]
    if len(sys.argv) == 3 else ["go", "run", "./cmd/teploy-release"]
)
result = subprocess.run([*command, "gate", str(pathlib.Path(sys.argv[1]).resolve())], cwd=repo)
sys.exit(result.returncode)
