#!/usr/bin/env python3
"""Render Homebrew/Scoop manifests after verifying the complete staging download."""
import argparse
import pathlib
import re
import subprocess
import sys

from distribution import render
from importlib import import_module


def parse_checksums(checksums):
    hashes = {}
    for line in checksums.splitlines():
        digest, name = line.split()
        if not re.fullmatch(r"[a-fA-F0-9]{64}", digest) or name in hashes:
            raise ValueError("invalid or duplicate checksum")
        hashes[name] = digest.lower()
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", required=True, help="trusted teploy-verify executable")
    parser.add_argument("--root", required=True, help="independently provisioned staging root")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--channel", default="staging", choices=["staging", "stable"])
    parser.add_argument("--artifacts", required=True, type=pathlib.Path)
    parser.add_argument("--tap", required=True)
    parser.add_argument("--bucket", required=True)
    args = parser.parse_args()
    prefix = "staging-v" if args.channel == "staging" else "v"
    if not re.fullmatch(re.escape(prefix) + r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", args.tag):
        parser.error(f"expected a {args.channel} release tag")
    verified = subprocess.run([
        str(pathlib.Path(args.verifier).resolve()), "--root", args.root,
        "--product", "teploy-cli", "--channel", args.channel, "--tag", args.tag,
        "--manifest", str(args.artifacts / "manifest.json"),
        "--ed25519-sig", str(args.artifacts / "manifest.ed25519.sig"),
        "--mldsa65-sig", str(args.artifacts / "manifest.mldsa65.sig"),
        "--checksums", str(args.artifacts / "checksums.txt"),
        "--emit-checksums", str(args.artifacts),
    ], check=True, text=True, stdout=subprocess.PIPE)
    render(args.tag, args.tag.removeprefix(prefix), parse_checksums(verified.stdout), args.tap, args.bucket)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1].startswith("v"):
        import_module("render-production-distribution").render_production(*sys.argv[1:])
    else:
        main()
