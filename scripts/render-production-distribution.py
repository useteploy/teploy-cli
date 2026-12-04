#!/usr/bin/env python3
"""Render legacy production distribution for the existing v* workflow."""
import pathlib
import re
import sys

from distribution import render


def render_production(tag, checksums, tap, bucket):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", tag):
        raise ValueError("expected a release version tag")
    hashes = {}
    for line in pathlib.Path(checksums).read_text().splitlines():
        digest, name = line.split()
        if not re.fullmatch(r"[a-fA-F0-9]{64}", digest) or name in hashes:
            raise ValueError("invalid or duplicate checksum")
        hashes[name] = digest.lower()
    render(tag, tag[1:], hashes, tap, bucket)


if __name__ == '__main__':
    if len(sys.argv) != 5:
        raise SystemExit('usage: render-production-distribution.py <tag> <checksums> <tap-dir> <bucket-dir>')
    render_production(*sys.argv[1:])
