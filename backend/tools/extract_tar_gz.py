#!/usr/bin/env python3
"""Safely extract a .tar.gz archive on Windows without invoking tar.exe."""
from __future__ import annotations

import argparse
import sys
import tarfile
from pathlib import PurePosixPath


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--strip-components", type=int, default=0)
    args = parser.parse_args()

    if args.strip_components < 0:
        parser.error("--strip-components must be zero or greater")

    try:
        with tarfile.open(args.archive, mode="r:gz") as tf:
            members = []
            for member in tf.getmembers():
                # GitHub source archives use one leading <repo>-<commit>/ folder.
                raw_parts = [p for p in PurePosixPath(member.name).parts if p not in ("", ".", "/")]
                if len(raw_parts) <= args.strip_components:
                    continue
                stripped = raw_parts[args.strip_components:]
                # Keep archive member names POSIX-relative. Python's data filter
                # additionally rejects links and paths escaping the destination.
                member.name = "/".join(stripped)
                members.append(member)

            # Python 3.12+ provides the safe 'data' extraction filter. The user's
            # project environment is Python 3.14, so require that security filter.
            if sys.version_info < (3, 12):
                raise RuntimeError("Python 3.12 or later is required for safe tar extraction.")
            tf.extractall(path=args.destination, members=members, filter="data")

        print(f"Extracted {len(members)} archive entries to: {args.destination}")
        return 0
    except Exception as exc:  # show useful failure detail to PowerShell
        print(f"Python tar extraction failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
