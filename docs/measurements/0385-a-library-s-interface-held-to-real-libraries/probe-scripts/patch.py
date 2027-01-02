# SPDX-License-Identifier: Apache-2.0
"""Inserts one line before the one line of a file that equals the anchor;
fails unless the anchor is there exactly once."""
import sys

path, anchor, line = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().split("\n")
hits = [i for i, each in enumerate(lines) if each == anchor]
if len(hits) != 1:
    sys.exit(f"{path}: the anchor is there {len(hits)} times")
lines.insert(hits[0], line)
open(path, "w").write("\n".join(lines))
print(f"{path}:{hits[0] + 1}: inserted {line!r}")
