# SPDX-License-Identifier: Apache-2.0
"""Reads the interface probe's printout: one table row per case, and for
each library whose interface differs between two builds, the unified diff
of its two interface texts (once per distinct pair of texts).
Usage: summarise.py <log>"""
import difflib
import hashlib
import re
import sys

lines = open(sys.argv[1], errors="replace").read().split("\n")
row = re.compile(r"^(/\S+): output (\w+), interface (\w+), program (\w+)$")
cases, diffs, seen = [], [], set()
i = 0
case = None
while i < len(lines):
    line = lines[i]
    match = row.match(line)
    if match:
        case = match.group(1).rstrip("/").split("/")[-1]
        cases.append((case, match.group(2), match.group(3), match.group(4)))
        i += 1
        continue
    match = re.match(r"^  (\S.*): its interface differs$", line)
    if match and i + 1 < len(lines) and lines[i + 1] == "--- a":
        path = match.group(1)
        j = i + 2
        one = []
        while lines[j] != "--- b":
            one.append(lines[j])
            j += 1
        j += 1
        other = []
        while j < len(lines) and not row.match(lines[j]) and not re.match(
            r"^  \S.*: its interface differs$", lines[j]
        ) and not lines[j].startswith(("test ", "thread ", "failures", "---- ")):
            other.append(lines[j])
            j += 1
        while other and other[-1] == "":
            other.pop()
        key = hashlib.sha256(("\n".join(one) + "\0" + "\n".join(other)).encode()).hexdigest()
        if key not in seen:
            seen.add(key)
            diff = list(difflib.unified_diff(one, other, "a/" + path, "b/" + path, n=1, lineterm=""))
            diffs.append((case, path, len(one), len(other), diff))
        else:
            diffs.append((case, path, len(one), len(other), None))
        i = j
        continue
    i += 1

print("| case (library.pair.linker.pie) | output | interface | program |")
print("|---|---|---|---|")
for case, output, interface, program in cases:
    flag = "  **SOUNDNESS**" if interface == "equal" and program != "equal" else ""
    print(f"| {case} | {output} | {interface} | {program}{flag} |")
print()
for case, path, left, right, diff in diffs:
    if diff is None:
        print(f"### {case}: {path} -- same two interface texts as shown above")
        continue
    changed = [d for d in diff if d[:1] in "+-" and not d.startswith(("+++", "---"))]
    print(f"### {case}: {path} ({left} vs {right} lines, {len(changed)} changed)")
    print("```diff")
    for d in diff[:400]:
        print(d)
    if len(diff) > 400:
        print(f"... {len(diff) - 400} more diff lines")
    print("```")
