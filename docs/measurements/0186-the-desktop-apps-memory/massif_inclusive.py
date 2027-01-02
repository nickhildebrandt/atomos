#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Inclusive live bytes by function, in one detailed snapshot of a massif file.

    massif_inclusive.py <massif.out> <snapshot> <library base hex> <library end hex> <debug file> [function...]

Addresses inside the library are symbolised with addr2line against the
debug file. A function counts once per stack: a node in it adds its bytes
unless a node nearer the allocation on the same path is in it too.
"""
import re, subprocess, sys
path, wanted = sys.argv[1], sys.argv[2]
base, end = int(sys.argv[3], 16), int(sys.argv[4], 16)
debug, functions = sys.argv[5], set(sys.argv[6:])
lines = open(path).read().splitlines()
start = lines.index(f"snapshot={wanted}")
node = re.compile(r"^( *)n(\d+): (\d+) (0x[0-9A-F]+)?:? ?(.*)$")
section = []
for line in lines[start + 1:]:
    if line.startswith("snapshot="):
        break
    section.append(line)
heap = next(int(l.split("=")[1]) for l in section if l.startswith("mem_heap_B="))
addresses = sorted({int(m.group(4), 16) for l in section if (m := node.match(l)) and m.group(4)
                    and base <= int(m.group(4), 16) < end})
out = subprocess.run(["addr2line", "-f", "-e", debug] + [hex(a - base) for a in addresses],
                     capture_output=True, text=True, check=True).stdout.splitlines()
symbol = {a: out[2 * i] for i, a in enumerate(addresses)}
stack, total = [], {}
for line in section:
    m = node.match(line)
    if not m:
        continue
    depth, size = len(m.group(1)), int(m.group(3))
    address = int(m.group(4), 16) if m.group(4) else None
    name = symbol.get(address) if address is not None else None
    if name is None:
        desc = m.group(5)
        fn = re.match(r"([A-Za-z_][A-Za-z0-9_]*) \(", desc)
        name = fn.group(1) if fn else None
    while stack and stack[-1][0] >= depth:
        stack.pop()
    counted = stack[-1][1] if stack else frozenset()
    if name and name not in counted:
        total[name] = total.get(name, 0) + size
        counted = counted | {name}
    stack.append((depth, counted))
print(f"snapshot {wanted}: heap {heap} B")
for name, size in sorted(total.items(), key=lambda item: -item[1]):
    if not functions or name in functions:
        print(f"{size:>12} B {100 * size / heap:5.1f} %  {name}")
