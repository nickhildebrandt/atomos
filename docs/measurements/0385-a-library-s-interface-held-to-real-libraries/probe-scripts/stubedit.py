# SPDX-License-Identifier: Apache-2.0
"""Writes a copy of an .ifs text with one data object's size changed.
Usage: stubedit.py <in.ifs> <out.ifs> <name> <old size> <new size>"""
import re
import sys

source, target, name, old, new = sys.argv[1:6]
text = open(source).read()
pattern = re.compile(r"(Name:\s+" + re.escape(name) + r",\s+Type:\s+Object,\s+Size:\s+)" + old + r"\b")
edited, count = pattern.subn(lambda match: match.group(1) + new, text)
if count != 1:
    sys.exit(f"{name} with size {old}: {count} matches")
open(target, "w").write(edited)
print([line for line in edited.splitlines() if f"Name: {name}," in line or f"Name:            {name}" in line])
