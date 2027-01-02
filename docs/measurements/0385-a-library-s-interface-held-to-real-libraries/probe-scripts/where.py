# SPDX-License-Identifier: Apache-2.0
import subprocess, sys, re
a, b = sys.argv[1], sys.argv[2]
A, B = open(a,'rb').read(), open(b,'rb').read()
secs = []
for line in subprocess.run(['readelf','-W','-S',a],capture_output=True,text=True).stdout.splitlines():
    m = re.match(r'\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', line)
    if m and m.group(2) != 'NOBITS':
        secs.append((int(m.group(4),16), int(m.group(5),16), m.group(1)))
diff = [i for i in range(min(len(A),len(B))) if A[i]!=B[i]]
count = {}
for i in diff:
    name = next((n for o,s,n in secs if o <= i < o+s), 'headers/other')
    count[name] = count.get(name,0)+1
print(len(A), len(B), len(diff), count)
