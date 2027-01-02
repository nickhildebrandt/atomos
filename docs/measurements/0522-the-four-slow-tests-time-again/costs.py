# SPDX-License-Identifier: Apache-2.0
# costs.py <record>...: every claim's cost summed over every console of each
# record -- held (took= of an ok line) and broken (the seconds from the line
# before to its broken line) -- by claim id, largest first.
import collections, gzip, os, re, sys
pat = re.compile(r'^\[\s*([0-9.]+)\].*?TESTD (ok|broken failed|broken none|failed|probed ok|probed failed) ([a-z_]+:[^ \t\[]+)')
took = re.compile(r'\ttook=([0-9]+)')
held = collections.Counter(); broken = collections.Counter(); nheld = collections.Counter()
for d in sys.argv[1:]:
    for c in sorted(os.listdir(os.path.join(d, 'consoles'))):
        prev = None
        for l in gzip.open(os.path.join(d, 'consoles', c), 'rt', errors='replace'):
            m = re.match(r'^\[\s*([0-9.]+)\]', l)
            if not m: continue
            t = float(m.group(1))
            if prev is not None and t < prev - 5: prev = None
            if 'TESTD' not in l: continue
            m = pat.match(l)
            if m:
                verdict, cid = m.group(2), m.group(3)
                cid = re.sub(r'/(lan|uplink|lte|wan)[-a-z]*', '/<net>', cid)
                k = took.search(l)
                if verdict in ('ok', 'probed ok') and k:
                    held[cid] += int(k.group(1)) / 1000; nheld[cid] += 1
                elif verdict.startswith('broken') and prev is not None:
                    broken[cid] += t - prev
            prev = t
tot = collections.Counter()
for k in set(held) | set(broken): tot[k] = held[k] + broken[k]
print('%8s %8s %8s %4s  %s' % ('total', 'held', 'broken', 'n', 'claim'))
for k, v in tot.most_common(int(os.environ.get('TOP', '40'))):
    print('%8.1f %8.1f %8.1f %4d  %s' % (v, held[k], broken[k], nheld[k], k))
