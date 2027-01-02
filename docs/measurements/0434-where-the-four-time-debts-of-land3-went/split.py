# SPDX-License-Identifier: Apache-2.0
import gzip, json, os, re, sys, collections
# per test record dir: total, prober starts, floor waits, attack rounds (held), broken attack asks, clock waits
pat = re.compile(r'^\[\s*([0-9.]+)\].*?TESTD (.*?) ([a-z_]+:[^ \t]+) \[')
took = re.compile(r'took=([0-9]+)\s*$')
def timeline(path):
    t = open(path).read().rstrip().rstrip(',')
    if not t.strip(): return []
    if not t.endswith(']'): t += ']'
    return [e for e in json.loads(t) if e.get('ph') == 'X']
def split(d):
    name = os.path.basename(d.rstrip('/'))
    total = [e['dur'] / 1e6 for e in timeline(os.path.join(d, 'timeline.json')) if e.get('cat') == 'route'][0]
    prober = 0.0; nprober = 0
    for p in sorted(os.listdir(os.path.join(d, 'programs'))):
        for e in timeline(os.path.join(d, 'programs', p)):
            if e.get('cat') == 'prober' and e['name'].startswith('Start the prober'):
                prober += e['dur'] / 1e6; nprober += 1
    floor = attack = broken = clock = 0.0; nfloor = 0
    for c in sorted(os.listdir(os.path.join(d, 'consoles'))):
        if 'image' not in c: continue
        prev = None
        for l in gzip.open(os.path.join(d, 'consoles', c), 'rt', errors='replace'):
            m = pat.match(l)
            if not m: continue
            t = float(m.group(1)); verdict = m.group(2); cid = m.group(3)
            k = took.search(l)
            s = int(k.group(1)) / 1000 if k else None
            if verdict == 'ok' and s is not None:
                if cid == 'updates:floor' and s > 1: floor += s; nfloor += 1
                if cid.startswith('exhaustion:') or cid == 'layers:lower_layers_serve': attack += s
                if cid == 'updates:clock_wait_unprivileged': clock += s
            if verdict.startswith('broken failed') and cid.startswith('exhaustion:') and prev is not None:
                broken += t - prev
            prev = t
    return name, total, prober, nprober, floor, nfloor, attack, broken, clock
print("%-12s %7s %13s %12s %8s %8s %7s" % ('test', 'total', 'prober(n)', 'floor(n)', 'attacks', 'broken', 'clock'))
for d in sys.argv[1:]:
    n, total, prober, np, floor, nf, attack, broken, clock = split(d)
    short = 'answered' if n.startswith('answered') else n.split('_')[1] if n.startswith('a_') else 'manual'
    print("%-12s %7.1f %8.1f (%d) %8.1f (%d) %8.1f %8.1f %7.1f" % (short, total, prober, np, floor, nf, attack, broken, clock))
