# SPDX-License-Identifier: Apache-2.0
# compare.py <record>...: per record, the test's whole time and the two waits
# mended -- the floor's count (the stand-in's atomos-test-setup-nv.service and
# atomos-update-raise.service, Starting to Finished, summed over every
# console) and the clock set again after each keeper start (atomos-time's
# "keeping the clock from" to the steerer's "the clock is now synchronised")
# -- and the claims those waits fall in, held and broken summed.
import gzip, json, os, re, sys
TS = re.compile(r'^\[\s*([0-9.]+)\]')
CLAIM = re.compile(r'^\[\s*([0-9.]+)\].*?TESTD (ok|broken failed|broken none|failed|probed ok|probed failed) ([a-z_]+:[^ \t\[]+)')
TOOK = re.compile(r'\ttook=([0-9]+)')
CLAIMS = ('updates:clock_wait_unprivileged', 'updates:floor', 'time:synchronised',
          'hardening:running/atomos-time-wait.service')
def total(d):
    t = open(os.path.join(d, 'timeline.json')).read().rstrip().rstrip(',')
    if not t.endswith(']'): t += ']'
    ev = [e for e in json.loads(t) if e.get('ph') == 'X']
    t0 = min(e['ts'] for e in ev)
    return (max(e['ts'] + e['dur'] for e in ev) - t0) / 1e6
for d in sys.argv[1:]:
    units = {'atomos-test-setup-nv.service': [], 'atomos-update-raise.service': []}
    clock = []; claims = dict.fromkeys(CLAIMS, 0.0)
    for c in sorted(os.listdir(os.path.join(d, 'consoles'))):
        started = {}; keeper = None; prev = None
        for l in gzip.open(os.path.join(d, 'consoles', c), 'rt', errors='replace'):
            m = TS.match(l)
            if not m: continue
            t = float(m.group(1))
            if prev is not None and t < prev - 5: started = {}; keeper = None
            for u in units:
                if 'Starting ' + u in l: started[u] = t
                elif 'Finished ' + u in l and u in started:
                    units[u].append(t - started.pop(u))
            if 'keeping the clock from' in l: keeper = t
            elif 'the clock is now synchronised' in l and keeper is not None:
                clock.append(t - keeper); keeper = None
            k = CLAIM.match(l)
            if k and k.group(3) in claims:
                took = TOOK.search(l)
                if k.group(2) == 'ok' and took:
                    claims[k.group(3)] += int(took.group(1)) / 1000
                elif k.group(2).startswith('broken') and prev is not None:
                    claims[k.group(3)] += t - prev
            prev = t
    name = d.rstrip('/').split('/')[0]
    print('== %s  %.1f s' % (name, total(d)))
    for u, v in units.items():
        if v: print('   %-36s %2d x, %6.1f s, %5.1f to %5.1f' % (u, len(v), sum(v), min(v), max(v)))
    if clock: print('   %-36s %2d x, %6.1f s, %5.1f to %5.1f' % ('keeper start to synchronised', len(clock), sum(clock), min(clock), max(clock)))
    print('   ' + ', '.join('%s %.1f' % (k.split(':')[1][:24], v) for k, v in claims.items()))
