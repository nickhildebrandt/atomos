# SPDX-License-Identifier: Apache-2.0
import sys, re, statistics
rows = {}; order = []; apply = {}; facts = {}
for path in sys.argv[1:]:
    for line in open(path, errors='replace'):
        f = line.rstrip('\n').split('\t')
        if f[0] == 'R':
            pair, kind = f[1], f[2]
            wire = int(re.search(r'wire (\d+)', line).group(1))
            if pair not in rows: rows[pair] = {}; order.append(pair)
            rows[pair][kind] = wire
        elif f[0] == 'A':
            total = float(re.search(r'total ([\d.]+)', line).group(1))
            apply.setdefault((f[1], f[2]), []).append(total)
        elif f[0] == 'P':
            facts[f[1]] = ' | '.join(f[2:])
kinds = ['runs', 'blocks'] + [f'cdc-{form}-{k}k' for form in ('image', 'model') for k in (4, 16, 64)]
mb = lambda b: f'{b/1e6:.2f}'
print('| pair | ' + ' | '.join(kinds) + ' | best CDC / runs |')
print('|' + '---|' * (len(kinds) + 2))
tot = {k: 0 for k in kinds}
for p in order:
    r = rows[p]
    if not all(k in r for k in kinds): continue
    for k in kinds: tot[k] += r[k]
    best = min(r[k] for k in kinds[2:])
    print(f'| {p} | ' + ' | '.join(mb(r[k]) for k in kinds) + f' | {best/r["runs"]:.2f} |')
print('| **all pairs** | ' + ' | '.join(mb(tot[k]) for k in kinds) + ' | ' + ', '.join(f'{k} {tot[k]/tot["runs"]:.2f}' for k in kinds[1:]) + ' |')
print()
for p in order: print(p, '::', facts.get(p, ''))
print()
print('| pair | method | rounds (s) | median |')
print('|---|---|---|---|')
for (p, m), v in apply.items():
    print(f'| {p} | {m} | {", ".join(f"{x:.2f}" for x in v)} | {statistics.median(v):.2f} |')
