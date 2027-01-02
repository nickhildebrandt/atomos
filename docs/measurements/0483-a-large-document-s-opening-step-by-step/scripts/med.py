# SPDX-License-Identifier: Apache-2.0
import re,sys,statistics as st
rows={}
for line in open(sys.argv[1]):
    if ' 0483 ' not in line: continue
    d=dict(re.findall(r'(\w+)=(\S+)',line))
    rows.setdefault(d['case'],[]).append(d)
keys=sys.argv[2].split(',')
order=['prose:1','prose:5','prose:10','short:1','short:5','short:10','rust:1','rust:5','rust:10']
print('case '+' '.join(keys))
for c in order:
    if c not in rows: continue
    out=[c]
    for k in keys:
        vals=[float(r[k]) for r in rows[c] if r.get(k,'none')!='none']
        if not vals: out.append('-'); continue
        out.append('%.0f[%.0f-%.0f]'%(st.median(vals),min(vals),max(vals)) if max(vals)>=100 else '%.1f[%.1f-%.1f]'%(st.median(vals),min(vals),max(vals)))
    print(' '.join(out))
