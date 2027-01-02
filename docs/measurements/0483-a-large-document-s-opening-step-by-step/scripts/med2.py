# SPDX-License-Identifier: Apache-2.0
import re,sys,statistics as st
rows={}
for line in open(sys.argv[1]):
    if ' 0483 ' not in line: continue
    d=dict(re.findall(r'(\w+)=(\S+)',line))
    rows.setdefault((d['case'],d['tree']),[]).append(d)
keys=sys.argv[2].split(',')
order=['prose:1','prose:5','prose:10','short:1','short:5','short:10','rust:1','rust:5','rust:10']
print('case tree n '+' '.join(keys))
for c in order:
  for t in ['before','after']:
    if (c,t) not in rows: continue
    v=rows[(c,t)]
    out=[c,t,str(len(v))]
    for k in keys:
        vals=[float(r[k]) for r in v if r.get(k,'none') not in ('none',)]
        if not vals: out.append('-'); continue
        m=st.median(vals)
        out.append(('%.0f'%m if m>=100 else '%.1f'%m)+' [%s-%s]'%(('%.0f'%min(vals)) if min(vals)>=100 else '%.1f'%min(vals), ('%.0f'%max(vals)) if max(vals)>=100 else '%.1f'%max(vals)))
    print(' | '.join(out))
