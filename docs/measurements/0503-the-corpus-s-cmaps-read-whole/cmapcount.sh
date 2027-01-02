#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# pdfcorpus2 scratch: the corpus's CMaps read by atomos-pdf-font and by upstream hayro-cmap.
set -u
B=$PWD; O=$B/q2scratch/out; mkdir -p $O
T="${CARGO_TARGET_DIR:-$B/target}"
CAP="prlimit --as=17179869184 --"
for t in sources terms corpus; do git show HEAD:crates/atomos-pdf-lab/data/$t.tsv > crates/atomos-pdf-lab/data/$t.tsv; done
s=$(date +%s); timeout 5000 cargo --locked xtask pdf-lab fill --into $O/store 2>&1 | tail -8; echo "fill exit ${PIPESTATUS[0]} wall $(( $(date +%s) - s )) s"
find $O/store -type f -path '*sha256*' ! -name '*.partial' > $O/store.list; wc -l < $O/store.list; du -sh $O/store
cp docs/measurements/0503-the-corpus-s-cmaps-read-whole/q2cmap.rs.txt crates/atomos-pdf-font/tests/q2cmap.rs
s=$(date +%s); Q2_IN=$O/store.list Q2_MAPS=$O/maps Q2_OUT=$O/at-cmap.tsv $CAP timeout 5000 cargo test --release --locked -p atomos-pdf-font --test q2cmap -- --ignored q2cmap > $O/at-cmap.log 2>&1; echo "atomos cmap exit $? wall $(( $(date +%s) - s )) s"; tail -5 $O/at-cmap.log
rm -f crates/atomos-pdf-font/tests/q2cmap.rs
H=$O/hayro
[ -d $H/.git ] || { git clone -q --filter=blob:none --no-checkout https://github.com/LaurenzV/hayro $H && git -C $H checkout -q abc33a272b68c018b12c9f56b918925fe97e54d4; }
mkdir -p $H/hayro-cmap/examples; cp docs/measurements/0503-the-corpus-s-cmaps-read-whole/upcmap/main.rs.txt $H/hayro-cmap/examples/q2cmap.rs
( cd $H && CARGO_TARGET_DIR=$T/q2up $CAP timeout 1800 cargo build --locked --release -p hayro-cmap --all-features --example q2cmap ) > $O/upcmap-build.log 2>&1; echo "up cmap build exit $?"; tail -3 $O/upcmap-build.log
ls $O/maps/*.cmap > $O/maps.list 2>/dev/null; $CAP timeout 1800 $T/q2up/release/examples/q2cmap $O/maps.list $O/up-cmap.tsv; echo "up cmap exit $?"
python3 -I - "$O" <<'PY'
import sys, collections
O = sys.argv[1]
up = dict(l.rstrip('\n').split('\t') for l in open(O + '/up-cmap.tsv'))
rows = [l.rstrip('\n').split('\t') for l in open(O + '/at-cmap.tsv')]
c = collections.Counter(); files = collections.defaultdict(set); why = collections.Counter()
for r in rows:
    if r[4] == 'panic': c['panic'] += 1; continue
    k = (r[3], r[4].split(':')[0], up.get(r[6], '?'))
    c[k] += 1; files[k].add(r[0])
    if r[4].startswith('err'): why[(r[3], r[4], up.get(r[6], '?'))] += 1
print('maps', len(rows), 'files with maps', len({r[0] for r in rows}))
for k, n in sorted(c.items(), key=lambda x: str(x)): print(n, k, 'in', len(files[k]) if k in files else '-', 'files')
for k, n in why.most_common(30): print('  why', n, k)
for r in rows:
    if r[4].startswith('err') or up.get(r[6]) != 'ok': print('  map', '\t'.join(r))
PY
echo "AT-CMAP-GZ-B64 $(gzip -9c $O/at-cmap.tsv | base64 -w0)"
echo "UP-CMAP-GZ-B64 $(gzip -9c $O/up-cmap.tsv | base64 -w0)"
python3 -I - "$O" <<'PY'
import sys, tarfile, io, base64
O = sys.argv[1]
up = dict(l.rstrip('\n').split('\t') for l in open(O + '/up-cmap.tsv'))
keep = [r.split('\t')[6].strip() for r in open(O + '/at-cmap.tsv') if r.split('\t')[4].startswith('err') or up.get(r.split('\t')[6].strip()) != 'ok']
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w:gz') as t:
    for k in keep[:2000]: t.add(O + '/maps/' + k, arcname=k)
print('REFUSED-MAPS', len(keep), 'TGZ-B64', base64.b64encode(buf.getvalue()).decode())
PY
