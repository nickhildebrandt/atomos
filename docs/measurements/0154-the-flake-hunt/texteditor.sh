#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# texteditor.sh <runs>: the Text Editor's window tests run again and again, beside load,
# with picture::compare saving every picture that differs (an instrumented copy).
set -uo pipefail
runs=$1
cd /srv/work/hunt-dev/f || exit 2
. "$HOME/.cargo/env"
python3 - crates/atomos-desktop-testkit/src/picture.rs <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
old='''    if difference.pixels == 0 {
        Ok(())'''
new='''    if difference.pixels != 0 {
        let name = reference.to_string_lossy().replace('/', "_");
        let _ = drawn.save_to_png(format!("/srv/work/hunt-dev/drawn/{}-{name}", std::process::id()));
    }
    if difference.pixels == 0 {
        Ok(())'''
if old in s and 'hunt-dev/drawn' not in s: s=s.replace(old,new); open(p,'w').write(s)
PY
mkdir -p /srv/work/hunt-dev/drawn
out=/srv/work/hunt-dev/texteditor; mkdir -p $out; : > $out/summary
b=$(CARGO_BUILD_JOBS=32 cargo test -p atomos-text-editor --test window --no-run --message-format=json 2>/dev/null | python3 -c "import sys,json
for l in sys.stdin:
  m=json.loads(l)
  if m.get('executable'): print(m['executable'])")
pids=(); for i in $(seq 1 48); do nice -n 19 bash -c 'while :; do :; done' & pids+=($!); done
cd crates/atomos-text-editor
for i in $(seq 1 $runs); do
  CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 900 nice -n 19 $b > $out/run-$i.log 2>&1
  rc=$?; echo "$i $rc" >> $out/summary; [ $rc -eq 0 ] && rm $out/run-$i.log
done
for p in "${pids[@]}"; do kill $p; done
echo "failed $(awk '$2!=0' $out/summary | wc -l) of $runs" >> $out/summary
