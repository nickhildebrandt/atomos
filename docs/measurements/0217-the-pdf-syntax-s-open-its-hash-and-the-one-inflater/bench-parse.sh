#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# On the VM: open to the page count, ISO 32000-1 and the corpus's 20 largest
# other files, R rounds of every candidate in shuffled order, fresh process.
set -euo pipefail
R=${R:-12}; T=$CARGO_TARGET_DIR/lab-target; D=$CARGO_TARGET_DIR/lab-corpus; S=$T/samples; mkdir -p "$S"
python3 -I - lab-pdfsyntax/data/corpus-sha256.csv "$D" > "$S/parse.list" <<'PY'
import csv,sys,os
rows=sorted(csv.DictReader(open(sys.argv[1])),key=lambda r:-int(r["bytes"]))[:21]
for r in rows: print(os.path.join(sys.argv[2],r["path"].replace("corpus/pdfjs/","pdfjs/").replace("corpus/","")))
PY
Q=$D/qpdf; export LD_LIBRARY_PATH=$Q/usr/lib/x86_64-linux-gnu
if [ "${DECRYPT:-0}" = 1 ]; then
  # The encrypted files (empty user password) replaced by qpdf --decrypt copies,
  # streams and object streams preserved, so every candidate reads them.
  mkdir -p "$D/decrypted"; : > "$S/parse.list.new"
  while read -r f; do
    enc=$("$Q/usr/bin/qpdf" --show-encryption "$f" 2>/dev/null || true)
    if grep -q 'File is not encrypted' <<<"$enc"; then echo "$f"
    else o=$D/decrypted/${f##*/}; rc=0; "$Q/usr/bin/qpdf" --decrypt --stream-data=preserve --object-streams=preserve "$f" "$o" || rc=$?; echo "decrypted: $f -> $o (rc $rc)" >&2; echo "$o"; fi
  done < "$S/parse.list" > "$S/parse.list.new"; mv "$S/parse.list.new" "$S/parse.list"
fi
cat "$S/parse.list"; sha256sum $(cat "$S/parse.list")
"$Q/usr/bin/qpdf" --version | head -1
base="$PWD/lab-pdfsyntax/data/small/pdf20/Simple PDF 2.0 file.pdf"
qrun() { # qpdf, one process per open; the startup baseline on a 1-page file
  for p in 1 2 3; do
    python3 -I - "$Q/usr/bin/qpdf" "$base" "$S/parse.list" "$1" "$p" <<'PY'
import subprocess,sys,time
q,base,lst,r,p=sys.argv[1:]
for f in [base]+[l.strip() for l in open(lst)]:
    t=time.perf_counter(); o=subprocess.run([q,"--show-npages",f],capture_output=True,text=True); s=time.perf_counter()-t
    print(f"qpdf-12\t{f.rsplit('/',1)[-1]}\tpass={p}\tsecs={s:.7f}\tpages={o.stdout.strip() or -1}\trc={o.returncode}")
PY
  done
}
for r in $(seq 1 "$R"); do
  echo "round $r load $(cut -d' ' -f1-3 /proc/loadavg)"
  for c in $(printf '%s\n' atomos fx hayro qpdf | shuf); do
    if [ "$c" = qpdf ]; then qrun "$r"; else "$T/bin/parse-$c" "$S/parse.list" 3; fi | sed "s/^/parse\tround=$r\t/"
  done
done
