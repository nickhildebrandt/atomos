#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# synproxy.sh <runs> <load: none|cpu>: the synproxy oracle run again and again in the dev tree,
# its connect step instrumented to say each failed attempt's error and timing.
set -uo pipefail
runs=$1 load=$2
cd /srv/work/hunt-dev/f || exit 2
. "$HOME/.cargo/env"
p=crates/atomos-modules/tests/fixtures/filtering/packets.py
python3 - "$p" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
old='''        try:
            with socket.create_connection((target, port), timeout=3) as connection:
                made += connection.recv(5) == b"hello"
        except OSError:
            pass'''
new='''        began = time.monotonic()
        try:
            with socket.create_connection((target, port), timeout=3) as connection:
                got = connection.recv(5)
                made += got == b"hello"
                if got != b"hello":
                    print("attempt: got %r after %.3f s" % (got, time.monotonic() - began))
        except OSError as error:
            print("attempt: %r after %.3f s" % (error, time.monotonic() - began))'''
if old in s: s=s.replace(old,new); open(p,'w').write(s)
PY
out=/srv/work/hunt-dev/synproxy-$load; mkdir -p $out; : > $out/summary
pids=()
if [ "$load" = cpu ]; then for i in $(seq 1 64); do nice -n 19 bash -c 'while :; do :; done' & pids+=($!); done; fi
b=$(cargo test -p atomos-modules --test filtering --no-run --message-format=json 2>/dev/null | python3 -c "import sys,json
for l in sys.stdin:
  m=json.loads(l)
  if m.get('executable'): print(m['executable'])")
cd crates/atomos-modules
for i in $(seq 1 $runs); do
  timeout 600 nice -n 19 $b --ignored --exact a_flood_of_forged_syns_fills_no_table_and_a_client_still_connects > $out/run-$i.log 2>&1
  rc=$?; echo "$i $rc" >> $out/summary; [ $rc -eq 0 ] && rm $out/run-$i.log
done
for p in "${pids[@]}"; do kill $p; done
echo "failed $(awk '$2!=0' $out/summary | wc -l) of $runs" >> $out/summary
