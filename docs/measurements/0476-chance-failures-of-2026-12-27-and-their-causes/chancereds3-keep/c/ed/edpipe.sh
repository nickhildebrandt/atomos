# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
git diff --stat | tail -1
W=$PWD/target/c-ed; rm -rf "$W/pipe"; mkdir -p "$W/pipe/prof"
N=the_command_line_opens_files_and_standard_input
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/pipe/build-plain.err" | python3 -c "$pick" | tail -1 > "$W/pipe/bin-plain"
( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/pipe/build-cov.err" | python3 -c "$pick" | tail -1 > "$W/pipe/bin-cov" )
for mode in plain cov; do B=$(cat "$W/pipe/bin-$mode"); echo "bin-$mode=$B"; [ -x "$B" ] || { grep -E "^error|-->" "$W/pipe/build-$mode.err" | head; exit 3; }; done
echo "== idle"
timeout 300 "$(cat $W/pipe/bin-plain)" "$N" > "$W/pipe/idle" 2>&1; echo "idle exit=$?"; grep -E "C-PROBE|test result" "$W/pipe/idle" | cut -c1-220
yespids=(); for i in $(seq $(( $(nproc) * 3 ))); do timeout 3600 nice -n 10 yes > /dev/null & yespids+=($!); done
sleep 10
echo "== loaded with $(( $(nproc) * 3 )) yes at nice 10, load $(cut -d' ' -f1-3 /proc/loadavg)"
for mode in plain cov; do mkdir -p "$W/pipe/$mode"
  seq 200 | xargs -P 16 -I{} env LLVM_PROFILE_FILE="$W/pipe/prof/$mode-{}-%p-%m%c.profraw" sh -c 'timeout 300 nice -n 10 "$0" "$1" > "$2/run.{}" 2>&1; echo "$? {}" >> "$2/exit"' "$(cat $W/pipe/bin-$mode)" "$N" "$W/pipe/$mode"
  echo "named $mode: load $(cut -d' ' -f1-3 /proc/loadavg) runs=$(wc -l < $W/pipe/$mode/exit) nonzero=$(awk '$1!=0' $W/pipe/$mode/exit | wc -l) one-passed=$(grep -l 'test result: ok. 1 passed' $W/pipe/$mode/run.* | wc -l) profiles=$(find $W/pipe/prof -name "$mode-*.profraw" | wc -l)"
  echo "   piped seen after (s): $(grep -h 'C-PROBE piped seen' $W/pipe/$mode/run.* | sed -E 's/.*after ([0-9.]+)(m?s).*/\1 \2/' | awk '{v=$1; if($2=="ms")v=v/1000; print v}' | sort -n | awk '{a[NR]=$1} END{print "n="NR, "min="a[1], "median="a[int(NR/2)+1], "max="a[NR]}')"
  grep -h -m1 -E "panicked at" $W/pipe/$mode/run.* | sed 's/(.*)//' | sort | uniq -c | head -5
  for r in $(awk '$1!=0{print $2}' $W/pipe/$mode/exit | head -3); do echo "  red run $r:"; grep -E "C-PROBE" $W/pipe/$mode/run.$r | tail -4 | cut -c1-260; grep -m2 -A1 "panicked at" $W/pipe/$mode/run.$r | cut -c1-200; done
done
kill "${yespids[@]}"
echo PIPE_DONE
