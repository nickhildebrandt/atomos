# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
git diff --stat | tail -1
W=$PWD/target/c-ed; rm -rf "$W/out" "$W/prof"; mkdir -p "$W/out" "$W/prof"
N=a_file_opened_in_an_encoding_is_read_as_any_file_is
nice -n 19 timeout 2400 cargo clippy --locked -p atomos-text-editor --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->" | head; echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/out/build-plain.err" | python3 -c "$pick" | tail -1 > "$W/out/bin-plain"
( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/out/build-cov.err" | python3 -c "$pick" | tail -1 > "$W/out/bin-cov" )
for mode in plain cov; do B=$(cat "$W/out/bin-$mode"); echo "bin-$mode=$B"; [ -x "$B" ] || { tail -20 "$W/out/build-$mode.err"; exit 3; }; done
yespids=(); for i in $(seq $(( $(nproc) * 3 ))); do timeout 5400 nice -n 10 yes > /dev/null & yespids+=($!); done
sleep 10
echo "== loaded with $(( $(nproc) * 3 )) yes at nice 10, load $(cut -d' ' -f1-3 /proc/loadavg)"
for mode in plain cov; do mkdir -p "$W/out/$mode"
  seq 200 | xargs -P 16 -I{} env LLVM_PROFILE_FILE="$W/prof/$mode-{}-%p-%m%c.profraw" sh -c 'timeout 600 nice -n 10 "$0" "$1" > "$2/run.{}" 2>&1; echo "$? {}" >> "$2/exit"' "$(cat $W/out/bin-$mode)" "$N" "$W/out/$mode"
  echo "named $mode: load $(cut -d' ' -f1-3 /proc/loadavg) runs=$(wc -l < $W/out/$mode/exit) nonzero=$(awk '$1!=0' $W/out/$mode/exit | wc -l) one-passed=$(grep -l 'test result: ok. 1 passed' $W/out/$mode/run.* | wc -l) profiles=$(find $W/prof -name "$mode-*.profraw" | wc -l)"
  grep -h -m1 -E "panicked at|drain's bound|outlived" $W/out/$mode/run.* | sort | uniq -c | head -5
done
echo "== whole window program, plain and coverage, 2 each at once, load $(cut -d' ' -f1-3 /proc/loadavg)"
mkdir -p "$W/out/whole"
printf '%s\n' plain-1 plain-2 cov-1 cov-2 | xargs -P 4 -I{} sh -c 'm=${1%-*}; env LLVM_PROFILE_FILE="$0/prof/whole-$1-%p-%m%c.profraw" timeout 2400 nice -n 10 "$(cat $0/out/bin-$m)" > "$0/out/whole/run.$1" 2>&1; echo "$? $1" >> "$0/out/whole/exit"' "$W" {}
echo "whole: load $(cut -d' ' -f1-3 /proc/loadavg) exits: $(sort -k2 $W/out/whole/exit | tr '\n' ' ') profiles=$(find $W/prof -name 'whole-*.profraw' | wc -l)"
for f in $W/out/whole/run.*; do echo "$(basename $f): $(grep -m1 '^test result' $f | cut -c1-90)"; grep -E "^    [a-z_0-9]+$" $f | head -5; done
kill "${yespids[@]}"
echo VAL_DONE
