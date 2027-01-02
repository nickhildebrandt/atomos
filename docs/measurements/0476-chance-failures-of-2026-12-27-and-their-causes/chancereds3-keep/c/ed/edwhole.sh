# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
git diff --stat | tail -1
W=$PWD/target/c-ed; rm -rf "$W/whole2"; mkdir -p "$W/whole2/prof"
N=a_file_opened_in_an_encoding_is_read_as_any_file_is
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/whole2/build-plain.err" | python3 -c "$pick" | tail -1 > "$W/whole2/bin-plain"
( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/whole2/build-cov.err" | python3 -c "$pick" | tail -1 > "$W/whole2/bin-cov" )
for mode in plain cov; do B=$(cat "$W/whole2/bin-$mode"); echo "bin-$mode=$B"; [ -x "$B" ] || exit 3; done
echo "== whole window program, plain and instrumented at once, no added load, load $(cut -d' ' -f1-3 /proc/loadavg)"
pids=()
for mode in plain cov; do env LLVM_PROFILE_FILE="$W/whole2/prof/$mode-%p-%m%c.profraw" timeout 1800 nice -n 10 "$(cat $W/whole2/bin-$mode)" > "$W/whole2/run.$mode" 2>&1 & pids+=($!); done
for i in 0 1; do wait "${pids[$i]}"; echo "exit[$i]=$?"; done
echo "load at the end $(cut -d' ' -f1-3 /proc/loadavg) profiles=$(find $W/whole2/prof -name '*.profraw' | wc -l)"
for mode in plain cov; do echo "$mode: $(grep -m1 '^test result' $W/whole2/run.$mode | cut -c1-100)"; grep -E "^test $N |^FAILED:|panicked at" $W/whole2/run.$mode | head -8 | cut -c1-200; done
echo WHOLE_DONE
