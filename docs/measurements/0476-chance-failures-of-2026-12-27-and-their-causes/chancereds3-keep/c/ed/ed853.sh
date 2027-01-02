# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
git diff --stat | tail -1
W=$PWD/target/c-853; rm -rf "$W"; mkdir -p "$W/prof"
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo clippy --locked -p atomos-text-editor --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->" | head; echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/build-plain.err" | python3 -c "$pick" | tail -1 > "$W/bin-plain"
( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/build-cov.err" | python3 -c "$pick" | tail -1 > "$W/bin-cov" )
for mode in plain cov; do B=$(cat "$W/bin-$mode"); echo "bin-$mode=$B"; [ -x "$B" ] || { grep -E "^error|-->" "$W/build-$mode.err" | head; exit 3; }; done
yespids=(); for i in $(seq $(( $(nproc) * 2 ))); do timeout 3600 nice -n 10 yes > /dev/null & yespids+=($!); done
sleep 10
echo "== whole program in its own order, 4 instrumented + 2 plain at once, $(( $(nproc) * 2 )) yes at nice 10, load $(cut -d' ' -f1-3 /proc/loadavg)"
pids=()
for r in c1 c2 c3 c4 p1 p2; do
  case $r in p*) B=$(cat $W/bin-plain);; c*) B=$(cat $W/bin-cov);; esac
  env LLVM_PROFILE_FILE="$W/prof/$r-%p-%m%c.profraw" timeout 1800 nice -n 10 "$B" > "$W/run.$r" 2>&1 & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
kill "${yespids[@]}"
echo "load at the end $(cut -d' ' -f1-3 /proc/loadavg) profiles=$(find $W/prof -name '*.profraw' | wc -l)"
for r in c1 c2 c3 c4 p1 p2; do
  echo "$r: $(grep -m1 '^test result' $W/run.$r | cut -c1-90)"
  grep -E "^FAILED:|^test the_command_line_opens_files_and_standard_input" $W/run.$r | head -5
  grep -A1 "panicked at crates/atomos-text-editor/tests/window/restoring.rs" $W/run.$r | head -4 | cut -c1-400
done
echo R853_DONE
