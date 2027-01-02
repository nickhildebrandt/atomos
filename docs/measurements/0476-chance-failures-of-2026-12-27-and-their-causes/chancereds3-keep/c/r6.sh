# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname)"
cargo clippy --locked -p atomos-files-thumbnailer --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->" | head; echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
cargo test --locked -p atomos-files-thumbnailer 2>&1 | grep -E "^test result|FAILED|panicked" | head; echo "TEST_EXIT=${PIPESTATUS[0]}"
T=a_helper_running_as_its_asker_goes_is_ended_and_waited_for
OUT=$PWD/target/c-rounds/r6; rm -rf $OUT; mkdir -p $OUT
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="thumbnails": print(m["executable"])'
cargo test --locked -p atomos-files-thumbnailer --test thumbnails --no-run --message-format=json 2>/dev/null | python3 -c "$pick" | tail -1 > $OUT/bin-plain
( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  cargo test --locked -p atomos-files-thumbnailer --test thumbnails --no-run --message-format=json 2>/dev/null | python3 -c "$pick" | tail -1 > $OUT/bin-cov )
for mode in plain cov; do BIN=$(cat $OUT/bin-$mode); echo "mode=$mode BIN=$BIN"; mkdir -p $OUT/$mode/prof
  seq 200 | xargs -P 16 -I{} env LLVM_PROFILE_FILE="$OUT/$mode/prof/{}-%p-%m%c.profraw" sh -c '"$0" --exact "$1" >"$2/run.{}" 2>&1; echo "$? {}" >> "$2/exit"' "$BIN" "$T" "$OUT/$mode"
  echo "== $mode load $(cut -d' ' -f1-3 /proc/loadavg) runs=$(wc -l < $OUT/$mode/exit) nonzero=$(awk '$1!=0' $OUT/$mode/exit | wc -l) one-passed=$(grep -l '1 passed' $OUT/$mode/run.* | wc -l) profiles=$(find $OUT/$mode/prof -name '*.profraw' | wc -l)"
  rm -rf $OUT/$mode/prof; done
