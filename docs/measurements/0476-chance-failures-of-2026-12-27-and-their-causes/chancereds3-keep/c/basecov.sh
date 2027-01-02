# SPDX-License-Identifier: Apache-2.0
set -u
git diff HEAD -- crates/atomos-files/src/window crates/atomos-files/tests/window/versions.rs > /tmp/c-base.diff
git apply -R /tmp/c-base.diff && echo "base window src and versions test applied"
env TAG=base-versions-cov TESTS=earlier_versions_are_listed_by_day_restored_beside_the_file_and_put_in_its_place N=400 P=32 MODES=cov bash -c '# Rounds of named tests of atomos-files'\'' window program, per measurement 0367'\''s method.
# Args via env: TAG (label), TESTS (space-separated names), N (rounds per test and mode), P (parallel), MODES ("plain cov")
set -u
OUT=$PWD/target/c-rounds/$TAG; rm -rf "$OUT"; mkdir -p "$OUT"
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc)"
git diff --cached --stat | tail -1; git diff --stat | tail -1
for mode in $MODES; do
  if [ "$mode" = cov ]; then
    ( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\''\x1f'\''"-C"$'\''\x1f'\''"llvm-args=-runtime-counter-relocation"
      cargo test --locked -p ${PKG:-atomos-files} --test window --no-run --message-format=json 2>"$OUT/build-$mode.err" | python3 -c '\''import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'\'' | tail -1 > "$OUT/bin-$mode" )
  else
    cargo test --locked -p ${PKG:-atomos-files} --test window --no-run --message-format=json 2>"$OUT/build-$mode.err" | python3 -c '\''import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'\'' | tail -1 > "$OUT/bin-$mode"
  fi
  BIN=$(cat "$OUT/bin-$mode"); echo "mode=$mode BIN=$BIN"; [ -x "$BIN" ] || { tail -30 "$OUT/build-$mode.err"; exit 3; }
done
for i in $(seq $(( $(nproc) * 3 ))); do timeout 7200 yes > /dev/null & done
LOADS=$!
sleep 15
for mode in $MODES; do
  BIN=$(cat "$OUT/bin-$mode"); mkdir -p "$OUT/$mode/prof"
  for t in $TESTS; do
    echo "== $mode $t start load: $(cut -d'\'' '\'' -f1-3 /proc/loadavg) $(date +%T)"
    seq $N | xargs -P $P -I{} env LLVM_PROFILE_FILE="$OUT/$mode/prof/{}-%p-%m%c.profraw" sh -c '\''"$0" "$1" >"$2/run-$3.{}" 2>&1; echo "$? {}" >> "$2/exit-$3"'\'' "$BIN" "$t" "$OUT/$mode" "${t:0:40}"
    e="$OUT/$mode/exit-${t:0:40}"
    pass=$(grep -l "1 passed" "$OUT/$mode"/run-${t:0:40}.* | wc -l)
    nz=$(awk '\''$1!=0'\'' "$e" | wc -l)
    echo "== $mode profiles written: $(find "$OUT/$mode/prof" -name '\''*.profraw'\'' | wc -l)"
    echo "== $mode $t end load: $(cut -d'\'' '\'' -f1-3 /proc/loadavg) runs=$(wc -l < "$e") nonzero=$nz with-1-passed=$pass"
    awk '\''$1!=0{print $2}'\'' "$e" | head -5 | while read k; do echo "--- run $k"; grep -E "panicked|did not happen|FAILED|left a process" "$OUT/$mode/run-${t:0:40}.$k" | head -6; done
  done
  rm -rf "$OUT/$mode/prof"
done
kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
echo done'
git apply /tmp/c-base.diff && echo "tree restored"; rm -f /tmp/c-base.diff
