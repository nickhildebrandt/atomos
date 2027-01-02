# SPDX-License-Identifier: Apache-2.0
set -u
git diff HEAD -- crates/atomos-files crates/atomos-files-model crates/atomos-files-thumbnailer > /tmp/c-basew.diff
git apply -R /tmp/c-basew.diff && echo "base files crates applied"
env TAG=base-whole N=48 P=16 MODES=plain bash -c '# Whole window programs under the step runner'\''s stage, per measurement 0367'\''s method.
# env: TAG, N, P, MODES
set -u
OUT=$PWD/target/c-rounds/$TAG; rm -rf "$OUT"; mkdir -p "$OUT"
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc)"
git diff --stat HEAD -- crates/atomos-files crates/atomos-files-model | tail -1
cargo build --locked -q --profile tooling -p atomos-xtask 2>&1 | tail -3
XT=$PWD/target/tooling/atomos-xtask; echo "XTASK=$XT"; [ -x "$XT" ] || exit 4
pick='\''import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'\''
for mode in $MODES; do
  if [ "$mode" = cov ]; then
    ( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\''\x1f'\''"-C"$'\''\x1f'\''"llvm-args=-runtime-counter-relocation"
      cargo test --locked -p atomos-files --test window --no-run --message-format=json 2>"$OUT/build-$mode.err" | python3 -c "$pick" | tail -1 > "$OUT/bin-$mode" )
  else
    cargo test --locked -p atomos-files --test window --no-run --message-format=json 2>"$OUT/build-$mode.err" | python3 -c "$pick" | tail -1 > "$OUT/bin-$mode"
  fi
  BIN=$(cat "$OUT/bin-$mode"); echo "mode=$mode BIN=$BIN"; [ -x "$BIN" ] || { tail -30 "$OUT/build-$mode.err"; exit 3; }
done
for i in $(seq $(( $(nproc) * 3 ))); do timeout 10000 yes > /dev/null & done
sleep 15
for mode in $MODES; do
  BIN=$(cat "$OUT/bin-$mode"); mkdir -p "$OUT/$mode/prof"
  echo "== $mode start load: $(cut -d'\'' '\'' -f1-3 /proc/loadavg) $(date +%T)"
  seq $N | xargs -P $P -I{} env LLVM_PROFILE_FILE="$OUT/$mode/prof/{}-%p-%m%c.profraw" sh -c '\''timeout 1800 "$0" programs enter - machine - -- "$1" >"$2/run.{}" 2>&1; echo "$? {}" >> "$2/exit"'\'' "$XT" "$BIN" "$OUT/$mode"
  echo "== $mode profiles written: $(find "$OUT/$mode/prof" -name '\''*.profraw'\'' | wc -l)"
  echo "== $mode end load: $(cut -d'\'' '\'' -f1-3 /proc/loadavg) $(date +%T) runs=$(wc -l < "$OUT/$mode/exit") nonzero=$(awk '\''$1!=0'\'' "$OUT/$mode/exit" | wc -l) passed-lines=$(grep -l '\''82 passed'\'' "$OUT/$mode"/run.* | wc -l) leftover-runs=$(grep -l '\''left a process running'\'' "$OUT/$mode"/run.* | wc -l)"
  awk '\''{print $1}'\'' "$OUT/$mode/exit" | sort | uniq -c
  for k in $(awk '\''$1!=0{print $2}'\'' "$OUT/$mode/exit" | head -8); do echo "--- run $k"; grep -E "panicked|did not happen|FAILED|left a process|^test result|ended with" "$OUT/$mode/run.$k" | head -8; done
  rm -rf "$OUT/$mode/prof"
done
kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
echo done'
git apply /tmp/c-basew.diff && echo "tree restored"; rm -f /tmp/c-basew.diff
