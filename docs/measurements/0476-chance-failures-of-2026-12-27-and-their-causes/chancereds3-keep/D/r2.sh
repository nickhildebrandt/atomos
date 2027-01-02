# SPDX-License-Identifier: Apache-2.0
# Strand D, review R2: atomos-testd's starvation module, $1 = load|alone, $2 = plain|cov, $3 rounds
set -u
mode=$1 kind=$2 n=$3
base=$CARGO_TARGET_DIR; OUT=$base/chD/r2-$kind-$mode; rm -rf "$OUT"; mkdir -p "$OUT/prof"
echo "== $(date -u +%FT%TZ) $(hostname) nproc $(nproc) $mode $kind $n"
if [ "$kind" = cov ]; then
  export CARGO_TARGET_DIR=$base/chDcov
  eval "$(cargo llvm-cov show-env --export-prefix)" || exit 9
  export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
fi
B=$(cargo test --locked -p atomos-testd --bin atomos-testd --no-run --message-format=json 2>"$OUT/build.err" | grep -o '"executable":"[^"]*"' | sed 's/"executable":"//;s/"$//' | tail -1)
[ -x "$B" ] || { tail -30 "$OUT/build.err"; exit 8; }
expected=$("$B" --list probe::starvation:: 2>/dev/null | grep -c ": test")
echo "tests in the module: $expected"
export LLVM_PROFILE_FILE="$OUT/prof/%p-%m%c.profraw"
pids=(); par=8
if [ "$mode" = load ]; then par=32; for i in $(seq $(( $(nproc) * 3 ))); do timeout 3600 yes > /dev/null & pids+=($!); done; fi
t0=$(date +%s)
seq "$n" | xargs -P "$par" -I{} sh -c '"$0" probe::starvation:: >"$1/run.{}" 2>&1; echo "exit {} $?" >>"$1/exits"' "$B" "$OUT"
echo "starvation module: rounds $n failed-exits $(grep -vc ' 0$' "$OUT/exits") runs-saying-$expected-passed $(grep -l "$expected passed" "$OUT"/run.* | wc -l) seconds $(( $(date +%s) - t0 )) loadavg $(cat /proc/loadavg) profiles $(find "$OUT/prof" -name '*.profraw' | wc -l)"
for f in $(grep -v ' 0$' "$OUT/exits" | head -3 | awk '{print $2}'); do echo "--- run.$f"; grep -A8 "^---- \|panicked" "$OUT/run.$f" | head -30; done
for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait
rm -rf "$OUT/prof"
