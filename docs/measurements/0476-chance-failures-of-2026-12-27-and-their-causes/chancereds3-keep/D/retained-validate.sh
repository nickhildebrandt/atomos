# SPDX-License-Identifier: Apache-2.0
# Strand D, "retained" mend: gates, then the retained test program in copies under nine `yes` a processor, with the mend and on the base.
# $1 = the mend's diff (reversed for the base, in a target of its own), $2 = copies in all, $3 = copies at once
set -u
P=$1 N=$2 PAR=$3
base=$CARGO_TARGET_DIR
echo "== $(date -u +%FT%TZ) $(hostname) nproc $(nproc)"
cargo clippy --locked -p atomos-compositor -p atomos-testkit --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)" | head -n 20
echo "clippy exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-testkit --test retained 2>&1 | grep -E "^test result|panicked|FAILED" | head -n 10
echo "testkit retained exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-testkit --lib retained 2>&1 | grep -E "^test result|panicked|FAILED" | head -n 10
echo "testkit lib retained exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-compositor --test retained --test program 2>&1 | grep -E "^test result|panicked|FAILED|Running" | head -n 20
echo "compositor retained+program exit ${PIPESTATUS[0]}"
rounds() { # label target-dir
  local label=$1 OUT=$base/chD/rv-$1
  rm -rf "$OUT"; mkdir -p "$OUT"
  local B
  B=$(CARGO_TARGET_DIR=$2 cargo test --locked -p atomos-compositor --test retained --no-run --message-format=json 2>"$OUT/build.err" | grep -o '"executable":"[^"]*"' | sed 's/"executable":"//;s/"$//' | tail -1)
  [ -x "$B" ] || { tail -n 30 "$OUT/build.err"; return 8; }
  local pids=() i
  for i in $(seq $(( $(nproc) * 9 ))); do timeout 3000 yes > /dev/null & pids+=($!); done
  sleep 30
  local t0; t0=$(date +%s)
  echo "-- $label: $N copies, $PAR at once, load at the start $(cut -d' ' -f1-3 /proc/loadavg)"
  seq "$N" | xargs -P "$PAR" -I{} sh -c 's=$(date +%s); timeout 2400 "$0" >"$1/run.{}" 2>&1; echo "exit {} $? $(( $(date +%s) - s ))" >>"$1/exits"' "$B" "$OUT"
  echo "$label: copies $N failed-exits $(grep -vc ' 0 [0-9]*$' "$OUT/exits") runs-saying-2-passed $(grep -l "2 passed" "$OUT"/run.* | wc -l) seconds $(( $(date +%s) - t0 )) load $(cut -d' ' -f1-3 /proc/loadavg) run-seconds $(awk '{print $4}' "$OUT/exits" | sort -n | tr '\n' ' ')"
  for f in $(grep -v ' 0 [0-9]*$' "$OUT/exits" | head -n 4 | awk '{print $2}'); do echo "--- run.$f"; grep -A3 "panicked\|finished in" "$OUT/run.$f" | head -n 12; done
  for i in "${pids[@]}"; do kill "$i" 2>/dev/null; done; wait 2>/dev/null
}
rounds mend "$base"
printf '%s\n' "$P" | patch -R -p1 >/dev/null || { echo "the reversal failed"; exit 6; }
rounds base "$base/chDbase"
printf '%s\n' "$P" | patch -p1 >/dev/null || echo "the mend not put back (the next sync puts it back)"
echo "== done $(date -u +%FT%TZ)"
