# SPDX-License-Identifier: Apache-2.0
cat > /tmp/c-probe.py <<'PYEOF'
# Applied inside a VM run to the block's copy only: prints each paced turn's
# thread time of the bound test, and on its BrokenPipe what the clients were dropped for.
import sys
p='crates/atomos-wayland/tests/clients.rs'; s=open(p).read()
s=s.replace("""    fn paced_turn(&mut self) {
        let used = self.timed_turn();""","""    fn paced_turn(&mut self) {
        let used = self.timed_turn();
        if std::thread::current().name().is_some_and(|name| name.contains("bound_of_objects")) {
            eprintln!("PROBE turn {} us", used.as_micros());
        }""",1)
s=s.replace("""    written(&mut served, &mut hostile, &made).expect("read");
    // Counted again at the bound, and kept.""","""    written(&mut served, &mut hostile, &made).unwrap_or_else(|error| panic!("read: {error:?}; PROBE dropped {:?}", served.clients.take_dropped()));
    // Counted again at the bound, and kept.""",1)
open(p,'w').write(s); print("probe applied")
PYEOF
# env: TAG, N, P, MODES, WHOLE (1: the whole clients program, else the one test), PROBE (1: probe patch), LOAD (1: 3 yes per cpu)
set -u
OUT=$PWD/target/c-rounds/$TAG; rm -rf "$OUT"; mkdir -p "$OUT"
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc)"
T=a_client_may_hold_its_bound_of_objects_and_not_one_more
F=crates/atomos-wayland/tests/clients.rs
cp "$F" /tmp/c-clients.rs.kept
[ "${PROBE:-0}" = 1 ] && python3 /tmp/c-probe.py
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="clients": print(m["executable"])'
for mode in $MODES; do
  if [ "$mode" = cov ]; then
    ( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
      cargo test --locked -p atomos-wayland --test clients --no-run --message-format=json 2>"$OUT/build-$mode.err" | python3 -c "$pick" | tail -1 > "$OUT/bin-$mode" )
  else
    cargo test --locked -p atomos-wayland --test clients --no-run --message-format=json 2>"$OUT/build-$mode.err" | python3 -c "$pick" | tail -1 > "$OUT/bin-$mode"
  fi
  BIN=$(cat "$OUT/bin-$mode"); echo "mode=$mode BIN=$BIN"; [ -x "$BIN" ] || { tail -30 "$OUT/build-$mode.err"; cp /tmp/c-clients.rs.kept "$F"; exit 3; }
done
cp /tmp/c-clients.rs.kept "$F"; rm -f /tmp/c-clients.rs.kept; echo "test file restored"
if [ "${LOAD:-0}" = 1 ]; then for i in $(seq $(( $(nproc) * 3 ))); do timeout 7000 yes > /dev/null & done; sleep 15; fi
if [ "${WHOLE:-0}" = 1 ]; then ARGS="--nocapture"; EXPECT="test result: ok"; else ARGS="--exact $T --nocapture"; EXPECT="1 passed"; fi
for mode in $MODES; do
  BIN=$(cat "$OUT/bin-$mode"); mkdir -p "$OUT/$mode/prof"
  echo "== $mode start load: $(cut -d' ' -f1-3 /proc/loadavg) $(date +%T)"
  seq $N | xargs -P $P -I{} env LLVM_PROFILE_FILE="$OUT/$mode/prof/{}-%p-%m%c.profraw" sh -c '"$0" $1 >"$2/run.{}" 2>&1; echo "$? {}" >> "$2/exit"' "$BIN" "$ARGS" "$OUT/$mode"
  echo "== $mode profiles written: $(find "$OUT/$mode/prof" -name '*.profraw' | wc -l)"
  echo "== $mode end load: $(cut -d' ' -f1-3 /proc/loadavg) $(date +%T) runs=$(wc -l < "$OUT/$mode/exit") nonzero=$(awk '$1!=0' "$OUT/$mode/exit" | wc -l) with-expected=$(grep -l "$EXPECT" "$OUT/$mode"/run.* | wc -l)"
  if grep -q "PROBE turn" "$OUT/$mode"/run.* 2>/dev/null; then
    grep -h "PROBE turn" "$OUT/$mode"/run.* | awk '{print $3}' | sort -n | awk '{a[NR]=$1} END {print "== " "turns=" NR " median_us=" a[int(NR/2)+1] " p99_us=" a[int(NR*0.99)+1] " max_us=" a[NR]}'
    for k in $(seq $N); do grep -h "PROBE turn" "$OUT/$mode/run.$k" 2>/dev/null | awk '{print $3}' | sort -n | tail -1; done | sort -n | awk '{a[NR]=$1} END {print "== per-run max turn: median_us=" a[int(NR/2)+1] " max_us=" a[NR]}'
  fi
  for k in $(awk '$1!=0{print $2}' "$OUT/$mode/exit" | head -6); do echo "--- run $k"; grep -E "panicked|PROBE dropped|^test result" "$OUT/$mode/run.$k" | head -5; grep -h "PROBE turn" "$OUT/$mode/run.$k" | awk '{print $3}' | sort -n | tail -3 | tr '\n' ' '; echo; done
  rm -rf "$OUT/$mode/prof"
done
kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
echo done
