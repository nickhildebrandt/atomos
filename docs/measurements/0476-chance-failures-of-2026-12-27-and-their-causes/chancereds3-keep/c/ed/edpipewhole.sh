# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname) nproc=$(nproc) load=$(cut -d' ' -f1-3 /proc/loadavg)"
git diff --stat | tail -1
W=$PWD/target/c-ed; rm -rf "$W/pw"; mkdir -p "$W/pw/prof"
pick='import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable") and m["target"]["name"]=="window": print(m["executable"])'
nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/pw/build-plain.err" | python3 -c "$pick" | tail -1 > "$W/pw/bin-plain"
( export CARGO_TARGET_DIR=$PWD/target/c-cov; eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"; export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 timeout 2400 cargo test --locked -p atomos-text-editor --all-features --test window --no-run --message-format=json 2>"$W/pw/build-cov.err" | python3 -c "$pick" | tail -1 > "$W/pw/bin-cov" )
for mode in plain cov; do B=$(cat "$W/pw/bin-$mode"); echo "bin-$mode=$B"; [ -x "$B" ] || exit 3; done
yespids=(); for i in $(seq $(nproc)); do timeout 3600 nice -n 10 yes > /dev/null & yespids+=($!); done
sleep 10
echo "== whole program, 6 plain + 6 instrumented at once, $(nproc) yes at nice 10, load $(cut -d' ' -f1-3 /proc/loadavg)"
pids=()
for r in p1 p2 p3 p4 p5 p6 c1 c2 c3 c4 c5 c6; do
  case $r in p*) B=$(cat $W/pw/bin-plain);; c*) B=$(cat $W/pw/bin-cov);; esac
  env LLVM_PROFILE_FILE="$W/pw/prof/$r-%p-%m%c.profraw" timeout 1800 nice -n 10 "$B" > "$W/pw/run.$r" 2>&1 & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
kill "${yespids[@]}"
echo "load at the end $(cut -d' ' -f1-3 /proc/loadavg) profiles=$(find $W/pw/prof -name '*.profraw' | wc -l)"
for r in p1 p2 p3 p4 p5 p6 c1 c2 c3 c4 c5 c6; do
  echo "$r: $(grep -m1 '^test result' $W/pw/run.$r | cut -c1-80) piped: $(grep -m1 'C-PROBE piped seen' $W/pw/run.$r | cut -c1-80)"
  grep -E "^FAILED:" $W/pw/run.$r | head -4
done
for r in p1 p2 p3 p4 p5 p6 c1 c2 c3 c4 c5 c6; do
  if ! grep -q 'C-PROBE piped seen=true' $W/pw/run.$r; then echo "-- $r probe lines:"; grep -E "C-PROBE" $W/pw/run.$r | sed -n '1,3p;$p' | cut -c1-300; grep -B3 "test the_command_line_opens_files_and_standard_input" $W/pw/run.$r | cut -c1-200; fi
done
echo PW_DONE
