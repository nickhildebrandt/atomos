# SPDX-License-Identifier: Apache-2.0
# Strand D, "retained": how long the compositor under memcheck takes to say "serving",
# alone and under three `yes` a processor, with a warm and a cold Mesa cache.
set -u
base=$CARGO_TARGET_DIR; OUT=$base/chD/retained; rm -rf "$OUT"; mkdir -p "$OUT"
echo "== $(date -u +%FT%TZ) $(hostname) nproc $(nproc) valgrind $(valgrind --version)"
cargo build --locked -p atomos-compositor --bin atomos-compositor 2>"$OUT/build.err" || { tail -20 "$OUT/build.err"; exit 8; }
BIN=$base/debug/atomos-compositor
[ -x "$BIN" ] || { echo "no $BIN"; exit 8; }
one() { # id cache-mode -> one line: id seconds-to-keyboard seconds-to-serving
  local id=$1 cache=$2 d=$OUT/run.$1
  mkdir -p "$d/runtime" "$d/memcheck"
  local cachedir=$OUT/warmcache
  [ "$cache" = cold ] && cachedir=$d/cache
  mkdir -p "$cachedir"
  local t0; t0=$(date +%s.%N)
  XDG_CACHE_HOME=$cachedir RUNTIME_DIRECTORY=$d/runtime unshare --user --map-current-user -- \
    valgrind --tool=memcheck --command-line-only=yes --track-fds=yes --leak-check=no ${VG_EXTRA:-} \
    --undef-value-errors=no --keep-stacktraces=alloc --vgdb=yes --num-callers=40 \
    --log-file="$d/memcheck/log" --vgdb-prefix="$d/memcheck/pipe" \
    "$BIN" --headless </dev/null >/dev/null 2>"$d/said" &
  local pid=$!
  local kb="" sv="" waited=0
  while [ $waited -lt 6000 ]; do
    [ -z "$kb" ] && grep -q "keyboard's layout" "$d/said" 2>/dev/null && kb=$(awk -v a="$(date +%s.%N)" -v b="$t0" "BEGIN{printf \"%.1f\", a-b}")
    if grep -q "serving " "$d/said" 2>/dev/null; then sv=$(awk -v a="$(date +%s.%N)" -v b="$t0" "BEGIN{printf \"%.1f\", a-b}"); break; fi
    if ! [ -d /proc/$pid ]; then break; fi
    sleep 0.1; waited=$((waited+1))
  done
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  echo "run $id $cache keyboard ${kb:-none} serving ${sv:-none}"
}
export -f one; export OUT BIN
nat() { local id=$1 d=$OUT/native.$1; mkdir -p $d/runtime; local t0; t0=$(date +%s.%N); RUNTIME_DIRECTORY=$d/runtime XDG_CACHE_HOME=$OUT/warmcache "$BIN" --headless </dev/null >/dev/null 2>$d/said & local p=$!; local w=0; while ! grep -q "serving " $d/said 2>/dev/null && [ $w -lt 6000 ]; do sleep 0.1; w=$((w+1)); done; echo "native $id serving $(awk -v a="$(date +%s.%N)" -v b="$t0" 'BEGIN{printf "%.2f", a-b}')"; kill $p; wait $p 2>/dev/null; }
export -f nat
echo "-- warming the cache once"; one 0 warm
echo "-- alone, warm, as the test runs it"; for i in 1 2 3; do one a$i warm; done
echo "-- alone, warm, --read-inline-info=no"; for i in 1 2 3; do VG_EXTRA=--read-inline-info=no one i$i warm; done
pids=(); for i in $(seq $(( $(nproc) * 9 ))); do timeout 1500 yes > /dev/null & pids+=($!); done
sleep 60; echo "-- nine yes a processor, load now $(cut -d' ' -f1-3 /proc/loadavg)"
echo "-- 32 natively at once"; seq 32 | xargs -P 32 -I{} bash -c 'nat n{}' | sort -k4 -n | awk '{print $4}' | tr '\n' ' '; echo; echo "load $(cut -d' ' -f1-3 /proc/loadavg)"
echo "-- 32 under memcheck at once, warm"; seq 32 | xargs -P 32 -I{} bash -c 'one m{} warm' | sort -k7 -n | awk '{print $5"/"$7}' | tr '\n' ' '; echo; echo "load $(cut -d' ' -f1-3 /proc/loadavg)"
for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; wait
echo "== done $(date -u +%FT%TZ)"
