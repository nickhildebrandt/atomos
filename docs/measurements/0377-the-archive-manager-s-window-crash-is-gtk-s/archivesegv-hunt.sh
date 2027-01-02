# SPDX-License-Identifier: Apache-2.0
# archivesegv's hunt (a measurement on a build VM, never shipped): run from
# the root of a checkout, on the build VM, by
#   bash -c "$(cat docs/measurements/0377-the-archive-manager-s-window-crash-is-gtk-s/archivesegv-hunt.sh)" hunt <plain|coverage> <runs> <at once> <G_DEBUG or -> [<window target arguments>...]
# Builds the Archive Manager's window target as the gate's coverage stage
# does (cargo llvm-cov show-env) or plainly, runs it <runs> times, <at once>
# at a time, each run in a directory of its own with cores kept, and writes
# one line a run to <out>/index: number, exit code, wall seconds.
set -u
mode=$1 runs=$2 par=$3 gdebug=$4
shift 4
extra="$*"
root=$PWD
stamp=$(date +%Y%m%dT%H%M%S)
out=$root/target/archivesegv-hunt/$mode-$gdebug-$stamp
mkdir -p "$out"
if [ "$mode" = coverage ]; then
  eval "$(cargo llvm-cov show-env --export-prefix)"
  export CARGO_TARGET_DIR=$root/target/archivesegv-coverage
else
  export CARGO_TARGET_DIR=$root/target/archivesegv-plain
fi
echo "hunt: $mode, $runs runs, $par at once, G_DEBUG=$gdebug, into $out, on $(hostname), $(nproc) cores, load $(cut -d' ' -f1-3 /proc/loadavg)"
pkg=${ATOMOS_HUNT_PACKAGE:-atomos-archive-manager}
echo "hunt: package $pkg"
exe=$(cargo test --locked -p "$pkg" --test window --no-run --message-format=json-render-diagnostics \
  | grep -o '"executable":"[^"]*window-[^"]*"' | tail -1 | cut -d'"' -f4)
[ -x "$exe" ] || { echo "hunt: no window executable built"; exit 3; }
cp "$exe" "$out/window"
echo "hunt: executable $exe ($(stat -c %s "$exe") bytes)"
export out gdebug extra
one() {
  i=$1 d=$out/r$1
  mkdir -p "$d"
  t=$(mktemp -d /var/tmp/as.XXXXXX)
  cd "$d" || return
  ulimit -c unlimited
  s=$(date +%s)
  if [ "$gdebug" = - ]; then
    TMPDIR=$t LLVM_PROFILE_FILE=$d/%p.profraw RUST_BACKTRACE=1 timeout -k 30 1800 "$out/window" $extra >"$d/log" 2>&1
  else
    G_DEBUG=$gdebug TMPDIR=$t LLVM_PROFILE_FILE=$d/%p.profraw RUST_BACKTRACE=1 timeout -k 30 1800 "$out/window" $extra >"$d/log" 2>&1
  fi
  rc=$?
  e=$(( $(date +%s) - s ))
  find "$d" -maxdepth 1 -name '*.profraw' -delete
  rm -rf "$t"
  cores=$(find "$d" -maxdepth 1 -name 'core*' | wc -l)
  echo "$i $rc $e cores=$cores load=$(cut -d' ' -f1 /proc/loadavg)" >>"$out/index"
  if [ "$rc" = 0 ] && [ "$cores" = 0 ]; then rm -rf "$d"; else find "$d" -maxdepth 1 -name 'core*' ! -name '*.zst' -exec zstd -q -T4 --rm {} \; ; fi
}
export -f one
seq 1 "$runs" | xargs -P "$par" -I{} bash -c 'one {}'
echo "hunt: done; exit codes (count code):"
cut -d' ' -f2 "$out/index" | sort | uniq -c
grep -v ' 0 [0-9]* cores=0' "$out/index" || true
for f in "$out"/r*/log; do
  [ -f "$f" ] || continue
  echo "== $f"; grep -n -E 'signal|FAILED|object_already_finalized|panicked' "$f" | head -8
done
echo "hunt: out $out"
