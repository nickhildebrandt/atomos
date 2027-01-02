# SPDX-License-Identifier: Apache-2.0
set -u
# The hook test's rounds: its program built once; each copy run in a mount
# namespace of its own where the test's build directory (a path compiled in,
# CARGO_TARGET_TMPDIR/hook-breaker) is a copy of its own, made by hard links
# from one warmed by a first run -- so copies build in parallel instead of
# waiting on one cargo lock. Counted by exit 0 and the run's "1 passed".
PHASE=${PHASE:-alone}
WORK=$PWD/target/chancereds3-hook-$PHASE
rm -rf "$WORK"; mkdir -p "$WORK/out" "$WORK/prof"
if [ "$PHASE" = coverage ]; then
  eval "$(cargo llvm-cov show-env --sh)"
  export CARGO_TARGET_DIR=$PWD/target/chancereds3-llvm-cov-target
fi
TD=${CARGO_TARGET_DIR:-$PWD/target}
echo "host $(hostname) nproc $(nproc) phase $PHASE start $(date -u +%FT%TZ) loadavg $(cat /proc/loadavg)"
cargo test --locked -p atomos-xtask --test hook --no-run > "$WORK/build.log" 2>&1 || { echo "BUILD FAIL"; tail -20 "$WORK/build.log"; exit 1; }
cargo build --locked -p atomos-xtask > "$WORK/build-bin.log" 2>&1 || { echo "BUILD FAIL bin"; exit 1; }
HOOK=$(grep -o "(\S*/hook-[0-9a-f]*)" "$WORK/build.log" | tr -d '()' | tail -1)
HB=$TD/tmp/hook-breaker
ENTER="$TD/debug/atomos-xtask programs enter - machine - --"
NAME=the_hook_commits_a_tree_whose_product_crates_do_not_build
export WORK HOOK HB NAME ENTER
mkdir -p "$WORK/tmp0"
start=$(date +%s)
TMPDIR=$WORK/tmp0 LLVM_PROFILE_FILE="$WORK/prof/0-%p-%m.profraw" $ENTER "$HOOK" --exact "$NAME" > "$WORK/out/0" 2>&1; echo "exit $?" >> "$WORK/out/0"
echo "warming run: $(tail -n 1 "$WORK/out/0"), $(( $(date +%s) - start )) s; $HB holds $(du -sh "$HB" | cut -f1)"
cp -al "$HB" "$WORK/seed"
one() {
  d=$WORK/copy-$1; mkdir -p "$d/tmp"
  cp -al "$WORK/seed" "$d/hb"
  TMPDIR=$d/tmp LLVM_PROFILE_FILE="$WORK/prof/$1-%p-%m.profraw" timeout 1800 $ENTER unshare --map-root-user --mount \
    sh -c 'mount --bind "$0" "$1" && exec "$2" --exact "$3"' "$d/hb" "$HB" "$HOOK" "$NAME" > "$WORK/out/$1" 2>&1
  echo "exit $?" >> "$WORK/out/$1"
  rm -rf "$d"
}
export -f one
batch() { # first last parallel
  local s; s=$(date +%s)
  seq "$1" "$2" | xargs -P "$3" -I{} bash -c 'one {}'
  echo "batch $1-$2 at $3 at once: $(( $(date +%s) - s )) s; loadavg $(cat /proc/loadavg); free $(df -h --output=avail "$WORK" | tail -1)"
}
batch 1 8 8
batch 9 24 16
P=${P:-16}
deadline=$(( $(date +%s) + ${BUDGET_S:-3000} ))
next=25
while [ "$next" -le 200 ] && [ "$(date +%s)" -lt "$deadline" ]; do
  last=$(( next + P - 1 )); [ "$last" -gt 200 ] && last=200
  batch "$next" "$last" "$P"
  next=$(( last + 1 ))
done
ok=0; bad=0; n=0
for f in "$WORK"/out/*; do
  [ "$(basename "$f")" = 0 ] && continue
  n=$((n+1))
  if grep -q "^exit 0$" "$f" && grep -q "1 passed" "$f"; then ok=$((ok+1)); else bad=$((bad+1)); echo "--- $f"; tail -15 "$f"; fi
done
echo "ROUNDS hook-$PHASE: $ok of $n passed (exit 0 and 1 passed), $bad not; end $(date -u +%FT%TZ)"
grep -l "left a process running" "$WORK"/out/* | head
rm -rf "$WORK/seed" "$WORK/prof"
