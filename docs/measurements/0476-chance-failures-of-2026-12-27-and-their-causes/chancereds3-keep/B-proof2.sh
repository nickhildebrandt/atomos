# SPDX-License-Identifier: Apache-2.0
set -u
# Strand B's proofs, after measurement 0367's Method: test programs
# built once, copies run many at once, a run counted by its exit code and by
# its own "N passed" line; under load: three `yes` per processor at the
# same nice.
PHASE=${PHASE:-new}
OUT=$PWD/target/chancereds3-B-$PHASE
rm -rf "$OUT"; mkdir -p "$OUT/prof"
if [ "$PHASE" = before ]; then
  # The base's own tests, from its commit, built apart (a target of its own).
  rm -rf "$PWD/target/before-tree"; mkdir -p "$PWD/target/before-tree"
  git archive HEAD | tar -x -C "$PWD/target/before-tree"
  export CARGO_TARGET_DIR=$PWD/target/before-target
  cd "$PWD/target/before-tree" || exit 1
  echo "before: $(git -C "$OLDPWD" rev-parse HEAD)"
elif [ "$PHASE" = coverage ]; then
  eval "$(cargo llvm-cov show-env --export-prefix)"
  export CARGO_TARGET_DIR=$PWD/target/chancereds3-llvm-cov-target
  echo "coverage: CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset} RUSTFLAGS=${RUSTFLAGS:-unset}"
fi
echo "host $(hostname) nproc $(nproc) start $(date -u +%FT%TZ) loadavg $(cat /proc/loadavg)"
prog() { grep -o "(\S*/$1-[0-9a-f]*)" "$2" | tr -d '()' | tail -1; }

build() { # $1 label, rest: cargo args
  local label=$1; shift
  cargo test --locked "$@" --no-run > "$OUT/build-$label.log" 2>&1 || { echo "BUILD FAIL $label"; tail -30 "$OUT/build-$label.log"; exit 1; }
}
build testkit -p atomos-testkit --lib
build journal -p atomos-journal --test ended_sender
build xtask -p atomos-xtask --test flakes --test hook
build ci -p atomos-ci --lib
cargo build --locked -p atomos-xtask > "$OUT/build-xtaskbin.log" 2>&1 || { echo "BUILD FAIL xtask bin"; exit 1; }
TD=${CARGO_TARGET_DIR:-target}
XTASK=$TD/debug/atomos-xtask
TESTKIT=$(prog atomos_testkit "$OUT/build-testkit.log")
JOURNAL=$(prog ended_sender "$OUT/build-journal.log")
FLAKES=$(prog flakes "$OUT/build-xtask.log")
HOOK=$(prog hook "$OUT/build-xtask.log")
CI=$(prog atomos_ci "$OUT/build-ci.log")
echo "programs: $TESTKIT $JOURNAL $FLAKES $HOOK $CI $XTASK"

# rounds <label> <count> <parallel> <expected-passed> <command...>: each run's
# exit and its "N passed" line.
rounds() {
  local label=$1 count=$2 parallel=$3 passed=$4; shift 4
  mkdir -p "$OUT/$label"
  local before; before=$(cat /proc/loadavg)
  seq "$count" | xargs -P "$parallel" -I{} sh -c '
    out="$0/{}"
    LLVM_PROFILE_FILE="$PROF/{}-%p-%m.profraw" timeout 1200 "$@" > "$out" 2>&1; echo "exit $?" >> "$out"' \
    "$OUT/$label" "$@"
  local ok=0 bad=0
  for f in "$OUT/$label"/*; do
    if grep -q "^exit 0$" "$f" && grep -q "$passed passed" "$f"; then ok=$((ok+1)); else bad=$((bad+1)); fi
  done
  echo "ROUNDS $label: $ok of $count passed ($passed passed and exit 0), $bad not; loadavg before $before after $(cat /proc/loadavg)"
  for f in $(grep -L "^exit 0$" "$OUT/$label"/* | head -3); do echo "--- $f"; grep -A12 "^---- " "$f" | head -40; tail -8 "$f"; done
  rm -rf "$OUT/prof"; mkdir -p "$OUT/prof"
}
export PROF=$OUT/prof
ENTER="$XTASK programs enter - machine - --"

load_on() { for i in $(seq $(( $(nproc) * 3 ))); do nice -n 19 timeout 7200 yes > /dev/null & done; echo "load on: $(( $(nproc) * 3 )) yes"; }
load_off() { kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; echo "load off"; }

if [ "$PHASE" = new ]; then
  rounds ci-bench-alone 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
  load_on
  rounds ci-bench-load 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
  rounds ci-bench-whole-lib-load 10 2 "" $ENTER "$CI" bench:: --test-threads 256
  load_off
elif [ "$PHASE" = coverage ]; then
  rounds ci-bench-coverage 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
elif [ "$PHASE" = before ]; then
  load_on
  # As the flakes stage's row 3 ran it: the crate's whole library, four
  # threads a processor, beside the load.
  rounds before-ci-whole-lib-load 20 2 "" $ENTER "$CI" --test-threads 256
  load_off
fi
echo "end $(date -u +%FT%TZ)"
