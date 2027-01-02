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
  for f in $(grep -L "^exit 0$" "$OUT/$label"/* | head -3); do echo "--- $f"; tail -25 "$f"; done
  rm -rf "$OUT/prof"; mkdir -p "$OUT/prof"
}
export PROF=$OUT/prof
ENTER="$XTASK programs enter - machine - --"

load_on() { for i in $(seq $(( $(nproc) * 3 ))); do nice -n 19 timeout 7200 yes > /dev/null & done; echo "load on: $(( $(nproc) * 3 )) yes"; }
load_off() { kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; echo "load off"; }

if [ "$PHASE" = new ]; then
  rounds testkit-repository 200 32 3 $ENTER "$TESTKIT" repository::tests --test-threads 3
  rounds testkit-followed 200 32 1 $ENTER "$TESTKIT" --exact processes::tests::a_process_taken_while_it_lives_is_waited_for_as_itself
  rounds journal-alone 200 32 1 $ENTER "$JOURNAL" --exact a_process_the_reader_leaves_behind_does_not_hold_the_test --ignored
  rounds ci-seeds-alone 200 16 1 $ENTER "$CI" --exact continuous::programs::tests::the_built_programs_judge_by_how_each_run_ended
  rounds ci-bench-alone 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
  rounds flakes-alone 200 16 1 $ENTER "$FLAKES" --exact the_job_ends_its_programs_when_the_run_ends_it
  load_on
  rounds journal-load 200 32 1 $ENTER "$JOURNAL" --exact a_process_the_reader_leaves_behind_does_not_hold_the_test --ignored
  rounds ci-seeds-load 200 16 1 $ENTER "$CI" --exact continuous::programs::tests::the_built_programs_judge_by_how_each_run_ended
  rounds ci-bench-load 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
  rounds flakes-load 200 16 1 $ENTER "$FLAKES" --exact the_job_ends_its_programs_when_the_run_ends_it
  # One processor's worth for the job's programs: what a starved window's
  # quota gives available_parallelism, by the affinity instead.
  rounds flakes-four-processors 50 8 1 $ENTER taskset -c 0-3 "$FLAKES" --exact the_job_ends_its_programs_when_the_run_ends_it
  load_off
  rounds hook-alone 6 1 1 $ENTER "$HOOK" --exact the_hook_commits_a_tree_whose_product_crates_do_not_build
elif [ "$PHASE" = coverage ]; then
  rounds testkit-repository 200 32 3 $ENTER "$TESTKIT" repository::tests --test-threads 3
  rounds testkit-followed 200 32 1 $ENTER "$TESTKIT" --exact processes::tests::a_process_taken_while_it_lives_is_waited_for_as_itself
  rounds journal-coverage 200 32 1 $ENTER "$JOURNAL" --exact a_process_the_reader_leaves_behind_does_not_hold_the_test --ignored
  rounds ci-seeds-coverage 200 16 1 $ENTER "$CI" --exact continuous::programs::tests::the_built_programs_judge_by_how_each_run_ended
  rounds ci-bench-coverage 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
  rounds flakes-coverage 200 16 1 $ENTER "$FLAKES" --exact the_job_ends_its_programs_when_the_run_ends_it
  rounds hook-coverage 3 1 1 $ENTER "$HOOK" --exact the_hook_commits_a_tree_whose_product_crates_do_not_build
elif [ "$PHASE" = before ]; then
  load_on
  rounds before-journal-load 200 32 1 $ENTER "$JOURNAL" --exact a_process_the_reader_leaves_behind_does_not_hold_the_test --ignored
  rounds before-ci-bench-load 200 32 1 $ENTER "$CI" --exact bench::tests::a_run_past_its_deadline_fails_as_its_version_fails
  rounds before-ci-seeds-load 200 16 1 $ENTER "$CI" --exact continuous::programs::tests::the_built_programs_judge_by_how_each_run_ended
  load_off
  rounds before-flakes-four-processors 8 8 1 $ENTER timeout 300 taskset -c 0-3 "$FLAKES" --exact the_job_ends_its_programs_when_the_run_ends_it
fi
echo "end $(date -u +%FT%TZ)"
