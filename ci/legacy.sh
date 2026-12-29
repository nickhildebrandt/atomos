#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The stages of the pipeline not yet ported to the CI's driver (decision
# 0200): each a job of `cargo xtask ci`, which runs this script once a job
# -- never by hand: run the stages with `ci/run-all.sh <stage>` --
#
#   bash ci/legacy.sh <stage> [arguments]   one stage, as the driver plans it
#   bash ci/legacy.sh --breakers <check>    one check's breakers asked (§10)
#
# and hands it, in its environment, the tier the run behaves as
# (ATOMOS_CI_TIER), the tier its times are kept under (ATOMOS_CI_KEPT),
# where they are kept (ATOMOS_CI_HISTORY), whether a skip is a failure
# (ATOMOS_CI_STRICT), the file a skip is said into (ATOMOS_CI_SKIPS), the
# cores the driver's allotment granted the stage (ATOMOS_CI_JOB_CORES), which
# its checks run side by side on, the driver itself, for the judge of
# times, the deadline of each test step and acceptance test and the tests
# a program runs (ATOMOS_CI_DRIVER: `judge`, `deadlines`, `gating`), the
# directory the QEMU tests keep their records in (ATOMOS_CI_RECORDS), a
# system bus where nothing listens (DBUS_SYSTEM_BUS_ADDRESS, CONTRIBUTING
# §7), and no journal's stream (JOURNAL_STREAM empty, decision 0256), which
# every program a stage starts inherits. Run by itself a stage refuses:
# `ci/run-all.sh` and `cargo xtask ci` are the pipeline.
#
# Exit codes, a stage's: 0 it passed, 2 it passed but something was
# skipped, 1 it failed, 3 a usage error.
#
# A stage leaves this script whole when it is ported, its findings shown
# identical to the driver's, in the same commit; the script goes with the
# last of them (decision 0200's slice CI-8).

set -uo pipefail

# The environment the run was started in, each variable's name and its value
# as it came, read before this script assigns a variable of its own: a
# breaker is handed none of it but what BREAKER_ENVIRONMENT names
# (close_breaker_environment), and where the run exported a name the script
# assigns too, with another value, the breaker keeps the script's value,
# hidden from its programs (the limits: close_breaker_environment).
declare -A RUN_ENVIRONMENT=()
run_environment_read() {
    while [ $# -gt 0 ]; do
        RUN_ENVIRONMENT["$1"]="${!1}"
        shift
    done
}
# shellcheck disable=SC2046 # one name a word, as compgen says them
run_environment_read $(compgen -e)

# A note about a shape that is not used anywhere below, deliberately:
#
#     printf '%s' "$text" | grep -q PATTERN
#
# `grep -q` stops at the first match and closes the pipe. If anything is still
# writing, it takes a SIGPIPE, and under `pipefail` the pipeline then reports
# failure -- so a check reads as "no match" precisely when the match came early
# and the input was long. It cost us the §9 attribution check, which passed a
# message whose offending line was near the top. Feed grep a here-string or a
# file, or let it read the pipe to its end (`grep PATTERN >/dev/null`), never
# `grep -q` on a pipe from something that may still have output left: it
# failed §5d rule 17 at random on a loaded build VM (2026-12-20).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
# The repository this script is in, which a breaker's REPO_ROOT is not.
PIPELINE_ROOT="$REPO_ROOT"

# The stages the driver still runs through this script, a job each, in
# execution order; commit, format, lint, unsafe, secrets and docs are its own
# since CI-3 (decision 0200), and flakes since the block flakesbase.
STAGES=(deps contract clippy docbuild affected mechanism coverage fuzz effect package readme bench outstanding measurements mutation)

# Which tier runs which stage, and what a whole run of each is, is the
# driver's (crates/atomos-ci/src/model.rs, decision 0200); TIER is the one it
# hands each job.
# The acceptance tests of the release tier alone, which it boots with every
# other and the effect stage named alone leaves out, each for the time it
# takes: a router left to itself on the virtual clock (P3, the ageing test),
# and every example built again from a cache past its hour (roadmap M15.90,
# some six minutes).
RELEASE_TIER_TESTS=(a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds
                    warmed::every_example_built_again_runs_no_step_where_it_was_built_and_from_a_fresh_checkout)

# ---------------------------------------------------------------------------
# Output. §6 applies to the pipeline too: a failure says where it happened,
# what was expected, what was found, and what to do about it.
# ---------------------------------------------------------------------------

if [ -t 1 ]; then
    BOLD=$'\033[1m'; RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'
    DIM=$'\033[2m'; OFF=$'\033[0m'
else BOLD=""; RED=""; GREEN=""; YELLOW=""; DIM=""; OFF=""; fi

FINDINGS=0
STAGE_SKIPS=0
SKIPPED_STAGES=()
SKIP_REASONS=()

fail() { printf '  %sFAIL%s  %s\n' "$RED" "$OFF" "$*" >&2; FINDINGS=$((FINDINGS + 1)); }

# A check that could not run, as opposed to one that ran and found nothing.
# It is a failure unless a row of ci/skips-allowed.tsv allows its reason,
# with why (§10): a skip any reason allowed was an exit 2 that every run
# shows and nobody reads, which is how fifty checks could stop at once on a
# machine without Python and leave the run looking as it always did (CI
# research of 2026-12-20, D8). In strict mode an allowed one fails too.
SKIPS_ALLOWED="$PIPELINE_ROOT/ci/skips-allowed.tsv"
SKIP_BREAKER_ASKED=0
skip() {
    STAGE_SKIPS=$((STAGE_SKIPS + 1))
    SKIP_REASONS+=("$*")
    skip_breaker_asked_once
    local why
    if ! why="$(skip_allowed "$*")"; then
        printf '  %sSKIP%s  %s\n' "$RED" "$OFF" "$*" >&2
        fail "a check did not run, and no row of ci/skips-allowed.tsv allows it: $* (§10)"
        action "make it run here -- install what it needs on this machine -- or, where it cannot run on any, allow it there with why"
    elif [ "$STRICT" -eq 1 ]; then
        printf '  %sSKIP%s  %s\n' "$RED" "$OFF" "$*" >&2
        fail "stage did not run: $* (--strict)"
    else
        printf '  %sSKIP%s  %s\n' "$YELLOW" "$OFF" "$*"
        note "allowed: $why"
    fi
}

# The list proves it allows not everything, once a run, where it is read:
# asked by the first skip, or by a stage before its checks run side by side
# (checks_side_by_side), each in a subshell of its own that would otherwise
# ask it again, and say a broken list once a check that skips.
skip_breaker_asked_once() {
    [ "$SKIP_BREAKER_ASKED" -eq 1 ] && return 0
    SKIP_BREAKER_ASKED=1
    ask_breakers skip
}

# The list's breaker: a check whose tool is not installed, which no row may
# allow -- python3 for one, which fifty checks need (D8).
breaker_skip_unlisted() {
    skip "the breaker's check: python3 is not installed"
}

# The why of the row of ci/skips-allowed.tsv -- or of the list given second
# -- that allows `reason`, or a failure: a row is a pattern of the shell's, matched against the whole of
# the reason, a tab, and why; a row without a why allows nothing. Read with
# the shell's own words alone, so that it answers where no tool is found.
skip_allowed() {
    local reason="$1" list="${2:-$SKIPS_ALLOWED}" pattern why
    [ -f "$list" ] || return 1
    while IFS=$'\t' read -r pattern why; do
        # A grant's and a debt's columns before the why, which the driver's
        # rule C-LISTS-1 holds (§10): the why is what follows them.
        while [[ "$why" =~ ^(until|row|granted):\ [^$'\t']*$'\t'(.*)$ ]]; do
            why="${BASH_REMATCH[2]}"
        done
        [ -z "$pattern" ] || [[ "$pattern" == "#"* ]] || [ -z "$why" ] && continue
        # shellcheck disable=SC2053 # the right side is a pattern on purpose
        if [[ "$reason" == $pattern ]]; then
            printf '%s' "$why"
            return 0
        fi
    done <"$list"
    return 1
}

# A place a check reads that is not there: a failure, never a check that
# found nothing to read -- a directory moved away would otherwise pass every
# rule held over it (§10, CI research of 2026-12-20, D5 and D8).
missing() {
    fail "$1 is not there, and $2 reads it: a check with nothing to read holds nothing (§10)"
    action "point the check at where it went, or remove it together with what it held"
}
note() { printf '        %s%s%s\n' "$DIM" "$*" "$OFF"; }
action() { printf '        %s→ %s%s\n' "$DIM" "$*" "$OFF" >&2; }

rel() { printf '%s' "${1#"$REPO_ROOT"/}"; }

# ---------------------------------------------------------------------------
# Times (round 14, A1): every stage's and every acceptance test's, a line a
# run, kept under target/ -- when, the tier, the commit the run is on, the
# seconds, how it came out, what it was -- for the trend each is held to.
# ---------------------------------------------------------------------------

# The driver's (decision 0200): where the times are kept -- each measuring
# machine's own (Q-269), under its key, outside the build directory -- and the
# tier they are kept and judged under, which for stages named alone is the
# cheapest tier that runs them all (defect D10 of the CI research), while TIER
# is the tier the run behaves as.
TIMES="${ATOMOS_CI_HISTORY:-}"
KEPT="${ATOMOS_CI_KEPT:-}"
TIER="${ATOMOS_CI_TIER:-}"
STRICT="${ATOMOS_CI_STRICT:-0}"

# The seconds since `began`, a `date +%s.%N`, with one decimal -- in awk,
# which writes a point whatever the locale.
seconds_since() {
    awk -v a="$(date +%s.%N)" -v b="$1" 'BEGIN { printf "%.1f", a - b }'
}

# The first line of every history the driver keeps, its columns
# (atomos_ci::history::HEADER, which a test of it holds this to): a file
# whose first line is another is of an older form, left behind -- its rows
# are read by none of the readers here, and the next row kept moves it aside.
HISTORY_HEADER=$'# columns:\twhen\ttier\ttree\tseconds\tresult\tname\tprocessor\twork\tload-start\tload-end'

# One run's time of `name`, which came out `result`, kept in `file`, under the
# tier the run's times are kept under: by the driver (`cargo xtask keep`), as
# it keeps every row of a history, in the one form, a field it does not
# measure unsaid, a file of an older form left behind.
keep_time() {
    # Kept under the tree the run gates, by the name the driver gives it
    # (ATOMOS_CI_TREE; decision 0358: two runs of one tree are known as
    # such); `-`, no tree's, outside the driver.
    local file="$1" seconds="$2" result="$3" name="$4"
    "$ATOMOS_CI_DRIVER" keep "$file" "$KEPT" "${ATOMOS_CI_TREE:--}" "$seconds" "$result" "$name" \
        || fail "the time of $name could not be kept in $(rel "$file"): the driver said why above"
}

in_list() {
    local stage="$1" entry
    shift
    for entry in "$@"; do
        [ "$entry" = "$stage" ] && return 0
    done
    return 1
}


# The repository's own sources: tracked files, plus new ones that are not
# ignored. Asking git rather than walking the tree is the point -- a build
# directory anywhere but the workspace root used to slip in, and the checks
# then reported a dependency's generated code as our defect.
rust_sources() {
    tracked_files '*.rs'
}

# Everything git knows about that is also still on disk.
#
# The second half matters: a file deleted but not yet staged is still "cached",
# and a check that read it would open nothing and report whatever an empty file
# lacks. That happened on the first rename.
tracked_files() {
    git -C "$REPO_ROOT" ls-files --cached --others --exclude-standard -z -- "$@" \
        | tr '\0' '\n' | sed "s|^|$REPO_ROOT/|" \
        | while IFS= read -r path; do [ -f "$path" ] && printf '%s\n' "$path"; done
}

# Where each crate of the workspace lies: CRATE_PLACES[<package>] is its
# directory from the root. The one lookup of a crate's folder (roadmap
# M3.81): a check that needs a crate's files asks it by the crate's name, or
# tells a crate's own files by the crates' directories, and never joins
# crates/ and a name or counts the folders below crates/, so that it finds a
# crate wherever it lies -- in crates/ itself, or in its domain's folder
# after the repository's move (M3.82) -- rather than finding nothing and
# passing.
#
# A crate is an outermost directory under crates/ that holds a manifest git
# tracks, its package the manifest's name: a manifest beneath another
# crate's -- a test's fixture -- is that crate's data, and a cargo project
# outside crates/ -- fuzz/ is one -- is no crate of the workspace (every
# crate under crates/ is a member, §5). Read once for each root, a breaker's
# tree a root of its own: a check that asks in a subshell -- `$(crate_directory
# ...)` -- calls crates_placed first in its own shell, whose subshells inherit
# what it read.
declare -A CRATE_PLACES=()
CRATE_PLACES_ROOT=""
crates_placed() {
    [ "$CRATE_PLACES_ROOT" = "$REPO_ROOT" ] && return 0
    CRATE_PLACES=()
    local manifest directory above name
    local -A held=()
    # A pathspec's `*` matches a `/` as well: every manifest below crates/.
    while IFS= read -r manifest; do
        directory="${manifest%/Cargo.toml}"
        held["${directory#"$REPO_ROOT"/}"]=1
    done < <(tracked_files 'crates/*/Cargo.toml')
    for directory in "${!held[@]}"; do
        above="${directory%/*}"
        while [ "$above" != crates ] && [ -z "${held[$above]:-}" ]; do
            above="${above%/*}"
        done
        [ "$above" = crates ] || continue
        name="$(awk -F '"' '/^name = / { print $2; exit }' "$REPO_ROOT/$directory/Cargo.toml")"
        [ -n "$name" ] && CRATE_PLACES[$name]="$directory"
    done
    CRATE_PLACES_ROOT="$REPO_ROOT"
}

# The directory of the crate named $1, from the root; status 1 where the
# workspace has no such crate.
crate_directory() {
    crates_placed
    [ -n "${CRATE_PLACES[$1]:-}" ] || return 1
    printf '%s\n' "${CRATE_PLACES[$1]}"
}

# The workspace crates' names, in their order.
workspace_crates() {
    crates_placed
    [ "${#CRATE_PLACES[@]}" -eq 0 ] || printf '%s\n' "${!CRATE_PLACES[@]}" | LC_ALL=C sort
}


have_workspace() { [ -f "$REPO_ROOT/Cargo.toml" ]; }

# A Rust file as the build compiles it: comments gone, and every line of a
# `#[cfg(test)] mod … { }` block blank -- blank rather than dropped, so a line
# number is still the file's. Tests may do what a build may not (call an
# oracle, set a cost below the floor), and the checks that hold the build to
# that ask this. A marker exempts its own block and nothing after it. With
# `bare` as the second argument, the literals go too, each line keeping only
# the code's own words: what an import or a declaration is read from.
#
# Braces are counted outside string, raw string and character literals, as
# the lexer below finds them, a literal over many lines included: a raw
# string's braces, counted, once ended a module of tests early.
#
# A comment is what the lexer says is one: `//` and `/* */`, nested as Rust
# nests them, outside string, raw string and character literals, across
# lines. Cutting at the first `//` of a line cut `"http://..."; Command::new`
# where the string began, and the call after it went unread (D4).
production_code() {
    # A file whose first attribute is `#![cfg(test)]` is test code whole: a
    # module of tests kept in a file of its own beside what it tests.
    LC_ALL=C awk '
    # The line without its comments, its literals kept; `nested` (the depth
    # of block comments) and `literal` (0, 1 a string, 2 a raw string closed
    # by `closer`) carry from one line to the next. `bare` is the same line
    # without its literals either, whose braces are the code itself.
    function uncommented(line,    out, rest, at, c, hashes) {
        out = ""
        bare = ""
        rest = line
        while (rest != "") {
            if (nested > 0) {
                at = match(rest, /\/\*|\*\//)
                if (!at) return out
                nested += (substr(rest, at, 2) == "/*") ? 1 : -1
                rest = substr(rest, at + 2)
                continue
            }
            if (literal == 1) {
                at = match(rest, /["\\]/)
                if (!at) return out rest
                if (substr(rest, at, 1) == "\\") {
                    out = out substr(rest, 1, at + 1)
                    rest = substr(rest, at + 2)
                    continue
                }
                out = out substr(rest, 1, at)
                rest = substr(rest, at + 1)
                literal = 0
                continue
            }
            if (literal == 2) {
                at = index(rest, closer)
                if (!at) return out rest
                out = out substr(rest, 1, at + length(closer) - 1)
                rest = substr(rest, at + length(closer))
                literal = 0
                continue
            }
            at = match(rest, /\/[\/*]|["\047]/)
            if (!at) {
                bare = bare rest
                return out rest
            }
            out = out substr(rest, 1, at - 1)
            bare = bare substr(rest, 1, at - 1)
            rest = substr(rest, at)
            c = substr(rest, 1, 1)
            if (c == "/") {
                if (substr(rest, 2, 1) == "/") return out
                nested = 1
                rest = substr(rest, 3)
                continue
            }
            if (c == "\"") {
                # r"...", r#"..."#, br and cr alike: closed by the quote and
                # as many hashes as opened it.
                if (match(out, /(^|[^A-Za-z0-9_])[bc]?r#*$/)) {
                    hashes = out
                    sub(/.*r/, "", hashes)
                    closer = "\"" hashes
                    literal = 2
                } else {
                    literal = 1
                }
                out = out c
                rest = substr(rest, 2)
                continue
            }
            # A quote: a character literal, escaped or not, or a lifetime.
            if (substr(rest, 2, 1) == "\\" && (at = index(substr(rest, 4), "\047"))) {
                out = out substr(rest, 1, at + 3)
                rest = substr(rest, at + 4)
                continue
            }
            if (substr(rest, 3, 1) == "\047") {
                out = out substr(rest, 1, 3)
                rest = substr(rest, 4)
                continue
            }
            out = out c
            bare = bare c
            rest = substr(rest, 2)
        }
        return out
    }
    # The attribute and the module are read where the code is, never in a
    # literal: a string that says #[cfg(test)] once blanked the module after
    # it as tests.
    {
        code = uncommented($0)
        plain = bare
        if (!seen && plain ~ /^[[:space:]]*#!\[cfg\(test\)\][[:space:]]*$/) whole = 1
        if (code !~ /^[[:space:]]*$/) seen = 1
        if (whole) {
            print ""
            next
        }
        if (pending && plain ~ /^[[:space:]]*(pub(\([^)]*\))?[[:space:]]+)?mod[[:space:]]+[A-Za-z0-9_]+[[:space:]]*\{/) {
            intest = 1; depth = 0; pending = 0
        } else if (code !~ /^[[:space:]]*(#\[.*)?$/) {
            pending = 0
        }
        if (plain ~ /#\[cfg\(test\)\]/) pending = 1
        if (intest) {
            opened = gsub(/\{/, "", bare)
            closed = gsub(/\}/, "", bare)
            depth += opened - closed
            print ""
            if (depth <= 0) intest = 0
            next
        }
        print (literals ? code : plain)
    }' literals="$([ "${2:-}" = bare ] && echo 0 || echo 1)" "$1"
}

# The checks that read code, pages or reports with a few lines of Python. With
# no interpreter each would find nothing, and nothing found reads as a pass --
# the coverage check would count every core file as covered. So its absence is
# a named skip, like any other tool's.
have_python() {
    command -v python3 >/dev/null 2>&1 && return 0
    skip "$1: python3 is not installed"
    return 1
}

# Run a cargo-based step, or say plainly why it did not run. A tool that is
# absent is reported as skipped, never silently passed.
cargo_step() {
    local what="$1"; shift
    local tool="$1"; shift
    if ! have_workspace; then skip "$what: no workspace yet"; return 0; fi
    if ! command -v "$tool" >/dev/null 2>&1; then
        skip "$what: $tool is not installed"
        return 0
    fi
    if "$@"; then note "$what passed"; return 0; fi
    fail "$what failed"
    return 1
}

# ---------------------------------------------------------------------------
# Breakers (§10). A check that reads the tree with a shell tool proves, before
# it answers, that it can fail at all: a breaker lays a tree that breaks the
# check's rule and runs the check over it, and the check has to fail there
# and say why. One that passes over its breaker would pass over the tree
# whatever it held; it fails, and answers nothing of the tree. The CI
# research of 2026-12-20 (D16) found breakers for none of the shell checks,
# and five of them unable to fail: an Argon2 check that read names the code
# never had (D1), a secrets scan blind to history (D2), character classes a
# C locale reads as nothing (D3), a §3 scan an alias passed (D4), a §12 scan
# blind to a lone section line (D5).
#
# Each tree is a directory of its own under the system's temporary one, a
# Git repository with nothing committed -- what tracked_files lists is what
# was laid -- and is the check's REPO_ROOT while it runs, in a subshell, in
# a closed environment (BREAKER_ENVIRONMENT) and what its row sets. Removed
# when the breaker is done.
# ---------------------------------------------------------------------------

# The breaker list: one row a breaker -- the check that asks it, the function
# that lays its tree (its first argument) and runs the check there, the
# variable its row sets ("-": none), and what the check's
# failure says. A check asks its rows first (ask_breakers); a row whose check
# never asks is a breaker nothing runs, which check_breaker_list refuses.
BREAKERS=(
    "skip|breaker_skip_unlisted|-|no row of ci/skips-allowed.tsv allows it: the breaker's check: python3 is not installed"
    "fuzz_seeds|breaker_fuzz_seeds_silent|-|ci/fuzz-seeds.py ended with status 3 and named nothing"
    "fuzz_seeds|breaker_fuzz_seeds_named|-|→ its action"
    "check_modules_resolve_nothing|breaker_resolution_moved|-|crates/atomos-modules/src is not there"
    "check_modules_resolve_nothing|breaker_resolution_grouped|-|crates/atomos-modules/src/lib.rs:1 resolves something itself"
    "check_modules_resolve_nothing|breaker_resolution_renamed|-|crates/atomos-modules/src/lib.rs:1 resolves something itself"
    "check_modules_leave_the_record|breaker_record_moved|-|crates/atomos-modules/src is not there"
    "check_modules_leave_the_record|breaker_record_taken|-|crates/atomos-modules/src/lib.rs:2 takes the record its step is checked against"
    "check_breaker_list|breaker_list_unbroken_check|-|check_without_breakers has no breakers"
    "check_skips_allowed|breaker_skips_allow_a_tool|-|allows a check whose tool is missing"
    "check_skips_allowed|breaker_skips_printed_by_a_test|-|crates/atomos-alpha/tests/a.rs:2 prints a skip of its own"
    "check_host_tools|breaker_host_tools_uninstalled|-|cargo-frobnicate, which ci/tools.tsv does not list"
    "check_host_tools|breaker_host_tools_unpinned|-|cargo-frobnicate, which ci/tools.tsv does not list"
    "check_property_names|breaker_property_names_twin|-|round_trips names another test or module too"
    "check_property_names|breaker_property_names_held|-|round_trips_once holds round_trips"
    "check_test_steps|breaker_test_steps_uncounted|-|was not refused, saying: cargo ran 2 program(s), and its runner recorded 1"
    "check_test_steps|breaker_test_steps_doc_tests|-|was not refused, saying: doc tests are run by rustdoc"
    "check_test_steps|breaker_test_steps_without_cargo|-|was not refused, saying: could not be recorded: its command runs no cargo test"
    "check_test_steps|breaker_test_steps_cargo_options_refused|-|cargo's toolchain and own options before test refused its step"
    "check_test_steps|breaker_test_steps_untargeted|-|was not refused, saying: cargo said no target it built"
    "check_test_steps|breaker_test_steps_asked_again|-|was asked of cargo again"
    "check_test_steps|breaker_test_steps_clash_unseen|-|did not run first, built again"
    "check_test_steps|breaker_test_steps_jobs_unread|-|a count of programs at once that is no count did not fail its step"
    "check_test_steps|breaker_test_steps_history_of_the_tree|-|were not kept in one history of the machine"
    "check_test_steps|breaker_test_steps_failure_passes|-|a step whose test failed passed"
    "check_test_steps|breaker_test_steps_hang_passes|-|a step whose test hung passed"
    "check_test_steps|breaker_test_steps_silence_passes|-|a step the runner said nothing of passed"
    "check_test_steps|breaker_test_steps_bound_misnamed|-|a step the bound ended was not named by the program that had run longest"
    "check_test_steps|breaker_test_steps_bound_unsaid|-|a step whose test hung did not say its deadline, what it was drawn from"
    "check_test_steps|breaker_test_steps_left_out_dropped|-|did not hand its programs the words ci/obsolete.tsv leaves out"
    "check_left_out_handed|breaker_left_out_coverage_dropped|-|coverage's measurement runs a test ci/obsolete.tsv leaves out"
    "check_left_out_handed|breaker_left_out_rows_merged|-|coverage's passes of the tests ci/obsolete.tsv leaves out are not one a row"
    "check_test_steps|breaker_test_steps_interrupt_unpassed|-|an interrupt of the steps' run left a test program running"
    "check_test_steps|breaker_test_steps_nested|-|a batch of test steps begun inside an open one was not refused"
    "check_test_steps|breaker_test_steps_network_shared|-|did not run in a network of its own"
    "check_test_steps|breaker_test_steps_network_left_out|-|a step recorded on the machine's network ran elsewhere"
    "check_test_steps|breaker_test_steps_parts_unarchived|-|could not take the step \"parted\" from the archive the first part wrote"
    "check_test_steps|breaker_test_steps_parts_misnamed|-|a step the archive names otherwise was taken from it"
    "check_test_steps|breaker_test_steps_parts_uncounted|-|the parts did not say how many tests each share of the step \"parted empty\" found"
    "check_coverage_kept|breaker_coverage_kept_passes_dropped|-|a part's pass of the tests ci/obsolete.tsv leaves out was not kept, listed by its row"
    "check_coverage_kept|breaker_coverage_kept_earlier_kept|-|what an earlier measure kept in the run's directory was kept beside the part's own"
    "check_side_by_side|breaker_side_by_side_apart|-|said a check's failure apart from the notes around it"
    "check_side_by_side|breaker_side_by_side_clobbered|-|the planted checks were counted as counted 3 1 1, not 2 findings and 2 skips"
    "check_side_by_side|breaker_side_by_side_left_running|-|an interrupt of the stage left a check's process running"
    "check_side_by_side|breaker_side_by_side_asked_each|-|was said 3 times in one stage, not once"
    "check_machine_tests|breaker_machine_tests_module_lost|-|names atomos-a/qemu::t, which is no test in crates/foundation/atomos-a/tests/qemu.rs"
    "check_machine_tests|breaker_machine_tests_no_crate|-|names atomos-a/qemu::t, of atomos-a, which is no crate of the workspace"
    "check_machine_tests|breaker_machine_tests_unshaped|-|names a/qemu::t, where it names <crate>/<qemu target>::<module>::<test>"
    "check_machine_tests|breaker_machine_tests_moved|-|ci/coverage-machines.tsv is not there"
    "check_manual|breaker_manual_moved|-|manual/book.toml is not there"
    "check_adopted_advisories|breaker_adopted_advisory|-|crates/atomos-a follows upstream 1.0.0, which RUSTSEC-2099-0001 names"
    "check_adopted_advisories|breaker_adopted_no_database|-|the driver's adopted advisories could not read what it judges"
    "check_adopted_advisories|breaker_adopted_row_unlanded|-|ci/adopted-advisories.tsv's row for RUSTSEC-2099-0001 and crates/atomos-a does not hold: 0123456789abcdef0123456789abcdef01234567 is no commit of this history"
    "check_adopted_advisories|breaker_adopted_row_followed|-|ci/adopted-advisories.tsv's row for RUSTSEC-2099-0001 and crates/atomos-a does not hold: crates/atomos-a follows upstream's src/a.rs"
    "check_manual_in_a_browser|breaker_manual_browser_unbuilt|-|target/manual/check/first is not there"
    "check_manual_in_a_browser|breaker_manual_browser_stale|-|was built before this run's check, which built nothing"
    "check_sockets_out_of_reach|breaker_sockets_within_reach|LC_ALL=C|a socket's address holds a path below it"
    "check_one_power_writer|breaker_power_writer_code|-|crates/atomos-alpha/src/lib.rs:2 names a power setting's file"
    "check_one_power_writer|breaker_power_writer_script|-|image/tune.sh:2 names a power setting's file"
    "check_one_power_writer|breaker_power_writer_rule|-|image/50-governor.rules:1 names a power setting's file"
    "check_one_power_writer|breaker_power_writer_beside|-|crates/atomos-powertop/src/lib.rs:1 names a power setting's file"
    "stage_clippy|breaker_clippy_each_crate|-|could not compile \`atomos-a\`"
    "stage_clippy|breaker_clippy_each_crate|-|could not compile \`atomos-b\`"
    "stage_clippy|breaker_clippy_each_pass|-|cargo clippy failed"
    "stage_clippy|breaker_clippy_each_pass|-|could not compile \`atomos-fuzz\`"
)

# The environment a breaker runs in: of the run's, these names alone, where
# the run sets them -- what finds and runs a program at all, the locale its
# text is read in, the toolchain's settings and the driver's jobserver for
# the breakers that build, the buses the driver closes for every program of
# a stage (§7), and the driver itself, which the test steps' checks ask for
# their deadlines -- and then what its row sets. A breaker lays a tree of its
# own, and a variable that points a check at the run's -- ATOMOS_AFFECTED_BASE,
# a commit the breaker's repository does not hold; Git's GIT_DIR and index,
# set where a hook runs -- stops the check before the fault planted for it,
# and reads as a check that cannot fail (2026-12-23: check_machine_figures,
# in the contract stage of seven lanes' gates). So nothing is taken out by
# name: what is not named here is not handed on.
BREAKER_ENVIRONMENT=(
    PATH HOME TMPDIR XDG_RUNTIME_DIR
    LANG LC_ALL LC_COLLATE LC_CTYPE LC_MESSAGES LC_NUMERIC LC_TIME
    CARGO_HOME RUSTUP_HOME RUSTUP_TOOLCHAIN CARGO_TARGET_DIR CARGO_BUILD_JOBS
    RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_MAKEFLAGS MAKEFLAGS MFLAGS
    DBUS_SYSTEM_BUS_ADDRESS DBUS_SESSION_BUS_ADDRESS
    ATOMOS_CI_DRIVER
)

# The breaker's environment closed to BREAKER_ENVIRONMENT, in the subshell
# it runs in: every other variable kept from the programs it starts, and
# unset for the shell's own reads too where it holds the run's value, which
# the script never assigned (RUN_ENVIRONMENT); every function the run
# exported kept from those programs. No variable of its own: a name of the
# run's could be any. What it cannot close, as bash keeps it: an entry of
# the environment whose name is no identifier, which bash hands on to every
# program untouched; a function the run exported, which bash defined in the
# script's shell as it started -- kept from the programs, still defined; and
# a name the script assigns that the run exported with the very value the
# script gave it, which reads as the run's and is unset (a run that exports
# STRICT=0 leaves skip() without its STRICT).
close_breaker_environment() {
    # shellcheck disable=SC2046 # one name a word, as compgen says them
    set -- $(compgen -e)
    while [ $# -gt 0 ]; do
        if ! in_list "$1" "${BREAKER_ENVIRONMENT[@]}"; then
            export -n "${1?}"
            if [ -n "${RUN_ENVIRONMENT[$1]+set}" ] && [ "${!1-}" = "${RUN_ENVIRONMENT[$1]}" ]; then
                unset -v "${1?}" 2>/dev/null
            fi
        fi
        shift
    done
    # shellcheck disable=SC2046 # `declare -fx <name>` a function
    set -- $(declare -Fx)
    while [ $# -ge 3 ]; do
        export -fn "${3?}"
        shift 3
    done
}

# What the breaker `lay` said, run as its row has it: in a tree of its own,
# the check's REPO_ROOT, a Git repository with nothing committed, in a
# subshell whose environment is BREAKER_ENVIRONMENT's
# (close_breaker_environment) and `environment`'s assignment, `-` for
# none. Its errors, and a last line `findings <count>`.
said_by_breaker() {
    local lay="$1" environment="$2" tree
    tree="$(mktemp -d)" || return 1
    # shellcheck disable=SC2030 # the subshell's own, on purpose
    (
        close_breaker_environment
        ASKING_BREAKER=1
        REPO_ROOT="$tree"
        FINDINGS=0
        cd "$tree" && git init -q . || exit 1
        [ "$environment" = - ] || export "${environment?}"
        "$lay" "$tree" 2>&1 >/dev/null
        printf '\nfindings %d\n' "$FINDINGS"
    )
    rm -rf -- "$tree"
    return 0
}

# Set in a breaker's subshell alone, never taken from the run.
declare +x ASKING_BREAKER=""

# The breakers asked in this shell, counted: what `--breakers` holds to the
# rows of the check it names.
BREAKERS_ASKED=0

ask_breakers() {
    # A breaker's own run of the check asks none: the check is what is asked.
    [ -n "${ASKING_BREAKER:-}" ] && return 0
    local check="$1" row asks lay environment expected said status=0
    for row in "${BREAKERS[@]}"; do
        IFS='|' read -r asks lay environment expected <<<"$row"
        [ "$asks" = "$check" ] || continue
        BREAKERS_ASKED=$((BREAKERS_ASKED + 1))
        if ! said="$(said_by_breaker "$lay" "$environment")"; then
            fail "$check's breaker $lay could not lay its tree: mktemp failed (§10)"
            status=1
            continue
        fi
        if [[ "$said" != *$'\nfindings '[1-9]* ]] || [[ "$said" != *"$expected"* ]]; then
            fail "$check cannot fail: its breaker $lay went unseen$([ "$environment" = - ] || printf ' under %s' "$environment") (§10)"
            note "its failure was to say: $expected"
            note "it said: $(tr '\n' ' ' <<<"$said" | sed -E 's/\x1b\[[0-9;]*m//g' | cut -c1-300)"
            action "mend the check, not the breaker: a check that cannot fail holds nothing"
            status=1
        fi
    done
    return "$status"
}

# The checks written before every check had breakers (§10, D16), each still
# without one: ci/awaiting-breakers.tsv, a list of exceptions whose every row
# is a debt, its last day and the row of the port that gives the check its
# breakers or deletes it (the driver's rule C-LISTS-1). The list only
# shrinks: a check given breakers leaves it, and a check that is not on it
# asks its breakers or fails check_breaker_list. A check whose helper asks
# its own FIXED cases is here all the same: its shell half -- the call, and
# the reading of what was said -- has none. Read from this script's own
# checkout, which a breaker's REPO_ROOT is not.
AWAITING_BREAKERS=()
if [ -f "$PIPELINE_ROOT/ci/awaiting-breakers.tsv" ]; then
    mapfile -t AWAITING_BREAKERS < <(awk -F'\t' '!/^#/ && NF { print $1 }' "$PIPELINE_ROOT/ci/awaiting-breakers.tsv")
fi

# The breaker list against the functions: every row's check and breaker is
# one, every breaker is a row's -- a breaker nobody asks proves nothing --,
# every check that has rows asks them, and every check asks breakers but
# those of AWAITING_BREAKERS. Read from the functions as this shell holds
# them, not from the file's text.
check_breaker_list() {
    ask_breakers check_breaker_list || return
    local row asks lay environment expected rows=0 name checks=0 functions
    local -A listed=() awaiting=() asking=()
    for name in "${AWAITING_BREAKERS[@]}"; do awaiting["$name"]=1; done
    # Who asks: a check itself, or the stage that runs it once for many.
    functions="$(declare -f)"
    while IFS= read -r name; do asking["$name"]=1; done \
        < <(grep -oE '^[[:space:]]*ask_breakers [a-z_]+' <<<"$functions" | awk '{ print $2 }')
    for row in "${BREAKERS[@]}"; do
        IFS='|' read -r asks lay environment expected <<<"$row"
        rows=$((rows + 1))
        listed["$lay"]=1
        declare -F "$asks" >/dev/null || fail "the breaker list names $asks, which is no function of ci/legacy.sh (§10)"
        declare -F "$lay" >/dev/null || fail "the breaker list names $lay, which is no function of ci/legacy.sh (§10)"
        [ -n "${asking[$asks]:-}" ] \
            || fail "$asks has a breaker, $lay, and nothing asks it: no function calls ask_breakers $asks (§10)"
        [ -n "$expected" ] || fail "the breaker $lay says no failure it must cause (§10)"
    done
    while IFS= read -r name; do
        name="${name#declare -f }"
        if [[ "$name" == breaker_* ]]; then
            [ -n "${listed[$name]:-}" ] || fail "$name is a breaker no row of the breaker list runs (§10)"
            continue
        fi
        [[ "$name" == check_* ]] || continue
        checks=$((checks + 1))
        if [ -n "${asking[$name]:-}" ]; then
            [ -z "${awaiting[$name]:-}" ] \
                || fail "$name asks its breakers and is still on ci/awaiting-breakers.tsv: take it off, the list only shrinks (§10)"
        elif [ -z "${awaiting[$name]:-}" ]; then
            fail "$name has no breakers, and is not on ci/awaiting-breakers.tsv, the checks written before every check had them (§10)"
            action "give it breakers in BREAKERS and have it call ask_breakers $name first"
        fi
    done < <(declare -F)
    for name in "${AWAITING_BREAKERS[@]}"; do
        declare -F "$name" >/dev/null || fail "ci/awaiting-breakers.tsv names $name, which is no function of ci/legacy.sh: take it off (§10)"
    done
    note "$rows breakers, each a row of the list and asked by its check; $(( checks - ${#AWAITING_BREAKERS[@]} )) of $checks checks have them, ${#AWAITING_BREAKERS[@]} still await them"
}

# The list's breaker: a check of the shell's that asks no breaker and is on
# no list.
breaker_list_unbroken_check() {
    check_without_breakers() { :; }
    check_breaker_list
}

# What the pipeline may skip (§10), held to fixed cases each way before any
# run relies on it: a row that allows a check whose tool or device is
# missing is refused -- the machine is set up wrong, and ci/host-setup.sh
# sets it up -- and each skip the pipeline makes by design is allowed: stage
# 3's outstanding checks, as stage_outstanding says them. A row with no
# why, or twice, is refused too.
check_skips_allowed() {
    ask_breakers check_skips_allowed || return
    local list="$REPO_ROOT/ci/skips-allowed.tsv" reason pattern why number=0
    [ -f "$list" ] || { missing ci/skips-allowed.tsv "the allowed skips' check"; return; }
    local -A seen=()
    while IFS= read -r line; do
        number=$((number + 1))
        [ -z "$line" ] || [[ "$line" == "#"* ]] && continue
        IFS=$'\t' read -r pattern why <<<"$line"
        [ -n "$why" ] || fail "ci/skips-allowed.tsv:$number allows a skip and says not why (§10)"
        [ -z "${seen[$pattern]:-}" ] || fail "ci/skips-allowed.tsv:$number is the row of line ${seen[$pattern]} again (§10)"
        seen["$pattern"]="$number"
    done <"$list"
    local refused=(
        "cargo deny: cargo-deny is not installed"
        "cargo audit: cargo-audit is not installed"
        "cargo machete: cargo-machete is not installed"
        "coverage: cargo-llvm-cov is not installed"
        "fuzz smoke run: cargo-afl is not installed"
        "mutation: cargo-mutants is not installed (ci/host-setup.sh installs it)"
        "the manual's style: Vale is not installed"
        "the README: python3 is not installed"
        "atomos-modules oracle tests: kea-dhcp4 not installed"
        "L3-L4 tests: /usr/bin/swtpm (swtpm) is not installed"
        "L3-L4 tests: /dev/kvm is unavailable (nested virtualisation is required)"
    )
    for reason in "${refused[@]}"; do
        if skip_allowed "$reason" "$list" >/dev/null; then
            fail "ci/skips-allowed.tsv allows a check whose tool is missing: \"$reason\" (§10)"
            action "a machine that gates has every tool: ci/host-setup.sh installs it"
        fi
    done
    local allowed=()
    mapfile -t allowed < <(declare -f stage_outstanding | sed -nE 's/^[[:space:]]*skip "(.*)";?$/\1/p')
    [ "${#allowed[@]}" -gt 0 ] || fail "stage_outstanding says no skip, and the allowed skips' fixed cases read theirs from it (§10)"
    for reason in "${allowed[@]}"; do
        skip_allowed "$reason" "$list" >/dev/null \
            || fail "ci/skips-allowed.tsv refuses what the pipeline skips by design: \"$reason\" (§10)"
    done

    # A test that says `skipped: ` passes where it did not run, and the run
    # reads the line as a skip: a test runs, or fails. The one that leaves a
    # case out by design: the long run, which the pipeline itself leaves
    # out but in the release tier, where it runs (RELEASE_TIER_TESTS).
    local printers=" crates/atomos-cli/tests/qemu.rs "
    local files status=0 printed
    mapfile -t files < <(tracked_files 'crates/*.rs')
    if [ "${#files[@]}" -gt 0 ]; then
        printed="$(grep -HnE '"(\\n)?skipped: ' -- "${files[@]}")" || status=$?
        [ "$status" -le 1 ] || fail "the tests' own skips could not be looked for: grep answered $status (§10)"
        while IFS=: read -r file line _; do
            [ -z "$file" ] && continue
            [[ "$printers" == *" $(rel "$file") "* ]] && continue
            fail "$(rel "$file"):$line prints a skip of its own: a test runs, or fails (§10)"
            action "fail where what it needs is missing, saying what installs it; or take the case out of the test's set with a reason ci/skips-allowed.tsv allows"
        done <<<"${printed:-}"
    fi
    note "$((${#seen[@]})) allowed skip(s), each with why; ${#refused[@]} missing tools refused, ${#allowed[@]} skips by design allowed"
}

# The allowed skips' breakers: a row that allows any missing tool, and a
# test that prints a skip of its own.
breaker_skips_printed_by_a_test() {
    mkdir -p "$1/ci" "$1/crates/atomos-alpha/tests"
    : >"$1/ci/skips-allowed.tsv"
    printf 'fn main() {\n    println!("%s: busybox is not installed");\n}\n' skipped \
        >"$1/crates/atomos-alpha/tests/a.rs"
    check_skips_allowed
}
breaker_skips_allow_a_tool() {
    mkdir -p "$1/ci"
    printf '*is not installed\ta machine without the tool\n' >"$1/ci/skips-allowed.tsv"
    check_skips_allowed
}

# Every cargo tool a stage runs, installed by ci/host-setup.sh at a version
# of its own (§10, docs/building.md): a stage whose tool is missing fails,
# so a machine the script set up would fail it. The tools are read where
# the stages ask for them -- a cargo_step's tool, a `command -v` -- and
# installed is `cargo install --locked <tool> --version <x.y.z>`, or a
# package of the apt lines.
check_host_tools() {
    ask_breakers check_host_tools || return
    local script="$REPO_ROOT/ci/legacy.sh" list="$REPO_ROOT/ci/tools.tsv" tool needed installed
    [ -f "$script" ] || { missing ci/legacy.sh "the host tools' check"; return; }
    [ -f "$list" ] || { missing ci/tools.tsv "the host tools' check"; return; }
    needed="$( { grep -oE 'cargo_step "[^"]*"[[:space:]]+cargo-[a-z0-9-]+' "$script" | awk '{ print $NF }'
                 grep -oE 'command -v cargo-[a-z0-9-]+' "$script" | awk '{ print $NF }'; } | sort -u)"
    # The list's cargo programs, each pinned: `cargo xtask setup` installs
    # them at that version.
    installed="$(awk -F '\t' '$1 == "cargo" && $3 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { print $2 }' "$list" | sort -u)"
    local absent=0
    while IFS= read -r tool; do
        [ -z "$tool" ] && continue
        grep -Fxq "$tool" <<<"$installed" && continue
        fail "a stage runs $tool, which ci/tools.tsv does not list at a version of its own (§10)"
        absent=$((absent + 1))
    done <<<"$needed"
    [ "$absent" -eq 0 ] && note "$(grep -c . <<<"$needed") cargo tool(s) the stages run, each listed in ci/tools.tsv"
}

# The host tools' breakers: a stage that runs a tool the list leaves out,
# and one the list names unpinned.
breaker_host_tools_uninstalled() {
    mkdir -p "$1/ci"
    # The tool's name as an argument, so that this file runs no such step.
    printf 'stage_frobnicate() {\n    cargo_step "the frobnicator" %s cargo frobnicate\n}\n' cargo-frobnicate \
        >"$1/ci/legacy.sh"
    printf 'package\tbusybox-static\t-\ttests\twhy\n' >"$1/ci/tools.tsv"
    check_host_tools
}

breaker_host_tools_unpinned() {
    mkdir -p "$1/ci"
    printf 'stage_frobnicate() {\n    command -v %s\n}\n' cargo-frobnicate >"$1/ci/legacy.sh"
    printf 'cargo\tcargo-frobnicate\t-\tfrobnicate\twhy\n' >"$1/ci/tools.tsv"
    check_host_tools
}

# ---------------------------------------------------------------------------
# What the breakers share. The commit stage is the driver's own since CI-3
# (decision 0200, atomos-ci's commits).
# ---------------------------------------------------------------------------

# A commit in a breaker's tree, by a name of its own and no address.
commit_laid() {
    git -C "$1" -c user.name=breaker -c user.email= -c commit.gpgsign=false \
        commit -q --no-verify -m "$2"
}

# ---------------------------------------------------------------------------
# Stage: contract — the paragraphs that are pure static properties of the tree
# ---------------------------------------------------------------------------


# What a check's program that runs planted cases said -- a line each, `FAIL`
# or `NOTE`, a tab, and what -- said as the stage says it, under `what`, the
# rule `program` holds: each FAIL a failure, `action` after it, each NOTE a
# note. A program that ended otherwise than 0 and named no FAIL failed of
# itself, its error shown above; one that passed saying nothing ran no case.
said_by_planted_cases() {
    local what="$1" program="$2" status="$3" said="$4" action="$5" kind text cases=0
    if [ "$status" -ne 0 ] && ! grep -q '^FAIL' <<<"$said"; then
        fail "$what: $program failed; its error is above"
        return
    fi
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            FAIL)
                fail "$what: $text"
                action "$action"
                cases=1 ;;
            NOTE) note "$text"; cases=1 ;;
        esac
    done <<<"$said"
    [ "$cases" -eq 1 ] || fail "$what: $program said nothing of its planted cases"
}

# What each use declaration of a Rust file brings in, and each `extern
# crate`: the file read on standard input as `production_code <file> bare`
# gives it, literals gone, so that a string saying `use` says nothing. One
# line a path, `<line>\t<path>\t<alias>`: the line the declaration starts
# on, the path whole -- a group spelled out, `self` its module's -- and the
# name it is brought in as, where it is given one. A declaration anywhere:
# at the head of a line or after code on it, as in a function's body, and
# over as many lines as it takes.
rust_imports() {
    LC_ALL=C awk '
    function group(prefix, tree, line,    depth, i, n, c, start) {
        depth = 0
        start = 1
        n = length(tree)
        for (i = 1; i <= n + 1; i++) {
            c = i <= n ? substr(tree, i, 1) : ","
            if (c == "{") depth++
            else if (c == "}") depth--
            else if (c == "," && depth == 0) {
                item(prefix, substr(tree, start, i - start), line)
                start = i + 1
            }
        }
    }
    function item(prefix, tree, line,    at, alias, path) {
        if (tree == "") return
        at = index(tree, "{")
        if (at) {
            group(prefix substr(tree, 1, at - 1), substr(tree, at + 1, length(tree) - at - 1), line)
            return
        }
        alias = ""
        if (match(tree, / as [A-Za-z0-9_]+$/)) {
            alias = substr(tree, RSTART + 4)
            tree = substr(tree, 1, RSTART - 1)
        }
        path = prefix tree
        sub(/^::/, "", path)
        sub(/::self$/, "", path)
        printf "%d\t%s\t%s\n", line, path, alias
    }
    function finish(statement, line) {
        gsub(/[[:space:]]+/, " ", statement)
        gsub(/ ?:: ?/, "::", statement)
        gsub(/ \{/, "{", statement); gsub(/\{ /, "{", statement)
        gsub(/ \}/, "}", statement); gsub(/\} /, "}", statement)
        gsub(/ ,/, ",", statement); gsub(/, /, ",", statement)
        sub(/^ /, "", statement)
        sub(/ $/, "", statement)
        group("", statement, line)
    }
    {
        rest = $0
        while (rest != "") {
            if (open) {
                at = index(rest, ";")
                if (!at) {
                    statement = statement " " rest
                    break
                }
                finish(statement " " substr(rest, 1, at - 1), start)
                rest = substr(rest, at + 1)
                open = 0
                continue
            }
            if (!match(rest, /(^|[^A-Za-z0-9_:])(use|extern[[:space:]]+crate)([[:space:]]|$)/)) break
            rest = substr(rest, RSTART + RLENGTH)
            open = 1
            start = NR
            statement = ""
        }
    }'
}


check_modules_resolve_nothing() {
    # §14b: everything is resolved once, at the start. A module *executes* -- it
    # writes into a tree it was handed -- and a module that looked something up
    # would be looking it up at a moment nothing else can see, which is the
    # defect the resolution phase exists to prevent.
    #
    # The one way a module may read anything is `Sources`, which is the declared
    # inputs: what a step says it reads is digested into its key, so a file that
    # changed changes the step. A `std::fs` call beside that is a read nothing
    # keyed, and the build would serve the previous result for the new file (§13).
    ask_breakers check_modules_resolve_nothing || return
    local modules="$REPO_ROOT/crates/atomos-modules/src"
    [ -d "$modules" ] || { missing crates/atomos-modules/src "the modules' resolution check"; return; }

    # The path written out; and what a `use` brings in, as rust_imports reads
    # it -- alone, in a group over many lines, under another name -- where
    # `fs::read` further down would not say `std` at all. A one-line pattern
    # for the group was blind to rustfmt's one name a line (D4's flaw).
    local pattern='std::(fs|net|env)\b|File::(open|create)'
    local inspected=0 code path alias
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        inspected=$((inspected + 1))
        if ! code="$(production_code "$file")"; then
            fail "$(rel "$file") could not be read as the build compiles it (§14b)"
            continue
        fi
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            fail "$(rel "$file"):$line resolves something itself (§14b)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "read it through Sources, so that what a step reads reaches its key"
        done < <(grep -nE "$pattern" <<<"$code")
        # The standard library under another name hides its fs as well.
        while IFS=$'\t' read -r line path alias; do
            [ -z "$line" ] && continue
            [[ "$path" =~ ^std::(fs|net|env)(::|$) ]] || { [ "$path" = std ] && [ -n "$alias" ]; } || continue
            fail "$(rel "$file"):$line resolves something itself (§14b)"
            note "  use $path${alias:+ as $alias}"
            action "read it through Sources, so that what a step reads reaches its key"
        done < <(production_code "$file" bare | rust_imports)
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' | sort)

    note "$inspected module source(s) resolve nothing; what they read, they read through Sources"
}

# The breakers of the checks of the modules' sources: the sources moved; a
# group of std's over many lines, as rustfmt writes one, and std under
# another name (D4's flaw, review of 2026-12-21); a step taking its record.
breaker_resolution_moved() {
    check_modules_resolve_nothing
}
breaker_resolution_grouped() {
    mkdir -p "$1/crates/atomos-modules/src"
    printf 'use std::{\n    collections::BTreeMap,\n    fs,\n};\npub fn f() -> BTreeMap<u8, u8> {\n    let _ = fs::read("x");\n    BTreeMap::new()\n}\n' \
        >"$1/crates/atomos-modules/src/lib.rs"
    check_modules_resolve_nothing
}
breaker_resolution_renamed() {
    mkdir -p "$1/crates/atomos-modules/src"
    printf 'use std as library;\npub fn f() { let _ = library::fs::read("x"); }\n' \
        >"$1/crates/atomos-modules/src/lib.rs"
    check_modules_resolve_nothing
}
breaker_record_moved() {
    check_modules_leave_the_record
}
breaker_record_taken() {
    mkdir -p "$1/crates/atomos-modules/src"
    printf 'pub fn f(tree: &mut Tree) {\n    let _ = tree.take_changes();\n}\n' \
        >"$1/crates/atomos-modules/src/lib.rs"
    check_modules_leave_the_record
}

check_modules_leave_the_record() {
    # Q-106: a step is held to what it declared by what the tree recorded it
    # reading and writing, and taking that record is the engine's, once per
    # step. A module that took it would erase what it did from the check --
    # and its writes from the layer the cache keeps -- and nothing at run time
    # could tell. The same for the packages atomos built that a step noted
    # (Q-084): a module that took the notes would leave the record without
    # the checksum it names such a package by.
    ask_breakers check_modules_leave_the_record || return
    local modules="$REPO_ROOT/crates/atomos-modules/src"
    [ -d "$modules" ] || { missing crates/atomos-modules/src "the modules' record check"; return; }
    local pattern='\b(take_changes|take_looked_at|take_built)\b'
    local inspected=0
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            fail "$(rel "$file"):$line takes the record its step is checked against (Q-106)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "leave it to the engine, which takes it once per step"
        done < <(production_code "$file" | grep -nE "$pattern" || true)
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' | sort)
    note "$inspected module source(s) leave the record of what they did to the engine"
}

check_no_configuration_from_code() {
    # §5a: what a module needs from another, it says through that module's
    # types. It does not write configuration text and hand it to the parser:
    # that turns the schema into an internal interface, and a string that
    # reads as YAML is a call nobody's compiler checks. The parser is the
    # configuration crate's, for the operator's file; the CLI reads that file,
    # and the settings crate reads its own format.
    local pattern='atomos_config::read\(|variables::declared\(|substitution::read\(|atomos_yaml::(read\(|events::|document::Document)'
    local inspected=0
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            fail "$(rel "$file"):$line hands text to the configuration parser (§5a)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "call the module that does the work through its types; configuration is the operator's"
        done < <(production_code "$file" | grep -nE "$pattern" || true)
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' 'crates/atomos-modulekit/src/*.rs' \
        'crates/atomos-engine/src/*.rs' | sort)
    note "$inspected module and engine source(s) write no configuration for the parser"
}

check_property_cases() {
    # §5d rule 34: a property test runs the case count of its tier, which
    # the testkit's configuration reads from ATOMOS_PROPTEST_CASES. A file
    # sets its own only with atomos_testkit::properties::with_cases -- the
    # one way rule 51 leaves a block -- and a comment on the line right above
    # it saying why: the struct's own spelling, { cases: n, .. }, fails, and
    # so does a properties::with_cases without its comment.
    have_python "the property tests' case counts" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
field = re.compile(r"\b(?:ProptestConfig|test_runner\s*::\s*Config)\s*\{[^{}]*\bcases\s*:")
counted = re.compile(r"\bproperties\s*::\s*with_cases\s*\(")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

counts = 0
for path in paths:
    where = os.path.relpath(path, root)
    text = open(path, encoding="utf-8").read()
    code, lines = masked(text), text.split("\n")
    for m in field.finditer(code):
        counts += 1
        print(f"FAIL\t{where}:{code.count(chr(10), 0, m.start()) + 1} sets a case count as the struct\x27s field\tatomos_testkit::properties::with_cases(n), with a comment on the line above saying why")
    for m in counted.finditer(code):
        counts += 1
        at = code.count("\n", 0, m.start())
        above = lines[at - 1].strip() if at > 0 else ""
        if not above.startswith("//") or above.startswith("///"):
            print(f"FAIL\t{where}:{at + 1} sets its own case count without saying why\ta comment on the line above: why this test runs more or fewer cases than its tier")
print(counts)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the property tests' case counts could not be read (§5d rule 34)"
        return
    fi
    local count="${found##*$'\n'}" kind text mend departing=0
    while IFS=$'\t' read -r kind text mend; do
        [ "$kind" = FAIL ] || continue
        departing=$((departing + 1))
        fail "$text (§5d rule 34)"
        action "$mend"
    done <<<"$found"
    note "$count case count(s) a test sets itself, $departing without the one spelling or its reason"
}

# §5, atomos-qemu (the owner's review of 2026-12-17): every machine atomos
# starts is told to QEMU by atomos_qemu::machine's Machine::arguments alone,
# as two command lines for one PC drifted apart once. So no other source --
# Rust, shell or Python, tests and CI scripts among them -- names an option
# QEMU's command line takes, or starts QEMU by its program's name: a third
# command line cannot return unnoticed. The words are matched whole, so that
# this check names none of them itself. A source that must is on
# ci/qemu-command-lines.tsv with why; an entry that names none any more
# fails, so that the list only shrinks.
check_one_power_writer() {
    # Decision 0202: atomos-power is the one writer of the processor's and
    # the firmware's power settings -- two writers overwrite each other, as
    # TLP's own FAQ says of TLP and power-profiles-daemon. No other source
    # names their files; a reader goes through atomos_power::machine.
    ask_breakers check_one_power_writer || return
    local own="crates/atomos-power/"
    local said='scaling_governor|scaling_(min|max)_freq|energy_performance_preference|energy_perf_bias|cpufreq/boost|platform_profile|intel_pstate/no_turbo|amd_pstate_lowest_nonlinear_freq'
    local file relpath line text inspected=0 found
    while IFS= read -r file; do
        relpath="$(rel "$file")"
        # This script, which holds the check and its breakers.
        case "$relpath" in "$own"*|ci/legacy.sh) continue ;; esac
        inspected=$((inspected + 1))
        found="$(grep -nE "$said" "$file" || true)"
        [ -z "$found" ] && continue
        while IFS=: read -r line text; do
            fail "$relpath:$line names a power setting's file, which $own alone writes and reads (decision 0202)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
        done <<<"$found"
        action "ask de.ts13.atomos.Power for the profile, or read the knobs through atomos_power::machine; a second writer overwrites the first"
    done < <(tracked_files '*.rs' '*.sh' '*.py' '*.yaml' '*.yml' '*.toml' '*.service' '*.conf' '*.rules' '*.tsv')
    note "$inspected source(s) name no power setting's file but $own (decision 0202)"
}

# The one power writer's breakers: a second writer in each kind of source a
# writer could hide in -- a crate's code, a script, a udev rule that sets an
# attribute as a device comes -- and one in a crate whose name only begins
# as the power service's does, which its exemption must not cover.
breaker_power_writer_code() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'pub fn f() {\n    let _ = std::fs::write("/sys/firmware/acpi/platform_profile", "low-power");\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_one_power_writer
}
breaker_power_writer_script() {
    mkdir -p "$1/image"
    printf '#!/bin/sh\necho power > /sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference\n' \
        >"$1/image/tune.sh"
    check_one_power_writer
}
breaker_power_writer_rule() {
    mkdir -p "$1/image"
    printf 'ACTION=="add", SUBSYSTEM=="cpu", ATTR{cpufreq/scaling_governor}="performance"\n' \
        >"$1/image/50-governor.rules"
    check_one_power_writer
}
breaker_power_writer_beside() {
    mkdir -p "$1/crates/atomos-powertop/src"
    printf 'pub const BIAS: &str = "power/energy_perf_bias";\n' >"$1/crates/atomos-powertop/src/lib.rs"
    check_one_power_writer
}

check_one_hypervisor_command_line() {
    local listed="$REPO_ROOT/ci/qemu-command-lines.tsv"
    local own="crates/atomos-qemu/src/machine"
    local said='(^|[^[:alnum:]_-])-(drive|blockdev|netdev|device|chardev|tpmdev|qmp|mon|machine|fw_cfg|smbios|rtc)([^[:alnum:]_-]|$)|qemu-system-[[:alnum:]_]+'
    local -A excepted=()
    local entry reason file relpath line text inspected=0 kept=0
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$reason" ]; then
                fail "ci/qemu-command-lines.tsv lists $entry without its reason (§5)"
                action "say, after a tab, why it names QEMU's options and what ends the exception"
            fi
            excepted["$entry"]=0
        done <"$listed"
    fi
    while IFS= read -r file; do
        relpath="$(rel "$file")"
        case "$relpath" in "$own"/*) continue ;; esac
        inspected=$((inspected + 1))
        local found
        found="$(grep -nE "$said" "$file" || true)"
        [ -z "$found" ] && continue
        if [ -n "${excepted[$relpath]+listed}" ]; then
            excepted["$relpath"]=1
            kept=$((kept + 1))
            continue
        fi
        while IFS=: read -r line text; do
            fail "$relpath:$line says QEMU's command line, which $own/ alone says (§5)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
        done <<<"$found"
        action "describe the machine (atomos_qemu::machine::Machine) and start QEMU with what arguments() says; a source that must name them goes on ci/qemu-command-lines.tsv with why"
    done < <(tracked_files '*.rs' '*.sh' '*.py')
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/qemu-command-lines.tsv lists $entry, which names none of QEMU's options now (§5)"
        action "take the line out: the list only shrinks"
    done
    note "$inspected source(s) say nothing of QEMU's command line but $own/, $kept excepted on ci/qemu-command-lines.tsv"
}

check_executables_written_apart() {
    # §5d rule 36: a file a test starts, or has a program start, is written
    # by a process of its own -- atomos_testkit::executable::write -- never
    # through a descriptor of the test process. Every program another test
    # thread starts is a fork that carries a copy of that descriptor until
    # it executes, and a file held open for writing cannot be executed:
    # starting it fails as busy (ETXTBSY), and the verdict is the harness's
    # (rust-lang/rust#114554).
    #
    # Whether a file is started no reading of the source can tell, so the
    # check holds what makes one startable, in test code -- the tests/ of a
    # crate, the testkit, and the test module of a file of src/: within one
    # function and in its order, a file written (`fs::write`, `File::create`,
    # the target of `fs::copy`, a `std::fs` function imported by name, a file
    # `OpenOptions` or `File::options` opens to write) and then given a mode
    # with an execute bit by `set_permissions`, under any name `let` bound
    # it to, until it is removed or made a directory; a file opened with
    # such a mode; and a program copied -- from `/usr/bin`, `/usr/sbin`,
    # `/bin` or `/sbin`, the test binary itself or one of the crate's
    # programs -- which keeps its execute bits. A mode is a literal or a
    # constant of the file. A file that is never started is held all the
    # same, and costs a process; a file named by a loop variable, or written
    # and made executable in two functions, is beyond the check, and review
    # holds it. Code outside the tests is review's alone: the process that
    # starts a file there writes it before it has a thread that forks. A
    # comment and a literal are masked first; a literal of a path compared
    # keeps only which literal it was, so that two names are not one path.
    have_python "the executables written" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import hashlib, os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
writer = "crates/atomos-testkit/src/executable.rs"
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
function = re.compile(r"\bfn\s+\w+")
test_module = re.compile(r"^#\[cfg\(test\)\]\s*\n\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod tests\b", re.M)
# A mode: an octal literal, or a constant of the file given one.
constant = re.compile(r"\bconst\s+([A-Z][A-Z0-9_]*)\s*:\s*u(?:16|32)\s*=\s*0o([0-7_]+)\s*;")
mode_of = r"(0o[0-7_]+|(?:\w+::)*[A-Z][A-Z0-9_]*)"
from_mode = re.compile(r"\bfrom_mode\(\s*" + mode_of + r"\s*\)")
set_mode = re.compile(r"\bset_mode\s*\([^;]*?,\s*" + mode_of + r"\s*\)", re.S)
dot_mode = re.compile(r"\.\s*mode\(\s*" + mode_of + r"\s*\)")
opener = re.compile(r"\b(?:OpenOptions::new|File::options)\(\)")
opened_for = re.compile(r"\.\s*(?:write|append|create|create_new)\(\s*true\s*\)")
open_call = re.compile(r"\.\s*open\s*\(")
chmod = re.compile(r"\bset_permissions\s*\(")
unmade = re.compile(r"\b(?:remove_file|remove_dir_all|create_dir|create_dir_all)\s*\(")
binding = re.compile(r"\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=([^;]*);", re.S)
# Programs: copied, they keep their execute bits.
program = re.compile(r"\"/(?:usr/)?s?bin/|\bcurrent_exe\(\)|\bCARGO_BIN_EXE_")

def masked(text, keep):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        if m.group(2) and keep:
            digest = hashlib.sha256(m.group(0).encode()).hexdigest()[:8]
            out.append("\"" + digest + "\"" + "\n" * m.group(0).count("\n"))
        else:
            out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

def arguments(code, opening):
    depth, start, found = 0, opening + 1, []
    for at in range(opening, len(code)):
        c = code[at]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                found.append((start, at))
                # A trailing comma leaves nothing after it; a literal, blanked,
                # is an argument still.
                return found[:-1] if not code[start:at].strip() else found
        elif c == "," and depth == 1:
            found.append((start, at))
            start = at + 1
    return found

def statement(code, at):
    begin = max(code.rfind(c, 0, at) for c in ";{}") + 1
    end = code.find(";", at)
    return begin, end if end >= 0 else len(code)

def line(code, at):
    return code.count("\n", 0, at) + 1

inspected = 0
for source in paths:
    where = os.path.relpath(source, root)
    if where == writer:
        continue
    text = open(source, encoding="utf-8").read()
    # Test code only: the tests/ of a crate, the testkit, and the test
    # module that ends a file of src/ (§5d rule 25).
    whole = "/tests/" in where or where.startswith("crates/atomos-testkit/")
    if not whole:
        found = test_module.search(masked(text, False))
        if not found:
            continue
        text = "\n" * text.count("\n", 0, found.start()) + text[found.start():]
    inspected += 1
    # Code with the literals blanked, for the forms, and with them intact,
    # for the programs copied and the paths compared -- each literal of a
    # path by its digest, so that two names are not one path. Both keep
    # every offset.
    bare = masked(text, False)
    literal = token.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)) if m.group(1) else m.group(0), text)
    modes = {name: int(digits.replace("_", ""), 8) for name, digits in constant.findall(bare)}
    def executable(given):
        given = given.rsplit("::", 1)[-1]
        value = int(given[2:].replace("_", ""), 8) if given.startswith("0o") else modes.get(given)
        return value is not None and value & 0o111 != 0
    fs_names = set()
    for m in re.finditer(r"\buse\s+std::fs::(?:\{([^}]*)\}|(\w+))\s*;", bare):
        fs_names.update(n.strip() for n in (m.group(1) or m.group(2)).split(",") if n.strip() in ("write", "copy"))
    writing = re.compile(r"(?:\b(fs::write|fs::copy|File::create|File::create_new)"
                         + (r"|(?<![\w.:])(" + "|".join(sorted(fs_names)) + r")" if fs_names else "")
                         + r")\s*\(")
    starts = [m.start() for m in function.finditer(bare)] + [len(bare)]
    for begin, end in [(0, starts[0])] + list(zip(starts, starts[1:])):
        part = bare[begin:end]
        def raw(span, of=None):
            if of is not None:
                return of[begin + span[0]:begin + span[1]]
            return masked(literal[begin + span[0]:begin + span[1]], True)
        # What each name was bound to in the function, as it is written.
        bound = {}
        for m in binding.finditer(part):
            bound.setdefault(m.group(1), []).append((m.start(2), m.end(2)))
        def forms(span, depth=0):
            text = re.sub(r"\s+", "", raw(span)).lstrip("&*")
            text = re.sub(r"\.(?:as_path|as_ref|clone|to_path_buf)\(\)$", "", text)
            found = {text}
            if depth < 3 and re.fullmatch(r"\w+", text):
                for value in bound.get(text, []):
                    found |= forms(value, depth + 1)
            return found
        def a_program(span, depth=0):
            if program.search(raw(span, literal)):
                return True
            name = re.sub(r"\s+", "", raw(span)).lstrip("&*")
            return depth < 3 and re.fullmatch(r"\w+", name) is not None and any(
                a_program(value, depth + 1) for value in bound.get(name, []))
        # Opened by this process with an execute bit.
        openers = {m.group(1) for m in re.finditer(r"\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=\s*(?:std::fs::|fs::)?(?:OpenOptions::new|File::options)\(\)\s*;", part)}
        for m in dot_mode.finditer(part):
            if not executable(m.group(1)):
                continue
            said = part[slice(*statement(part, m.start()))]
            head = re.match(r"\s*(\w+)\s*\.", said)
            if opener.search(said) or (head and head.group(1) in openers):
                print(f"{where}:{line(bare, begin + m.start())}\ta file opened with an execute bit")
        # Written by this process, in the order the function does it: the
        # files, in every form they are named, until one is taken away or
        # made a directory; and each made executable while it is one.
        events = []
        for m in writing.finditer(part):
            given = arguments(part, m.end() - 1)
            copying = m.group(0).rstrip("( \t\n").endswith("copy")
            if copying and given and a_program(given[0]):
                print(f"{where}:{line(bare, begin + m.start())}\ta program copied")
            for span in (given[1:2] if copying else given[:1]):
                events.append((m.start(), "written", forms(span)))
        for m in opener.finditer(part):
            at, until = statement(part, m.start())
            said = part[at:until]
            call = open_call.search(said)
            if call and opened_for.search(said):
                for span in arguments(part, at + call.end() - 1)[:1]:
                    events.append((m.start(), "written", forms(span)))
        for m in unmade.finditer(part):
            for span in arguments(part, m.end() - 1)[:1]:
                events.append((m.start(), "unmade", forms(span)))
        moded = any(executable(m.group(1)) for m in list(set_mode.finditer(part)) + list(from_mode.finditer(part)))
        for m in chmod.finditer(part):
            given = arguments(part, m.end() - 1)
            if len(given) != 2:
                continue
            mode = from_mode.search(raw(given[1], bare))
            if (mode and executable(mode.group(1))) or (not mode and moded):
                events.append((m.start(), "executable", forms(given[0])))
        files = set()
        for at, kind, named in sorted(events, key=lambda event: event[0]):
            if kind == "written":
                files |= named
            elif kind == "unmade":
                files -= named
            elif named & files:
                print(f"{where}:{line(bare, begin + at)}\ta file written here made executable")
print(inspected)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the executables written could not be read (§5d rule 36)"
        return
    fi
    local count="${found##*$'\n'}" where what written=0
    while IFS=$'\t' read -r where what; do
        [ -n "$what" ] || continue
        written=$((written + 1))
        fail "$where: $what by this process, which a fork on another thread can hold open for writing when it is started (§5d rule 36)"
        action "write it with atomos_testkit::executable::write, by a process of its own"
    done <<<"$found"
    note "$count source(s) of tests: $written executable(s) written by the test process"
}

check_released_ports() {
    # §5d rule 37 (QA, 2026-12-14): a port found free -- a socket bound to
    # port 0, its port read, and the socket given up -- is free only while
    # it is read; the kernel may hand it to anybody before a server binds
    # it, and a client then asks somebody else's server. A server a test
    # starts binds port 0 itself and says the port it got (openssl
    # s_server's ACCEPT line), runs in a network namespace of its own on a
    # port of its own, or goes through atomos_testkit::listening::started,
    # which proves the port the server's own on a candidate drawn without a
    # socket; no port is given up anywhere. ci/released-ports.py reads the three forms the socket is
    # given up in -- a temporary, dropped before its port is used, or ended
    # with a block its port leaves -- and asks itself its FIXED cases first.
    have_python "the released ports" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    if ! found="$(python3 -I "$REPO_ROOT/ci/released-ports.py" "$REPO_ROOT" "${sources[@]}")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "released ports: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the ports tests find free could not be read: ci/released-ports.py failed (§5d rule 37)"
        action "its FIXED cases say what it must answer; mend the reading, not the case"
        return
    fi
    local count=0 where refused=0
    while IFS= read -r where; do
        [ -z "$where" ] && continue
        if [[ "$where" == "inspected "* ]]; then
            count="${where#inspected }"
            continue
        fi
        refused=$((refused + 1))
        fail "$where: a port found free and given up, free only while it is read (§5d rule 37)"
        action "a server another process is: atomos_testkit::listening::started; a port that is to refuse: listening::refusing (a datagram: listening::refusing_datagrams); code in this process that binds by number: listening::candidate"
    done <<<"$found"
    note "$count Rust source(s): $refused port(s) found free and given up"
}

# Every test ci/coverage-machines.tsv names is one of its target's, by the
# path cargo's test harness lists it under: `<crate>/<target>::<test>` for a
# test of the target's own file, `<crate>/<target>::<module>::<test>` for one
# in a module of it, `tests/<target>/<module>.rs`. The coverage stage asks a
# target's program which of its tests run only once it is built and the
# machines of the targets before it have run -- half an hour into the release
# tier; a name that lost its module when its test moved into one is found
# here, from the sources, before any machine starts.
check_machine_tests() {
    crates_placed
    ask_breakers check_machine_tests || return
    local machines="$REPO_ROOT/ci/coverage-machines.tsv"
    [ -f "$machines" ] || { missing ci/coverage-machines.tsv "the machines' tests' check"; return; }
    local line number=0 test path name source named=0 found=0
    local -a columns
    while IFS= read -r line || [ -n "$line" ]; do
        number=$((number + 1))
        [[ -z "$line" || "$line" == '#'* ]] && continue
        IFS=$'\t' read -r -a columns <<<"$line"
        for test in ${columns[1]:-}; do
            named=$((named + 1))
            if ! [[ "$test" =~ ^(atomos-[a-z0-9-]+)/(qemu[a-z0-9_]*)::([a-z0-9_:]+)$ ]]; then
                fail "ci/coverage-machines.tsv line $number names $test, where it names <crate>/<qemu target>::<module>::<test> (§7)"
                continue
            fi
            if ! source="$(crate_directory "${BASH_REMATCH[1]}")"; then
                fail "ci/coverage-machines.tsv line $number names $test, of ${BASH_REMATCH[1]}, which is no crate of the workspace (§7)"
                continue
            fi
            source+="/tests/${BASH_REMATCH[2]}"
            path="${BASH_REMATCH[3]}"
            name="${path##*::}"
            if [ "$path" = "$name" ]; then
                source+=".rs"
            else
                path="${path%::*}"
                source+="/${path//::/\/}.rs"
            fi
            if [ -f "$REPO_ROOT/$source" ] && grep -Eq "^[[:space:]]*fn ${name}\(" "$REPO_ROOT/$source"; then
                found=$((found + 1))
                continue
            fi
            fail "ci/coverage-machines.tsv line $number names $test, which is no test in $source (§7)"
            action "name the test as cargo's harness lists it: <crate>/<target>::<module>::<test> for one in tests/<target>/<module>.rs"
        done
    done <"$machines"
    note "the machines' tests: $found of the $named ci/coverage-machines.tsv names, each a test in its target's sources at its path"
}

# The breakers: a test moved into a module and named without it, a name not
# of the list's shape, and the list moved.
breaker_machine_tests_module_lost() {
    # The crate in its domain's folder, as the move (M3.82) lays every one.
    local crate="$1/crates/foundation/atomos-a"
    mkdir -p "$1/ci" "$crate/tests/qemu"
    printf '[package]\nname = "atomos-a"\n' >"$crate/Cargo.toml"
    printf 'mod moved;\n' >"$crate/tests/qemu.rs"
    printf '#[test]\nfn t() {}\n' >"$crate/tests/qemu/moved.rs"
    printf 'crates/foundation/atomos-a/src/x.rs\tatomos-a/qemu::t\t1\twhy\n' >"$1/ci/coverage-machines.tsv"
    check_machine_tests
}
breaker_machine_tests_no_crate() {
    mkdir -p "$1/ci"
    printf 'crates/atomos-a/src/x.rs\tatomos-a/qemu::t\t1\twhy\n' >"$1/ci/coverage-machines.tsv"
    check_machine_tests
}
breaker_machine_tests_unshaped() {
    mkdir -p "$1/ci"
    printf 'crates/a/src/x.rs\ta/qemu::t\t1\twhy\n' >"$1/ci/coverage-machines.tsv"
    check_machine_tests
}
breaker_machine_tests_moved() {
    check_machine_tests
}

check_bounded_programs() {
    # §5d rule 35 (Q-536): a program of the workspace a test runs to its
    # end is run through atomos_testkit::run::Run, which waits within a
    # Timeout category counted on the program's own time and ends its
    # process group at its end; Command's output, status and
    # wait_with_output wait without one. ci/bounded-programs.py reads every
    # crate's Rust files for Command::new handed Cargo's
    # env!("CARGO_BIN_EXE_...") or the acceptance tests' released::alone(),
    # directly or by a name bound to either, and counts the starts
    # ci/bounded-programs.tsv admits file by file -- programs a test drives
    # while they run, each wait for whose end is bounded otherwise. It asks
    # itself its FIXED cases first.
    have_python "the bounded programs" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I "$REPO_ROOT/ci/bounded-programs.py" "$REPO_ROOT" \
        "$REPO_ROOT/ci/bounded-programs.tsv" "${sources[@]}")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "bounded programs: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the programs tests start could not be read: ci/bounded-programs.py failed (§5d rule 35)"
        action "its FIXED cases say what it must answer; mend the reading, not the case"
        return
    fi
    local count=0 kind where what refused=0
    while IFS=$'\t' read -r kind where what; do
        case "$kind" in
            "")
                ;;
            "inspected "*)
                count="${kind#inspected }" ;;
            STARTED)
                refused=$((refused + 1))
                fail "$where starts a program of the workspace by Command, whose wait has no end (§5d rule 35)"
                action "atomos_testkit::run::Run::new(program) with its Timeout category; a program the test drives while it runs goes on ci/bounded-programs.tsv with how each wait for its end is bounded (atomos_testkit::run::ended)" ;;
            COUNT)
                refused=$((refused + 1))
                fail "ci/bounded-programs.tsv admits $where a count its file does not have: $what (§5d rule 35)"
                action "a new start goes through atomos_testkit::run::Run; a start gone lowers the row: the list only shrinks" ;;
            ROW)
                refused=$((refused + 1))
                fail "ci/bounded-programs.tsv line $where is not a path, a count and why: $what"
                action "write it as three columns, separated by tabs" ;;
        esac
    done <<<"$found"
    note "$count Rust source(s): $refused program(s) of the workspace started by Command outside ci/bounded-programs.tsv"
}

# The process `pid` and every one it started, sent TERM: each held stopped
# while its children are read from /proc, so that none it starts meanwhile
# is missed, and none is left to init before it is found.
tree_ended() {
    local pid="$1" child children=()
    kill -STOP "$pid" 2>/dev/null || return 0
    # Process numbers, a space between, a line no more for each thread.
    read -r -d '' -a children < <(cat /proc/"$pid"/task/*/children 2>/dev/null)
    for child in "${children[@]}"; do
        tree_ended "$child"
    done
    kill -TERM "$pid" 2>/dev/null
    kill -CONT "$pid" 2>/dev/null
}

# The checks of checks_side_by_side still running -- each subshell, and what
# it started -- ended, and the directory of what they said removed.
checks_ended() {
    local said="$1" check
    # Only those still running: the number of one that ended, and that this
    # shell has reaped, may be another process's by now.
    for check in $(jobs -pr); do
        [ -n "${checking[$check]:-}" ] && tree_ended "$check"
    done
    wait "${!checking[@]}" 2>/dev/null
    rm -rf -- "$said"
}

# How many checks checks_side_by_side runs at once: the cores the driver's
# allotment granted the stage (ATOMOS_CI_JOB_CORES), which it plans beside the
# run's other jobs, where this does not say fewer -- its own planted checks,
# one at a time.
CHECKS_AT_ONCE=""

# The checks $@ of a stage, side by side (Q-546, measurement 0133): each a
# function that reads the tree, said apart from the others' and counted as
# the stage counts it -- most of them a few seconds of one core, which one
# after another were three minutes of a build VM of 64. Each runs in a
# subshell of its own (run_check_apart), as many at once as the stage was
# granted cores; then each is said, in the order given, and its findings and skips
# are the stage's. The skip list's breaker is asked once, before any runs
# (skip_breaker_asked_once). A check sets nothing another reads: what a
# check needs, it works out itself.
checks_side_by_side() {
    local said check index=0 at_once ended
    local -A checking=()
    at_once="${CHECKS_AT_ONCE:-${ATOMOS_CI_JOB_CORES:-$(nproc)}}"
    said="$(mktemp -d)"
    # An interrupt ends the checks still running and their files, then this
    # shell by the same signal, as it would have ended it.
    local signal
    for signal in INT TERM HUP; do
        # shellcheck disable=SC2064 # this call's files, fixed as it starts
        trap "trap - $signal; checks_ended \"$said\"; kill -$signal \$BASHPID" "$signal"
    done
    skip_breaker_asked_once
    for check in "$@"; do
        # Waited for by their own numbers: the run's other children -- the
        # holder of the build directories -- end only with the run.
        while [ "${#checking[@]}" -ge "$at_once" ]; do
            ended=""
            wait -n -p ended "${!checking[@]}"
            [ -n "$ended" ] && unset 'checking[$ended]'
        done
        run_check_apart "$check" "$said/$index" &
        checking[$!]=1
        index=$((index + 1))
    done
    [ "${#checking[@]}" -eq 0 ] || wait "${!checking[@]}"
    trap - INT TERM HUP
    local findings skips reason
    index=0
    for check in "$@"; do
        # On standard error, where its failures always were.
        cat -- "$said/$index.said" >&2
        # The stage's counts, which the checks' subshells left as they were.
        # shellcheck disable=SC2031
        if read -r findings skips 2>/dev/null <"$said/$index.counts"; then
            FINDINGS=$((FINDINGS + findings))
            STAGE_SKIPS=$((STAGE_SKIPS + skips))
            if [ -f "$said/$index.skips" ]; then
                while IFS= read -r reason; do
                    SKIP_REASONS+=("$reason")
                done <"$said/$index.skips"
            fi
        else
            fail "$check ended before it said what it found"
        fi
        index=$((index + 1))
    done
    rm -rf -- "$said"
}

# The check $1 in a subshell of its own, with counts of its own, which
# $2.counts keeps -- its findings and skips -- and $2.skips the reasons of
# its skips: what it said, its output and its errors, in $2.said, in the
# order it said them, so that a failure stays beside the notes it came
# between. Held in the positional parameters, which no function the check
# calls can change: a local variable of this function is any of theirs
# that assigns its name undeclared (`file`, in fifteen checks).
run_check_apart() {
    # shellcheck disable=SC2030
    (
        FINDINGS=0
        STAGE_SKIPS=0
        SKIP_REASONS=()
        "$1"
        printf '%s %s\n' "$FINDINGS" "$STAGE_SKIPS" >"$2.counts"
        if [ ${#SKIP_REASONS[@]} -gt 0 ]; then
            printf '%s\n' "${SKIP_REASONS[@]}" >"$2.skips"
        fi
    ) >"$2.said" 2>&1
}

# How a stage's checks run side by side (checks_side_by_side, decision 0144),
# held to planted checks before the stage relies on it: what a check said
# shown whole and in the order it said it -- a failure beside the notes it
# came between -- each check's findings and skips the stage's, and the skip
# list's breaker, which planted here cannot fail, asked once for the stage,
# not once a check: one finding for one cause.
check_side_by_side() {
    ask_breakers check_side_by_side || return
    local list said order found="$FINDINGS"
    list="$(mktemp)" || { fail "checks run side by side: mktemp failed"; return; }
    printf 'planted: *\tthe planted checks skip on purpose\n' >"$list"
    said="$(
        # Its own breakers' runs ask the skip list's breaker all the same.
        unset ASKING_BREAKER
        # One at a time: the second waits for the first.
        CHECKS_AT_ONCE=1
        SKIPS_ALLOWED="$list"
        SKIP_BREAKER_ASKED=0
        FINDINGS=0
        STAGE_SKIPS=0
        SKIP_REASONS=()
        breaker_skip_unlisted() { :; }
        planted_first() {
            note "first: before"
            fail "first: found"
            action "first: mend"
            note "first: after"
            skip "planted: first"
        }
        # A check that assigns, undeclared, the names a runner of checks
        # would hold where it is said and counted, as fifteen checks do.
        planted_second() {
            note "second: before"
            skip "planted: second"
            # shellcheck disable=SC2034
            file=elsewhere check=another said=nothing index=9
        }
        checks_side_by_side planted_first planted_second 2>&1
        printf 'counted %s %s %s\n' "$FINDINGS" "$STAGE_SKIPS" "${#SKIP_REASONS[@]}"
    )"
    rm -f -- "$list"
    said="$(sed -E 's/\x1b\[[0-9;]*m//g' <<<"$said")"
    order="$(grep -oE '(FAIL|SKIP)?  *(→ )?(first|second): [a-z]+' <<<"$said" | sed -E 's/^ +//; s/  +/ /g' | paste -sd'|')"
    [ "$order" = "first: before|FAIL first: found|→ first: mend|first: after|second: before" ] \
        || fail "checks run side by side: checks_side_by_side said a check's failure apart from the notes around it: $order"
    local asked
    asked="$(grep -c 'skip cannot fail' <<<"$said")"
    [ "$asked" -eq 1 ] \
        || fail "checks run side by side: the skip list's breaker, broken, was said $asked times in one stage, not once"
    grep -qx 'counted 2 2 2' <<<"$said" \
        || fail "checks run side by side: the planted checks were counted as $(grep '^counted' <<<"$said"), not 2 findings and 2 skips"
    # An interrupt ends the checks still running, with what each started.
    local waiting running pid
    waiting="$(mktemp)" || { fail "checks run side by side: mktemp failed"; return; }
    (
        SKIP_BREAKER_ASKED=1
        planted_waiting() {
            sleep 60 &
            printf '%s\n' "$!" >"$waiting"
            wait
        }
        checks_side_by_side planted_waiting >/dev/null 2>&1
    ) &
    running=$!
    for _ in $(seq 300); do [ -s "$waiting" ] && break; sleep 0.1; done
    kill -TERM "$running" 2>/dev/null
    wait "$running" 2>/dev/null
    pid="$(cat -- "$waiting")"
    for _ in $(seq 50); do [ -n "$pid" ] && [ -e "/proc/$pid" ] || break; sleep 0.1; done
    if [ -z "$pid" ] || [ -e "/proc/$pid" ]; then
        fail "checks run side by side: an interrupt of the stage left a check's process running"
        [ -n "$pid" ] && kill -KILL "$pid" 2>/dev/null
    fi
    rm -f -- "$waiting"
    [ "$FINDINGS" -ne "$found" ] \
        || note "checks run side by side: said in order and counted, the skip list's breaker asked once"
}

# check_side_by_side's breakers: a check's errors said after its output, a
# check's counts written where a name the check assigned points, the checks
# left running by an interrupt, and the skip list's breaker asked by every
# check that skips.
breaker_side_by_side_apart() {
    run_check_apart() {
        (
            FINDINGS=0
            STAGE_SKIPS=0
            SKIP_REASONS=()
            "$1"
            printf '%s %s\n' "$FINDINGS" "$STAGE_SKIPS" >"$2.counts"
            [ ${#SKIP_REASONS[@]} -eq 0 ] || printf '%s\n' "${SKIP_REASONS[@]}" >"$2.skips"
        ) >"$2.said" 2>"$2.errors"
        cat -- "$2.errors" >>"$2.said"
    }
    check_side_by_side
}
breaker_side_by_side_clobbered() {
    run_check_apart() {
        local check="$1" file="$2"
        (
            FINDINGS=0
            STAGE_SKIPS=0
            SKIP_REASONS=()
            "$check"
            printf '%s %s\n' "$FINDINGS" "$STAGE_SKIPS" >"$file.counts"
            [ ${#SKIP_REASONS[@]} -eq 0 ] || printf '%s\n' "${SKIP_REASONS[@]}" >"$file.skips"
        ) >"$file.said" 2>&1
    }
    check_side_by_side
}
breaker_side_by_side_left_running() {
    checks_ended() { rm -rf -- "$1"; }
    check_side_by_side
}
breaker_side_by_side_asked_each() {
    skip_breaker_asked_once() { ask_breakers skip; }
    check_side_by_side
}

stage_contract() {
    checks_side_by_side \
        check_property_cases \
        check_executables_written_apart \
        check_released_ports \
        check_bounded_programs \
        check_machine_tests \
        check_one_hypervisor_command_line \
        check_one_power_writer \
        check_no_configuration_from_code \
        check_modules_resolve_nothing \
        check_modules_leave_the_record \
        check_test_steps \
        check_left_out_handed \
        check_coverage_kept \
        check_side_by_side \
        check_readme \
        check_breaker_list \
        check_skips_allowed \
        check_host_tools
    # And the fuzz stage's: its seeds' measure and its verdict on AFL's runs.
    fuzz_seeds breakers
}

# §8, the owner's of 2026-12-17: the README, the repository's front door,
# kept current. ci/readme.py holds what reads the tree -- every path it
# names there, the steps a new Debian 13 runs (the release tier's readme
# stage runs them), the clone from the workspace's repository, and its
# status table to the roadmap's share done -- and asks itself its FIXED
# cases first; atomos-cli's tests/readme.rs holds every atomos command it
# shows to the command line's own grammar, and its build step to the one
# entry point a release's programs are built by. Its links are the docs
# stage's, as every page's.
check_readme() {
    have_python "the README" || return
    local found
    if ! found="$(python3 -I "$REPO_ROOT/ci/readme.py" check "$REPO_ROOT")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "the README's check: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the README could not be read: ci/readme.py failed (§8)"
        action "its FIXED cases say what it must answer; mend the reading, not the case"
        return
    fi
    local where counted=""
    while IFS= read -r where; do
        [ -z "$where" ] && continue
        if [[ "$where" == "inspected "* ]]; then
            counted="${where#inspected }"
            continue
        fi
        fail "$where (§8)"
        action "the README says what the tree is: mend the README, or the tree it names"
    done <<<"$found"
    note "the README: $counted"
    cargo_test_step --nothing-fails "the README's commands, held to the grammar" "no command was held" \
        cargo test -p atomos-cli --test readme
}

# ---------------------------------------------------------------------------
# Stage: clippy — §10
# ---------------------------------------------------------------------------

stage_clippy() {
    # --all-features, because a test behind a feature is a test that is not
    # compiled and therefore not linted. The acceptance tests live behind one.
    # The owner table's three lints are given their level last (§7a rule
    # 17): Clippy's own arguments come after every manifest's [lints], the
    # workspace's lints and rustflags, so none of them lowers a refusal.
    # Each pass goes on past a crate with findings (--keep-going), so that
    # one run names every crate's: a pass that stopped at the first left the
    # others' unread until the next round (two rounds lost so, 2026-12-27).
    # And each of the three passes runs to its end whatever the one before
    # found, the stage failing once after the last: none of them needs
    # another's, and a stage that stopped at the workspace's findings left
    # the fuzz targets' unread -- a target that no longer compiled landed
    # behind a red of the workspace (2026-12-30). A green run runs all three
    # as it did.
    ask_breakers stage_clippy || return
    local refusals=(-D clippy::disallowed_methods -D clippy::disallowed_types
        -D clippy::disallowed_macros) status=0
    cargo_step "cargo clippy" cargo \
        cargo clippy --keep-going --locked --workspace --all-targets --all-features \
        -- -D warnings -D clippy::pedantic "${refusals[@]}" || status=1
    # No unwrap and no expect outside the tests (CONTRIBUTING.md §6): a
    # crate root sets no lint level but §3's (C-FORM-2, decision 0286), so
    # one more pass over the product's code alone denies both -- every
    # library and program, compiled without its tests, the two test kits
    # excepted (the desktop's depends on the other, which a dependency's
    # pass would lint). The lint stage's rule of §6 refuses a lift of
    # either, which would outrank this command line. Its lints are its own,
    # which clippy writes into every crate's fingerprint: in a directory of
    # its own, so that neither pass checks every crate again after the
    # other (stage2order, roadmap M0.344); the plan names it
    # (atomos_ci::plan::CLIPPY_PRODUCT).
    cargo_step "cargo clippy, the product's code" cargo \
        cargo clippy --keep-going --locked --workspace --lib --bins --all-features \
        --exclude atomos-testkit --exclude atomos-desktop-testkit \
        --target-dir "$REPO_ROOT/target/clippy-product" \
        -- -D clippy::unwrap_used -D clippy::expect_used || status=1
    # fuzz/ is no member of the workspace, and its targets are held to the
    # owner table's refusals alone (§3, §7a rule 17), the workspace's other
    # lints being the crates' they exercise; a grant that lifts nothing any
    # more fails as in the workspace. It lints the configuration AFL builds
    # (`--cfg fuzzing`, as `cargo afl build` sets it), where AFL's loop is
    # compiled: the owner table refuses it outside the harness (C-FUZZ-1).
    # The configuration is given by --config, which Cargo joins to
    # .cargo/config.toml's rustflags; RUSTFLAGS would be taken alone, and
    # the targets linted for the oldest x86-64, not the baseline (decision
    # 0301; atomos-hardware refuses such a build, C-PROCESSOR-2). Its flags
    # are cargo's fingerprint of every crate: in a directory of clippy's
    # own below the target directory, which the plan names
    # (atomos_ci::plan::CLIPPY_FUZZ), not in the replay's, fuzz/target,
    # which builds the fuzz workspace without them.
    if [ -f "$REPO_ROOT/fuzz/Cargo.toml" ]; then
        cargo_step "cargo clippy (fuzz)" cargo \
            cargo clippy --keep-going --locked --manifest-path "$REPO_ROOT/fuzz/Cargo.toml" --all-targets \
            --config 'target.x86_64-unknown-linux-gnu.rustflags=["--cfg", "fuzzing"]' \
            --target-dir "$REPO_ROOT/target/clippy-fuzz" \
            -- -A clippy::all -A clippy::pedantic "${refusals[@]}" \
            -D unfulfilled_lint_expectations || status=1
    fi
    return "$status"
}

# Clippy's breaker: a workspace of its own whose two crates each hold a
# finding, neither depending on the other, built one at a time and on no
# jobserver of the run's -- so that a pass that stops at its first crate's
# findings never starts the other's. Each of its two rows asks one crate's
# findings named.
breaker_clippy_each_crate() {
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$1/"
    printf '[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n' >"$1/Cargo.toml"
    # A workspace of its own, its crates flat whatever the repository's
    # layout: every path of it is written as its folder of crates, held in
    # a variable, and a name -- never as `crates/<name>`, which the
    # repository's move reads as one of its own crates and moves.
    local members="$1/crates" crate
    for crate in atomos-a atomos-b; do
        mkdir -p "$members/$crate/src"
        printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2024"\n' "$crate" \
            >"$members/$crate/Cargo.toml"
        printf '//! A crate.\n\n/// A finding: a variable never read.\npub fn found() {\n    let unread = 1;\n}\n' \
            >"$members/$crate/src/lib.rs"
    done
    # Its lock, as cargo writes it for two crates of no dependency: the
    # stage's clippy takes --locked, as every cargo invocation does (§10).
    printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = "atomos-a"\nversion = "0.0.0"\n\n[[package]]\nname = "atomos-b"\nversion = "0.0.0"\n' \
        >"$1/Cargo.lock"
    unset MAKEFLAGS MFLAGS CARGO_MAKEFLAGS
    CARGO_BUILD_JOBS=1 stage_clippy
}

# Its breaker of the passes: the workspace's one crate holds a finding of
# the first pass, and fuzz/ a target that does not compile -- so that a
# stage that stops at the first pass's findings never names the fuzz
# targets'. Its two rows ask both reds named.
breaker_clippy_each_pass() {
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$1/"
    printf '[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n' >"$1/Cargo.toml"
    # The crate's path held as its folder and a name, as
    # breaker_clippy_each_crate holds its own.
    local members="$1/crates" fuzz="$1/fuzz"
    mkdir -p "$members/atomos-a/src" "$fuzz/src"
    printf '[package]\nname = "atomos-a"\nversion = "0.0.0"\nedition = "2024"\n' \
        >"$members/atomos-a/Cargo.toml"
    printf '//! A crate.\n\n/// A finding: a variable never read.\npub fn found() {\n    let unread = 1;\n}\n' \
        >"$members/atomos-a/src/lib.rs"
    printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = "atomos-a"\nversion = "0.0.0"\n' \
        >"$1/Cargo.lock"
    # The fuzz workspace: no member of the other, a program that does not
    # compile.
    printf '[package]\nname = "atomos-fuzz"\nversion = "0.0.0"\nedition = "2024"\n\n[workspace]\n' \
        >"$fuzz/Cargo.toml"
    printf '//! A fuzz target.\n\nfn main() {\n    let _: u8 = "no number";\n}\n' >"$fuzz/src/main.rs"
    printf '# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = "atomos-fuzz"\nversion = "0.0.0"\n' \
        >"$fuzz/Cargo.lock"
    unset MAKEFLAGS MFLAGS CARGO_MAKEFLAGS
    CARGO_BUILD_JOBS=1 stage_clippy
}

# ---------------------------------------------------------------------------
# Stage: deps — the adopted code, until it is ported
# ---------------------------------------------------------------------------

# Adopted code (decision 0125, changed 2026-12-22 and 2026-12-24): another
# project's code taken into a crate of atomos's own, held to the whole
# standard and compatible with nothing upstream -- but watched, so that a fix
# upstream makes is never missed. What it follows is declared in the
# adopting crate's manifest; that the declaration, its ATTRIBUTION.md and
# the files ci/adopted/ keeps agree is stage 1's conformance rule C-ORIGIN-1
# (atomos-conformance's origin), and a new upstream release no failure of
# the tree: the upstream watch, a scheduled job outside the stages
# (crates/atomos-ci/src/watch/), makes it a dated work item. The driver's own job (crates/atomos-ci/src/adopted.rs,
# decision 0200) judges, offline, the advisories against the versions
# followed (decision 0125 §6, changed 2026-12-22), read from the run's
# advisory snapshot by cargo
# audit, offline: --no-fetch reads the copy as it is, and a version followed
# that upstream yanked is read from crates.io's index entries the snapshot's
# refresh keeps (atomos_ci::snapshot::adopted) -- the same verdict for the
# same snapshot on any day; the watch makes it an urgent work item besides. A vulnerability or an unsound
# advisory fails at once, unless a row of ci/adopted-advisories.tsv says how
# it was read and holds: its fix taken over in a commit of this history that
# changes the adopting crate, or its file not among those the crate follows.
# An unmaintained advisory or a notice is said, not failed: adopted code is
# atomos's own and maintained here. What the snapshot cannot judge -- all of
# it where no snapshot is current, the yanked versions of a crate whose
# index entry it does not keep -- is the driver's `adopted unjudged` to
# name, crate by crate, and a skip: never a pass (the coordinator,
# 2026-12-23). The tool is asked for before the breakers, which without it
# could only say that the check cannot fail.
check_adopted_advisories() {
    if ! command -v cargo-audit >/dev/null 2>&1; then
        skip "cargo audit (the versions adopted code follows): cargo-audit is not installed"
        return
    fi
    ask_breakers check_adopted_advisories || return
    local said status=0 revision lock report home index
    if [ -z "$ADVISORY_DB" ]; then
        said="$("$ATOMOS_CI_DRIVER" adopted unjudged "$REPO_ROOT")" || status=$?
        adopted_findings unjudged "$status" "$said" ""
        return
    fi
    if revision="$(git -C "$ADVISORY_DB" log -1 --format='%H of %cs' 2>/dev/null)"; then
        note "the advisories against adopted code read from $ADVISORY_DB at $revision"
    else
        note "the advisories against adopted code read from $ADVISORY_DB, no Git checkout: its revision unknown"
    fi
    lock="$(mktemp)"
    report="$(mktemp)"
    if "$ATOMOS_CI_DRIVER" adopted lock "$REPO_ROOT" >"$lock"; then
        # The yanked check reads crates.io's index entries of these crates,
        # which no fetch of the workspace's brings: those the snapshot's
        # refresh keeps (atomos-index), linked into a cargo home of this
        # run's own, where cargo audit takes its lock -- read-only, the same
        # for every user of the machine.
        home="$(mktemp -d)"
        index="${ADVISORY_DB%/*}/atomos-index/registry"
        [ -d "$index" ] && ln -s "$index" "$home/registry"
        said="$("$ATOMOS_CI_DRIVER" adopted unjudged "$REPO_ROOT" "$index")" || status=$?
        adopted_findings unjudged "$status" "$said" ""
        status=0
        # Its exit says only whether it found any, and its error goes above:
        # what it found, and a report it could not write, the driver reads.
        # Bounded: it reads a directory of some thousand files and asks
        # nothing of the network, in about a second.
        CARGO_HOME="$home" timeout 600 cargo audit --db "$ADVISORY_DB" --no-fetch --deny warnings --json \
            --file "$lock" >"$report" || true
        rm -rf -- "$home"
        said="$("$ATOMOS_CI_DRIVER" adopted advisories "$REPO_ROOT" "$report")" || status=$?
        adopted_findings advisories "$status" "$said" \
            "take the advisory's fix over into the adopting crate and follow a patched release (its manifest's [[package.metadata.atomos.origin.upstream]] and ci/adopted/<upstream>.sha256), or record in ci/adopted-advisories.tsv the commit that took the fix over or the upstream file the crate does not follow"
    else
        fail "the driver's adopted lock could not write the versions adopted code follows (decision 0125); its error is above"
    fi
    rm -f -- "$lock" "$report"
}

# What the driver's `adopted <mode>` said, exiting <status>: each FAIL line a
# finding with <action>, each NOTE a note, each SKIP a skip. 1 is findings said; anything else
# but 0 -- a record or a report it could not read, a usage error -- is a job
# that could not judge, and a 1 with no FAIL line is no pass either.
adopted_findings() {
    local mode="$1" status="$2" said="$3" act="$4" kind text
    if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
        fail "the driver's adopted $mode could not read what it judges (exit $status; decision 0125); its error is above"
        return
    fi
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            FAIL) fail "$text (decision 0125)"; action "$act" ;;
            NOTE) note "$text" ;;
            SKIP) skip "$text" ;;
        esac
    done <<<"$said"
    if [ "$status" -eq 1 ] && ! grep -q '^FAIL' <<<"$said"; then
        fail "the driver's adopted $mode ended in failure and said no finding (decision 0125)"
    fi
}

# The adopted-code breakers' tree: crates/atomos-a adopting src/a.rs of a
# crate named upstream, at 1.0.0, declared in its manifest, with <rows> as
# ci/adopted-advisories.tsv's lines, and the run's advisory snapshot a
# directory of the tree's own, holding <advisory>'s text as
# crates/upstream/RUSTSEC-2099-0001.md where one is given. The toolchain's
# file, so that cargo is the pinned one.
adopted_breakers_tree() {
    local root="$1" advisory="${2:-}" rows="${3:-}"
    mkdir -p "$root/ci/adopted" "$root/crates/atomos-a" "$root/advisory-db/crates/upstream"
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$root/"
    printf '[package]\nname = "atomos-a"\n\n[package.metadata.atomos.origin]\nkind = "adopted"\n\n[[package.metadata.atomos.origin.upstream]]\nchecksum = "%064d"\nfollows = "1.0.0"\nlicence = "MIT"\nname = "upstream"\nsource = "crates.io"\nversion = "1.0.0"\n' 0 >"$root/crates/atomos-a/Cargo.toml"
    printf '%064d  src/a.rs\n' 1 >"$root/ci/adopted/upstream.sha256"
    printf '# kind: data\n# columns:\tadvisory\tcrate\tread\tkind\tupstream\tcommit\twhy\n%s' "$rows" >"$root/ci/adopted-advisories.tsv"
    [ -z "$advisory" ] || printf '%s\n' "$advisory" >"$root/advisory-db/crates/upstream/RUSTSEC-2099-0001.md"
    ADVISORY_DB="$root/advisory-db"
}
# The planted advisory: a vulnerability of upstream before 1.0.1.
ADOPTED_PLANTED_ADVISORY='```toml
[advisory]
id = "RUSTSEC-2099-0001"
package = "upstream"
date = "2026-12-22"
url = "https://rustsec.org/"

[versions]
patched = [">= 1.0.1"]
```

# A planted advisory'
# An advisory against the version followed, in the snapshot the stage read
# -- offline, the record otherwise whole.
breaker_adopted_advisory() {
    adopted_breakers_tree "$1" "$ADOPTED_PLANTED_ADVISORY"
    check_adopted_advisories
}
# No advisory database where the snapshot says: the advisories could not be
# read, which is no pass.
breaker_adopted_no_database() {
    adopted_breakers_tree "$1"
    rm -r -- "$1/advisory-db"
    check_adopted_advisories
}
# A row that says the fix was taken over in a commit this history does not
# hold: no ignore by a row's word alone.
breaker_adopted_row_unlanded() {
    adopted_breakers_tree "$1" "$ADOPTED_PLANTED_ADVISORY" \
        $'RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\ttaken\t1.0.1\t0123456789abcdef0123456789abcdef01234567\tthe length checked as 1.0.1 does\n'
    check_adopted_advisories
}
# A row that says the advisory's file is not in the copy, naming a file the
# crate follows.
breaker_adopted_row_followed() {
    adopted_breakers_tree "$1" "$ADOPTED_PLANTED_ADVISORY" \
        $'RUSTSEC-2099-0001\tcrates/atomos-a\t2026-12-22\tabsent\tsrc/a.rs\t-\tthe trim left the function out\n'
    check_adopted_advisories
}

# The local advisory snapshot the adopted code's audit reads (Q-625, the
# owner's CI question 3): the driver judges it before the run's first job,
# refreshes it first in the release tier, and hands the copy over in
# ATOMOS_CI_ADVISORY_DB where it is current (atomos_ci::snapshot); none,
# and the audit does not run, the deps stage's own audit job saying why.
ADVISORY_DB="${ATOMOS_CI_ADVISORY_DB:-}"

# The deps stage is the driver's (atomos_ci::deps, decision 0200's slice
# CI-4); the advisories against adopted code, judged offline by the driver's
# own `adopted` job (decision 0125 §6), are asked from here.
stage_deps() {
    check_adopted_advisories
}

# The breakers of the checks that read a place the tree may move (D8): each
# over a tree without it, where it once passed in silence.
breaker_manual_moved() {
    check_manual
}
# The browser's check over a build that is not where it looks: it once
# looked only where a directory was, and passed in silence where none was
# (the review of 2026-12-21, finding 4).
breaker_manual_browser_unbuilt() {
    check_manual_in_a_browser "$1/target/manual/check/first" "$(date +%s)"
}
# And over a build an earlier run left, where this run's check built
# nothing -- cargo skipped, say: it once measured that build as this one's.
breaker_manual_browser_stale() {
    mkdir -p "$1/target/manual/check/first"
    touch -d @1 "$1/target/manual/check/first/.atomos-manual-build"
    check_manual_in_a_browser "$1/target/manual/check/first" "$(date +%s)"
}

# Vale on the text under <directory> -- a path from manual/, where its
# configuration is -- every warning a finding, as the docs stage's
# docs/style job of the driver says (atomos_ci::style);
# <said> is said where there is none.
manual_style_of() {
    local directory="$1" said_clean="$2"
    [ -f "$REPO_ROOT/manual/.vale.ini" ] || { missing manual/.vale.ini "the manual style's check"; return; }
    if ! command -v vale >/dev/null 2>&1; then
        skip "the manual's style: Vale is not installed"
        action "bash ci/install-vale.sh ~/.local (or /usr/local, as ci/host-setup.sh does)"
        return
    fi
    local pinned found
    pinned="$(sed -n 's/^VERSION=//p' "$REPO_ROOT/ci/install-vale.sh")"
    found="$(vale --version)"
    if [ "$found" != "vale version $pinned" ]; then
        fail "the manual's style: $found, and ci/install-vale.sh pins $pinned (§8a)"
        action "bash ci/install-vale.sh ~/.local"
        return
    fi
    local said status
    said="$(cd "$REPO_ROOT/manual" && vale --config .vale.ini --minAlertLevel=warning --output line --no-exit "$directory" 2>&1)"
    status=$?
    if [ "$status" -ne 0 ]; then
        fail "the manual's style: Vale did not run: $said (§8a)"
        return
    fi
    if [ -z "$said" ]; then
        note "$said_clean"
        return
    fi
    local line
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        fail "manual/$line (§8a)"
    done <<<"$said"
    action "write it as the rule asks -- in the help of the command, where the page is generated from it -- or, where the rule is wrong for the manual, change manual/.vale.ini or manual/terminology.yaml and say why there"
}

# The documentation built (stage 2): rustdoc without a warning, every
# documented example read by the atomos just built, every transcript run again.
stage_docbuild() {
    check_documented_examples
    check_documented_transcripts
    check_revision_statement
    check_version_identity
    check_manual

    # Warnings denied by --config, which Cargo joins to the configuration's
    # rustdocflags, not by RUSTDOCFLAGS, which Cargo would take alone: rustdoc
    # would then compile for the oldest x86-64, not the baseline (decision
    # 0301; atomos-hardware refuses such a build, C-PROCESSOR-2).
    cargo_step "cargo doc" cargo cargo doc --workspace --no-deps \
        --config 'target.x86_64-unknown-linux-gnu.rustdocflags=["-Dwarnings"]'
}

# §8a: the manual's diagrams drawn by Graphviz (decision 0087); then the
# manual built twice, the second time from a copy of its sources
# elsewhere, and the same to the byte and the mode; every page in its shape,
# every link in it followed, every command and option of the grammar with its
# page; the pages the build generates read by Vale; then
# every example a page shows run or read, by the one reader of its blocks.
check_manual() {
    ask_breakers check_manual || return
    [ -f "$REPO_ROOT/manual/book.toml" ] || { missing manual/book.toml "the manual's check"; return; }
    # The target directory as cargo states it -- the configuration may have
    # put it anywhere -- given to the task as CARGO_TARGET_DIR, so that it
    # writes where this stage reads, whatever cargo's layout below it.
    local target
    if ! target="$(cargo metadata --format-version 1 --no-deps --offline 2>/dev/null \
        | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"; then
        fail "the manual: cargo metadata names no target directory (§8a)"
        return
    fi
    # The diagrams, drawn by Graphviz where the task reads them: a program
    # of its own, which the CI scripting runs and the task never does (§3,
    # decision 0087). Without Graphviz the manual cannot be built whole, and
    # that is a failure, not a skip.
    if ! command -v dot >/dev/null 2>&1; then
        fail "the manual's diagrams: Graphviz is not installed (§8a, decision 0087)"
        action "apt install graphviz, as ci/host-setup.sh does"
        return
    fi
    if ! nice -n 19 "$REPO_ROOT/ci/manual-diagrams.sh" "$target"; then
        fail "the manual's diagrams do not draw (§8a, decision 0087)"
        action "each source Graphviz refused or warned about is named above; mend it in manual/diagrams/"
        return
    fi
    # The browser looks at what the check built, and only once it did: a
    # step skipped returns as one passed, and a build left by an earlier
    # run is refused by its time.
    local since
    since="$(date +%s)"
    if cargo_step "the manual, checked" cargo \
        env CARGO_TARGET_DIR="$target" nice -n 19 cargo xtask manual check; then
        check_manual_in_a_browser "$target/manual/check/first" "$since"
    fi
    # What the build generates -- the command reference from the program's
    # help, the glossary from the terminology -- is the manual's prose as
    # much as src/ is, and `check` wrote it under that target directory.
    if [ -d "$target/manual/check/generated" ]; then
        manual_style_of "$target/manual/check/generated" \
            "every page the manual's build generates reads in its style"
    else
        fail "the manual's generated pages: not where cargo xtask manual check writes them (§8a)"
    fi
    cargo_test_step --nothing-fails "the manual's examples" "no example was run or read" \
        cargo test -p atomos-cli --test manual
    # The website (§8b), built with the manual `check` built above -- its
    # first build, copied rather than built a third time -- and dated by the
    # revision this run stated. The build checks its own output: every link
    # and anchor followed as the manual's are, nothing loaded from another
    # site, every asset loaded, each page's headings, title, description,
    # canonical address, images' text and links' words. No --draft: a
    # figure not measured yet fails it, as it would fail a publication.
    cargo_step "the website, built and its output checked" cargo \
        env CARGO_TARGET_DIR="$target" nice -n 19 cargo xtask site build --into "$target/site/check" \
            --manual "$target/manual/check/first" --date "$ATOMOS_COMMIT_DATE"
}

# What atomos adds to mdBook's theme, seen in a browser (Q-503), in the
# manual `cargo xtask manual check` built into <directory> at or after
# <since>, seconds since the epoch, as its mark's time says: the width by
# mdBook's one variable, nothing under the page-turn arrows with the search
# open, in each of the five themes and without scripts, and every label of
# a diagram within its box.
# Chromium is the CI scripting's, as Graphviz is (§3); without it, or
# without the build, the manual is not checked whole, and that is a
# failure, not a skip.
check_manual_in_a_browser() {
    ask_breakers check_manual_in_a_browser || return
    local built="$1" since="$2" marked
    marked="$(stat -c %Y "$built/.atomos-manual-build" 2>/dev/null || echo 0)"
    if [ ! -d "$built" ]; then
        missing "$(rel "$built")" "the manual's check in a browser"
    elif [ "$marked" -lt "$since" ]; then
        fail "the manual's check in a browser: $(rel "$built") was built before this run's check, which built nothing (§8a)"
        action "its build is not measured as this one's; the check's own failure or skip is above"
    elif ! command -v chromium >/dev/null 2>&1; then
        fail "the manual's width and diagrams: Chromium is not installed (§8a, Q-503)"
        action "apt install chromium, as ci/host-setup.sh does"
    elif nice -n 19 timeout 900 python3 -I "$REPO_ROOT/ci/manual-layout.py" "$built"; then
        note "the manual's width, arrows and diagrams held in a browser"
    else
        fail "the manual's width, arrows or diagrams do not hold in a browser (§8a, Q-503)"
        action "each view that broke is named above; mend manual/theme/ or the diagram"
    fi
}

# §8: an example that goes stale fails the build.
#
# The YAML blocks are checked by running them through the check step. This does
# the other half: a block that shows a command and its output is run, and what
# it shows has to be what comes out. A number in a transcript drifts as
# silently as prose does -- the expectation count in docs/cli.md sat at 21
# while the real one was 79 -- and unlike prose it looks like evidence.
#
# atomos-cli's tests/documented.rs runs them: each transcript of a page
# outside manual/ whose commands read nothing but files, read by the reader of
# the manual's transcripts and held by the one rule both follow,
# atomos_testkit::transcript (decision 0087). One that builds, boots or
# writes is named in its output, never a silent count; one that is to be run
# and cannot be -- a file it names is nowhere -- fails.
check_documented_transcripts() {
    cargo_test_step --nothing-fails "the documentation's transcripts" "no transcript was run" \
        cargo test -p atomos-cli --test documented
}

# Decision 0068: every atomos program says the exact version and commit it
# was built from, and a release is held to one pattern, ci/release-identity.ere,
# which the release step reads too -- one pattern in one place. Every program
# that answers --version is built and asked, and what each says is held to
# the revision this run stated (the driver, by ci/revision.py), and that revision held
# to Git: ci/revision.py, asked again now, states the same -- the tree did
# not change under the run -- its commit is `git rev-parse HEAD`, its day
# the commit's at UTC, and it is -dirty exactly where `git status` sees
# anything, Git reading the repository's own configuration alone (no
# core.excludesFile, core.autocrlf or core.checkStat of the machine's or
# the user's). ci/revision.py is stricter than `git status` where a clone's
# own configuration weakens Git's comparison (its breakers show each way);
# in such a clone the two part, and the check fails rather than passes.
# Then the pattern itself: the line a clean build of each says matches it,
# and neither a dirty build's nor an unknown one's does. And what the build
# script of atomos-version tells Cargo it depends on: the two variables of
# the statement and nothing else -- no file of the working tree, so that an
# edit to one builds no program anew -- read from the output Cargo keeps of
# its last run.
#
# The programs asked are the ones the Debian package ships, the command line
# and the programs beside it (the release set, ci/release-flags.sh's
# release_set), but
# those that take no --version -- each named here with why, and held to be
# on the list.
check_version_identity() {
    local pattern="$REPO_ROOT/ci/release-identity.ere"
    # Shipped, and asked nothing: PID 1's arguments are the kernel's, and it
    # never exits; it says the same line as the first it writes to the
    # journal (atomos-init's identity()).
    local -A unasked=([atomos-init]="PID 1, whose arguments are the kernel's")
    local -A package_of=()
    # shellcheck source=ci/release-flags.sh
    . "$PIPELINE_ROOT/ci/release-flags.sh"
    local listed shipped="" package program kind programs=() packages=()
    if ! listed="$(release_set "$REPO_ROOT")"; then
        fail "version identity: the programs a release ships could not be read from the release set (crates/atomos-epoch/data/release-set.tsv, above)"
        return
    fi
    while read -r package program _ kind _; do
        case "$kind" in command-line | beside) shipped+="$package $program"$'\n' ;; esac
    done <<<"$listed"
    for program in "${!unasked[@]}"; do
        if ! grep -qx "[^ ]* $program" <<<"$shipped"; then
            fail "version identity: $program is left unasked (${unasked[$program]}), and no release ships it"
            action "take it out of check_version_identity's unasked programs"
            return
        fi
    done
    while read -r package program; do
        [ -z "$program" ] || [ -n "${unasked[$program]:-}" ] && continue
        programs+=("$program")
        packages+=(-p "$package")
        package_of[$program]="$package"
    done <<<"$shipped"
    if [ -z "${ATOMOS_COMMIT:-}" ] || [ -z "${ATOMOS_COMMIT_DATE:-}" ]; then
        fail "version identity: the run stated no revision (the driver states it by ci/revision.py, decision 0068)"
        return
    fi
    local built
    if ! built="$(cargo build --quiet --message-format=json "${packages[@]}" 2>&1)"; then
        fail "version identity: the programs that say their version did not build"
        note "$(grep -v '^{' <<<"$built" | tail -n 20)"
        return
    fi
    local commit day version dirty="" said expected wrong=0
    # Asked again: it refuses where the tree no longer is what was stated.
    if ! python3 -I "$REPO_ROOT/ci/revision.py" "$REPO_ROOT" >/dev/null; then
        fail "version identity: ci/revision.py, asked again, does not state $ATOMOS_COMMIT of $ATOMOS_COMMIT_DATE; it says why above"
        action "the tree changed under the run: run it again on a tree nobody writes to"
        return
    fi
    commit="$(git -C "$REPO_ROOT" rev-parse --verify --quiet HEAD)"
    day="$(TZ=UTC git -C "$REPO_ROOT" log -1 --no-show-signature --format=%cd --date=format-local:%Y-%m-%d HEAD)"
    version="$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' "$REPO_ROOT/Cargo.toml")"
    # Without writing the index: what is read here is only read.
    if [ -n "$(GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$REPO_ROOT" -c core.excludesFile=/dev/null --no-optional-locks status --porcelain)" ]; then
        dirty="-dirty"
    fi
    if [ "$ATOMOS_COMMIT $ATOMOS_COMMIT_DATE" != "$commit$dirty $day" ]; then
        fail "ci/revision.py states what Git does not (decision 0068)"
        note "  stated: $ATOMOS_COMMIT $ATOMOS_COMMIT_DATE"
        note "  Git:    $commit$dirty $day (git rev-parse HEAD, git status --porcelain, the commit's day at UTC)"
        action "find where ci/revision.py and Git part; its breakers (ci/revision.py check) show each case it is held to"
        return
    fi
    for program in "${programs[@]}"; do
        # Run as Cargo runs what it built: with the libraries a build script
        # links from within the target directory -- atomos-pools', OpenZFS's
        # of the project's sysroot -- where the loader finds them.
        said="$(cargo run --quiet --package "${package_of[$program]}" --bin "$program" -- --version)"
        expected="$program $version ($ATOMOS_COMMIT $ATOMOS_COMMIT_DATE)"
        if [ "$said" != "$expected" ]; then
            fail "$program --version says another revision than the run stated (decision 0068)"
            note "  said:     $said"
            note "  expected: $expected"
            action "the build script of atomos-version says ATOMOS_COMMIT and ATOMOS_COMMIT_DATE as stated; find what built $program without them"
            wrong=1
            continue
        fi
        # The line a clean build of this commit says, and the two no release
        # may say.
        local line
        if ! grep -Exqf "$pattern" <<<"$program $version ($commit $day)"; then
            fail "ci/release-identity.ere refuses the line a clean build of $program says (decision 0068)"
            wrong=1
        fi
        for line in "$program $version ($commit-dirty $day)" "$program $version (unknown)"; do
            if grep -Exqf "$pattern" <<<"$line"; then
                fail "ci/release-identity.ere takes a line no release may say (decision 0068)"
                note "  $line"
                wrong=1
            fi
        done
    done
    [ "$wrong" -eq 0 ] && note "${#programs[@]} programs name $ATOMOS_COMMIT of $ATOMOS_COMMIT_DATE, as Git does, and the release pattern takes only a clean build's"
    # What the build script tells Cargo it depends on, from the output Cargo
    # keeps of its run -- beside its out directory, as cargo 1.100 lays a
    # unit out, run/stdout: the statement's three variables -- the revision's
    # two and the compiler's (Q-328), which changes only with the compiler --
    # and no file.
    local output watched
    output="$(python3 -I -c '
import json, os, sys
for line in sys.stdin:
    if not line.startswith("{"):
        continue
    message = json.loads(line)
    if message.get("reason") == "build-script-executed" and "/crates/atomos-version#" in message["package_id"]:
        print(os.path.join(os.path.dirname(message["out_dir"]), "run", "stdout"))' <<<"$built")"
    if [ -z "$output" ] || [ ! -f "$output" ]; then
        fail "version identity: Cargo named no output of atomos-version's build script"
        return
    fi
    watched="$(grep -E '^cargo::?rerun-if' "$output" | sort | paste -sd' ')"
    if [ "$watched" != "cargo:rerun-if-env-changed=ATOMOS_COMMIT cargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE cargo:rerun-if-env-changed=ATOMOS_TOOLCHAIN" ]; then
        fail "the build script of atomos-version depends on more than the revision and the compiler stated (decision 0068)"
        note "  $watched"
        action "it reads ATOMOS_COMMIT, ATOMOS_COMMIT_DATE and ATOMOS_TOOLCHAIN, and watches no file: an edit to one would build every program anew"
    else
        note "the build script of atomos-version depends on ATOMOS_COMMIT, ATOMOS_COMMIT_DATE and ATOMOS_TOOLCHAIN alone"
    fi
}

# Decision 0068: ci/revision.py, which states the revision every build of
# the pipeline says, is held to its cases -- each a repository of its own,
# made by Git: every way a tree may differ from its commit, and each key and
# attribute by which Git's own comparison reads such a tree clean, read
# dirty; ignored files and an empty directory read clean; no program the
# repository's configuration names run; nothing of the caller's environment
# or a user's configuration read; reftable references read, a SHA-256
# repository and no repository refused; and a statement already set that
# differs refused.
check_revision_statement() {
    have_python "the revision's statement" || return
    local said status=0 kind text
    said="$(timeout 300 python3 -I "$REPO_ROOT/ci/revision.py" check </dev/null)" || status=$?
    if [ "$status" -ne 0 ] && ! grep -q '^FAIL' <<<"$said"; then
        fail "the revision's statement: ci/revision.py check failed; its error is above"
        return
    fi
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            FAIL)
                fail "the revision's statement: $text"
                action "ci/revision.py's cases say what it must state; mend the rule, not the case (decision 0068)" ;;
            NOTE) note "$text" ;;
        esac
    done <<<"$said"
}

check_documented_examples() {
    have_python "documented examples" || return
    if ! have_workspace; then
        skip "documented examples: no workspace yet"
        return
    fi
    # Built every time, as for the transcripts: a binary left from an earlier
    # checkout would validate the examples against code that is not the code
    # being committed.
    local validate="$REPO_ROOT/target/debug/atomos"
    if ! cargo build --quiet -p atomos-cli >/dev/null 2>&1; then
        fail "documented examples: the CLI did not build"
        return
    fi

    local extracted index
    extracted="$(mktemp -d)"
    index="$extracted/index"

    # An extracted example is checked in full, inputs included -- there is no
    # way to skip that part and there should not be (Q-013). So the fixtures
    # the repository ships alongside its own examples are placed beside it: a
    # documented `from: ./motd` then resolves to the same file the office's
    # gateway uses. A path to something that does not exist anywhere still
    # fails, which is the point.
    find "$REPO_ROOT/examples" -type f ! -name '*.yaml' \
        -exec cp {} "$extracted/" \; 2>/dev/null || true
    # And what the module pages' own examples copy, kept beside the pages.
    cp -r "$REPO_ROOT/docs/modules/fixtures/." "$extracted/" 2>/dev/null || true

    python3 - "$REPO_ROOT/docs" "$extracted" > "$index" <<'PYEOF'
import os, re, shutil, sys

docs, out = sys.argv[1], sys.argv[2]
FENCE = re.compile(r"```yaml\n(.*?)```", re.S)
# A machine's file, as a page shows one: its first line names the file, as a
# reader needs to know which it is, and so the machine of the
# documentation's project it is (docs/planning/projects.md#the-documentations-project).
MACHINE = re.compile(r"# ([a-z0-9][a-z0-9-]*)\.atomos\.yaml\n")

project = open(os.path.join(docs, "project", "atomos.project.yaml"), encoding="utf-8").read()


def listed_by_name(section):
    """A list of the project's, `  - name: <x>` an entry, by its names."""
    found = {}
    for entry in re.split(r"\n(?=  - name: )", "\n" + section):
        named = re.match(r"\s*- name: (\S+)", entry)
        if named:
            found[named.group(1)] = entry.strip("\n")
    return found


# Each example is validated in the project of its one machine -- a machine's
# file is read with every other file of its project, and the pages show one
# at a time: the project's own lines, the networks that machine is on, and
# its entry. Never a network only another machine is on: a tunnel another
# machine ends, a range another serves, is that machine's to answer for, and
# a project of this one alone would hold it against this one.
shared, _, machines = project.partition("\nmachines:\n")
entries = listed_by_name(machines)
head, has_networks, rest = shared.partition("\nnetworks:\n")
# The list of networks ends where a key of the project's own begins.
end = re.search(r"\n(?=[^\s#])", rest) if has_networks else None
section, tail = (rest[:end.start()], rest[end.start():]) if end else (rest, "")
networks = listed_by_name(section)
# The networks a machine's file says it is on: the entries of its own
# `networks`, by the name each names.
JOINED = re.compile(r"^networks:\n((?:[ \t#].*\n|[ \t]*\n)*)", re.M)


# One attachment of a machine's `networks`: the network it names, and the
# lines up to the next.
ATTACHMENT = re.compile(r"^\s*- network: (\S+)\n((?:[ \t]+[^-\s].*\n|[ \t]*\n)*)", re.M)


def provided_by(joined):
    """The networks a machine's `networks` says it provides."""
    return {name for name, rest in ATTACHMENT.findall(joined) if re.search(r"role: provider", rest)}


# What only a network's provider acts on: refused on a network no machine
# of the project provides (§11b).
SERVED = re.compile(r"^    (?:subdomain|isolation|dhcp):.*\n?", re.M)


def as_its_project_has_it(entry, provides):
    """A network of the documentation's project, as the project has it
    beside the one machine a page shows: one without `internet` is the
    office's own, run by a machine of the project -- where the page's
    machine does not run it, another does, and the internet is not on it
    (`none`, D5) unless that machine's file routes it out. What only that
    other machine serves on it -- names, isolation, addresses handed out --
    is its own to answer for, and left out."""
    if provides:
        return entry
    entry = SERVED.sub("", entry).rstrip("\n")
    if re.search(r"^    internet:", entry, re.M):
        return entry
    return entry + "\n    internet: none"


def project_of(called, block):
    """The project of one machine, `called`, whose file is `block`."""
    joined = JOINED.search(block)
    names = set(re.findall(r"^\s*- (?:network|name): (\S+)", joined.group(1), re.M)) if joined else set()
    provides = provided_by(joined.group(1)) if joined else set()
    kept = [as_its_project_has_it(entry, name in provides) for name, entry in networks.items() if name in names]
    lists = "\nnetworks:\n" + "\n".join(kept) if kept else ""
    return f"{head}{lists}{tail}\nmachines:\n{entries[called]}\n"
# What the examples copy, placed before this ran -- not this index.
inputs = [path for path in os.listdir(out) if path != "index"]

def placed(slug, project_text, called, block, where):
    """The example `block`, the file of `called`, written with its project
    and the inputs beside it in a directory of its own, and its line of the
    index printed."""
    place = os.path.join(out, slug)
    os.mkdir(place)
    for path in inputs:
        copy = shutil.copytree if os.path.isdir(os.path.join(out, path)) else shutil.copy
        copy(os.path.join(out, path), os.path.join(place, path))
    with open(os.path.join(place, "atomos.project.yaml"), "w", encoding="utf-8") as handle:
        handle.write(project_text)
    target = os.path.join(place, f"{called}.atomos.yaml")
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(block)
    print(f"{target}\t{where}\t")


for dirpath, _, names in os.walk(docs):
    for name in sorted(names):
        if not name.endswith(".md"):
            continue
        source = os.path.join(dirpath, name)
        try:
            text = open(source, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        relative = os.path.relpath(source, docs)
        page_s = None
        for number, block in enumerate(FENCE.findall(text)):
            slug = f"{relative.replace('/', '_')[:-3]}.{number}"
            # A project's file a page shows is the project of the machine
            # whose file it shows next, where it lists it; alone, it has no
            # machine to validate.
            before, page_s = page_s, None
            if block.startswith("# atomos.project.yaml\n"):
                page_s = block
                continue
            machine = MACHINE.match(block)
            if machine:
                called = machine.group(1)
                if before and re.search(rf"^  - name: {re.escape(called)}\n", before, re.M):
                    placed(slug, before, called, block, f"{relative}\t{number}")
                    continue
                if called not in entries:
                    print(f"-\t{relative}\t{number}\t{called}")
                    continue
                placed(slug, project_of(called, block), called, block, f"{relative}\t{number}")
                continue
            # A fragment is not a configuration. One that starts with a
            # name, after any comment, is a configuration of a single file:
            # what the pages showed before every machine was one of a
            # project's (Q-271), and not a file a reader can write now.
            lines = [line for line in block.splitlines()
                     if line.strip() and not line.lstrip().startswith("#")]
            if lines and lines[0].startswith("name:"):
                print(f"-\t{relative}\t{number}\t")
PYEOF

    # The lines a refusal of choices proposes, pasted where it says: each
    # file's last first, so that every line number is still the file's, and
    # two after one line in the order the refusal says them -- a count only
    # the project knows, proposed as `<count>`, written in as one, as
    # atomos_config::recommended::write does for a test's project.
    local pasted
    pasted=$(cat <<'PYEOF'
import re, sys

REFUSAL = re.compile(
    r"error\[choice-not-written\]: .*\n\s*--> (?P<path>.+?), (?:after line (?P<after>\d+)|at its start)\n"
    r"\s*\|\n(?P<text>(?:\s*\| .*\n)+)"
)
pasted = {}
for index, found in enumerate(REFUSAL.finditer(sys.stdin.read())):
    lines = [re.sub(r"^\s*\| ", "", line).replace("<count>", "1")
             for line in found.group("text").splitlines()]
    pasted.setdefault(found.group("path"), []).append((int(found.group("after") or 0), index, lines))
for path, refusals in pasted.items():
    with open(path, encoding="utf-8") as handle:
        text = handle.read().splitlines()
    for after, _, lines in sorted(refusals, key=lambda refusal: (-refusal[0], -refusal[1])):
        at = min(after, len(text))
        text[at:at] = lines
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(text) + "\n")
PYEOF
)
    local found=0
    while IFS=$'\t' read -r file source number unknown; do
        [ -z "$file" ] && continue
        found=$((found + 1))
        if [ -n "$unknown" ]; then
            fail "the example in docs/$source (block $number) is the file of $unknown, which docs/project/atomos.project.yaml has no machine called (§8)"
            action "add the machine to the documentation's project, or name one it has"
            continue
        fi
        if [ "$file" = "-" ]; then
            fail "the example in docs/$source (block $number) is a configuration of a single file, which no machine is (Q-271, §8)"
            action "show the machine's file: its first line names it, # <machine>.atomos.yaml, a machine of docs/project/atomos.project.yaml"
            continue
        fi
        local output
        # Every choice a page leaves out is pasted where the refusal says,
        # as it proposes it, and the example validated again: a page shows
        # what it is about (decision 0100), as tests/documented.rs reads it;
        # anything else refused stays refused.
        if output="$("$validate" validate "$file" 2>&1)"; then
            output=""
        elif grep -q 'choice-not-written' <<<"$output" \
            && python3 -c "$pasted" <<<"$output"; then
            output="$("$validate" validate "$file" 2>&1)" && output=""
        fi
        if [ -n "$output" ]; then
            fail "the example in docs/$source (block $number) no longer validates (§8)"
            while IFS= read -r line; do note "  $line"; done <<<"$output"
            action "fix the example or the schema; an example nobody can run is worse than no example"
        fi
    done < "$index"

    [ "$found" -gt 0 ] && note "$found documented example(s) validated"
    rm -rf "$extracted"
}

# ---------------------------------------------------------------------------
# Stage: mechanism, coverage — §7
# ---------------------------------------------------------------------------

# Run a cargo test command and report how many tests it actually ran.
#
# `cargo test` prints "ok" for a target with no tests in it, so a stage built on
# its exit status alone reports "passed" after running nothing at all. That is
# the same defect as a stage that silently disables itself, in a shape that is
# harder to see: there is no SKIP line, only a green one.
#
# Zero tests is therefore a skip, named for what is missing. Output is captured
# and shown only on failure, because thirteen empty result blocks bury the one
# line that matters. A test binary with no harness of its own -- the sandbox's,
# which is both halves of itself -- says `skipped: <why>` when it cannot run,
# and that is a named skip too, rather than a binary that counted nothing
# among others that counted something.
cargo_test_step() {
    # --nothing-fails: a run that counts no test is a failure, not a skip --
    # for a step that names what it runs, where nothing found means the name
    # no longer names anything.
    local nothing_fails=0
    if [ "$1" = --nothing-fails ]; then nothing_fails=1; shift; fi
    local what="$1" nothing="$2"; shift 2
    test_steps_begin || return 1
    test_step_record "$nothing_fails" "$what" "$nothing" "$@"
    test_steps_finish
}

# Every step recorded since test_steps_begin run together (test_steps_run),
# then each said in the order recorded (test_step_said), and the steps'
# files removed (test_steps_end); fails where one step did.
test_steps_finish() {
    local step status=0
    test_steps_run
    for step in "${!TEST_STEP_NAMES[@]}"; do
        test_step_said "$step" || status=1
    done
    test_steps_end
    return "$status"
}

# What the step numbered $1 of the steps run together came to, said as
# cargo_test_step says it: its log shown and the step failed where it did
# not pass, each `skipped:` line a skip, no test counted a skip -- or, for a
# step recorded so, a failure, named by what it said of nothing -- and
# otherwise how many passed and in what time.
test_step_said() {
    local step="$1"
    local what="${TEST_STEP_NAMES[step]}" log="$TEST_STEPS/$step.log" status total reason
    local nothing_fails="${TEST_STEP_NOTHING_FAILS[step]}" nothing="${TEST_STEP_NOTHINGS[step]}"
    if [ -f "$TEST_STEPS/$step.skipped" ]; then
        skip "$what: $(cat -- "$TEST_STEPS/$step.skipped")"
        return 0
    fi
    status="$(cat -- "$TEST_STEPS/$step.status")"
    # A step the first part archived for the parts (archive writing) is
    # built, and run by the parts: said, never a pass.
    if [ "$status" -eq 0 ] && [ -f "$TEST_STEPS/$step.archived" ]; then
        note "$what: built, its programs archived as $(cat -- "$TEST_STEPS/$step.archived") for the parts to run"
        return 0
    fi
    # In a run of a part, the runner said how many of the step's programs
    # are the part's, of how many (atomos_ci::programs::schedule::Share): a
    # step none of whose programs is the part's ran nothing here, and the
    # other parts ran it -- said, never a skip nor a step that found nothing.
    local mine="" all=""
    [ ! -f "$TEST_STEPS/$step.parted" ] || read -r mine all <"$TEST_STEPS/$step.parted"
    total="$(awk '/^test result:/ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
    # A step that must find tests, run in parts: each part says how many
    # its share found, and the verdict over the parts sums them
    # (atomos_ci::partition::Counted) -- a step none of whose parts found
    # a test fails there, as it fails run whole.
    if [ -n "$mine" ] && [ "$status" -eq 0 ] && [ "$nothing_fails" -eq 1 ] \
        && ! test_step_counted "$total" "$what"; then
        fail "$what: how many tests part ${ATOMOS_CI_PART:-}'s share found could not be said for the verdict over the parts"
        return 1
    fi
    if [ -n "$mine" ] && [ "$status" -eq 0 ] && [ "$mine" -eq 0 ]; then
        note "$what: none of its $all program(s) is part ${ATOMOS_CI_PART:-}'s"
        return 0
    fi
    # A registry limits anonymous callers, and a run that gates nine commits
    # in a row meets that limit: the step of the network's suite that met it
    # is the registry's quota, said as a skip, never the block's failure. It
    # is known by what the registry and atomos-oci say of it alone -- the
    # status, Docker's code -- never by a word a build's output may hold
    # (OpenZFS's own sources are named zfs_ratelimit.h).
    if [ "$status" -ne 0 ] && [ "$(test_step_network "$step")" = machine ] && ! past_deadline "$log" >/dev/null \
        && grep -qiE 'answered 429|toomanyrequests' "$log"; then
        skip "$what: the registry is rate-limiting anonymous callers right now"
        return 0
    fi
    if [ "$status" -ne 0 ]; then
        cat -- "$log" >&2
        fail "$(past_deadline "$log" || printf '%s failed' "$what")"
        return 1
    fi
    while IFS= read -r reason; do
        skip "$what: $reason"
    done < <(sed -n 's/^skipped: //p' "$log")
    # A part that held some of the step's programs, none of which ran a
    # test -- a program without tests, a filter its programs do not hold --
    # found nothing of its own: the other parts' programs ran the step's
    # tests, and the verdict over the parts judges a step that must find
    # tests over every part's count of it (above).
    if [ "$total" -eq 0 ] && [ -n "$mine" ] && [ "$mine" -lt "$all" ]; then
        note "$what: part ${ATOMOS_CI_PART:-}'s $mine of its $all program(s) ran no test; the other parts' ran the rest"
        return 0
    fi
    if [ "$total" -eq 0 ] && [ "$nothing_fails" -eq 1 ]; then
        fail "$what: $nothing"
        return 1
    fi
    if [ "$total" -eq 0 ]; then
        skip "$what: $nothing"
        return 0
    fi
    local share=""
    [ -z "$mine" ] || share=", part ${ATOMOS_CI_PART:-}'s $mine of its $all programs"
    note "$what passed ($total tests $(cat -- "$TEST_STEPS/$step.said")$share)"
    return 0
}

# That a part's share of the step $2 found $1 tests, written among the
# job's divisions for the verdict over the parts (`cargo xtask parts
# counted`, atomos_ci::partition::Counted). Fails where it cannot be.
test_step_counted() {
    "$ATOMOS_CI_DRIVER" parts counted "$1" "$2"
}

# Every step that runs cargo's tests is built first, bounded by nothing but
# the run, and its tests are then run to a deadline of their own: the effect
# stage's rule (deadlines_of) -- three times the most they took in their
# last five runs in the tier on this machine (Q-269), STEP_FLOOR at the
# least, STEP_UNMEASURED where they were never measured here. A test that
# hangs fails its step past that, named, rather than holding the tier for
# hours: an oracle that walked the machine's /run into a FUSE mount of a
# person's session held one for hours (2026-12-18). Each run's time, the
# build left out, is kept in STEP_TIMES as keep_time keeps every time: `ok`,
# `failed`, or `hung`. A run that passed and one that hung are measured --
# the one that hung took its deadline at least -- so a step that grew on
# purpose past its deadline fails once, named, and is given three times as
# long the next time, where a hung test fails every run until it is mended;
# a run that failed is measured by nothing. A hung run raises it no further
# than STEP_UNMEASURED, so a test that hangs for good costs that at most.
#
# A step's programs run side by side (Q-334, measurement 0133): cargo starts
# them one after another, each when the one before has ended, and a program
# whose last test waits on a server, or that has fewer tests than the
# machine has cores, holds every program after it; the oracle steps, a
# hundred and more, ran one after another too, each a few seconds' work on
# one core of 64. So cargo is asked only how it starts each program -- its
# arguments, its directory, its whole environment, taken from cargo itself as
# its runner (`cargo xtask programs record`, atomos_ci::programs) -- and the
# programs of every step run together are run by the driver's runner
# (`cargo xtask programs run`), as many at a time as
# test_programs_jobs says, the slowest first by the times the machine kept
# (machine_program_times), as many at once as the cores each kept busy leave
# room for. Each program runs to a deadline of its own from its own start,
# the rule above over its own runs in this tree (PROGRAM_TIMES) -- where it
# has none, STEP_UNMEASURED, or three times the most its runs kept elsewhere
# took where that is more -- the machine's, the tree's own of other tiers and
# of other machines -- never past its step's (roadmap M0.465) --
# and its DEADLINE line says what it was drawn from; the steps
# together to the sum of theirs; a step's time is its programs' together,
# what they took one after another, as cargo ran them, so that the times
# kept before still measure it.
STEP_TIMES="$TIMES/steps.tsv"
# The tree's own, under the machine's key, the last name of the driver's
# history of the machine (decision 0200), as the machine's is beside it.
PROGRAM_TIMES="$REPO_ROOT/target/test-times/${TIMES##*/}/programs.tsv"
STEP_FLOOR=300
STEP_UNMEASURED=1800
# The runner of the steps' programs: the driver's own program, its task
# `programs` (atomos_ci::programs), and the list of the tests that need the
# machine's network.
TEST_PROGRAMS="${ATOMOS_CI_DRIVER:-}"
MACHINE_BOUND="$PIPELINE_ROOT/ci/machine-bound.tsv"
TEST_STEPS=""
HOST_TRIPLE=""
TEST_STEP_ASIDE=""
# How many batches of steps the stage has run together (test_steps_run):
# each batch's division of its programs among the parts is named by the
# stage and its number, `<stage>/<batch>`, the same on every part, which
# records and runs the same batches (decision 0424 point 2). Counted in a
# file of the stage's own (TEST_BATCH_FILE, made by run_stage), which the
# subshells a stage runs its measurements in count on too.
TEST_BATCHES=0
TEST_BATCH_FILE=""
# The set of steps begun last (test_steps_begin), counted as the batches
# are, in a file of the stage's own (TEST_SET_FILE): an archive keeps a
# stage's batches by their set, `<stage>/<set>-<batch>`, and a part that
# takes the archive runs a set's batches where it finishes the set.
TEST_SET=0
TEST_SET_FILE=""
# Paths beside the steps' own files that a batch archived carries
# (test_steps_archive): a measurement's links to its programs.
TEST_STEPS_ALSO=()
# The stage run_stage runs.
STAGE_NAME=""
TEST_STEP_NAMES=()
TEST_STEP_NOTHING_FAILS=()
TEST_STEP_NOTHINGS=()
declare -A TEST_STEP_PREFIXES=()

# The steps run together, from test_steps_begin to test_steps_finish: each
# recorded (test_step_record), then all run and each said from TEST_STEPS --
# <step>.log what it said, <step>.status its status, <step>.said its times
# in words.
test_steps_begin() {
    # A batch begun inside an open one would take its steps away unsaid.
    if [ -n "$TEST_STEPS" ]; then
        fail "test steps were begun inside the open batch of ${TEST_STEP_NAMES[*]:-no step yet}: finish it first"
        return 1
    fi
    TEST_STEPS="$(mktemp -d)"
    TEST_STEP_NAMES=()
    TEST_STEP_NOTHING_FAILS=()
    TEST_STEP_NOTHINGS=()
    TEST_STEP_PREFIXES=()
    # Counted where an archive is written or taken alone: the job that
    # writes it and the jobs that take it begin the same sets, whatever
    # each runs whole beside them (unparted).
    if archive_writing || archive_taking; then
        if [ -n "$TEST_SET_FILE" ] && [ -f "$TEST_SET_FILE" ]; then
            TEST_SET="$(cat -- "$TEST_SET_FILE")"
        fi
        TEST_SET=$((TEST_SET + 1))
        [ -z "$TEST_SET_FILE" ] || printf '%s\n' "$TEST_SET" >"$TEST_SET_FILE"
    fi
}

# Whether this job writes the archive of a run of parts' test programs
# (ATOMOS_CI_ARCHIVED, the first part's archive jobs): every step recorded
# and built, every batch archived, and no program run (decision 0424 point
# 2, atomos_ci::programs::archive).
archive_writing() { [ -n "${ATOMOS_CI_ARCHIVED:-}" ]; }

# Whether this job takes the archive (ATOMOS_CI_ARCHIVE, every part's test
# jobs): no step built, each step's recording and build taken from the
# archive, and each set's batches run as the archive holds them.
archive_taking() { [ -n "${ATOMOS_CI_ARCHIVE:-}" ]; }

# Whether this job is of no part, or of a run's first part: what a stage
# runs whole beside its divided tests -- a check of its own machinery, the
# tests no step records -- runs there alone (decision 0424 point 2).
part_first() { [ -z "${ATOMOS_CI_PART:-}" ] || [ "${ATOMOS_CI_PART%%/*}" = 1 ]; }

# $@ run as no part of a run: its steps built and run here, whole, neither
# divided nor archived nor taken from an archive -- a check's fixture, a
# pass of its own.
unparted() { ATOMOS_CI_PART="" ATOMOS_CI_ARCHIVE="" ATOMOS_CI_ARCHIVED="" "$@"; }

# The directory of the current set's steps in the archive at $1.
archive_set() {
    printf '%s/%s/sets/%s' "$1" "$STAGE_NAME" "$TEST_SET"
}

# What the set's steps recorded so far came to -- each step's status, log,
# skip and network, until a batch archives it, and their names, a line each
# -- kept in the archive
# being written, which the parts that take it read their steps' builds
# from (test_step_taken). Fails, saying so, where it cannot be written.
test_steps_archived_set() {
    local set step file
    set="$(archive_set "$ATOMOS_CI_ARCHIVED")"
    mkdir -p -- "$set" || { fail "the archive's set $set could not be made"; return 1; }
    printf '%s\n' "${TEST_STEP_NAMES[@]}" >"$set/names" || return 1
    for ((step = 0; step < ${#TEST_STEP_NAMES[@]}; step++)); do
        # Kept as the step was recorded and built, again at every batch
        # until a batch archives it -- a step put aside is built again
        # later -- and then no more: an archived step's status is written
        # again after (test_steps_archive).
        [ ! -f "$TEST_STEPS/$step.archived" ] || continue
        for file in log skipped network status; do
            rm -f -- "$set/$step.$file"
            [ ! -f "$TEST_STEPS/$step.$file" ] || cp -- "$TEST_STEPS/$step.$file" "$set/$step.$file" || return 1
        done
    done
}

# The step $1 just begun, taken from the archive's set as the first part
# recorded it (test_steps_archived_set): its status, its build's log and
# its skip -- no cargo started, nothing built. A step the archive's set does
# not name so -- the parts recorded other steps -- fails, saying both names.
test_step_taken() {
    local step="$1" set archived file
    set="$(archive_set "$ATOMOS_CI_ARCHIVE")"
    if [ ! -f "$ATOMOS_CI_ARCHIVE/key" ] || [ ! -f "$set/names" ]; then
        printf 'the step could not be taken from the archive %s: it is not there, or holds no set %s of the stage -- a part after the first starts once the first part'"'"'s archive jobs have ended and their archive lies at that path\n' \
            "$ATOMOS_CI_ARCHIVE" "$TEST_SET" >"$TEST_STEPS/$step.log"
        printf '1\n' >"$TEST_STEPS/$step.status"
        return
    fi
    archived="$(sed -n "$((step + 1))p" "$set/names")"
    if test_step_misnamed "$step" "$archived"; then
        printf 'the step could not be taken from the archive %s: it names its step %s "%s", where this part recorded "%s" -- the part that wrote it recorded other steps, as a machine that reaches what this one does not records a step this one skips\n' \
            "$ATOMOS_CI_ARCHIVE" "$step" "$archived" "${TEST_STEP_NAMES[step]}" >"$TEST_STEPS/$step.log"
        printf '1\n' >"$TEST_STEPS/$step.status"
        return
    fi
    for file in status log skipped; do
        rm -f -- "$TEST_STEPS/$step.$file"
        [ ! -f "$set/$step.$file" ] || cp -- "$set/$step.$file" "$TEST_STEPS/$step.$file"
    done
    : >"$TEST_STEPS/$step.recorded"
    printf '%s\n' "$step" >"$TEST_STEPS/$step.source"
}

# Whether the step $1 is not the one the archive's set names $2 in its
# place: the part that wrote it recorded other steps.
test_step_misnamed() {
    [ "$2" != "${TEST_STEP_NAMES[$1]}" ]
}

test_steps_end() {
    # How cargo started each program, kept in the driver's run: what the
    # driver runs a failed test again with, alone (atomos-ci's verdict,
    # decision 0259 §9), and `cargo xtask rerun` later.
    if [ -n "${ATOMOS_CI_RUN:-}" ] && mkdir -p -- "$ATOMOS_CI_RUN/programs"; then
        local recorded
        for recorded in "$TEST_STEPS"/*.recorded; do
            [ -s "$recorded" ] || continue
            cp -- "$recorded" "$ATOMOS_CI_RUN/programs/$$-${TEST_STEPS##*/}-${recorded##*/}"
        done
    fi
    rm -rf -- "$TEST_STEPS"
    TEST_STEPS=""
    TEST_STEP_NAMES=()
    TEST_STEP_NOTHING_FAILS=()
    TEST_STEP_NOTHINGS=()
    TEST_STEP_PREFIXES=()
}

# Where the machine keeps each test program's times, for the order the
# programs start in and the cores each is given: one history for the
# machine, kept beside the stages' times in the driver's history of the
# machine (ATOMOS_CI_HISTORY: under its key, Q-269, in the XDG base
# directories' state directory, decision 0200), which every tree gated on
# the machine reads and adds to. A program is
# known in it by what it runs, not by the tree it was built in
# (atomos_ci::programs::kept::key_of), so a tree's first gate -- a new
# worktree's, QA's clean tree, a build VM's after an eviction emptied its
# /srv/work -- runs its programs side by side as a tree's second does
# (measurement 0133); and where the machine has measured none, as on a new
# VM or for a lane's own user there, each is given its share of the machine
# (atomos_ci::programs::schedule::shared_out), not the whole of it, so that such a
# run is side by side too (measurement 0133's addendum of 2026-12-23). A
# program's deadline, a verdict, is drawn from its own tree's runs
# (PROGRAM_TIMES), which no other tree's runs shorten; its runs kept
# elsewhere only lengthen the half hour of a program the tree never ran
# (roadmap M0.465).
machine_program_times() {
    printf '%s/programs.tsv' "$TIMES"
}

# How many programs run at once, at most: a quarter of the cores, as each
# runs its tests on a thread a core, as libtest does (measurement 0133);
# ATOMOS_TEST_PROGRAMS_JOBS says how many instead. Fails, saying why, where
# that is no count of at least one.
test_programs_jobs() {
    local jobs="${ATOMOS_TEST_PROGRAMS_JOBS:-$(( ($(nproc) + 3) / 4 ))}"
    if [[ ! "$jobs" =~ ^[1-9][0-9]*$ ]]; then
        printf 'ATOMOS_TEST_PROGRAMS_JOBS is "%s", not a count of programs at once of at least 1\n' "$jobs"
        return 1
    fi
    printf '%s\n' "$jobs"
}

# The words $@ as the strings of a TOML array.
toml_strings() {
    local word separator=""
    for word in "$@"; do
        word="${word//\\/\\\\}"
        printf '%s"%s"' "$separator" "${word//\"/\\\"}"
        separator=", "
    done
}

# The step `what` -- a run that counts no test failing it where $1 is 1,
# and said as a skip otherwise, as `nothing` says why -- its cargo test
# command the rest, `env` and its variables before it where it has them,
# built and recorded: run with the driver's `programs record` as cargo's runner
# (cargo_with_runner), which notes how cargo starts each program and starts
# none. What cargo said begins the step's log; a build that failed is the
# step's status, and a step whose command runs no cargo test of the form
# cargo_with_runner reads fails. A step
# whose command, up to the arguments its programs are handed, is one
# recorded before among the steps run together starts the same programs, as
# cargo would, and is recorded from that step with its own arguments
# (test_step_again): the groups of a crate that name their tests, which run
# the same targets with the same features and environment, are so asked of
# cargo once, its general group, which runs every target, once more.
# Each program of the step runs in a network of its own (atomos_ci::programs,
# §5d rule 33); with --machine-network first, every one on the machine's --
# for the tests behind the `network` feature alone, which reach past the
# machine by design.
# The words the driver hands every test program of the run by
# ci/obsolete.tsv (CONTRIBUTING §9): `--skip` and each left-out test's full
# name, a word a line of ATOMOS_CI_LEFT_OUT, into LEFT_OUT.
left_out_words() {
    LEFT_OUT=()
    [ -z "${ATOMOS_CI_LEFT_OUT:-}" ] || mapfile -t LEFT_OUT <<<"$ATOMOS_CI_LEFT_OUT"
}

# The words a step hands its programs, the array $1 names -- `--` and what
# follows it, or nothing -- with the run's left-out words after them.
handed_with_left_out() {
    local -n words="$1"
    left_out_words
    if [ ${#LEFT_OUT[@]} -gt 0 ]; then
        [ ${#words[@]} -gt 0 ] || words=(--)
        words+=("${LEFT_OUT[@]}")
    fi
}

test_step_record() {
    local network=own
    if [ "$1" = --machine-network ]; then network=machine; shift; fi
    local nothing_fails="$1" what="$2" nothing="$3"; shift 3
    local step="${#TEST_STEP_NAMES[@]}" started=() handed=() word prefix why=""
    TEST_STEP_NAMES+=("$what")
    TEST_STEP_NOTHING_FAILS+=("$nothing_fails")
    TEST_STEP_NOTHINGS+=("$nothing")
    printf '%s\n' "$network" >"$TEST_STEPS/$step.network"
    printf '0\n' >"$TEST_STEPS/$step.status"
    if ! have_workspace; then printf 'no workspace yet\n' >"$TEST_STEPS/$step.skipped"; return; fi
    if ! command -v cargo >/dev/null 2>&1; then
        printf 'cargo is not installed\n' >"$TEST_STEPS/$step.skipped"
        return
    fi
    for word in "$@"; do
        if [ ${#handed[@]} -gt 0 ] || [ "$word" = -- ]; then
            handed+=("$word")
            continue
        fi
        started+=("$word")
    done
    # What the run leaves out by ci/obsolete.tsv (CONTRIBUTING §9).
    handed_with_left_out handed
    prefix="$(printf '%q ' "${started[@]}")"
    if [ ${#handed[@]} -gt 1 ]; then
        printf '%s\0' "${handed[@]:1}" >"$TEST_STEPS/$step.handed"
    else
        : >"$TEST_STEPS/$step.handed"
    fi
    # A part that takes the archive records nothing: the first part's
    # record and build of the step are taken (decision 0424 point 2).
    if archive_taking; then
        test_step_taken "$step"
        return
    fi
    test_step_again "$step" "${TEST_STEP_PREFIXES[$prefix]:-}" && return
    : >"$TEST_STEPS/$step.recorded"
    [ -n "$HOST_TRIPLE" ] || HOST_TRIPLE="$(cd "$REPO_ROOT" && rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
    if [ -z "$HOST_TRIPLE" ]; then
        why="rustc -vV names no host"
    elif ! cargo_with_runner "target.$HOST_TRIPLE.runner = [$(toml_strings "$TEST_PROGRAMS" programs record \
        "$TEST_STEPS/$step.recorded")]" "${started[@]}" >"$TEST_STEPS/$step.command"; then
        why="its command runs no cargo test: the word cargo, then +<toolchain> where it names one and cargo's"
        why+=" own options where it has them, then test; a command of another form would run its tests"
        why+=" itself, past the runner of the driver"
    fi
    if [ -n "$why" ]; then
        printf 'the step could not be recorded: %s\n' "$why" >"$TEST_STEPS/$step.log"
        printf '1\n' >"$TEST_STEPS/$step.status"
        return
    fi
    [ ${#handed[@]} -eq 0 ] || printf '%s\0' "${handed[@]}" >>"$TEST_STEPS/$step.command"
    TEST_STEP_PREFIXES[$prefix]="$step"
    printf '%s\n' "$step" >"$TEST_STEPS/$step.source"
    # Whatever the record's status: a build that went on to fail, or that
    # cargo ran more than the runner noted, may have linked a binary anew.
    test_step_recorded "$step" "$TEST_STEPS/$step.log"
    test_steps_clash "$step"
}

# The words $@ of a step's command, each ended by a zero byte, with
# `runner` -- the TOML of a runner for the host's own triple -- given on
# cargo's command line right after the word `cargo` and the toolchain
# `+<toolchain>` where one follows it, where it goes before a runner of the
# environment or of a configuration file, and cargo's artifact messages
# asked of its `test` on its standard output
# (`--message-format=json-render-diagnostics`, its diagnostics rendered on
# its standard error as ever), which name the target each program is built
# from (atomos_ci::programs::targets). Cargo's own options may stand between
# the word `cargo` and `test` (cargo_option_words). Fails, saying nothing,
# where no word is `cargo`, or where its subcommand, the first word after
# it and its options, is not `test`: such a command would run its tests
# itself, past the driver's runner, unbounded and one after another.
cargo_with_runner() {
    local runner="$1" at=0 taken
    shift
    local words=("$@") started=()
    while [ "$at" -lt ${#words[@]} ] && [ "${words[at]}" != cargo ]; do at=$((at + 1)); done
    [ "$at" -lt ${#words[@]} ] || return 1
    at=$((at + 1))
    [[ "${words[at]:-}" != +* ]] || at=$((at + 1))
    started=("${words[@]:0:at}" --config "$runner")
    while taken="$(cargo_option_words "${words[at]:-}")" && [ "$taken" -gt 0 ]; do
        started+=("${words[@]:at:taken}")
        at=$((at + taken))
    done
    [ "${words[at]:-}" = test ] || return 1
    started+=(test --message-format=json-render-diagnostics "${words[@]:at+1}")
    printf '%s\0' "${started[@]}"
}

# How many words the word $1 of a cargo command, before its subcommand,
# takes as one of cargo's own options: 2 for an option whose value is the
# word after it (`--color`, `--config`, `-C`, `-Z`; each written with its
# value joined is one word), 1 for any other word that begins with `-` but
# `--`, 0 for a word that is no option -- the subcommand.
cargo_option_words() {
    case "$1" in
        --color | --config | -C | -Z) printf '2\n' ;;
        --) printf '0\n' ;;
        -?*) printf '1\n' ;;
        *) printf '0\n' ;;
    esac
}

# Whether the step `step` is recorded from the step `earlier`, the one
# recorded before it whose command is this step's up to the arguments its
# programs are handed: the programs `earlier` noted, as cargo would start
# them handed this step's arguments (`cargo xtask programs again`), which
# refuses where one was not handed exactly `earlier`'s. Never from a step
# that has run, nor from one whose record failed: a step waiting to run is
# then recorded by a command of a step waiting too, which test_steps_clash
# may build again.
test_step_again() {
    local step="$1" earlier="$2"
    [ -n "$earlier" ] && [ "$(cat -- "$TEST_STEPS/$earlier.status")" -eq 0 ] \
        && [ ! -f "$TEST_STEPS/$earlier.done" ] \
        && "$TEST_PROGRAMS" programs again "$TEST_STEPS/$earlier.recorded" "$TEST_STEPS/$earlier.handed" \
            "$TEST_STEPS/$step.recorded" "$TEST_STEPS/$step.handed" >"$TEST_STEPS/$step.log" 2>&1 \
        || return 1
    printf 'the programs of %s, recorded with this step'"'"'s arguments\n' "${TEST_STEP_NAMES[earlier]}" \
        >>"$TEST_STEPS/$step.log"
    cp -- "$TEST_STEPS/$earlier.source" "$TEST_STEPS/$step.source"
}

# The step `step` recorded by its command, as test_step_record wrote it,
# what cargo said in `log` and its artifact messages in <step>.messages:
# its status the build's, or 1 where cargo ran doc tests (doc_tests_run), a
# program the runner did not note (programs_unrecorded), or a program its
# messages name no target of (test_step_targets), each said in the log.
test_step_recorded() {
    local step="$1" log="$2" status refused
    local -a command=()
    mapfile -d '' -t command <"$TEST_STEPS/$step.command"
    : >"$TEST_STEPS/$step.recorded"
    "${command[@]}" >"$TEST_STEPS/$step.messages" 2>"$log"
    status=$?
    if [ "$status" -eq 0 ]; then
        for refused in "$(doc_tests_run "$log")" "$(programs_unrecorded "$log" "$TEST_STEPS/$step.recorded")"; do
            [ -n "$refused" ] || continue
            printf '%s\n' "$refused" >>"$log"
            status=1
        done
    fi
    [ "$status" -ne 0 ] || test_step_targets "$step" >>"$log" 2>&1 || status=1
    printf '%s\n' "$status" >"$TEST_STEPS/$step.status"
    return "$status"
}

# Each program of the step `step` given in its recording the target of its
# crate cargo built it from, as the step's artifact messages say it
# (`cargo xtask programs targets`, atomos_ci::programs::targets): the
# target a failed test is judged by, by the lists' one identity of a test.
# Fails, saying why, where they name no target of one.
test_step_targets() {
    "$TEST_PROGRAMS" programs targets "$TEST_STEPS/$1.recorded" "$TEST_STEPS/$1.messages"
}

# Why a step is refused whose cargo ran doc tests, by what it said in `log`:
# rustdoc runs them whatever the runner does, so they ran past
# the driver's runner, unbounded, and would not be run again. Nothing where
# it ran none; no step runs them today.
doc_tests_run() {
    if grep -q '^ *Doc-tests ' "$1"; then
        printf 'doc tests are run by rustdoc, not by the driver'"'"'s runner: a step does not run them'
    fi
}

# Why a step is refused whose cargo, by what it said in `log`, ran more or
# fewer programs than the driver's runner noted in `recorded`: one it ran
# past the runner -- another runner's, given where it goes before ours --
# ran unbounded here, and would not be run again. Nothing where the two
# agree.
programs_unrecorded() {
    local started noted
    started="$(grep -c '^ *Running ' "$1")"
    noted="$(wc -l <"$2")"
    if [ "$started" -ne "$noted" ]; then
        printf 'cargo ran %s program(s), and its runner recorded %s: another runner took them' \
            "$started" "$noted"
    fi
}

# How a test step is recorded and run (test_step_record, test_steps_run,
# decision 0144), held to planted steps before any step relies on it -- a
# planted cargo, which starts its programs through the runner it is given as
# cargo does, and a planted test program: a step is refused where cargo ran a
# program the runner did not note, where it ran doc tests, and where its
# command runs no cargo test, while cargo's toolchain and own options before
# `test` are its; a group whose command is another's but for its
# programs' arguments is recorded from it, not asked of cargo again; a step
# whose binary another step's build replaced runs first, built again as it
# was recorded; a count of programs at once that is no count fails its
# steps, saying so; the programs' times of two trees are kept in one
# history, the machine's; and a step's programs run each in a network of its
# own, those of a step recorded on the machine's network there.
check_test_steps() {
    ask_breakers check_test_steps || return
    local root said
    root="$(mktemp -d)" || { fail "the test steps: mktemp failed"; return; }
    # Planted steps run whole, whatever part a run is: their verdict is the
    # runner's over every program they plant.
    said="$(unparted planted_test_steps "$root" 2>&1)"
    rm -rf -- "$root"
    said_by_planted_cases "the test steps" "check_test_steps's planted steps" 0 "$said" \
        "test_step_record and test_steps_run hold every step to the programs cargo starts; mend them, not the case"
}

# The words the run leaves out by ci/obsolete.tsv (CONTRIBUTING §9), held
# where the script hands them beyond the test steps (check_test_steps holds
# those): coverage's measurement skips them besides the property tests;
# and its passes of the left-out tests are one a row, each row's tests
# together, in the rows' order. The flakes stage's rounds are the driver's,
# which hands every program they start the same words (atomos-ci's
# flakes::rounds).
check_left_out_handed() {
    ask_breakers check_left_out_handed || return
    local said
    said="$(
        ATOMOS_CI_LEFT_OUT=$'--skip\nplanted::old\n--skip\nplanted::older'
        ATOMOS_CI_LEFT_OUT_ROWS=$'test a/lib/a/old\tplanted::old\nprogram a/test/b\tplanted::older\nprogram a/test/b\tplanted::oldest'
        property_tests() { printf 'planted_property\n'; }
        coverage_skips
        [ "${COVERAGE_SKIPS[*]}" = "--skip planted_property --skip planted::old --skip planted::older" ] \
            || printf 'FAIL\tcoverage\x27s measurement runs a test ci/obsolete.tsv leaves out: %s\n' "${COVERAGE_SKIPS[*]}"
        rows="$(coverage_left_out_rows)"
        [ "$rows" = $'test a/lib/a/old\tplanted::old\nprogram a/test/b\tplanted::older\tplanted::oldest' ] \
            || printf 'FAIL\tcoverage\x27s passes of the tests ci/obsolete.tsv leaves out are not one a row: %s\n' \
                "$(tr '\n\t' '| ' <<<"$rows")"
        printf 'NOTE\tthe words ci/obsolete.tsv leaves out are handed coverage, its passes one a row\n'
    )"
    said_by_planted_cases "the words left out" "check_left_out_handed's planted words" 0 "$said" \
        "coverage_skips and coverage_left_out_rows hand every program what ci/obsolete.tsv leaves out; mend them, not the case"
}
breaker_left_out_coverage_dropped() {
    left_out_words() { LEFT_OUT=(); }
    check_left_out_handed
}
breaker_left_out_rows_merged() {
    coverage_left_out_rows() { printf '%s\n' "${ATOMOS_CI_LEFT_OUT_ROWS:-}"; }
    check_left_out_handed
}

# check_test_steps's planted steps, laid in `root`, in a subshell of their
# own: a line `FAIL<tab>why` for each rule they find broken, and a NOTE where
# none is.
planted_test_steps() {
    local root="$1" wrong=0 step asked history before pid tree
    mkdir -p "$root/bin" "$root/one" "$root/two" "$root/state" || return
    : >"$root/one/Cargo.toml"
    : >"$root/two/Cargo.toml"
    planted_cargo >"$root/bin/cargo"
    printf '#!/bin/sh\nprintf "planted: %%s\\n" "$*"\nprintf "test result: ok. 1 passed; 0 failed\\n"\n' \
        >"$root/program"
    cp -- "$root/program" "$root/other"
    printf '#!/bin/sh\nprintf "test result: FAILED. 0 passed; 1 failed\\n"\nexit 101\n' >"$root/failing"
    printf '#!/bin/sh\nprintf "planted: %%s\\n" "$(readlink /proc/self/ns/net)"\nprintf "test result: ok. 1 passed; 0 failed\\n"\n' \
        >"$root/network"
    printf '#!/bin/sh\nprintf "test planted::hangs ... "\necho $$ >"%s/hanging.pid"\nexec sleep 60\n' "$root" \
        >"$root/hanging"
    # A runner that says each step was ended, as a signal at the steps'
    # bound ends them: three programs, two never started, the one named --
    # its log's path holding a space -- run 12.3 s.
    printf '%s\n' '#!/bin/sh' 'while [ "$1" != --results ]; do shift; done' 'named="$2/a log"' \
        'printf "     Running /planted/stuck\n\nrunning 2 tests\ntest planted::first ... ok\n" >"$named"' \
        'cut -f1 | while read -r step; do' '    : >"$2/$step.ran"' \
        '    printf "ended 30.0 12.3 3 60 12.3 2 %s\n" "$named" >"$2/$step.done"' 'done' 'exit 143' \
        >"$root/ending"
    chmod +x "$root/bin/cargo" "$root/program" "$root/other" "$root/failing" "$root/hanging" "$root/network" "$root/ending"
    printf 'the first build\n' >"$root/binary"
    PATH="$root/bin:$PATH"
    REPO_ROOT="$root/one"
    STEP_TIMES="$root/steps.tsv"
    PROGRAM_TIMES="$root/one/programs.tsv"
    HOST_TRIPLE=x86_64-planted-linux-gnu
    # The machine's history, the driver's (machine_program_times), planted.
    TIMES="$root/state"
    export PLANTED_CALLS="$root/calls"
    unset ATOMOS_TEST_PROGRAMS_JOBS

    # Refused: cargo ran a program past the runner; doc tests; no cargo;
    # a cargo command whose subcommand is not test; a program cargo named
    # no target of.
    if planted_case refused; then
        local -a refusals=("cargo ran 2 program(s), and its runner recorded 1"
            "doc tests are run by rustdoc" "could not be recorded: its command runs no cargo test"
            "could not be recorded: its command runs no cargo test"
            "cargo said no target it built $root/program from")
        test_steps_begin
        test_step_record 0 "uncounted" - cargo test unrecorded "$root/program" "$root/program"
        test_step_record 0 "with doc tests" - cargo test doc "$root/program"
        test_step_record 0 "without cargo" - env PLANTED=1 true
        test_step_record 0 "not a test" - cargo --locked build plain "$root/program"
        test_step_record 0 "untargeted" - cargo test untargeted "$root/program"
        for step in "${!refusals[@]}"; do
            if [ "$(cat -- "$TEST_STEPS/$step.status")" -eq 0 ] \
                || ! grep -qF -- "${refusals[step]}" "$TEST_STEPS/$step.log"; then
                printf 'FAIL\tthe step "%s" was not refused, saying: %s\n' "${TEST_STEP_NAMES[step]}" "${refusals[step]}"
                wrong=1
            fi
        done
        test_steps_end
    fi

    # Cargo's toolchain and its own options before test, each of their
    # forms: the runner given after the toolchain, the options kept.
    if planted_case options; then
        test_steps_begin
        test_step_record 0 "with cargo's options" - cargo +planted --locked -Z planted-flag \
            --config 'net.offline = true' -q test plain "$root/program" -- options
        test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -ne 0 ] || ! grep -qx 'planted: options' "$TEST_STEPS/0.log"; then
            printf 'FAIL\tcargo'"'"'s toolchain and own options before test refused its step: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        test_steps_end
    fi

    # Two groups of one command, their programs handed other arguments.
    if planted_case again; then
        : >"$root/calls"
        test_steps_begin
        test_step_record 0 "first group" - cargo test plain "$root/program" -- first
        test_step_record 0 "second group" - cargo test plain "$root/program" -- second
        test_steps_run
        asked="$(grep -c . "$root/calls")"
        if [ "$asked" -ne 1 ]; then
            printf 'FAIL\tthe second group, the first'"'"'s command but for its arguments, was asked of cargo again: %s call(s)\n' \
                "$asked"
            wrong=1
        fi
        if [ "$(cat -- "$TEST_STEPS/1.status")" -ne 0 ] || ! grep -qx 'planted: second' "$TEST_STEPS/1.log"; then
            printf 'FAIL\tthe second group did not run its programs with its own arguments: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/1.log")"
            wrong=1
        fi
        test_steps_end
    fi

    # The words the run leaves out by ci/obsolete.tsv (CONTRIBUTING §9),
    # after a step's own, recorded and handed its programs; a step of none
    # of its own handed them alone.
    if planted_case left-out; then
        test_steps_begin
        ATOMOS_CI_LEFT_OUT=$'--skip\nplanted::old' \
            test_step_record 0 "with its own words" - cargo test plain "$root/program" -- first
        ATOMOS_CI_LEFT_OUT=$'--skip\nplanted::old' \
            test_step_record 0 "without words of its own" - cargo test plain "$root/other"
        test_steps_run
        for step in 0 1; do
            local want="first --skip planted::old"
            [ "$step" -eq 0 ] || want="--skip planted::old"
            if [ "$(tr '\0' ' ' <"$TEST_STEPS/$step.handed")" != "$want " ] \
                || ! grep -qxF -- "planted: $want" "$TEST_STEPS/$step.log"; then
                printf 'FAIL\tthe step "%s" did not hand its programs the words ci/obsolete.tsv leaves out: %s\n' \
                    "${TEST_STEP_NAMES[step]}" "$(tr '\n' ' ' <"$TEST_STEPS/$step.log")"
                wrong=1
            fi
        done
        test_steps_end
    fi

    # A count of programs at once that is no count.
    if planted_case jobs; then
        test_steps_begin
        test_step_record 0 "counted" - cargo test plain "$root/program"
        ATOMOS_TEST_PROGRAMS_JOBS=many test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -eq 0 ] \
            || ! grep -qF 'ATOMOS_TEST_PROGRAMS_JOBS is "many", not a count' "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta count of programs at once that is no count did not fail its step, saying so: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        test_steps_end
    fi

    # A binary the first step's programs start, linked anew by the second's
    # build: the first runs before it, built again as it was recorded.
    if planted_case clash; then
        : >"$root/calls"
        test_steps_begin
        test_step_record 0 "built first" - cargo test "relink=$root/binary" "$root/program" -- first
        test_step_record 0 "built second" - cargo test "relink=$root/binary" "$root/other" -- second
        test_steps_run
        for step in 0 1; do
            if [ "$(cat -- "$TEST_STEPS/$step.status")" -ne 0 ]; then
                printf 'FAIL\tthe step "%s", whose binary another step'"'"'s build replaced, did not run first, built again: %s\n' \
                    "${TEST_STEP_NAMES[step]}" "$(tr '\n' ' ' <"$TEST_STEPS/$step.log")"
                wrong=1
            fi
        done
        if [ "$(cut -d' ' -f2 "$root/calls" | paste -sd' ')" != "program other program other" ]; then
            printf 'FAIL\tthe steps sharing a binary were built in the order %s, not the first again before it ran\n' \
                "$(cut -d' ' -f2 "$root/calls" | paste -sd' ')"
            wrong=1
        fi
        test_steps_end
    fi

    # A test that fails, and one that hangs, fail their steps, named; a
    # runner that said nothing of a step fails it.
    if planted_case failing; then
        test_steps_begin
        STEP_FLOOR=1 STEP_UNMEASURED=2
        # The steps measured at ten seconds, so that their bound together, a
        # minute, ends no program on a loaded machine before the hung one's
        # own deadline, the two seconds of a program its tree never ran.
        printf '1\t%s\tplanted\t10.0\tok\t%s\n' "$KEPT" failing "$KEPT" hanging >>"$STEP_TIMES"
        test_step_record 0 "failing" - cargo test plain "$root/failing"
        test_step_record 0 "hanging" - cargo test plain "$root/hanging"
        test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -eq 0 ] || ! grep -q '^error: test failed' "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta step whose test failed passed: %s\n' "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        if [ "$(cat -- "$TEST_STEPS/1.status")" -eq 0 ] || ! grep -q '^DEADLINE: hanging ' "$TEST_STEPS/1.log"; then
            printf 'FAIL\ta step whose test hung passed, or was not named past its deadline: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/1.log")"
            wrong=1
        elif ! grep -qxF 'DEADLINE: hanging ran past its deadline of 2 s (never measured here), still running planted::hangs' \
            "$TEST_STEPS/1.log"; then
            printf 'FAIL\ta step whose test hung did not say its deadline, what it was drawn from and the test still running: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/1.log")"
            wrong=1
        fi
        test_steps_end
        test_steps_begin
        test_step_record 0 "unreported" - cargo test plain "$root/program"
        TEST_PROGRAMS=/bin/false test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -eq 0 ] || ! grep -q 'said nothing of this step' "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta step the runner said nothing of passed: %s\n' "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        test_steps_end
        # A runner that refused the steps before it ran one -- the driver's
        # own, handed a list of the tests bound to the machine that is not
        # there: its refusal is what each step's log says, never that it
        # said nothing.
        test_steps_begin
        test_step_record 0 "refused" - cargo test plain "$root/program"
        MACHINE_BOUND="$root/no-such-list" test_steps_run 2>/dev/null
        if [ "$(cat -- "$TEST_STEPS/0.status")" -eq 0 ] \
            || ! grep -q "^error: programs: $root/no-such-list could not be read" "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta step the runner refused does not say the refusal: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        test_steps_end
        # A step the bound ended is named by the program that had run
        # longest, its seconds and how many never started, as the runner
        # says them.
        test_steps_begin
        test_step_record 0 "ended" - cargo test plain "$root/program"
        TEST_PROGRAMS="$root/ending" test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -eq 0 ] || ! grep -qxF "DEADLINE: ended was ended with the steps \
run beside it, past their bound of 2 s together: the program that had run longest of those still running, for 12.3 s, \
was still in /planted/stuck; 2 of its 3 program(s) not started" "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta step the bound ended was not named by the program that had run longest: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        test_steps_end
        STEP_FLOOR=300 STEP_UNMEASURED=1800
    fi

    # An interrupt of the steps' run ends the programs it started, each in a
    # group of its own, which the interrupt does not reach by itself.
    if planted_case interrupt; then
        test_steps_begin
        test_step_record 0 "interrupted" - cargo test plain "$root/hanging"
        rm -f -- "$root/hanging.pid"
        ( test_steps_run ) &
        pid=$!
        for _ in $(seq 300); do [ -s "$root/hanging.pid" ] && break; sleep 0.1; done
        kill -TERM "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        for _ in $(seq 50); do [ -e "/proc/$(cat -- "$root/hanging.pid" 2>/dev/null)" ] || break; sleep 0.1; done
        if [ ! -s "$root/hanging.pid" ] || [ -e "/proc/$(cat -- "$root/hanging.pid")" ]; then
            printf 'FAIL\tan interrupt of the steps'"'"' run left a test program running\n'
            wrong=1
            [ -s "$root/hanging.pid" ] && kill -KILL "$(cat -- "$root/hanging.pid")" 2>/dev/null
        fi
        test_steps_end
    fi

    # A step's programs each in a network of its own; those of a step
    # recorded with --machine-network on the machine's.
    if planted_case network; then
        local machine
        machine="$(readlink /proc/self/ns/net)"
        test_steps_begin
        test_step_record 0 "in networks of their own" - cargo test plain "$root/network"
        test_step_record --machine-network 0 "on the machine's network" - cargo test plain "$root/network"
        test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -ne 0 ] || ! grep -q '^planted: net:' "$TEST_STEPS/0.log" \
            || grep -qxF "planted: $machine" "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta step'"'"'s program did not run in a network of its own: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
            wrong=1
        fi
        if [ "$(cat -- "$TEST_STEPS/1.status")" -ne 0 ] || ! grep -qxF "planted: $machine" "$TEST_STEPS/1.log"; then
            printf 'FAIL\ta step recorded on the machine'"'"'s network ran elsewhere: %s\n' \
                "$(tr '\n' ' ' <"$TEST_STEPS/1.log")"
            wrong=1
        fi
        test_steps_end
    fi

    # A batch begun inside an open one is refused, and the open one kept.
    if planted_case nested; then
        test_steps_begin
        before="$TEST_STEPS"
        if test_steps_begin >/dev/null 2>&1 || [ "$TEST_STEPS" != "$before" ] || [ ! -d "$before" ]; then
            printf 'FAIL\ta batch of test steps begun inside an open one was not refused\n'
            wrong=1
            [ "$TEST_STEPS" = "$before" ] || rm -rf -- "$TEST_STEPS"
        fi
        TEST_STEPS="$before"
        test_steps_end
    fi

    # Two trees' runs kept in one history of the machine; each tree's own,
    # which its deadlines are taken from, holds its own runs alone.
    if planted_case trees; then
        history="$(machine_program_times)"
        before="$(cat -- "$history" 2>/dev/null | wc -l)"
        for tree in one two; do
            REPO_ROOT="$root/$tree"
            PROGRAM_TIMES="$root/$tree/trees.tsv"
            test_steps_begin
            test_step_record 0 "in the tree $tree" - cargo test plain "$root/program"
            test_steps_run
            test_steps_end
        done
        if [[ "$history" == "$root/one/"* || "$history" == "$root/two/"* ]] \
            || [ "$(cat -- "$history" 2>/dev/null | wc -l)" -ne $((before + 2)) ]; then
            printf 'FAIL\tthe programs of two trees were not kept in one history of the machine: %s holds %s run(s), not %s\n' \
                "$history" "$(cat -- "$history" 2>/dev/null | wc -l)" "$((before + 2))"
            wrong=1
        fi
        if [ "$(cat -- "$root/one/trees.tsv" 2>/dev/null | wc -l)" -ne 1 ] \
            || [ "$(cat -- "$root/two/trees.tsv" 2>/dev/null | wc -l)" -ne 1 ]; then
            printf 'FAIL\ta tree'"'"'s own history of its programs, its deadlines'"'"', holds another'"'"'s runs or misses its own\n'
            wrong=1
        fi
    fi

    # A run of two parts: the first part's archive job records and builds
    # the steps and archives them, running none; each part takes them from
    # the archive and runs its share of their programs, the shares together
    # every program; each part says how many tests its share of a step that
    # must find tests found, and a step none of whose parts found one is
    # left to the verdict over the parts; a step the archive names
    # otherwise is refused, saying both names.
    if planted_case parts; then
        planted_parts "$root" || wrong=1
    fi

    [ "$wrong" -eq 1 ] \
        || printf 'NOTE\tthe planted steps were refused, taken again, run apart and kept as they must be\n'
}

# check_test_steps's planted run of two parts (its case `parts`), laid in
# `root` beside the other cases' programs: says each FAIL, and fails where
# one was said.
planted_parts() {
    local root="$1" archive="$1/archive" wrong=0 part step said mine all built counted word
    local -a names=("parted" "parted empty" "parted alone") mines=(0 0 0) alls=() sayings=()
    printf '#!/bin/sh\nprintf "test result: ok. 0 passed; 0 failed\\n"\n' >"$root/empty"
    chmod +x "$root/empty"
    cp -- "$root/empty" "$root/empty-too"
    # The stage's own counts of sets and batches are no planted run's.
    STAGE_NAME=planted TEST_SET_FILE="" TEST_BATCH_FILE=""
    export ATOMOS_CI_TREE=planted
    planted_parts_set() {
        test_steps_begin
        test_step_record 1 "${names[0]}" "found no test" cargo test plain "$root/program" "$root/other"
        test_step_record 1 "${names[1]}" "found no test" cargo test plain "$root/empty" "$root/empty-too"
        test_step_record 1 "${names[2]}" "found no test" cargo test plain "$root/program"
    }
    TEST_SET=0
    rm -rf -- "$archive"
    : >"$PLANTED_CALLS"
    ATOMOS_CI_ARCHIVED="$archive" planted_parts_set
    ATOMOS_CI_ARCHIVED="$archive" test_steps_run
    for step in 0 1 2; do
        said="$(ATOMOS_CI_ARCHIVED="$archive" test_step_said "$step" 2>&1)"
        if [ "$(cat -- "$TEST_STEPS/$step.status")" -ne 0 ] || grep -q '^planted:' "$TEST_STEPS/$step.log" \
            || [[ "$said" != *"built, its programs archived as planted/1-"* ]]; then
            printf 'FAIL\tthe archive job of a run of parts ran the step "%s", or did not archive it: %s\n' \
                "${names[step]}" "$(tr '\n' ' ' <<<"$said")"
            wrong=1
        fi
    done
    test_steps_end
    built="$(grep -c . "$PLANTED_CALLS")"
    for part in 1/2 2/2; do
        TEST_SET=0
        : >"$root/division-${part%/*}"
        export ATOMOS_CI_ARCHIVE="$archive" ATOMOS_CI_PART="$part" ATOMOS_CI_DIVISION="$root/division-${part%/*}"
        planted_parts_set
        test_steps_run
        if [ "$(grep -c . "$PLANTED_CALLS")" -ne "$built" ]; then
            printf 'FAIL\tpart %s built steps the archive holds built: cargo was asked %s time(s), not %s\n' \
                "$part" "$(grep -c . "$PLANTED_CALLS")" "$built"
            wrong=1
        fi
        for step in 0 1 2; do
            if [ "$(cat -- "$TEST_STEPS/$step.status")" -ne 0 ] || [ ! -f "$TEST_STEPS/$step.parted" ]; then
                printf 'FAIL\tpart %s could not take the step "%s" from the archive the first part wrote, or ran it whole: %s\n' \
                    "$part" "${names[step]}" "$(tr '\n' ' ' <"$TEST_STEPS/$step.log")"
                wrong=1
                continue
            fi
            read -r mine all <"$TEST_STEPS/$step.parted"
            mines[step]=$((mines[step] + mine))
            alls[step]="$all"
            sayings+=("$(test_step_said "$step" 2>&1)")
        done
        test_steps_end
        unset ATOMOS_CI_ARCHIVE ATOMOS_CI_PART ATOMOS_CI_DIVISION
    done
    for step in 0 1 2; do
        if [ "${mines[step]}" != "${alls[step]:-}" ]; then
            printf 'FAIL\tthe parts'"'"' shares of the step "%s" are not its every program: %s of %s\n' \
                "${names[step]}" "${mines[step]}" "${alls[step]:-none}"
            wrong=1
        fi
    done
    local -a want=("${names[0]} 2 2" "${names[1]} 2 0" "${names[2]} 2 1")
    for step in 0 1 2; do
        # Each part's count of the step, a line each: how many lines, and
        # how many tests in all.
        counted="$(cat -- "$root/division-1" "$root/division-2" \
            | grep -F "\"event\":\"counted\",\"step\":\"${names[step]}\"," \
            | sed -n 's/.*"found":\([0-9]*\).*/\1/p' | awk '{ n++; sum += $1 } END { print n + 0, sum + 0 }')"
        if [ "${names[step]} $counted" != "${want[step]}" ]; then
            printf 'FAIL\tthe parts did not say how many tests each share of the step "%s" found: %s, not %s\n' \
                "${names[step]}" "$counted" "${want[step]#"${names[step]} "}"
            wrong=1
        fi
    done
    for word in "is part " "ran no test; the other parts' ran the rest" "passed (1 tests"; do
        if [[ "${sayings[*]}" != *"$word"* ]]; then
            printf 'FAIL\tno part said of its share "%s": %s\n' "$word" "$(tr '\n' ' ' <<<"${sayings[*]}")"
            wrong=1
        fi
    done
    # A part that recorded another step than the archive names in its place.
    TEST_SET=0
    export ATOMOS_CI_ARCHIVE="$archive" ATOMOS_CI_PART=1/2 ATOMOS_CI_DIVISION="$root/division-1"
    test_steps_begin
    test_step_record 1 "${names[0]}" "found no test" cargo test plain "$root/program" "$root/other"
    test_step_record 1 "renamed" "found no test" cargo test plain "$root/empty" "$root/empty-too"
    if [ "$(cat -- "$TEST_STEPS/1.status")" -eq 0 ] \
        || ! grep -qF "names its step 1 \"${names[1]}\", where this part recorded \"renamed\"" "$TEST_STEPS/1.log"; then
        printf 'FAIL\ta step the archive names otherwise was taken from it: %s\n' "$(tr '\n' ' ' <"$TEST_STEPS/1.log")"
        wrong=1
    fi
    test_steps_end
    unset ATOMOS_CI_ARCHIVE ATOMOS_CI_PART ATOMOS_CI_DIVISION ATOMOS_CI_TREE
    return "$wrong"
}

# Whether check_test_steps runs its planted case $1: every case, but where
# TEST_STEPS_CASES names those a breaker's guard is held by -- each breaker
# runs its own case alone, so that a broken guard costs no other case's
# waits, fifteen times over.
TEST_STEPS_CASES=""
planted_case() {
    [ -z "$TEST_STEPS_CASES" ] || [[ " $TEST_STEPS_CASES " == *" $1 "* ]]
}

# The planted cargo of check_test_steps:
#   cargo [+<toolchain>] --config <runner> [<option>...] test
#       --message-format=<format> <how> <program>... [-- <argument>...]
# writes each program's artifact message on its standard output, a test
# target `planted`, says `Running` on its standard error before each
# program and starts it through the runner, as cargo does, and notes each
# call. <how>: plain; unrecorded, the runner given the first program alone;
# doc, doc tests after; untargeted, no artifact message; relink=<file>,
# which its build first links anew -- a file of another inode -- and its
# programs start as CARGO_BIN_EXE_planted.
planted_cargo() {
    cat <<'CARGO'
#!/usr/bin/env bash
set -u
runner=()
case "${1:-}" in +*) shift ;; esac
if [ "${1:-}" = --config ]; then
    words="${2#*= [}"
    words="${words%]}"
    eval "runner=(${words//\", \"/\" \"})"
    shift 2
fi
while [ $# -gt 0 ] && [ "$1" != test ]; do shift; done
shift
case "${1:-}" in --message-format=*) shift ;; esac
how="$1"
shift
programs=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do programs+=("$1"); shift; done
[ $# -gt 0 ] && shift
printf '%s %s %s\n' "${how%%=*}" "${programs[0]##*/}" "$*" >>"$PLANTED_CALLS"
case "$how" in
    relink=*)
        binary="${how#relink=}"
        cp -- "$binary" "$binary.next" && mv -- "$binary.next" "$binary" || exit 101
        export CARGO_BIN_EXE_planted="$binary" ;;
esac
if [ "$how" != untargeted ]; then
    for program in "${programs[@]}"; do
        printf '{"reason":"compiler-artifact","target":{"kind":["test"],"name":"planted"},"executable":"%s"}\n' \
            "$program"
    done
fi
count=0
for program in "${programs[@]}"; do
    printf '     Running %s\n' "$program" >&2
    count=$((count + 1))
    [ "$how" = unrecorded ] && [ "$count" -gt 1 ] && continue
    "${runner[@]}" "$program" "$@" || exit 101
done
[ "$how" != doc ] || printf '   Doc-tests planted\n' >&2
CARGO
}

# check_test_steps's breakers, each a guard of its taken away.
breaker_test_steps_uncounted() {
    TEST_STEPS_CASES=refused
    programs_unrecorded() { :; }
    check_test_steps
}
breaker_test_steps_doc_tests() {
    TEST_STEPS_CASES=refused
    doc_tests_run() { :; }
    check_test_steps
}
breaker_test_steps_without_cargo() {
    TEST_STEPS_CASES=refused
    cargo_with_runner() { shift; printf '%s\0' "$@"; }
    check_test_steps
}
breaker_test_steps_cargo_options_refused() {
    TEST_STEPS_CASES=options
    cargo_option_words() { printf '0\n'; }
    check_test_steps
}
breaker_test_steps_untargeted() {
    TEST_STEPS_CASES=refused
    test_step_targets() { :; }
    check_test_steps
}
breaker_test_steps_left_out_dropped() {
    TEST_STEPS_CASES=left-out
    handed_with_left_out() { :; }
    check_test_steps
}
breaker_test_steps_asked_again() {
    TEST_STEPS_CASES=again
    test_step_again() { return 1; }
    check_test_steps
}
breaker_test_steps_clash_unseen() {
    TEST_STEPS_CASES=clash
    test_steps_clash() { :; }
    check_test_steps
}
breaker_test_steps_jobs_unread() {
    TEST_STEPS_CASES=jobs
    test_programs_jobs() { printf '%s\n' "${ATOMOS_TEST_PROGRAMS_JOBS:-1}"; }
    check_test_steps
}
breaker_test_steps_history_of_the_tree() {
    TEST_STEPS_CASES=trees
    machine_program_times() { printf '%s/target/programs.tsv' "$REPO_ROOT"; }
    check_test_steps
}
breaker_test_steps_failure_passes() {
    TEST_STEPS_CASES=failing
    step_status_of() { case "$1" in ok | failed) printf '0\n' ;; hung | ended) printf '124\n' ;; *) printf '1\n' ;; esac; }
    check_test_steps
}
breaker_test_steps_hang_passes() {
    TEST_STEPS_CASES=failing
    step_status_of() { case "$1" in ok | hung | ended) printf '0\n' ;; failed) printf '101\n' ;; *) printf '1\n' ;; esac; }
    check_test_steps
}
breaker_test_steps_silence_passes() {
    TEST_STEPS_CASES=failing
    step_status_of() { case "$1" in hung | ended) printf '124\n' ;; failed) printf '101\n' ;; *) printf '0\n' ;; esac; }
    check_test_steps
}
breaker_test_steps_bound_misnamed() {
    TEST_STEPS_CASES=failing
    ended_step_deadline() {
        printf '\nDEADLINE: %s was ended with the steps run beside it, past their bound of %s s together, %s\n' \
            "${TEST_STEP_NAMES[$1]}" "$2" "$(still_running "$TEST_STEPS/$1.ran")"
    }
    check_test_steps
}
breaker_test_steps_bound_unsaid() {
    TEST_STEPS_CASES=failing
    late_step_deadline() {
        printf '\nDEADLINE: %s ran past its deadline of %s s, %s\n' "${TEST_STEP_NAMES[$1]}" "$2" \
            "$(still_running "$4")"
    }
    check_test_steps
}
breaker_test_steps_interrupt_unpassed() {
    TEST_STEPS_CASES=interrupt
    interrupts_end_group() { :; }
    check_test_steps
}
breaker_test_steps_network_shared() {
    TEST_STEPS_CASES=network
    test_step_network() { printf 'machine\n'; }
    check_test_steps
}
breaker_test_steps_network_left_out() {
    TEST_STEPS_CASES=network
    test_step_network() { printf 'own\n'; }
    check_test_steps
}
breaker_test_steps_parts_unarchived() {
    TEST_STEPS_CASES=parts
    test_steps_archived_set() { :; }
    check_test_steps
}
breaker_test_steps_parts_misnamed() {
    TEST_STEPS_CASES=parts
    test_step_misnamed() { return 1; }
    check_test_steps
}
breaker_test_steps_parts_uncounted() {
    TEST_STEPS_CASES=parts
    test_step_counted() { :; }
    check_test_steps
}
breaker_test_steps_nested() {
    TEST_STEPS_CASES=nested
    test_steps_begin() {
        TEST_STEPS="$(mktemp -d)"
        TEST_STEP_NAMES=()
        TEST_STEP_NOTHING_FAILS=()
        TEST_STEP_NOTHINGS=()
        TEST_STEP_PREFIXES=()
    }
    check_test_steps
}

# The network the programs of the step `step` run in, as test_step_record
# noted it: `own`, a network of each program's own, or `machine`.
test_step_network() {
    cat -- "$TEST_STEPS/$1.network"
}

# The steps recorded before `step` and not run yet, a number a line.
test_steps_waiting() {
    local step="$1" earlier status
    for ((earlier = 0; earlier < step; earlier++)); do
        [ -f "$TEST_STEPS/$earlier.skipped" ] || [ -f "$TEST_STEPS/$earlier.done" ] && continue
        read -r status <"$TEST_STEPS/$earlier.status"
        [ "$status" -eq 0 ] && printf '%s\n' "$earlier"
    done
}

# The steps of $@ whose programs start a binary built again since they were
# recorded (`cargo xtask programs stale`), a number a line.
test_steps_stale() {
    local step paths=()
    for step in "$@"; do paths+=("$TEST_STEPS/$step.recorded"); done
    [ $# -gt 0 ] || return 0
    "$TEST_PROGRAMS" programs stale "${paths[@]}" | sed -n "s|^$TEST_STEPS/\([0-9]*\)\.recorded\$|\1|p"
}

# Where the build of the step `step` just recorded replaced a binary that
# the programs of a step waiting to run start -- a crate's own, which its
# tests start by CARGO_BIN_EXE_<name>, a path each build of the crate with
# other features (`-p` and `--workspace` resolve them apart) links its
# binary to -- those steps run first, with the builds they were recorded
# with: each waiting step built again as it was recorded, which links its
# binaries back, then run, and then this step built again in turn. cargo
# links its binaries anew when nothing needs building, and a step's
# programs never run with a binary another step's build linked there
# (the driver's runner refuses to start one).
test_steps_clash() {
    local step="$1" waiting=() stale=() sources=() earlier source
    # A part that takes the archive runs the set's batches as the first
    # part archived them, where it finishes the set.
    if archive_taking; then return 0; fi
    mapfile -t waiting < <(test_steps_waiting "$step")
    [ ${#waiting[@]} -gt 0 ] || return 0
    mapfile -t stale < <(test_steps_stale "${waiting[@]}")
    [ ${#stale[@]} -gt 0 ] || return 0
    note "$(for earlier in "${stale[@]}"; do printf '%s\n' "${TEST_STEP_NAMES[earlier]}"; done | paste -sd ';' \
        | sed 's/;/; /g') ran first, built again as recorded: ${TEST_STEP_NAMES[step]} built a binary they start anew"
    # Built again in the order they were first built, each by the command
    # that recorded its programs: the binaries linked as they were.
    mapfile -t sources < <(for earlier in "${stale[@]}"; do cat -- "$TEST_STEPS/$earlier.source"; done | sort -nu)
    for source in "${sources[@]}"; do
        test_step_recorded "$source" "$TEST_STEPS/$source.again" \
            || cat -- "$TEST_STEPS/$source.again" >>"$TEST_STEPS/$source.log"
    done
    mapfile -t stale < <(test_steps_stale "${waiting[@]}")
    for earlier in "${stale[@]}"; do
        printf 'its binaries could not be built again as they were recorded\n' >>"$TEST_STEPS/$earlier.log"
        printf '1\n' >"$TEST_STEPS/$earlier.status"
    done
    TEST_STEP_ASIDE="$step"
    test_steps_run
    TEST_STEP_ASIDE=""
    # A step whose record failed is not run: built again or not, it fails.
    [ "$(cat -- "$TEST_STEPS/$step.status")" -eq 0 ] || return 0
    test_step_recorded "$step" "$TEST_STEPS/$step.again" || {
        cat -- "$TEST_STEPS/$step.again" >>"$TEST_STEPS/$step.log"
        return
    }
    if [ -n "$(test_steps_stale "$step")" ]; then
        printf 'its binaries could not be built again as they were recorded\n' >>"$TEST_STEPS/$step.log"
        printf '1\n' >"$TEST_STEPS/$step.status"
    fi
}

# The number of the batch of steps about to run together, in TEST_BATCHES:
# one more than the stage's last, counted in TEST_BATCH_FILE where the stage
# made one, and in the variable alone where none was made (a check's
# breakers, asked outside a stage).
test_batch_next() {
    if [ -n "$TEST_BATCH_FILE" ] && [ -f "$TEST_BATCH_FILE" ]; then
        TEST_BATCHES="$(cat -- "$TEST_BATCH_FILE")"
    fi
    TEST_BATCHES=$((TEST_BATCHES + 1))
    if [ -n "$TEST_BATCH_FILE" ]; then
        printf '%s\n' "$TEST_BATCHES" >"$TEST_BATCH_FILE"
    fi
}

# Every step recorded and built, run together by the driver's runner: each
# step's status 0, 101 where a test failed, 124 where a program of it ran
# past its deadline, or the steps together past the sum of theirs, in which
# case its log's last line says so (past_deadline); a step whose build failed
# keeps the build's. Each step's time is kept.
test_steps_run() {
    local listed="$TEST_STEPS/steps" step=0 deadline name backstop=0
    : >"$listed"
    test_batch_next
    # Each step's time kept under its name, and in a run of a part under
    # its name and the part's (`L1-L2 tests 1/2`): a part's steps run the
    # part's share of their programs, whose time is never the whole step's,
    # and their deadlines are drawn from the part's own runs.
    local -a TEST_STEP_KEPT=()
    for name in "${TEST_STEP_NAMES[@]}"; do
        TEST_STEP_KEPT+=("$name${ATOMOS_CI_PART:+ $ATOMOS_CI_PART}")
    done
    local -a running=()
    local -A waiting=() deadlines=()
    for step in $(test_steps_waiting "${#TEST_STEP_NAMES[@]}"); do
        [ "$step" = "$TEST_STEP_ASIDE" ] || waiting[$step]=1
    done
    step=0
    while IFS=$'\t' read -r deadline name; do
        if [ -n "${waiting[$step]:-}" ]; then
            printf '%s\t%s\t%s\t%s\n' "$step" "$deadline" "$TEST_STEPS/$step.recorded" \
                "$(test_step_network "$step")" >>"$listed"
            running+=("$step")
            deadlines[$step]="$deadline"
            backstop=$((backstop + deadline))
        fi
        step=$((step + 1))
    done < <(deadlines_of "$STEP_TIMES" "$STEP_FLOOR" "$STEP_UNMEASURED" "ok hung" "${TEST_STEP_KEPT[@]}")
    if archive_writing; then
        test_steps_archive "$listed" "${running[@]}"
        return
    fi
    # The count of programs at once, asked only where a step is listed: a
    # set whose every step was refused runs nothing, and says so.
    local jobs=""
    if [ -s "$listed" ] && ! jobs="$(test_programs_jobs)"; then
        for step in "${running[@]}"; do
            printf '%s\n' "$jobs" >>"$TEST_STEPS/$step.log"
            printf '1\n' >"$TEST_STEPS/$step.status"
        done
        return
    fi
    if ! archive_taking; then
        test_steps_ran "$STAGE_NAME/$TEST_SET-$TEST_BATCHES" "$listed" "$backstop" "$jobs" "${running[@]}"
        return
    fi
    # A part that takes the archive runs the set's batches as the first part
    # archived them, in their order, each its share of their programs: a
    # waiting step no batch of the archive runs is unreported, said so.
    local batches batch batched
    local -A reached=()
    if ! batches="$("$TEST_PROGRAMS" programs batches "$ATOMOS_CI_ARCHIVE" "$STAGE_NAME" "$TEST_SET" 2>&1)"; then
        for step in "${running[@]}"; do
            printf '\nthe archive %s could not be read: %s\n' "$ATOMOS_CI_ARCHIVE" "$batches" >>"$TEST_STEPS/$step.log"
            step_status_of unreported >"$TEST_STEPS/$step.status"
        done
        return
    fi
    while read -r batch; do
        [ -n "$batch" ] || continue
        local -a ours=()
        backstop=0
        for step in $(cut -f1 -- "$ATOMOS_CI_ARCHIVE/$batch/steps"); do
            [ -n "${deadlines[$step]:-}" ] || continue
            ours+=("$step")
            reached[$step]=1
            backstop=$((backstop + deadlines[$step]))
        done
        # Each step as the stage recorded it, its deadline its own: the
        # runner lays the batch out and takes its steps' recordings from
        # the archive (atomos_ci::programs::archive::laid).
        batched="$TEST_STEPS/steps.$TEST_SET-${batch##*-}"
        grep -E "^($(IFS='|'; printf '%s' "${ours[*]:-x}"))"$'\t' -- "$listed" >"$batched"
        test_steps_ran "$batch" "$batched" "$backstop" "$jobs" "${ours[@]}"
    done <<<"$batches"
    for step in "${running[@]}"; do
        [ -z "${reached[$step]:-}" ] || continue
        printf '\nthe archive %s holds no batch that runs this step\n' "$ATOMOS_CI_ARCHIVE" >>"$TEST_STEPS/$step.log"
        step_status_of unreported >"$TEST_STEPS/$step.status"
    done
}

# The steps of the listing $1, a batch archived for the parts (archive
# writing): the set's steps kept as they were recorded and built
# (test_steps_archived_set), and the batch's programs and every file they
# read written into the archive (`cargo xtask programs archived`) under
# `<stage>/<set>-<batch>` -- none of them run here: each step said archived,
# or failed with what the archive said where it could not be written.
test_steps_archive() {
    local listed="$1" batch="$STAGE_NAME/$TEST_SET-$TEST_BATCHES" said step status=0
    shift
    if ! test_steps_archived_set; then
        said="the steps of the set could not be kept in the archive $ATOMOS_CI_ARCHIVED"
        status=1
    elif [ -s "$listed" ] && ! said="$("$TEST_PROGRAMS" programs archived "$ATOMOS_CI_ARCHIVED" "$batch" \
            "${TEST_STEPS_ALSO[@]}" <"$listed" 2>&1)"; then
        status=1
    fi
    for step in "$@"; do
        if [ "$status" -ne 0 ]; then
            printf '\nthe batch %s could not be archived: %s\n' "$batch" "$said" >>"$TEST_STEPS/$step.log"
        else
            printf '%s\n' "$batch" >"$TEST_STEPS/$step.archived"
        fi
        printf '%s\n' "$status" >"$TEST_STEPS/$step.status"
        : >"$TEST_STEPS/$step.done"
    done
}

# The steps $5.. listed in $2 run by the driver's runner as the batch $1,
# divided among the parts by its name, bounded by $3 s together, $4
# programs at once, and what each came to said: its status, its log, its
# time kept.
test_steps_ran() {
    local division="$1" listed="$2" backstop="$3" jobs="$4" commit step status=0
    shift 4
    local -a running=("$@")
    commit="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || printf -- -)"
    if [ -s "$listed" ]; then
        # timeout leads a process group of its own, which it ends whole at the
        # backstop, and which an interrupt reaches through
        # interrupts_end_group; the driver's runner ends the groups of the
        # programs it started, each of its own, when it is ended. It admits
        # each program from the run's jobserver too, which the driver hands
        # every job and every cargo draws on (atomos_ci::programs::pool).
        timeout -k 60 "$backstop" "$TEST_PROGRAMS" programs run --jobs "$jobs" \
            --floor "$STEP_FLOOR" --ceiling "$STEP_UNMEASURED" --history "$(machine_program_times)" \
            --times "$PROGRAM_TIMES" --tier "$TIER" --commit "$commit" --results "$TEST_STEPS" \
            --machine-bound "$MACHINE_BOUND" --jobserver environment \
            --division "$division" --divided-by "$PIPELINE_ROOT/ci/test-times.tsv" \
            <"$listed" 2>"$TEST_STEPS/runner.said" &
        local scheduler=$!
        interrupts_end_group "$scheduler"
        wait "$scheduler"; status=$?
        trap - INT TERM HUP
        cat -- "$TEST_STEPS/runner.said" >&2
    fi
    local outcome took slowest programs ran unstarted late basis result
    for step in "${running[@]}"; do
        if ! read -r outcome took slowest programs deadline ran unstarted late 2>/dev/null \
            <"$TEST_STEPS/$step.done"; then
            # What the runner said as it ended -- a refusal of the steps run
            # together, which no step of them ran past -- is this step's word.
            if [ -s "$TEST_STEPS/runner.said" ]; then
                printf '\nthe driver'"'"'s runner ended with status %s before this step was done, saying:\n' \
                    "$status" >>"$TEST_STEPS/$step.log"
                cat -- "$TEST_STEPS/runner.said" >>"$TEST_STEPS/$step.log"
            else
                printf '\nthe driver'"'"'s runner ended with status %s and said nothing of this step\n' "$status" \
                    >>"$TEST_STEPS/$step.log"
            fi
            step_status_of unreported >"$TEST_STEPS/$step.status"
            continue
        fi
        # Its second line, where a program of it ran past its deadline: what
        # that deadline was drawn from.
        basis="$(sed -n 2p -- "$TEST_STEPS/$step.done")"
        cat -- "$TEST_STEPS/$step.ran" >>"$TEST_STEPS/$step.log"
        step_status_of "$outcome" >"$TEST_STEPS/$step.status"
        result=failed
        case "$outcome" in
            ok) result=ok ;;
            hung | ended)
                result=hung
                # On a line of its own: a test's line may still wait for its
                # result.
                if [ "$outcome" = hung ]; then
                    late_step_deadline "$step" "$deadline" "$basis" "$late" >>"$TEST_STEPS/$step.log"
                else
                    ended_step_deadline "$step" "$backstop" "$ran" "$late" "$unstarted" "$programs" \
                        >>"$TEST_STEPS/$step.log"
                fi ;;
        esac
        keep_time "$STEP_TIMES" "$took" "$result" "${TEST_STEP_KEPT[step]}"
        printf 'in %s program(s), %s s together, the slowest %s s\n' "$programs" "$took" "$slowest" \
            >"$TEST_STEPS/$step.said"
    done
}

# The DEADLINE line of step $1, a program of which ran past its deadline of
# $2 s, which was drawn from what $3 says, as the driver's runner's `.done`
# says it on its second line, its log $4: the bound that ended it, where
# the bound came from (roadmap M0.465), and the test still running.
late_step_deadline() {
    printf '\nDEADLINE: %s ran past its deadline of %s s (%s), %s\n' "${TEST_STEP_NAMES[$1]}" "$2" "$3" \
        "$(still_running "$4")"
}

# The DEADLINE line of step $1, which a signal ended with the steps run
# beside it past their bound of $2 s: named by the program that had run
# longest of those still running -- for $3 s, its log $4, `-` where none
# was -- and by how many of its $6 programs never started ($5), as
# the driver's runner's `.done` says them (cut_short_longest): the program
# the order of the programs had just reached is no hang.
ended_step_deadline() {
    local step="$1" backstop="$2" ran="$3" late="$4" unstarted="$5" programs="$6"
    local where="no program of it was running then"
    [ "$late" = - ] \
        || where="the program that had run longest of those still running, for $ran s, was $(still_running "$late")"
    printf '\nDEADLINE: %s was ended with the steps run beside it, past their bound of %s s together: %s; %s of its %s program(s) not started\n' \
        "${TEST_STEP_NAMES[step]}" "$backstop" "$where" "$unstarted" "$programs"
}

# The status of a step that came out as $1 (the driver's runner's `.done`):
# 0 where it passed, 124 where a program of it ran past its deadline or the
# run was ended (`hung`, `ended`), 101 where a test failed, and 1 where the
# runner said nothing of it (`unreported`): a step passes only where it said
# it did.
step_status_of() {
    case "$1" in
        ok) printf '0\n' ;;
        hung | ended) printf '124\n' ;;
        failed) printf '101\n' ;;
        *) printf '1\n' ;;
    esac
}

# An interrupt of this shell -- or the bound of a timeout around the whole
# run -- passed on to the process group `group` leads, which a signal to the
# run's group no longer reaches, and then raised again on this shell, which
# ends by it as it would have; a subshell too, so that the shell waiting for
# it ends as well. The caller takes the traps back (`trap - INT TERM HUP`).
interrupts_end_group() {
    local signal
    for signal in INT TERM HUP; do
        # shellcheck disable=SC2064 # the group of this run, fixed as it starts
        trap "kill -TERM -- -$1 2>/dev/null; trap - $signal; kill -$signal \$BASHPID" "$signal"
    done
}

# The one step `what` -- its cargo test command the rest, as test_step_record
# takes it -- recorded, built and run, all it says appended to `log`. Its
# status is the step's (test_steps_run). With --machine-network first, on
# the machine's network, as test_step_record's.
bounded_test_run() {
    local network=()
    if [ "$1" = --machine-network ]; then network=(--machine-network); shift; fi
    local what="$1" log="$2" status; shift 2
    test_steps_begin || return 1
    test_step_record "${network[@]}" 0 "$what" "" "$@"
    if [ -f "$TEST_STEPS/0.skipped" ]; then
        # Its caller asks for this run, and fails where it could not be had,
        # as the command failed when it ran here whole.
        printf '%s could not run: %s\n' "$what" "$(cat -- "$TEST_STEPS/0.skipped")" >>"$log"
        test_steps_end
        return 1
    fi
    test_steps_run
    cat -- "$TEST_STEPS/0.log" >>"$log"
    status="$(cat -- "$TEST_STEPS/0.status")"
    test_steps_end
    return "$status"
}

# What a run cut off at its deadline was still running, from what libtest
# said in the log $1 -- in its full form, which the steps keep: where it
# runs one test at a time, the test whose line has no result but the word
# the driver's stage ends it with, `the program was ended by <signal>`
# (atomos_ci::programs::stage); where it runs
# more, those it said had run for over a minute and never said the end of;
# or else the test binary cargo started last.
still_running() {
    awk '
        / has been running for over 60 seconds$/ {
            name = $2; long[name] = 1; order[++n] = name; next
        }
        /^test .* \.\.\. / { delete long[$2] }
        /^ *Running / { binary = $0; sub(/^ *Running /, "", binary) }
        { last = $0 }
        END {
            for (i = 1; i <= n; i++) if (order[i] in long) { said = said sep order[i]; sep = ", " }
            if (last ~ /^test .* \.\.\. ?(the program was ended by SIG[A-Z0-9]+)?$/) { split(last, word, " "); print "still running " word[2] }
            else if (said != "") print "still running " said
            else if (binary != "") print "still in " binary
            else print "still building or starting"
        }' "$1"
}

# The step's failure, where it ran past its deadline: the line
# test_steps_run left in the log $1. Fails where it did not.
past_deadline() {
    sed -n 's/^DEADLINE: //p' "$1" | grep .
}

# The tests that ask a reference implementation, of every crate or of the
# crates named: the commit tier asks those of the crates it tests.
# The oracle groups of the mechanism stage (oracle_tests), in ORACLE_GROUPS,
# read from ci/oracles.tsv: each a crate, the programs its tests need, and --
# after a second colon -- the filter that names its tests, where it names
# some. What the lint stage's rule of §5d rule 33 holds every oracle test to
# as well, reading the same file. A tab is no whitespace to read here: an
# empty filter is a column of its own.
oracle_groups() {
    ORACLE_GROUPS=()
    local listed="$REPO_ROOT/ci/oracles.tsv" line crate programs filter
    if [ ! -f "$listed" ]; then
        fail "ci/oracles.tsv, the oracle groups, is missing"
        action "restore it: the mechanism stage runs its groups"
        return 1
    fi
    while IFS= read -r line; do
        case "$line" in ''|'#'*) continue ;; esac
        crate="${line%%$'\t'*}" line="${line#*$'\t'}"
        programs="${line%%$'\t'*}" line="${line#*$'\t'}"
        filter=
        case "$line" in 'filter: '*)
            filter="${line%%$'\t'*}" filter="${filter#filter: }" ;;
        esac
        ORACLE_GROUPS+=("$crate:$programs${filter:+:$filter}")
    done <"$listed"
}

oracle_tests() {
    # Tests that consult a reference implementation. §3 permits it -- a test
    # runs on our machines and a build runs on the operator's -- but a test
    # that failed where the tool is absent would make it a dependency of the
    # suite, which is what §3 moved it out of. So they are #[ignore]d and run
    # from here, and their absence is a reported skip rather than silence.
    #
    # §7: where this project writes a file in somebody else's grammar and that
    # tool can be asked whether the file is valid, it is asked. `nft --check`
    # wants CAP_NET_ADMIN, so it runs in a network namespace of its own --
    # `unshare` is the util-linux binary that arranges that unprivileged.
    #
    # One group per tool set, rather than one skip for all of them: a machine
    # without nftables would otherwise stop asking unsquashfs as well, and a
    # check that goes away because an unrelated tool is missing is a check
    # nobody notices losing.
    #
    # A group may end in a third field naming one test. That is for an oracle
    # whose tool has nothing to do with the rest of its crate's: the package
    # names a driver category asks for are checked against a real package index,
    # and a machine without nftables has no reason to stop asking that.
    #
    # The word `network` among the tools names no program: it says the group's
    # tests reach the internet, and are compiled behind the crate's `network`
    # feature, as its suites over the network are -- so the group is built with
    # that feature, and a build without it leaves them out rather than failing
    # on a machine that has no way out.
    #
    # Nor does the word `pinned`: it says the group's programs are Debian's
    # as an image installs them, pinned in ci/oracles/packages.lock and laid
    # out by `cargo xtask oracles lay` (decision 0077), which the group's
    # tests lay over the machine's /usr and /etc in a namespace of their own
    # -- named to them in ATOMOS_ORACLES. Its tools are looked for there, and
    # one that is not there fails the group rather than skipping it: nothing
    # of it is the machine's to install, and a machine without it is every
    # machine.
    #
    # Each group is a step recorded among the caller's steps run together
    # (test_step_record), which runs and says them.
    #
    # A group whose tests reach the internet runs on the machine's network;
    # every other, as every test, in a network of each program's own.
    oracle_groups
    local group network
    for group in "${ORACLE_GROUPS[@]}"; do
        [ $# -eq 0 ] || in_list "${group%%:*}" "$@" || continue
        oracle_group_resolved "$group" || continue
        network=()
        [ "$ORACLE_NETWORK" -eq 0 ] || network=(--machine-network)
        test_step_record "${network[@]}" "$ORACLE_NAMED" "$ORACLE_LABEL" "$ORACLE_NONE" \
            "${ORACLE_RUN_ENVIRONMENT[@]}" cargo test "${ORACLE_CARGO[@]}" -- "${ORACLE_ARGUMENTS[@]}"
    done
}

# One group of ORACLE_GROUPS, $1, resolved for a run, as oracle_tests runs
# it: what it is called in ORACLE_LABEL,
# and what its run says where it ran nothing in ORACLE_NONE; in
# ORACLE_NAMED, 1 where it names its tests, so that a run of none fails;
# the environment its run is given, a command's
# words (`env ATOMOS_ORACLES=...`) or none, in ORACLE_RUN_ENVIRONMENT; what
# selects its binaries, for `cargo test`, in ORACLE_CARGO, and what they
# are asked, in ORACLE_ARGUMENTS; and in ORACLE_NETWORK, 1 where its tests
# reach the internet. Fails -- a tool missing is skipped by name, a pinned
# one missing failed, as the group's rules say -- where the group does not
# run.
oracle_group_resolved() {
    crates_placed
    local group="$1"
    local crate="${group%%:*}" rest="${group#*:}"
    local needs="${rest%%:*}" only=""
    [ "$rest" != "$needs" ] && only="${rest#*:}"
    local missing=() tool features=() pinned=()
    case " $needs " in
        *" pinned "*)
            if ! oracle_environment; then
                fail "$crate oracle tests${only:+ ($only)}: the packages ci/oracles/packages.lock pins could not be laid out"
                action "run \`cargo xtask oracles lay\` and read what it says"
                return 1
            fi
            pinned=(env "ATOMOS_ORACLES=$ORACLE_ENVIRONMENT") ;;
    esac
    for tool in $needs; do
        # In the pinned environment, where the group's tests run it.
        if [ ${#pinned[@]} -gt 0 ] && [ "$tool" != pinned ]; then
            case "$tool" in
                /*) [ -e "$ORACLE_ENVIRONMENT$tool" ] ;;
                *) [ -e "$ORACLE_ENVIRONMENT/usr/bin/$tool" ] \
                       || [ -e "$ORACLE_ENVIRONMENT/usr/sbin/$tool" ] ;;
            esac && continue
        fi
        case "$tool" in
            network) features=(--features network) ;;
            pinned) ;;
            # python3/<module>: a Python module, which `command -v`
            # cannot see, asked of python3 itself.
            python3/*) python3 -c "import ${tool#python3/}" >/dev/null 2>&1 \
                           || missing+=("python3's ${tool#python3/}") ;;
            # file=<path>: a file a test reads, no program, which `command
            # -v` cannot see either: systemd-boot-efi's stub.
            file=*) [ -f "${tool#file=}" ] || missing+=("${tool#file=}") ;;
            *) command -v "$tool" >/dev/null 2>&1 || missing+=("$tool") ;;
        esac
    done
    if [ ${#missing[@]} -gt 0 ] && [ ${#pinned[@]} -gt 0 ]; then
        fail "$crate oracle tests${only:+ ($only)}: ${missing[*]} neither in the pinned environment nor installed"
        action "name its package in ci/oracles/packages, and run \`cargo xtask oracles pin\`"
        return 1
    fi
    if [ ${#missing[@]} -gt 0 ]; then
        skip "$crate oracle tests${only:+ ($only)}: ${missing[*]} not installed"
        return 1
    fi
    # A crate's general group leaves out what a named group of the same
    # crate claims: those need a tool the general group does not check for,
    # and a machine without it should skip them by name rather than fail.
    local skipping=() other
    if [ -z "$only" ]; then
        for other in "${ORACLE_GROUPS[@]}"; do
            [ "${other%%:*}" = "$crate" ] || continue
            local other_rest="${other#*:}"
            [ "$other_rest" != "${other_rest%%:*}" ] || continue
            skipping+=(--skip "${other_rest#*:}")
        done
    fi
    # A measurement is run by hand, with what it measures named (§5d rule
    # 33): ignored with a reason that says so, it is in no group's run.
    local measurement
    while IFS= read -r measurement; do
        skipping+=(--skip "$measurement")
    done < <(measurements_of "$crate")
    # A named group runs the crate's test targets that take a filter. A
    # target with harness = false is a program of its own that runs
    # whole whatever it is asked: in every named group it ran again, all
    # of it, and its tests were counted as the group's. It runs once, in
    # the crate's general group.
    local targets=() named=0
    if [ -n "$only" ]; then
        # A group that names its tests and finds none names nothing any
        # more: a test renamed, or moved where no target reads the filter.
        named=1
        mapfile -t targets < <(filtered_test_targets "$crate")
        if [ ${#targets[@]} -eq 0 ]; then
            fail "$crate oracle tests ($only): the crate has no test target that takes a filter"
            action "name the group's tests in a target with the standard harness, or drop the group"
            return 1
        fi
    else
        targets=(--tests)
    fi
    ORACLE_LABEL="$crate oracle tests${only:+ ($only)}"
    ORACLE_NONE="${only:+no ignored test is named $only any more}${only:-none are marked #[ignore] yet}"
    ORACLE_NAMED="$named"
    ORACLE_RUN_ENVIRONMENT=("${pinned[@]}")
    ORACLE_CARGO=(-p "$crate" "${features[@]}" "${targets[@]}")
    ORACLE_ARGUMENTS=(--ignored ${only:+"$only"} "${skipping[@]}")
    ORACLE_NETWORK=0
    [ ${#features[@]} -eq 0 ] || ORACLE_NETWORK=1
}

# The environment of Debian's programs the pinned oracle groups ask
# (decision 0077): laid out once a run by `cargo xtask oracles lay`, into the
# target directory as cargo states it, and its directory kept in
# ORACLE_ENVIRONMENT. Fails where it cannot be laid out -- the archive and
# snapshot.debian.org both out of reach, a package not the one pinned.
ORACLE_ENVIRONMENT=""
oracle_environment() {
    [ -n "$ORACLE_ENVIRONMENT" ] && return 0
    local target laid
    target="$(cd "$REPO_ROOT" && cargo metadata --format-version 1 --no-deps --offline 2>/dev/null \
        | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')" \
        || return 1
    laid="$(cd "$REPO_ROOT" && env CARGO_TARGET_DIR="$target" nice -n 19 cargo xtask oracles lay)" \
        && [ -d "$laid" ] || return 1
    ORACLE_ENVIRONMENT="$laid"
}

# The tests of a crate ignored as measurements (§5d rule 33): the function
# after each `#[ignore = "a measurement...` in its tracked sources.
measurements_of() {
    local directory
    directory="$(crate_directory "$1")" || return 1
    git -C "$REPO_ROOT" ls-files -z "$directory/*.rs" \
        | (cd "$REPO_ROOT" && xargs -0 -r awk '
            /#\[ignore = "a measurement/ { pending = 1; next }
            pending && match($0, /fn [a-z0-9_]+/) {
                print substr($0, RSTART + 3, RLENGTH - 3); pending = 0
            }')
}

# The targets of a crate whose tests take a name filter, as cargo selects them:
# `--lib` and `--bin <name>` for the unit tests in src/, `--test <name>` for a
# file under tests/ -- every one that cargo tests by default, with the
# standard harness, and whose required features this run turns on: none, as
# the oracle groups turn none on, so a target that requires one is left as
# `--tests` leaves it.
filtered_test_targets() {
    local crate="$1"
    (cd "$REPO_ROOT" && cargo metadata --format-version 1 --no-deps --locked 2>/dev/null) \
        | python3 -I -c '
import json, sys, tomllib
crate = sys.argv[1]
for package in json.load(sys.stdin)["packages"]:
    if package["name"] != crate:
        continue
    manifest = tomllib.load(open(package["manifest_path"], "rb"))
    declared = [manifest.get("lib", {})] + manifest.get("bin", []) + manifest.get("test", [])
    unharnessed = {t.get("name") for t in declared if t.get("harness", True) is False}
    for target in package["targets"]:
        if not target.get("test") or target["name"] in unharnessed \
                or target.get("required-features"):
            continue
        kinds = target["kind"]
        if "lib" in kinds or "rlib" in kinds or "cdylib" in kinds:
            print("--lib")
        elif "bin" in kinds:
            print("--bin")
            print(target["name"])
        elif "test" in kinds:
            print("--test")
            print(target["name"])
' "$crate"
}

# The commit tier's tests (F11): those of every crate the change touches and
# of every crate that depends on one, the oracles among them, which is what
# lets a bisect stop at the commit that broke a test. ci/affected.py decides
# which crates, having first asked itself its fixed cases; a change a test may
# read outside crates/ is all of them.
#
# The crates a change since the base $2 is, as ci/affected.py decides, in
# AFFECTED_CRATES -- `*` alone for every crate, none where no crate's test
# reads what changed -- for the stage $1. Fails, saying why, where git or the
# helper could not answer. The base was found before, so a comparison Git
# refuses is the repository's fault.
affected_crates() {
    local what="$1" base="$2" changed
    AFFECTED_CRATES=()
    if ! changed="$(git -C "$REPO_ROOT" diff --name-only "$base" --)"; then
        fail "$what: git cannot compare the tree with $base"
        action "make the repository readable (git status says why)"
        return 1
    fi
    # Each answer taken whole before it is read: a helper that failed and said
    # nothing would otherwise read as nothing changed, and the stage would
    # pass with no test run.
    local untracked said
    if ! untracked="$(git -C "$REPO_ROOT" ls-files --others --exclude-standard)"; then
        fail "$what: git cannot list the files it does not track"
        return 1
    fi
    changed+=$'\n'"$untracked"
    if ! said="$(python3 -I "$REPO_ROOT/ci/affected.py" "$REPO_ROOT" <<<"$changed")"; then
        fail "$what: ci/affected.py failed; its error is above"
        action "run python3 -I ci/affected.py . with the changed paths on its standard input"
        return 1
    fi
    [ -n "$said" ] && mapfile -t AFFECTED_CRATES <<<"$said"
    local line wrong=0
    for line in "${AFFECTED_CRATES[@]}"; do
        if [[ "$line" == FAIL$'\t'* ]]; then fail "${line#FAIL$'\t'}"; wrong=1; fi
    done
    if [ "$wrong" -eq 1 ]; then
        action "ci/affected.py's FIXED cases say what it must answer; mend the rule, not the case"
        return 1
    fi
}

# The arguments that select the L1-L2 tests of the crates named, for `cargo
# test`, in AFFECTED_SELECTION: the workspace less the crates left out,
# rather than the crates by name -- cargo refuses --lib for a crate named
# that has no library, and tolerates it across a workspace, as long as one
# crate left has one. atomos-cli alone, a program and no library, is asked
# without it.
affected_selection() {
    crates_placed
    local crate directory targets=(--bins --tests)
    AFFECTED_SELECTION=(--workspace)
    while IFS= read -r crate; do
        in_list "$crate" "$@" || AFFECTED_SELECTION+=(--exclude "$crate")
    done < <(workspace_crates)
    for crate in "$@"; do
        directory="$(crate_directory "$crate")" || continue
        if [ -f "$REPO_ROOT/$directory/src/lib.rs" ]; then
            targets=(--lib --bins --tests)
            break
        fi
    done
    AFFECTED_SELECTION+=("${targets[@]}")
}

stage_affected() {
    if ! have_workspace; then skip "affected tests: no workspace yet"; return 0; fi
    local base since crates=() said
    # The change is everything since the last point that was tested: since
    # the change's base, as the driver's one resolver says it (`cargo xtask
    # base`, CONTRIBUTING §10) -- the commit the run handed, checked, or the
    # empty tree where nothing is before. None is no base, and fails.
    if ! said="$("$ATOMOS_CI_DRIVER" base "$REPO_ROOT")"; then
        fail "affected tests: the change has no base to compare with, as said above"
        return 1
    fi
    base="${said%%$'\t'*}"
    # Said as the driver's jobs say it: the commit, or the start where
    # nothing is before and the base is the empty tree.
    since="$base"
    if [ "$(git -C "$REPO_ROOT" cat-file -t "$base")" = tree ]; then since="the start"; fi
    affected_crates "affected tests" "$base" || return 1
    crates=("${AFFECTED_CRATES[@]}")
    if [ ${#crates[@]} -eq 0 ]; then
        note "affected tests: nothing changed since $since that a crate's test reads"
        return 0
    fi
    if [ "${crates[*]}" = "*" ]; then
        note "affected tests: a change since $since outside crates/ that tests read: every crate"
        # The oracle groups, a few seconds of a core most of them, run
        # beside the L1-L2 step's programs.
        test_steps_begin || return 1
        test_step_record 0 "L1-L2 tests" "no crate has a test yet" cargo test --workspace --lib --bins --tests
        oracle_tests
        network_steps || { test_steps_end; return 1; }
        feature_gated_steps || { test_steps_end; return 1; }
        test_steps_finish
        return 0
    fi
    note "affected tests since $since: ${crates[*]}"
    affected_selection "${crates[@]}"
    # Named for its crates, in order: its deadline is measured on the runs
    # of the same tests, never of another set as many.
    test_steps_begin || return 1
    test_step_record 0 "L1-L2 tests of $(printf '%s\n' "${crates[@]}" | sort | paste -sd' ')" \
        "none of them has a test yet" \
        cargo test "${AFFECTED_SELECTION[@]}"
    oracle_tests "${crates[@]}"
    network_steps "${crates[@]}" || { test_steps_end; return 1; }
    feature_gated_steps "${crates[@]}" || { test_steps_end; return 1; }
    test_steps_finish
}

# The steps of the network's suite (§5d rule 33) of the crates named, or of
# every crate where none is, recorded among the steps of the open batch and
# run beside them (decision 0144): a crate's targets one step, built once
# with the features they need. Which they are is the driver's, from cargo
# metadata and each test file's head (`cargo xtask suites network`,
# atomos_ci::suites) -- never a list here, so that a target added is run
# without a word written anywhere else (roadmap M0.256). A step that runs no
# test fails: a harness = false target says libtest's summary line. Where
# Debian's archive or the registry is out of reach, each step is a skip by
# name, as the acceptance tests' are. Fails, saying why, where the driver
# cannot say the targets.
network_steps() {
    local listing words target
    if ! listing="$("$ATOMOS_CI_DRIVER" suites network "$@")"; then
        fail "the network's test targets could not be read; the driver said why above"
        action "cargo xtask suites network says why"
        return 1
    fi
    local reachable=1 host
    for host in deb.debian.org registry-1.docker.io; do
        timeout 10 bash -c "exec 3<>/dev/tcp/$host/443" 2>/dev/null && continue
        reachable=0
        break
    done
    while IFS=$'\t' read -r -a words; do
        [ ${#words[@]} -ge 3 ] || continue
        if [ "$reachable" -eq 0 ]; then
            skip "${words[0]}'s tests over the network: $host is not reachable from here"
            continue
        fi
        local selected=()
        for target in "${words[@]:2}"; do
            selected+=(--test "$target")
        done
        test_step_record --machine-network 1 "${words[0]}'s tests over the network" "they ran no test" \
            cargo test -p "${words[0]}" --features "${words[1]}" "${selected[@]}"
    done <<<"$listing"
}

# The steps of the feature-gated suite (§10, "A feature that gates tests
# runs them in a named stage"): the test functions a feature of the product
# compiles within a crate's library or programs -- atomos-wayland's harness
# -- of the crates named, or of every crate where none is, a step a set of
# features, built with them and run beside the others. Which they are is
# the driver's, from each crate's module graph (`cargo xtask suites
# feature-gated`, atomos_ci::suites). Fails, saying why, where the driver
# cannot say them.
feature_gated_steps() {
    local listing words
    if ! listing="$("$ATOMOS_CI_DRIVER" suites feature-gated "$@")"; then
        fail "the feature-gated tests could not be read; the driver said why above"
        action "cargo xtask suites feature-gated says why"
        return 1
    fi
    while IFS=$'\t' read -r -a words; do
        [ ${#words[@]} -ge 3 ] || continue
        test_step_record 0 "${words[0]}'s tests with ${words[1]}" "they ran no test" \
            cargo test -p "${words[0]}" --features "${words[1]}" "${words[@]:2}"
    done <<<"$listing"
}

# The performance of atomos, the release before and the candidate measured
# in turn on this machine (roadmap M15.49, decision 0059's stage 3): `cargo
# xtask bench` over every scenario, the candidate this checkout -- its
# programs built as the effect stage builds them -- and the version before
# `main`, the last release, and nothing else: each scenario is judged by
# its row of the candidate's ci/budgets.tsv, and a slowdown the candidate
# means to make is a shift that row accepts by the owner's grant, written
# against this release (`base:`) and spent when the next one moves main,
# never by comparing with another version. The version before is cloned beside this tree, on its
# disk, sharing its objects -- outside it, as cargo reads the configuration
# of every directory above the one it runs in, and this tree's must not
# build the version before -- and its programs built there by its own
# `cargo xtask release programs` into its own target, as it was released;
# removed when the bench is done. The runs, their logs, timelines and the
# verdicts go to target/bench/run. A scenario slower in processor time
# beyond its least change and its accepted factor, measured again and
# slower again, the candidate's `atomos validate` executing more
# instructions than its row allows (validate-instructions-reference), or a
# run of the candidate's that failed, fails the stage.
# What was not compared --
# the release before that cannot be built, a scenario it could not run,
# one blocked or measured and not judged -- is a skip, by a cause of a fixed
# set (docs/ci.md): a skip no row of ci/skips-allowed.tsv allows holds main,
# and each row is the owner's to consent to (Q-322).
stage_bench() {
    if ! have_workspace; then skip "bench: no workspace yet"; return; fi
    local commit before run="$REPO_ROOT/target/bench/run" status=0 scenario cause
    if ! commit="$(git -C "$REPO_ROOT" rev-parse --verify --quiet "main^{commit}")"; then
        fail "bench: main names no commit, and the release before is what the candidate is compared with"
        return
    fi
    release_built "bench" || return
    if ! before="$(mktemp -d "$(dirname "$REPO_ROOT")/.atomos-bench-before.XXXXXX")"; then
        fail "bench: no directory for the version before could be made beside $REPO_ROOT"
        return
    fi
    if ! git clone --quiet --shared --no-checkout "$REPO_ROOT" "$before/checkout" \
       || ! git -C "$before/checkout" checkout --quiet --detach "$commit"; then
        fail "bench: the version before, main at $commit, could not be checked out in $before"
        rm -rf "$before"
        return
    fi
    # Its own way of building, in a subshell: its own driver, by cargo in
    # its checkout, its checkout their REPO_ROOT, its own target. A version
    # whose driver's help names no `release programs` -- no `cargo xtask` at
    # all, or a driver without the entry point -- has no entry point
    # (status 3); status 1 is a build that failed.
    local built=0
    ( REPO_ROOT="$before/checkout"; unset CARGO_TARGET_DIR; cd "$REPO_ROOT" || exit 1
      help="$(cargo xtask help 2>/dev/null)" || exit 3
      grep -q '^ *release programs ' <<<"$help" || exit 3
      release_built "bench: the version before, main" cargo xtask ) || built=$?
    if [ "$built" -eq 3 ]; then
        skip "bench: not compared: the last release, main, has no cargo xtask release programs to be built as it was released by"
        rm -rf "$before"
        return
    elif [ "$built" -ne 0 ]; then
        skip "bench: not compared: the last release, main, could not be built as it was released"
        rm -rf "$before"
        return
    fi
    rm -rf "$run"
    cargo xtask bench --before "$before/checkout" --candidate "$REPO_ROOT" --into "$run" \
        --base "$commit" || status=$?
    rm -rf "$before"
    if [ -f "$run/left-out.tsv" ]; then
        while IFS=$'\t' read -r scenario cause; do
            skip "bench: $scenario not compared: $cause"
        done < <(tail -n +2 "$run/left-out.tsv")
    fi
    # What waits for a row of the roadmap: not measured, by name and row,
    # as stage_outstanding says what is not built yet.
    if [ -f "$run/outstanding.tsv" ]; then
        while IFS=$'\t' read -r scenario carrier why; do
            skip "bench: $scenario not measured until $carrier: $why"
        done < <(tail -n +2 "$run/outstanding.tsv")
    fi
    # 4: none slower and a scenario not compared, each said as a skip above
    # (decision 0424: a skip has its own code).
    case "$status" in
        0|4) ;;
        *) fail "bench: the candidate is slower than main in processor time, measured twice, executes more instructions in atomos validate than ci/budgets.tsv's validate-instructions-reference allows, or a run of it failed, or the bench could not run (status $status; above, and $(rel "$run") holds every run)" ;;
    esac
}

# What the release tier asks for (Q-326) and is not built yet, each named as a
# skip: a release tier says what it did not check rather than passing on less.
# main moves on a run whose only skips are these (Q-322); the list only
# shrinks, and a skip added to it needs the owner's consent.
stage_outstanding() {
    skip "the update from the last release, with its fallback: not built yet (M9)"
    skip "reproducibility: a second build from the first's lock list, in a fresh sandbox with no cache and its surroundings changed, the same byte for byte (Q-328): not built yet (M2)"
    skip "the TLS audit beyond the claims a serving machine answers: not built yet (M2.38)"
}

# §10: the test stages follow §7's level hierarchy, not cargo's target kinds.
# Where a test file sits says nothing about what it proves -- a test in tests/
# that reads back a written file is L1, and a test in src/ that drives a live
# service is L3.
#
# L1 and L2: the mechanism works, and the system accepted the setting. Nothing
# is running, so this is every test cargo can execute here.
stage_mechanism() {
    # What the unit tests start of this machine's: swtpm, the TPM of every
    # machine a test starts (decision 0063), and swtpm_setup, which
    # manufactures it, which atomos-testkit's and atomos test's own unit
    # tests start. Required, not skipped: ci/host-setup.sh installs them.
    local program
    for program in /usr/bin/swtpm /usr/bin/swtpm_setup; do
        if [ ! -x "$program" ]; then
            fail "L1-L2 tests: $program is not installed, and the unit tests of atomos-testkit and atomos test start it: run ci/host-setup.sh"
            return 1
        fi
    done
    # And what the atomos Desktop's UI tests draw on (decision 0104): the
    # headless compositor atomos-desktop-testkit starts -- its bus is
    # atomos's own broker, a thread of the test --, the one font family a reference picture is drawn in, and the messages
    # category of the C library's C.UTF-8, which the tests' own locale is;
    # and what the Camera's window tests start (decision 0223): PipeWire's
    # daemon and pw-link, on a runtime directory of the test's own.
    local needed
    for needed in /usr/bin/weston /usr/bin/setpriv \
                  /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf \
                  /usr/lib/locale/C.utf8/LC_MESSAGES/SYS_LC_MESSAGES \
                  /usr/bin/pipewire /usr/bin/pw-link; do
        if [ ! -e "$needed" ]; then
            fail "L1-L2 tests: $needed is not installed, and the atomos Desktop's UI tests draw with it: run ci/host-setup.sh"
            return 1
        fi
    done
    test_steps_begin || return 1
    test_step_record 0 "L1-L2 tests" "no crate has a test yet" cargo test --workspace --lib --bins --tests
    oracle_tests
    # And every crate's tests over the network: the registry's conversation,
    # a package installed for real, names refused against the archive's real
    # indexes, whole builds of plain packages, OpenZFS and the image
    # programs built for real, the publishers' feeds -- each crate's one
    # step beside the others, the targets the driver reads from cargo
    # metadata (network_steps); and the tests the product's features compile
    # within a crate (feature_gated_steps).
    network_steps || { test_steps_end; return 1; }
    feature_gated_steps || { test_steps_end; return 1; }
    test_steps_finish
}

# What only a running machine reaches (§7), measured in the machines of the
# tests it names, which the release tier boots for it (M0.101); the driver's
# coverage reads it and the other lists itself (atomos_ci::coverage).
COVERAGE_MACHINES="$REPO_ROOT/ci/coverage-machines.tsv"

# The crates whose oracle group the coverage stage runs in its measurement,
# beside the fixed tests (the coordinator's ruling of 2026-12-23, sealerkey's
# review 4 (a)): code only a TPM answers, which the software TPM their
# oracles start stands in for on every machine that measures, so that its
# lines are held to those oracles' assertions as every other line is to its
# tests' -- never listed as gaps. A crate's general group alone, as the
# mechanism stage runs it (oracle_group_resolved). And atomos-journal's
# (the coordinator's ruling of 2026-12-26 on journalreaders' review): the
# test kit's held journald (crates/atomos-testkit/src/held_journald.rs) is
# code only the oracles that hold Debian's journald reach, the TPM crates'
# case -- measured under ended_sender's assertions, not excused as a gap.
COVERAGE_ORACLES=(atomos-tpm atomos-device-signer atomos-journal atomos-keyring atomos-test-setup atomos-update)

# The runs coverage_oracles resolved for the measurement, each a crate and
# the arguments its test programs are handed, the words separated by the
# unit separator: none until coverage_oracles names them, so that the
# coverage breaker's measurement of its own fixture runs none.
COVERAGE_ORACLE_RUNS=()

# The core, which §7 holds to 100 % coverage and to every mutant caught: the
# paths of ci/core-paths.tsv, a row each, its comments and blank lines aside,
# read into CORE_PATHS. What each file is there for, the list says; that each
# is a Rust file of the crates, named once, the lint stage's rule "§7 core"
# holds. A list that is gone, or names nothing, fails the stage that reads
# it, as the oracle groups' does: a core of nothing would pass at 100 %.
core_paths() {
    CORE_PATHS=()
    local listed="$REPO_ROOT/ci/core-paths.tsv"
    if [ ! -f "$listed" ]; then
        fail "ci/core-paths.tsv, the core, is missing"
        action "restore it: coverage holds the core to 100 % and mutation tries its mutants"
        return 1
    fi
    mapfile -t CORE_PATHS < <(grep -vE '^(#|$)' "$listed" | cut -f1)
    if [ "${#CORE_PATHS[@]}" -eq 0 ]; then
        fail "ci/core-paths.tsv names no file: a core of nothing holds nothing (§10)"
        action "restore the core's rows"
        return 1
    fi
}

# The property tests, by name, one a line: what the core is measured
# without. libtest skips by substring of a test's whole path, so a name that
# another test's path holds -- its name, the same name included, or a
# module's -- would skip that one too; such a pair is said instead, on a
# line of its own that starts with CLASH. Two property tests of one name
# clash with nothing: both are skipped, as both should be.
property_tests() {
    python3 - "$REPO_ROOT" <<'PYEOF'
import pathlib
import re
import sys

names, others = set(), set()
for path in sorted(pathlib.Path(sys.argv[1]).glob("crates/**/*.rs")):
    text = path.read_text(encoding="utf-8")
    blocks = []
    for start in re.finditer(r"proptest!\s*\{", text):
        depth, end = 0, start.end() - 1
        for end in range(start.end() - 1, len(text)):
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            if depth == 0:
                break
        blocks.append((start.end() - 1, end))
        names.update(re.findall(r"\bfn\s+([a-z_0-9]+)\s*\(", text[start.end() - 1 : end]))
    for found in re.finditer(r"\b(?:fn|mod)\s+([a-z_0-9]+)", text):
        if not any(begin <= found.start() < end for begin, end in blocks):
            others.add(found.group(1))
clashes = sorted(
    f"{name} names another test or module too" if other == name else f"{other} holds {name}"
    for name in names
    for other in others
    if name in other
)
if clashes:
    print("CLASH " + "; ".join(clashes))
else:
    print("\n".join(sorted(names)))
PYEOF
}

# The property tests' names against every other test's and module's: each
# skipped by name while coverage is measured, none may skip another.
check_property_names() {
    ask_breakers check_property_names || return
    local said
    said="$(property_tests)"
    if [[ "$said" == CLASH* ]]; then
        fail "a property test's name is part of another test's or module's: ${said#CLASH } (§7)"
        action "rename the property test: the core is measured skipping it, by its name"
        return 1
    fi
    note "$(grep -c . <<<"$said") property test(s), each skipped by a name no other test holds"
}

# The property names' breakers: a fixed test of a property test's own name,
# and one whose name holds it.
breaker_property_names_twin() {
    mkdir -p "$1/crates/atomos-alpha/src" "$1/crates/atomos-alpha/tests"
    printf 'proptest! {\n    #[test]\n    fn round_trips(value in 0u8..) {}\n}\n' >"$1/crates/atomos-alpha/src/lib.rs"
    printf '#[test]\nfn round_trips() {}\n' >"$1/crates/atomos-alpha/tests/fixed.rs"
    check_property_names
}

breaker_property_names_held() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'proptest! {\n    #[test]\n    fn round_trips(value in 0u8..) {}\n}\n#[test]\nfn round_trips_once() {}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_property_names
}

# A coverage run that did not pass, said as what it was: a test that failed
# under instrumentation, by name, or else what the caller says it means.
coverage_run_failed() {
    local output="$1" otherwise="$2"
    # The whole run is kept where the next run does not overwrite it before
    # somebody reads it: a test that fails once in many runs is read after
    # the fact or not at all.
    local kept="$REPO_ROOT/target/coverage-failed-$(date +%Y%m%dT%H%M%S).log"
    cp "$output" "$kept" 2>/dev/null || kept="(not kept: $output)"
    local late
    if late="$(past_deadline "$output")"; then
        fail "$late, while coverage was measured (§7)"
        case "$late" in
            *"was ended with the steps run beside it"*)
                action "the whole run in $(rel "$kept"): where the program named had run only seconds, the programs together outran the bound -- see how many never started and whether the machine had measured them (decision 0144, point 3, amended 2026-12-23); where it had run most of the bound, run it alone" ;;
            *)
                action "the whole run in $(rel "$kept"): run the test named alone; one that hangs only under instrumentation is timing on something" ;;
        esac
    elif grep -qE '^test result: FAILED|^error: test failed|^FAILED: ' "$output"; then
        # A test with the standard harness says its name on its stdout
        # header; one of a harness = false target says `FAILED: <check>`.
        grep -E -- '---- .* stdout ----|^error: test failed|^FAILED: ' "$output" >&2
        fail "a test failed while coverage was measured (§7)"
        if grep -q 'path must be shorter than SUN_LEN' "$output"; then
            action "a socket's path was longer than an address holds: one bound under CARGO_TARGET_TMPDIR, which the coverage build lies too deep for in every checkout, lies in atomos_testkit::shallow::directory instead (§5d rule 31)"
        fi
        action "the test named above, the whole run in $(rel "$kept"): run it alone; one that fails only under instrumentation is timing on something"
    else
        fail "$otherwise"
        action "the whole run is in $(rel "$kept")"
    fi
}

# The programs a build linked, one path a line, from cargo's messages of it
# (`--message-format=json`) in the file $1: every artifact with an
# executable -- a test program, or a program a test starts. Each line of the
# file is one message; one that is not fails the reading, as does a build
# that names no program.
coverage_programs() {
    python3 -I - "$1" <<'PYEOF'
import json
import sys

programs = set()
with open(sys.argv[1], encoding="utf-8") as messages:
    for line in messages:
        message = json.loads(line)
        if message.get("reason") == "compiler-artifact" and message.get("executable"):
            programs.add(message["executable"])
if not programs:
    sys.exit("cargo named no program it linked")
print("\n".join(sorted(programs)))
PYEOF
}

# One measurement's build and run: the workspace at $2 built for coverage in
# the build directory $3, every program the build linked named in the run's
# own directory $4, and the fixed tests run with the rest of the arguments,
# to the deadline of the step $1 names -- and beside them, as steps of the
# same batch, each oracle group COVERAGE_ORACLE_RUNS names, a run of none of
# its tests failing it: its crate built alone, so with the features it asks
# alone, its programs named with the workspace's. A program of such a crate
# is then linked twice to the one path cargo names it by, target/debug/<name>,
# and the second link replaces the first, which the workspace's tests ran
# (coverage_linked).
#
# The run's directory is made anew, and the report reads it alone
# (coverage_report): a hard link to each program cargo's messages name, made
# as soon as cargo linked it, under debug/, and the profiles the tests
# write. cargo-llvm-cov's report would
# read every program it finds in the build directory, and a build directory
# keeps what earlier builds made: units of a crate the workspace no longer
# has, which `cargo clean -p` does not reach, and with them any of a name a
# test of today has. A function such a program holds, read beside this
# run's, counts as uncovered where its lines stood -- comments, by then
# (2026-12-13) -- so the measurement is handed what this run built, and
# nothing is taken away from the build directory, which cargo then keeps
# fresh: nothing is compiled that has not changed.
#
# The environment is cargo-llvm-cov's own for running the build outside
# it (`show-env`), so cargo itself is run and says what it linked.
#
# The counters are LLVM's continuous mode (`%c`, decision 0139): each
# program maps its profile before `main` and counts into the mapping, so a
# process counts whatever it runs whether or not it ever writes a file --
# a helper confined so that it can open nothing and is ended by `SIGKILL`,
# a forked child that leaves by `_exit`. On Linux that mode needs the
# counters reached through a bias the runtime sets as it maps them
# (`-runtime-counter-relocation`), added to the flags cargo-llvm-cov gives
# the workspace's crates; separated as its own are, by a unit separator.
# cargo's fingerprints do not see those flags, so the build directory a
# measurement is handed is one no build without them wrote (coverage).
# No flag makes the counters atomic: rustc 1.100.1 lowers every increment
# of `-C instrument-coverage` as an atomic add already, and threads racing
# on one counter lose none (measurement 0180); LLVM's
# `-instrprof-atomic-counter-update-all` leaves the programs byte for byte
# as they are. atomos-ci's tests/conservation.rs holds every toolchain to it.
coverage_measure() {
    local step="$1" workspace="$2" build="$3" run="$4"
    shift 4
    rm -rf -- "$run"
    mkdir -p -- "$run/debug" || return
    (
        cd -- "$workspace" || exit
        export CARGO_TARGET_DIR="$build"
        shown="$(cargo llvm-cov show-env --export-prefix)" || exit
        eval "$shown"
        export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
        # The build's own processes -- build scripts, which run only where
        # what they read changed -- count apart from the tests', where no
        # report reads them: what a test reaches is measured, and the same
        # whether the build was warm or cold.
        export LLVM_PROFILE_FILE="$run/building/atomos-%p-%m%c.profraw"
        # A part that takes the archive builds nothing: the programs, and
        # their links in the run's directory the report reads, are laid out
        # from it as its steps run (test_steps_run), where the first part's
        # archive job linked them (TEST_STEPS_ALSO).
        if ! archive_taking; then
            cargo test --workspace --tests --no-run --message-format=json-render-diagnostics \
                >"$run/messages.json" || exit
            coverage_linked "$run" "$run/messages.json" || exit
            for oracle in "${COVERAGE_ORACLE_RUNS[@]}"; do
                cargo test -p "${oracle%%$'\x1f'*}" --tests --no-run \
                    --message-format=json-render-diagnostics >"$run/oracle.json" || exit
                coverage_linked "$run" "$run/oracle.json" || exit
            done
        fi
        TEST_STEPS_ALSO=("$run/debug" "$run/programs")
        # `%m`, the program's module signature, tells a torn profile's
        # program (coverage_settle).
        export LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
        test_steps_begin || exit 1
        test_step_record 0 "$step" "" cargo test --workspace --tests -- "$@"
        for oracle in "${COVERAGE_ORACLE_RUNS[@]}"; do
            IFS=$'\x1f' read -r -a handed <<<"$oracle"
            test_step_record 1 "${handed[0]} oracle tests, measured" \
                "none of ${handed[0]}'s oracle tests ran" \
                cargo test -p "${handed[0]}" --tests -- "${handed[@]:1}"
        done
        status=0
        for ((index = 0; index < ${#TEST_STEP_NAMES[@]}; index++)); do
            [ -f "$TEST_STEPS/$index.skipped" ] || continue
            printf '%s could not run: %s\n' "${TEST_STEP_NAMES[index]}" \
                "$(cat -- "$TEST_STEPS/$index.skipped")" >>"$run/tests.log"
            status=1
        done
        if [ "$status" -eq 0 ]; then
            test_steps_run
            for ((index = 0; index < ${#TEST_STEP_NAMES[@]}; index++)); do
                cat -- "$TEST_STEPS/$index.log" >>"$run/tests.log"
                [ "$(cat -- "$TEST_STEPS/$index.status")" = 0 ] || status=1
            done
        fi
        test_steps_end
        cat -- "$run/tests.log"
        exit "$status"
    )
}

# Each program cargo's messages in $2 name, added to the programs of the run
# whose directory is $1 and hard-linked under its debug/ as it is now, once
# for each file: a program cargo links again to the same path, as an oracle
# group's crate built alone links its own programs, is a file of its own,
# and the report reads both -- each counts the processes of the build they
# were run from (a test's `CARGO_BIN_EXE_<name>`), where a symbolic link
# would read the last alone and count the other's runs as none.
coverage_linked() {
    local program file count
    coverage_programs "$2" >"$1/linked" || return
    count="$(find "$1/debug" -mindepth 1 -maxdepth 1 | wc -l)"
    while IFS= read -r program; do
        printf '%s\n' "$program" >>"$1/programs"
        file="$(stat -L -c '%d:%i' -- "$program")" || return
        grep -qxF -- "$file" "$1/files" 2>/dev/null && continue
        printf '%s\n' "$file" >>"$1/files"
        count=$((count + 1))
        mkdir -- "$1/debug/$count" && ln -- "$(realpath -- "$program")" "$1/debug/$count/" || return
    done <"$1/linked"
}

# The feature-gated units' tests measured into the run coverage_measure made
# (CONTRIBUTING §10, "A feature that gates tests runs them in a named stage",
# and §7: their lines are held to 100 % as every other line is): each unit
# `cargo xtask suites feature-gated` lists -- a crate, the product's features
# that compile tests within it, and what of it holds them -- built in the
# same build directory $3 with its features, its programs linked beside the
# workspace's in the run's directory $4 (coverage_linked), and its tests run
# with the rest of the arguments, their profiles beside the workspace's, so
# that one report reads both: a line the feature compiles is measured, and a
# line both builds compile counts what either reached.
coverage_measure_features() {
    local step="$1" workspace="$2" build="$3" run="$4"
    shift 4
    local listing
    if ! listing="$(cd -- "$workspace" && "$ATOMOS_CI_DRIVER" suites feature-gated)"; then
        printf 'the feature-gated tests could not be read; the driver said why above\n'
        return 1
    fi
    (
        cd -- "$workspace" || exit
        export CARGO_TARGET_DIR="$build"
        shown="$(cargo llvm-cov show-env --export-prefix)" || exit
        eval "$shown"
        export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
        while IFS=$'\t' read -r -a words; do
            [ ${#words[@]} -ge 3 ] || continue
            export LLVM_PROFILE_FILE="$run/building/atomos-%p-%m%c.profraw"
            cargo test -p "${words[0]}" --features "${words[1]}" "${words[@]:2}" --no-run \
                --message-format=json-render-diagnostics >"$run/messages-feature.json" || exit
            coverage_linked "$run" "$run/messages-feature.json" || exit
            export LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
            bounded_test_run "$step" "$run/tests-feature.log" \
                cargo test -p "${words[0]}" --features "${words[1]}" "${words[@]:2}" -- "$@"
            status=$?
            cat -- "$run/tests-feature.log"
            [ "$status" -eq 0 ] || exit "$status"
        done <<<"$listing"
    )
}

# The runs of COVERAGE_ORACLES' groups, into COVERAGE_ORACLE_RUNS, each
# resolved as the mechanism stage resolves it (oracle_group_resolved): the
# crate's general group, the arguments its programs are handed. Fails where
# one does not run -- a tool missing, which oracle_group_resolved says, or
# a group that lays the pinned environment or reaches the network, which
# the measurement does not give it: the lines only its tests reach would
# read as uncovered with the cause unsaid.
coverage_oracles() {
    COVERAGE_ORACLE_RUNS=()
    oracle_groups
    local crate group rest joined found
    for crate in "${COVERAGE_ORACLES[@]}"; do
        found=0
        for group in "${ORACLE_GROUPS[@]}"; do
            rest="${group#*:}"
            # Its general group: no third field naming some of its tests.
            if [ "${group%%:*}" != "$crate" ] || [ "$rest" != "${rest%%:*}" ]; then
                continue
            fi
            found=1
            if ! oracle_group_resolved "$group"; then
                fail "coverage: $crate's oracle tests cannot run here, and the lines only they reach would read as uncovered (§7)"
                action "install what the skip or failure above names (ci/host-setup.sh)"
                return 1
            fi
            if [ ${#ORACLE_RUN_ENVIRONMENT[@]} -gt 0 ] || [ "$ORACLE_NETWORK" = 1 ]; then
                fail "coverage: $crate's oracle group lays the pinned environment or reaches the network, which the measurement does not give it (§7)"
                action "take $crate out of COVERAGE_ORACLES in ci/legacy.sh"
                return 1
            fi
            printf -v joined '%s\x1f' "$crate" "${ORACLE_ARGUMENTS[@]}"
            COVERAGE_ORACLE_RUNS+=("${joined%$'\x1f'}")
        done
        if [ "$found" -eq 0 ]; then
            fail "coverage: COVERAGE_ORACLES names $crate, whose oracle groups have no general one (§7)"
            action "add \"$crate:<programs>\" to oracle_groups in ci/legacy.sh, or take $crate out of COVERAGE_ORACLES"
            return 1
        fi
    done
}

# The lcov export of a measurement (coverage_measure) of the workspace at $1,
# from the run's directory $2 alone -- its programs and its profiles -- to $3.
# The sources under the build directory $4, which build scripts generate, are
# left out, as cargo-llvm-cov leaves out its own build directory's.
coverage_report() {
    local generated
    generated="^$(printf '%s' "$4" | sed 's/[][\.^$*+?(){}|]/\\&/g')/"
    (
        cd -- "$1" || exit
        CARGO_LLVM_COV_TARGET_DIR="$2" CARGO_LLVM_COV_BUILD_DIR="$2" \
            cargo llvm-cov report --lcov --ignore-filename-regex "$generated" --output-path "$3"
    )
}

# The profiles of the run in the directory $1 settled before the run is
# reported (`cargo xtask conservation`, atomos_ci::conservation,
# measurements 0180 and 0243): each read as its process's alone, each
# function's regions counted from that process's counters by its program's
# mapping, and a function with a region below zero -- one the process never
# left: killed by a test, ended by `exit` in a callee, a thread still
# waiting -- has its counters in that profile set to zero, in place. The
# counters' expressions hold for a process whose every call returned, and
# the report adds every process's counters before it evaluates them: such a
# process's minus one cancels another's count of the same line, which then
# reads as never run (atomos-dbus's `connection.rs:497`, 2026-12-22), and
# its plus one on a line it never ran reads as reached. What was set aside
# is the run's settled.tsv. Every profile must name a program of the run by
# its binary IDs. A profile a process's end tore in the runtime's first
# write -- empty, or its header whole and the file shorter than it states,
# and shorter than its program's whole profiles, told by the module
# signature (`%m`) in the name coverage_measure gives it -- is moved to
# `$1.apart/`, made anew each run, and said; any other unreadable, or more
# than three torn, fail the stage (measurement 0180, §7). The counters
# themselves lose no increment: rustc updates them atomically. The check is
# the driver's, in Rust (decision 0200), and reads the profiles and the
# programs itself; its breakers are its own tests.
coverage_settle() {
    local said line
    if ! said="$("$ATOMOS_CI_DRIVER" conservation "$1" 2>&1)"; then
        fail "the coverage run's profiles could not be settled: ${said:-the driver said nothing} (§7)"
        return 1
    fi
    while IFS= read -r line; do
        [ -z "$line" ] || note "$line"
    done <<<"$said"
}

# The lines of the lcov export $1 under a source path ending in $2 that no
# test reached, and those measured at all: `<uncovered> <measured>`.
coverage_lines_of() {
    awk -v ending="$2" '
        /^SF:/ { here = substr($0, 4); here = substr(here, length(here) - length(ending) + 1) == ending }
        here && /^DA:/ { split(substr($0, 4), field, ","); measured++; if (field[2] == 0) uncovered++ }
        END { printf "%d %d\n", uncovered, measured }' "$1"
}

# The measurement's breaker (§7), run before it: a program an earlier build
# left in the build directory is not read. A crate is built and measured with
# a function its test never calls; its test program is planted in the build
# directory as a unit of a crate the workspace no longer has, under a name of
# a test of today -- what `cargo clean -p` leaves and the report would read
# -- and the crate is measured again without the function. Nothing may be
# uncovered then; and handed to the report, the planted program must make the
# function's lines uncovered, or the breaker proves nothing.
coverage_breaker() {
    local fixture="$REPO_ROOT/target/coverage-breaker" said lcov counts program
    local build="$REPO_ROOT/target/coverage-breaker/target"
    local run="$build/measured" retired="$build/debug/build/retired"
    rm -rf -- "$fixture"
    if ! mkdir -p -- "$fixture/src" "$retired"; then
        fail "the coverage breaker's crate could not be made in $(rel "$fixture") (§7)"
        return 1
    fi
    said="$fixture/said.log"
    lcov="$fixture/lcov.info"
    cat >"$fixture/Cargo.toml" <<'EOF'
[package]
name = "breaker"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]
EOF
    coverage_breaker_source retired >"$fixture/src/lib.rs"
    if ! unparted coverage_measure "the coverage breaker's tests" "$fixture" "$build" "$run" >"$said" 2>&1; then
        coverage_run_failed "$said" "the coverage breaker's crate could not be measured"
        return 1
    fi
    # The test program's whole unit, its fingerprint with it, as cargo
    # leaves one: cargo-llvm-cov reads an out/ directory only beside one.
    program="$(grep -m1 '/breaker-[0-9a-f]*$' "$run/programs")"
    if [ -z "$program" ] || ! cp -R -- "${program%/out/*}" "$retired/" 2>>"$said"; then
        fail "the coverage breaker found no test program of its crate to plant (§7)"
        action "what cargo named is in $(rel "$run/programs"), what it said in $(rel "$said")"
        return 1
    fi
    coverage_breaker_source >"$fixture/src/lib.rs"
    if ! unparted coverage_measure "the coverage breaker's tests" "$fixture" "$build" "$run" >"$said" 2>&1 \
        || ! coverage_report "$fixture" "$run" "$lcov" "$build" >>"$said" 2>&1; then
        coverage_run_failed "$said" "the coverage breaker's crate could not be measured"
        return 1
    fi
    counts="$(coverage_lines_of "$lcov" /src/lib.rs)"
    if [ "${counts#* }" -eq 0 ]; then
        fail "the coverage breaker's crate was measured, and the export holds none of its lines (§7)"
        action "what the measurement said is in $(rel "$said")"
        return 1
    fi
    if [ "${counts% *}" -ne 0 ]; then
        fail "the coverage measurement read a program an earlier build left: ${counts% *} of the breaker's ${counts#* } lines uncovered, where none is (§7)"
        action "the measurement is handed the programs cargo's messages name, and only them (coverage_measure)"
        return 1
    fi
    # And the same profiles reported as cargo-llvm-cov reads a build
    # directory, every program it finds there: the planted one must be among
    # them and make lines uncovered, or the breaker planted it where nothing
    # would read it and proves nothing.
    if ! { ln -s -- "$run"/*.profraw "$build/" && coverage_report "$fixture" "$build" "$lcov" "$build"; } \
        >>"$said" 2>&1; then
        coverage_run_failed "$said" "the coverage breaker's build directory could not be reported"
        return 1
    fi
    counts="$(coverage_lines_of "$lcov" /src/lib.rs)"
    if [ "${counts% *}" -eq 0 ]; then
        fail "the coverage breaker proves nothing: the build directory, read whole, made no line uncovered (§7)"
        action "the planted unit must stand where cargo leaves one, and its program hold a function no test calls"
        return 1
    fi
    rm -rf -- "$fixture"
}

# The coverage stage's build directory, below the workspace at $1. Its last
# name alone is longer than a socket's address holds once the rest of a path
# is added, so that CARGO_TARGET_TMPDIR -- the build directory's tmp/ -- is
# no place for a socket in any checkout (CONTRIBUTING.md §5d rule 31). A
# test that binds a socket there, or hands a program a path there to bind,
# fails here in every checkout, where the checkout's own length decided it
# before: four of atomos-update's tests failed in a worktree whose name was
# 17 characters long, seven in one 86 bytes deep, and passed in shorter ones
# (2026-12-21). The tests the coverage stage runs are all but the property
# tests, the oracles and the QEMU tests. Named for its counters too: a
# flag of the measurement changed is a directory of its own, built whole
# once (stage_coverage).
COVERAGE_BEYOND_AN_ADDRESS="deeper-than-a-socket-s-address-holds-deeper-than-a-socket-s-address-holds"
coverage_build_directory() {
    printf '%s/target/llvm-cov-continuous/%s' "$1" "$COVERAGE_BEYOND_AN_ADDRESS"
}

# What makes the coverage stage the guard of rule 31: a socket of a name of
# one byte directly under the coverage build's CARGO_TARGET_TMPDIR is longer
# than the 107 bytes of an address (`sun_path`, its last byte the zero that
# ends it), counted in bytes.
check_sockets_out_of_reach() {
    ask_breakers check_sockets_out_of_reach || return
    local LC_ALL=C
    local nearest
    nearest="$(coverage_build_directory "${ATOMOS_CI_BUILD_BASE:-$REPO_ROOT}")/tmp/s"
    if [ "${#nearest}" -le 107 ]; then
        fail "the coverage build's tmp/ is $(( ${#nearest} - 2 )) bytes long, and a socket's address holds a path below it: a test binding a socket under CARGO_TARGET_TMPDIR passes there in a checkout this short (§5d rule 31)"
        action "name coverage_build_directory's last directory so that its tmp/ alone is longer than an address holds"
        return 1
    fi
    note "a socket of a name of one byte under the coverage build's tmp/ is ${#nearest} bytes long, beyond the 107 an address holds: a test binding one there fails"
}

# Its breaker: a build directory as shallow as the one before 2026-12-21,
# whose tmp/ a socket's address held in a checkout with a short name.
breaker_sockets_within_reach() {
    coverage_build_directory() { printf '%s/target/llvm-cov-continuous' "$1"; }
    check_sockets_out_of_reach
}

# The breaker's crate: a function its test calls and, with an argument, one
# that only its first build holds and no test calls.
coverage_breaker_source() {
    printf 'pub fn kept(value: u8) -> u8 {\n    value.wrapping_add(1)\n}\n'
    if [ -n "${1:-}" ]; then
        printf '\npub fn retired(value: u8) -> u8 {\n    let doubled = value.wrapping_mul(2);\n    doubled.wrapping_sub(1)\n}\n'
    fi
    printf '\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn kept_adds_one() {\n        assert_eq!(super::kept(1), 2);\n    }\n}\n'
}

# The machines' part of the release tier's measurement (M0.101), in the
# build directory $1 that coverage_measure built in: the tests
# ci/coverage-machines.tsv names, booted with programs built for measuring,
# and what every program in their machines counted read back -- a run's
# directory of its own, $2, which coverage_report reports as it reports the
# host's.
#
# Its own, and reported apart: a program of the release's profile and the
# same program built for the host's tests name their functions alike and
# count them under different hashes, and one report of both keeps one
# record a function -- which made thousands of lines the host's tests run
# read as uncovered (2026-12-21). The two reports are joined line by line
# (atomos_ci::coverage): the host's says which lines are measured, and the
# machines' only adds what they ran.
#
# The programs are the release's, built by the one entry point as it builds
# them (`cargo xtask release programs --measured`) -- its set, its profiles,
# its statement of the revision -- with the measurement's flags, and
# without the release's remapping of source paths, which would name every
# line where no checkout is. Under the build directory's release/, beside
# the atomos Manual, they are what the tests take a program from
# (atomos_testkit::measured::programs, ATOMOS_MEASUREMENT/programs), and
# what the report reads each program's lines from. The build's own
# processes -- build scripts, and the gathering of the Desktop's tree --
# count apart, where no report reads them, as coverage_measure's do. The
# tests' own programs are built for measuring too: what runs around a
# machine -- the harness, `atomos` building its image -- counts on the host
# as every test does.
#
# In each machine every program counts into a share of its own: a file on
# the host made an ext4 file system without a journal, given to the machine
# as persistent memory and mounted there to be written directly
# (atomos_testkit::measured, atomos_engine::measured). Read back with
# debugfs, each record named for its share: the counters are exact however
# the machine ends, a test's SIGKILL included.
coverage_machines() {
    crates_placed
    local build="$1" run="$2"
    local said="$run/machines.log" machines="$run/measurement"
    rm -rf -- "$run"
    if ! mkdir -p -- "$run/debug"; then
        fail "the machines' coverage: its run's directory could not be made in $(rel "$run")"
        return 1
    fi
    local line path names test target count=0
    local -a targets=() order=()
    local -A chosen=()
    [ -f "$COVERAGE_MACHINES" ] || { missing ci/coverage-machines.tsv "the machines' coverage"; return 1; }
    while IFS=$'\t' read -r path names _; do
        case "$path" in '' | '#'*) continue ;; esac
        for test in $names; do
            if ! [[ "$test" =~ ^(atomos-[a-z0-9-]+/qemu[a-z0-9_]*)::([a-z0-9_:]+)$ ]]; then
                fail "ci/coverage-machines.tsv names $test for $path, where it names <crate>/<qemu target>::<test> (§7)"
                return 1
            fi
            target="${BASH_REMATCH[1]}"
            [ -n "${chosen[$target]+set}" ] || order+=("$target")
            # A test named for two files is run once.
            [[ " ${chosen[$target]:-} " == *" ${BASH_REMATCH[2]} "* ]] \
                || chosen[$target]+="${chosen[$target]:+ }${BASH_REMATCH[2]}"
        done
    done <"$COVERAGE_MACHINES"
    if [ ${#order[@]} -eq 0 ]; then
        note "the machines' coverage: ci/coverage-machines.tsv names no file, and no machine is booted for it"
        return 0
    fi
    machine_host_ready "the machines' coverage" \
        "/usr/sbin/debugfs:e2fsprogs' debugfs, to read the counters off a machine's share" || return 1

    # Each acceptance target's features, as the effect stage builds it with
    # them (`cargo xtask suites effect`).
    local listing crate features name
    local -A gated=()
    if ! listing="$("$ATOMOS_CI_DRIVER" suites effect)"; then
        fail "the machines' coverage: the acceptance test targets could not be read; the driver said why above"
        return 1
    fi
    while IFS=$'\t' read -r crate features name; do
        [ -n "$crate" ] && gated["$crate/$name"]="$features"
    done <<<"$listing"
    for target in "${order[@]}"; do
        if [ -z "${gated[$target]+set}" ]; then
            fail "ci/coverage-machines.tsv names $target, which is no acceptance test target: the qemu feature gates none of that name (§5d rule 33)"
            return 1
        fi
    done

    if ! mkdir -p -- "$machines/shares" || ! ln -s -- "$build/release" "$machines/programs"; then
        fail "the machines' coverage: its directory could not be made in $(rel "$machines")"
        return 1
    fi
    # The programs and every test program, built for measuring in the
    # measurement's own environment (coverage_measure), each named under the
    # run's debug/ after the host's.
    if ! (
        cd -- "$REPO_ROOT" || exit
        export CARGO_TARGET_DIR="$build"
        shown="$(cargo llvm-cov show-env --export-prefix 2>/dev/null)" || exit
        eval "$shown"
        export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
        # The environment they are built in, for the test programs a test
        # hands its machine (the acceptance tests' handed_tests): each
        # variable cargo-llvm-cov sets and the build directory, a NUL after
        # each, so that they are built for measuring in this build.
        for name in $(sed -n 's/^export \([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' <<<"$shown" | sort -u) CARGO_TARGET_DIR; do
            printf '%s=%s\0' "$name" "${!name}"
        done >"$machines/environment" || exit
        # The run's own driver, built already: a `cargo xtask` here would
        # build the driver anew for measuring.
        LLVM_PROFILE_FILE="$run/building/atomos-%p-%m%c.profraw" \
            "$ATOMOS_CI_DRIVER" release programs --measured --target-dir "$build" \
            --messages "$machines/programs.json" || exit
        # The programs no image carries and the tools that a machine's test
        # runs, as the effect stage builds them -- by the one entry point, in
        # cargo builds of their own, one a profile, after the release's
        # (`release programs --tested`) --, built for measuring too, where
        # the tests take them from. A unit that runs one is told the share
        # and its counters are read back; a tool a test runs over SSH is told
        # none, and counts nothing (atomos_engine::measured).
        LLVM_PROFILE_FILE="$run/building/atomos-%p-%m%c.profraw" \
            "$ATOMOS_CI_DRIVER" release programs --measured --tested --target-dir "$build" \
            --messages "$machines/programs.json" || exit
        for target in "${order[@]}"; do
            cargo test --quiet -p "${target%%/*}" --test "${target#*/}" --features "${gated[$target]}" --no-run \
                --message-format=json-render-diagnostics >>"$machines/programs.json" || exit
        done
    ) >"$said" 2>&1; then
        cat -- "$said" >&2
        fail "the machines' coverage: the programs and the tests could not be built for measuring"
        return 1
    fi
    # Each program built for measuring writes its counters where the run's
    # are: the tests asked for their names too. The manual's builder runs
    # within the build above, which builds the Manual as it gathers the
    # Desktop's tree, and counts apart with the build's own processes, where
    # no report reads them; its own tests run each of its tasks, and alone
    # reach every product line of its src/manual (measured 2026-12-29).
    local -x LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
    # shellcheck source=ci/release-flags.sh
    . "$REPO_ROOT/ci/release-flags.sh"
    if ! release_lay "$REPO_ROOT" "$build" >>"$said" 2>&1; then
        cat -- "$said" >&2
        fail "the machines' coverage: the lists a release lays could not be laid beside the programs"
        return 1
    fi
    local programs
    if ! programs="$(coverage_programs "$machines/programs.json")"; then
        fail "the machines' coverage: cargo's messages of its build name no program"
        return 1
    fi
    while IFS= read -r program; do
        count=$((count + 1))
        if ! { mkdir -- "$run/debug/$count" && ln -s -- "$program" "$run/debug/$count/"; }; then
            fail "the machines' coverage: $program could not be named in $(rel "$run/debug")"
            return 1
        fi
    done <<<"$programs"

    # Each target's tests, as the effect stage runs its own (run_acceptance),
    # their times and memory kept apart from theirs: a machine measured is
    # slower than one that is not.
    local binary results status seconds failed=0 started took listed
    acceptance_jobs
    # The recipes the tests' images build from, warmed into the store these
    # test programs share -- the build directory's tmp/, where cargo built
    # them, not the effect stage's -- as run_acceptance warms its own, and
    # held to at the end: a test's recipes are served only. The warming's
    # own counters count apart, as the build's do (coverage_measure).
    if ! LLVM_PROFILE_FILE="$run/building/atomos-%p-%m%c.profraw" "$ATOMOS_CI_DRIVER" recipes warm \
        "$build/release/atomos" "$REPO_ROOT/examples" "$build/tmp" "$TIMES/recipes-machines.tsv" "$KEPT"; then
        fail "the machines' coverage: the recipes its tests build from could not be built before them (above)"
        return 1
    fi
    started="$(date +%s)"
    local directory
    for target in "${order[@]}"; do
        if ! directory="$(crate_directory "${target%%/*}")"; then
            fail "the machines' coverage: ${target%%/*} is no crate of the workspace"
            return 1
        fi
        # By its crate as well as its name: every crate's acceptance
        # target is named qemu.
        binary="$(grep -F '"kind":["test"]' "$machines/programs.json" | grep -F "\"name\":\"${target#*/}\"" \
            | grep -F "/$directory#" | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
        if [ -z "$binary" ] || [ ! -x "$binary" ]; then
            fail "the machines' coverage: cargo built no test program of $target"
            return 1
        fi
        read -ra names <<<"${chosen[$target]}"
        if ! listed="$(tests_to_run "$binary")"; then
            fail "the machines' coverage: the tests of $target could not be listed"
            return 1
        fi
        for test in "${names[@]}"; do
            grep -Fxq -- "$test" <<<"$listed" || {
                fail "ci/coverage-machines.tsv names $target::$test, which is no test of $target that runs: none, or an ignored one (§7)"
                return 1
            }
        done
        mkdir -p "$REPO_ROOT/target/acceptance-results"
        results="$(mktemp -d -p "$REPO_ROOT/target/acceptance-results")"
        ATOMOS_MEASUREMENT="$machines" LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw" \
            run_acceptance "$REPO_ROOT/$directory" "$binary" "$results" \
            "$TIMES/memory-machines-${target%%/*}-${target#*/}.tsv" \
            "$TIMES/machines-${target%%/*}-${target#*/}.tsv" "${names[@]}"
        for test in "${names[@]}"; do
            if ! read -r status seconds _ 2>/dev/null <"$results/$test.done" \
                || ! [[ "$status" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9.]+$ ]]; then
                fail "the machines' coverage: $target::$test did not say how it came out"
                failed=$((failed + 1))
                continue
            fi
            keep_time "$TIMES/machines-${target%%/*}-${target#*/}.tsv" "$seconds" \
                "$([ "$status" -eq 0 ] && echo ok || echo failed)" "$test"
            if [ "$status" -ne 0 ]; then
                cat -- "$results/$test.log" >&2
                fail "the machines' coverage: $target::$test failed in a machine measured, after $(awk -v s="$seconds" 'BEGIN { printf "%.1f", s }') s"
                failed=$((failed + 1))
            fi
        done
        rm -rf -- "$results"
    done
    took=$(( $(date +%s) - started ))
    # The test programs the tests handed their machines, built for measuring
    # in the environment above, each named after the programs: their
    # counters are on the shares with the programs'.
    local handed
    for handed in "$machines"/handed/*.json; do
        [ -e "$handed" ] || continue
        if ! programs="$(coverage_programs "$handed")"; then
            fail "the machines' coverage: cargo's messages in $(rel "$handed") name no test program"
            failed=$((failed + 1))
            continue
        fi
        while IFS= read -r program; do
            count=$((count + 1))
            if ! { mkdir -- "$run/debug/$count" && ln -s -- "$program" "$run/debug/$count/"; }; then
                fail "the machines' coverage: $program could not be named in $(rel "$run/debug")"
                failed=$((failed + 1))
            fi
        done <<<"$programs"
    done
    if ! "$ATOMOS_CI_DRIVER" recipes held "$build/tmp"; then
        fail "the machines' coverage: a test built a recipe the warming had not (above)"
        failed=$((failed + 1))
    fi
    coverage_shares_read "$machines/shares" "$run" || failed=$((failed + 1))
    [ "$failed" -eq 0 ] || return 1
    note "the machines' coverage: ${#order[@]} test target(s) booted for ci/coverage-machines.tsv in $took s, their counters read back"
}

# Every record of LLVM's on the shares under $1 -- a machine's each, as
# atomos_testkit::measured makes them -- copied into the run's directory $2,
# named for its share, and the shares removed (`cargo xtask shares`,
# atomos_ci::shares): each read whole, of the length its share states, one
# of no bytes too, which a process ended before its runtime's first write
# leaves, for coverage_settle to judge (measurement 0180, §7).
coverage_shares_read() {
    local said
    if ! said="$("$ATOMOS_CI_DRIVER" shares "$1" "$2" 2>&1)"; then
        fail "the machines' coverage: ${said:-the driver said nothing}"
        return 1
    fi
}

# The words coverage's measurement hands every test program, into
# COVERAGE_SKIPS: `--skip` and each property test's name, and the words the
# run leaves out by ci/obsolete.tsv (CONTRIBUTING §9), whose tests run in a
# pass of their own (coverage_left_out_passes).
coverage_skips() {
    COVERAGE_SKIPS=()
    local name
    while IFS= read -r name; do
        [ -n "$name" ] && COVERAGE_SKIPS+=(--skip "$name")
    done < <(property_tests)
    left_out_words
    COVERAGE_SKIPS+=("${LEFT_OUT[@]}")
}

# The rows of the tests the run leaves out by ci/obsolete.tsv, from
# ATOMOS_CI_LEFT_OUT_ROWS (a line a test: the row's name, a tab, the test's
# full name): a line a row, its name, a tab, and its tests' names, a tab
# between, in the rows' order.
coverage_left_out_rows() {
    [ -n "${ATOMOS_CI_LEFT_OUT_ROWS:-}" ] || return 0
    awk -F '\t' 'NF == 2 && $1 != "" && $2 != "" {
        if (!($1 in tests)) order[++rows] = $1
        tests[$1] = tests[$1] "\t" $2
    }
    END { for (row = 1; row <= rows; row++) print order[row] tests[order[row]] }' <<<"$ATOMOS_CI_LEFT_OUT_ROWS"
}

# The tests the run leaves out by ci/obsolete.tsv, each row's run in a pass
# of its own over the measurement's build $1 (the coordinator's ruling of
# 2026-12-24, until the tests run in Rust, roadmap M0.87): its verdict
# tolerated and said, as the row's tests are on their way out; its
# profiles settled (coverage_settle); its lines exported beside
# the measurement's $2, and written to $3, a line each `<row>\t<export>`,
# for the driver's coverage to join and to name by their row. Fails
# where a pass cannot be measured or exported.
coverage_left_out_passes() {
    local build="$1" lcov="$2" passes="$3" row line number=0 said
    local -a fields
    : >"$passes" && : >"$passes.made" || return 1
    while IFS= read -r line; do
        IFS=$'\t' read -r -a fields <<<"$line"
        row="${fields[0]}"
        number=$((number + 1))
        said="$(mktemp)" || return 1
        if ! coverage_measure "the tests ci/obsolete.tsv leaves out by $row" "$REPO_ROOT" "$build" \
                "$build/left-out-$number" --exact "${fields[@]:1}" >"$said" 2>&1; then
            note "coverage: the tests ci/obsolete.tsv leaves out by $row failed in their own pass; tolerated while the row lives"
        fi
        rm -f -- "$said"
        printf '%s\n' "$lcov.left-$number" >>"$passes.made"
        if ! coverage_settle "$build/left-out-$number"; then
            return 1
        fi
        if ! coverage_report "$REPO_ROOT" "$build/left-out-$number" "$lcov.left-$number" "$build" >/dev/null 2>&1; then
            fail "coverage: the pass of the tests ci/obsolete.tsv leaves out by $row could not be reported"
            return 1
        fi
        printf '%s\t%s\n' "$row" "$lcov.left-$number" >>"$passes"
    done < <(coverage_left_out_rows)
}

# What a part's share of the coverage measured kept below the run's
# directory, for the landing's verdict to judge over every part's (decision
# 0424 point 2): the export $1 as coverage/measured.lcov, and each pass of
# the list $2 -- `<row>\t<export>` a line -- as coverage/<n>.lcov, listed
# in coverage/left-out.tsv as `<row>\t<n>.lcov` (atomos_ci::landing::MEASURED).
# Fails, saying so, where the run names no directory or a file cannot be
# written.
coverage_kept() {
    local kept="${ATOMOS_CI_RUN:-}/coverage" row export number=0
    if [ -z "${ATOMOS_CI_RUN:-}" ]; then
        fail "coverage: part ${ATOMOS_CI_PART:-}'s measure has no run's directory to be kept in (ATOMOS_CI_RUN), and the landing's verdict judges it there (§7)"
        return 1
    fi
    if ! { rm -rf -- "$kept" && mkdir -p -- "$kept" && cp -- "$1" "$kept/measured.lcov" && : >"$kept/left-out.tsv"; }; then
        fail "coverage: part ${ATOMOS_CI_PART:-}'s measure could not be kept in $kept (§7)"
        return 1
    fi
    while IFS=$'\t' read -r row export; do
        [ -n "$row" ] || continue
        number=$((number + 1))
        if ! { cp -- "$export" "$kept/$number.lcov" && printf '%s\t%s\n' "$row" "$number.lcov" >>"$kept/left-out.tsv"; }; then
            fail "coverage: part ${ATOMOS_CI_PART:-}'s pass of the tests $row leaves out could not be kept in $kept (§7)"
            return 1
        fi
    done <"$2"
    note "coverage: part ${ATOMOS_CI_PART:-}'s measure kept in $kept; the landing's verdict judges the change's lines over every part's together"
}

# What a part keeps of its coverage for the landing's verdict
# (coverage_kept), held to a planted measure and a planted pass of the
# tests ci/obsolete.tsv leaves out: both kept below the run's directory,
# the pass listed by its row, what an earlier measure kept there gone; and
# a run that names no directory fails, saying so.
check_coverage_kept() {
    ask_breakers check_coverage_kept || return
    local root said
    root="$(mktemp -d)" || { fail "the coverage kept: mktemp failed"; return; }
    said="$(planted_coverage_kept "$root" 2>&1)"
    rm -rf -- "$root"
    said_by_planted_cases "the coverage kept" "check_coverage_kept's planted measure" 0 "$said" \
        "coverage_kept keeps each part's measure for the landing's verdict; mend it, not the case"
}

# check_coverage_kept's planted measure, laid in `root`: says each FAIL,
# and a NOTE where none was said.
planted_coverage_kept() {
    local root="$1" wrong=0 said
    printf 'SF:/planted/a.rs\nDA:1,1\nend_of_record\n' >"$root/measured.lcov"
    printf 'SF:/planted/b.rs\nDA:2,1\nend_of_record\n' >"$root/left.lcov"
    printf 'test a/lib/a/old\t%s\n' "$root/left.lcov" >"$root/passes"
    mkdir -p -- "$root/run/coverage" && printf 'an earlier measure\n' >"$root/run/coverage/9.lcov"
    said="$(ATOMOS_CI_RUN="$root/run" ATOMOS_CI_PART=2/3 coverage_kept "$root/measured.lcov" "$root/passes" 2>&1)"
    if ! cmp -s -- "$root/measured.lcov" "$root/run/coverage/measured.lcov" \
        || [[ "$said" != *"part 2/3's measure kept in $root/run/coverage"* ]]; then
        printf 'FAIL\ta part'"'"'s measure was not kept in its run'"'"'s directory: %s\n' "$(tr '\n' ' ' <<<"$said")"
        wrong=1
    fi
    if ! cmp -s -- "$root/left.lcov" "$root/run/coverage/1.lcov" \
        || [ "$(cat -- "$root/run/coverage/left-out.tsv" 2>/dev/null)" != $'test a/lib/a/old\t1.lcov' ]; then
        printf 'FAIL\ta part'"'"'s pass of the tests ci/obsolete.tsv leaves out was not kept, listed by its row\n'
        wrong=1
    fi
    if [ -e "$root/run/coverage/9.lcov" ]; then
        printf 'FAIL\twhat an earlier measure kept in the run'"'"'s directory was kept beside the part'"'"'s own\n'
        wrong=1
    fi
    if said="$(ATOMOS_CI_RUN="" ATOMOS_CI_PART=2/3 coverage_kept "$root/measured.lcov" "$root/passes" 2>&1)" \
        || [[ "$said" != *"has no run's directory to be kept in"* ]]; then
        printf 'FAIL\ta part'"'"'s measure in a run that names no directory did not fail, saying so: %s\n' \
            "$(tr '\n' ' ' <<<"$said")"
        wrong=1
    fi
    [ "$wrong" -eq 1 ] || printf 'NOTE\ta part'"'"'s measure and its passes are kept for the landing'"'"'s verdict as they must be\n'
}
breaker_coverage_kept_passes_dropped() {
    coverage_kept() {
        rm -rf -- "${ATOMOS_CI_RUN:?}/coverage" && mkdir -p -- "$ATOMOS_CI_RUN/coverage" \
            && cp -- "$1" "$ATOMOS_CI_RUN/coverage/measured.lcov" && : >"$ATOMOS_CI_RUN/coverage/left-out.tsv" \
            && note "coverage: part ${ATOMOS_CI_PART:-}'s measure kept in $ATOMOS_CI_RUN/coverage"
    }
    check_coverage_kept
}
breaker_coverage_kept_earlier_kept() {
    rm() {
        [ "$1" = -rf ] && [[ "${3:-}" == */coverage ]] && return 0
        command rm "$@"
    }
    check_coverage_kept
}

# The files coverage_left_out_passes made for its list of passes $1, each
# by its name, and the list: removed.
coverage_left_out_clean() {
    local made
    if [ -f "$1.made" ]; then
        while IFS= read -r made; do
            rm -f -- "$made"
        done <"$1.made"
    fi
    rm -f -- "$1" "$1.made"
}

stage_coverage() {
    if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
        # A missing tool is a stage that did not run, not a stage that failed.
        # --strict turns it into a failure, which is where a release build
        # wants it.
        skip "coverage: cargo-llvm-cov is not installed"
        return
    fi

    # The property tests, by name. Coverage is measured without them: a line
    # only one of them reaches is covered in one run and not in the next, and
    # a gate that passes by chance is no gate. Every line is run by fixed
    # tests; the property tests run in the mechanism stage, and above.
    check_property_names || return
    coverage_skips
    local -a without_properties=("${COVERAGE_SKIPS[@]}")

    # One build and one run of the fixed tests, its lines exported. A test
    # that fails fails the measurement, and is said by name rather than as a
    # line uncovered that nobody can find in the code.
    #
    # The export is lcov rather than the JSON summary. The summary reports
    # one line per *monomorphised instantiation*, so a generic helper called
    # with five type arguments counts its body five times and an
    # instantiation the tests happen not to reach drags the figure below 100
    # while every source line has in fact run. §7 is about source lines being
    # exercised, and the export is the view that says so.
    #
    # What is measured is this run's alone (coverage_measure): the programs
    # its build linked, as cargo names them, and the profiles its tests
    # wrote -- never what an earlier build left in the build directory. The
    # breaker goes first, and a measurement that could read such a program
    # is not taken.
    # The breaker measures a fixture of its own, built and run whole: in
    # the first part alone of a run of parts, never in the job that writes
    # the archive, and never from an archive.
    if part_first && ! archive_writing; then
        unparted coverage_breaker || return
    fi
    check_sockets_out_of_reach || return
    # The oracle groups measured beside the fixed tests, resolved after the
    # breaker, whose fixture's measurement runs none (COVERAGE_ORACLES).
    coverage_oracles || return
    local measured lcov
    measured="$(mktemp)"
    lcov="$(mktemp)"
    # The build directory is named for its counters: cargo-llvm-cov hands
    # its flags to rustc through its wrapper, which cargo's fingerprints do
    # not see, so a unit built before continuous mode (decision 0139) would
    # be kept, its counters out of reach of the runtime's bias, and every
    # line of its crate read as uncovered (stage 2, 2026-12-20). A flag of
    # the measurement changed is a directory of its own, built whole once.
    # And it lies deeper than a socket's address holds
    # (coverage_build_directory). In a run under a candidate of Rust's next
    # release, below the candidate's home, which ATOMOS_CI_BUILD_BASE names
    # (atomos_ci::candidate): no unit of the pinned compiler's is relinked
    # by the other.
    local build
    build="$(coverage_build_directory "${ATOMOS_CI_BUILD_BASE:-$REPO_ROOT}")"
    local run="$build/measured"
    if ! coverage_measure "coverage's tests" "$REPO_ROOT" "$build" "$run" "${without_properties[@]}" >"$measured" 2>&1; then
        coverage_run_failed "$measured" "coverage run failed"
        rm -f "$measured" "$lcov"
        return
    fi
    # The archive job of the first part of a run of parts builds the
    # measurement's programs and archives them, and measures nothing
    # (decision 0424 point 2): each part measures its share from it.
    if archive_writing; then
        cat -- "$measured"
        rm -f "$measured" "$lcov"
        note "coverage: the measurement's programs built and archived in $ATOMOS_CI_ARCHIVED for the parts, which measure their shares"
        return
    fi
    # The feature-gated tests, which no step of the archive records,
    # measured in the first part alone, whole, built there: their bounded
    # runs are steps of a set of their own, which no archive holds.
    if part_first && ! unparted coverage_measure_features "coverage's feature-gated tests" "$REPO_ROOT" "$build" "$run" "${without_properties[@]}" >>"$measured" 2>&1; then
        coverage_run_failed "$measured" "coverage run of the feature-gated tests failed"
        rm -f "$measured" "$lcov"
        return
    fi
    # In the release tier, and there alone (decision 0059: stage 2 boots no
    # machine), the machines of the tests ci/coverage-machines.tsv names are
    # measured too: their programs and their counters in a run of their own,
    # reported apart and joined to the host's line by line (coverage_machines,
    # atomos_ci::coverage). Each run's profiles are settled first: a function a
    # process never left set aside in it (coverage_settle).
    local ran=host reports
    if ! coverage_settle "$run"; then
        rm -f "$measured" "$lcov"
        return
    fi
    if ! coverage_report "$REPO_ROOT" "$run" "$lcov" "$build" >>"$measured" 2>&1; then
        coverage_run_failed "$measured" "coverage run failed"
        rm -f "$measured" "$lcov"
        return
    fi
    reports="$lcov"
    # The tests ci/obsolete.tsv leaves out, each row's in a pass of its own
    # (CONTRIBUTING §9): what only they reached is no gap while the row
    # lives, and is said by it.
    if ! { if part_first; then
               unparted coverage_left_out_passes "$build" "$lcov" "$lcov.passes"
           else
               : >"$lcov.passes" && : >"$lcov.passes.made"
           fi; }; then
        rm -f "$measured" "$lcov"
        coverage_left_out_clean "$lcov.passes"
        return
    fi
    if [ "$TIER" = release ]; then
        local machines_lcov="$lcov.machines"
        coverage_machines "$build" "$build/machines" || { rm -f "$measured" "$lcov"; coverage_left_out_clean "$lcov.passes"; return; }
        if ! coverage_settle "$build/machines"; then
            rm -f "$measured" "$lcov"
            coverage_left_out_clean "$lcov.passes"
            return
        fi
        if ! coverage_report "$REPO_ROOT" "$build/machines" "$machines_lcov" "$build" >>"$measured" 2>&1; then
            coverage_run_failed "$measured" "the machines' coverage could not be reported"
            rm -f "$measured" "$lcov" "$machines_lcov"
            coverage_left_out_clean "$lcov.passes"
            return
        fi
        reports+=":$machines_lcov"
        ran=machines
    fi
    rm -f "$measured"
    # The depth guards only where the tests' CARGO_TARGET_TMPDIR was the
    # build directory's tmp/: where cargo built every test program there.
    local program
    while IFS= read -r program; do
        if [[ "$program" != "$build"/* ]]; then
            fail "the coverage build's test program $program lies outside $(rel "$build"): its CARGO_TARGET_TMPDIR was not held to the build's depth (§5d rule 31)"
            action "cargo took its build directory from somewhere other than CARGO_TARGET_DIR in coverage_measure"
            rm -f "$lcov" "$lcov.machines"
            coverage_left_out_clean "$lcov.passes"
            return
        fi
    done <"$run/programs"

    # In a part of the tier's whole run, its share of the tests measured
    # what its share reached, and no part's measure alone holds the lines
    # another's programs reached: kept in the run's directory, and judged
    # over every part's together by the landing's verdict (decision 0424
    # point 2, atomos_ci::landing).
    if [ -n "${ATOMOS_CI_PART:-}" ]; then
        coverage_kept "$lcov" "$lcov.passes"
        rm -f "$lcov" "$lcov.machines"
        coverage_left_out_clean "$lcov.passes"
        return
    fi

    # One rule (the owner's decision of 2026-12-05): every line of every
    # crate's own source covered, an item marked #[cfg(test)] aside. Three
    # lists say otherwise: the exceptions, code only a running machine
    # reaches, each with what it is, why and how it is covered instead; the
    # machines' list, code only a running machine reaches whose machines the
    # release tier measures, excepted below it and whole in it; and the
    # gaps, what each file was measured short of 100 % by when the rule came
    # in -- a number that only goes down, until the list is empty (M0.8). A
    # core path is on none.
    local said
    # Judged by the driver (decision 0358): in the feature tier, a
    # landing's, the lines the change adds or alters against its base; the
    # whole tree in the release tier and where the stage is named alone --
    # ATOMOS_COVERAGE_SCOPE names either. The passes of the tests
    # ci/obsolete.tsv leaves out join it by ATOMOS_COVERAGE_LEFT_OUT.
    if ! said="$(cd "$REPO_ROOT" && ATOMOS_COVERAGE_LEFT_OUT="$lcov.passes" "$ATOMOS_CI_DRIVER" coverage "$reports" "$ran")"; then
        # A judging that ended by an error judged nothing, whatever it said.
        fail "the driver's coverage ended by an error, and the coverage was not judged (§7)"
    fi
    rm -f "$lcov" "$lcov.machines"
    coverage_left_out_clean "$lcov.passes"
    local kind text
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            FAIL)
                fail "$text (§7)"
                action "cover the lines -- a list is lowered, never raised; cargo xtask ci coverage --write-gaps writes what was measured" ;;
            NOTE) note "$text" ;;
        esac
    done <<<"$said"
}

# ---------------------------------------------------------------------------
# Stage: fuzz — §7, §10. afl.rs for coverage-guided work, proptest inside the
# test run. cargo-fuzz is not used: libFuzzer needs sanitizer flags that were
# never stabilised, and §2 is not bent for it. See Q-003.
# ---------------------------------------------------------------------------

# How long the stage's campaign is, when the stage is named: as long as the
# machine given to long fuzzing names (ATOMOS_FUZZ_SECONDS); each target is
# given its share of it on a processor of its own (atomos_ci::fuzzing). The
# stage is in no tier (decision 0059).
FUZZ_SECONDS="${ATOMOS_FUZZ_SECONDS:-120}"

stage_fuzz() {
    local fuzz_dir="$REPO_ROOT/fuzz"
    if [ ! -d "$fuzz_dir" ]; then skip "fuzz: no targets yet"; return; fi

    # That every target builds, has a committed corpus and passes every
    # input of it is the replay stage's, in stages 2 and 3 (the driver's
    # crate::replay); this stage fuzzes. Which targets it fuzzes is the
    # driver's (`cargo xtask fuzzing targets`): every one, or those
    # ATOMOS_FUZZ_TARGETS names alone -- a change's own, a comma between --
    # each a target and none twice.
    local targets=() listing target
    if ! listing="$("$ATOMOS_CI_DRIVER" fuzzing targets "$REPO_ROOT")"; then
        fail "fuzz: the targets to fuzz could not be chosen; the driver said why above"
        action "name targets as their files under fuzz/targets/ are named, a comma between, each once"
        return
    fi
    [ -n "$listing" ] && mapfile -t targets <<<"$listing"

    if [ ${#targets[@]} -eq 0 ]; then
        fail "fuzz/ exists but declares no targets (§7)"
        action "add one under fuzz/targets/, or remove the directory"
        return
    fi

    if ! command -v cargo-afl >/dev/null 2>&1; then
        skip "fuzz smoke run: cargo-afl is not installed"
        return
    fi

    # Instrumented, into a target directory of its own: the same binary built
    # two ways in one place would have the two builds overwriting each other.
    # For the baseline (decision 0301): cargo-afl (0.18.2) sets RUSTFLAGS
    # itself, which makes Cargo leave .cargo/config.toml's out, with -C
    # target-cpu=native -- the build machine's processor -- and the
    # environment's RUSTFLAGS after it; the later -C target-cpu is the one
    # rustc takes (measured on a build VM, 2026-12-27). A build for the
    # machine's own processor is refused by atomos-hardware (C-PROCESSOR-2).
    # Their debug information compressed as the linker writes it: the
    # programs, which every run of AFL maps, from 16.95 to 4.07 GB, the
    # target directory from 25.8 to 12.8 GB, the processor's time about 3 %
    # lower and the anonymous memory unchanged (block depdebuginfo, two rounds
    # each on atomos-build5, 2026-12-29).
    # The targets named alone, where any are, each by its name.
    local bins=()
    [ -z "${ATOMOS_FUZZ_TARGETS:-}" ] || for target in "${targets[@]}"; do bins+=(--bin "$target"); done
    if ! cargo_step "fuzz targets build (instrumented)" cargo \
         env RUSTFLAGS="-C target-cpu=x86-64-v3 -C link-arg=-Wl,--compress-debug-sections=zlib" \
         cargo afl build --manifest-path "$fuzz_dir/Cargo.toml" \
                         --target-dir "$fuzz_dir/target-afl" "${bins[@]}"; then
        return
    fi

    # Every seed must survive, within a budget of the processor, in the
    # program AFL runs (ci/fuzz-seeds.py). A corpus entry that already
    # crashes the target would make the smoke run below fail for a reason
    # that has nothing to do with this commit, and this check says which
    # file it was; one that is slow costs every campaign its time. Counted
    # in the processor's time, which the code controls, not the clock's,
    # which the machine's load decides; and AFL's timeout of each target
    # derived from it and the waits for a processor the runs had.
    # What an earlier run left of every target is gone first: its findings
    # and what it said. How each run came out (<target>.done) the driver
    # takes away itself before it runs the targets (`fuzzing run`); the
    # judge reads it only of the targets handed to the driver.
    mkdir -p "$fuzz_dir/out"
    local table="$fuzz_dir/out/seeds.tsv" kind value
    local -A afl_timeout=() failing=()
    rm -f "$table"
    for target in "${targets[@]}"; do
        rm -rf "$fuzz_dir/out/$target"
        rm -f "$fuzz_dir/out/$target.log"
    done
    fuzz_seeds measure --corpus "$fuzz_dir/corpus" --programs "$fuzz_dir/target-afl/debug" \
        --table "$table" "${targets[@]}"
    [ -f "$table" ] || return
    while IFS=$'\t' read -r kind name value; do
        case "$kind" in
            timeout) afl_timeout["$name"]="$value" ;;
            failed) failing["$name"]=1 ;;
        esac
    done <"$table"

    # A short run, where nothing names a longer one: enough to prove each target
    # still runs under AFL and that nothing in the corpus has started crashing
    # it. The gates' regression run is the replay stage (atomos-ci's replay
    # job, stages 2 and 3): every input kept, and every crash found once, is a
    # seed of its corpus for good, and the replay runs each in every gate.
    #
    # Run by the driver (`cargo xtask fuzzing`, atomos_ci::fuzzing): as many
    # at once as the processors, each admitted only where the host has its
    # memory free beside the reserve, measured as each run held it -- not all
    # at once, which took the host's memory and stood build hosts still
    # (2026-12-29, measurement 0519) -- each target for its share of the
    # campaign on a processor of its own, so that no target has less of a
    # processor and the stage takes the campaign and at most one share more.
    # Laid out as the acceptance tests are (laid_out): each run in its
    # groups, its memory measured there and kept by the driver for the next
    # run to admit it by.
    #
    # A target with a seed that fails is not fuzzed: that is a finding above
    # already. Its seeds were judged above, by the processor, in the same
    # program; AFL's -t is each target's own, from that measurement: how
    # long it lets one execution run before it counts a hang.
    local runs="" name
    for name in "${targets[@]}"; do
        [ -n "${afl_timeout[$name]:-}" ] || continue
        [ -z "${failing[$name]:-}" ] || continue
        runs+="$name"$'\t'"${afl_timeout[$name]}"$'\n'
    done
    local memory="$TIMES/memory-fuzz.tsv" most="$fuzz_dir/out/most-at-once" ended=0
    if [ -n "$runs" ]; then
        laid_out fuzz "$(nproc)" "$most" fuzzed "$memory" <<<"${runs%$'\n'}" \
            || ended=$?
        case "$ended" in
            0) note "fuzz: at most $(<"$most") target(s) at once" ;;
            "$UNLAID") fail "the fuzz runs' scope could not be laid out (above), and none of them ran" ;;
            "$UNRUN") fail "fuzz: the driver's run of the targets failed; it said why above" ;;
            "$UNBOUNDED")
                fail "fuzz: a scope of the person's own is $SCOPE_BOUND in the job's environment, where both buses are closed"
                action "systemd-run --user --scope reaches the service manager by its own socket; see user_scope_bound" ;;
            *) fail "fuzz: the run of the targets ended with status $ended" ;;
        esac
        rm -f -- "$most"
    fi

    # Each run judged: how AFL ended -- its status where the driver wrote
    # how it came out, 124 where the stage cut it -- and what it saved as a
    # crash. AFL reports a finding by saving it, not by failing: a stage
    # that only looked at the exit status would pass while crashes sat on
    # disk.
    fuzz_seeds judge --table "$table" --out "$fuzz_dir/out" --root "$REPO_ROOT" \
        --seconds "$FUZZ_SECONDS" "${targets[@]}"
}

# The driver's run of the fuzz targets whose names and AFL timeouts are on
# standard input (`cargo xtask fuzzing run`): in the scope laid at $1, or in
# none where it is `-`, each admitted by the memory kept in $2 and what it
# held kept there, under the tree the run gates, from the repository's
# root, what each said and how it came out in fuzz/out. It answers the most
# that ran at once.
fuzzed() {
    local laid="$1" memory="$2"
    "$ATOMOS_CI_DRIVER" fuzzing run "$memory" "$KEPT" "${ATOMOS_CI_TREE:--}" "$laid" \
        "$REPO_ROOT" "$FUZZ_SECONDS"
}

# ci/fuzz-seeds.py run with the arguments given, what it says read: each
# `FAIL\t<what>\t<what to do>` line a failure, every other line a note.
# Its status on a last line of its own: a helper that ended in an error and
# named nothing must not read as seeds that are all well. The
# fuzz stage runs its two commands so, and the contract stage its breakers
# (`breakers`), so that every block's gate proves the stage can fail.
fuzz_seeds() {
    ask_breakers fuzz_seeds || return 1
    local line found=0 status="" what
    while IFS= read -r line; do
        if [[ "$line" == FAIL$'\t'* ]]; then
            line="${line#FAIL$'\t'}"
            what="${line%%$'\t'*}"
            fail "$what"
            [ "$what" = "$line" ] || action "${line#*$'\t'}"
            found=1
        elif [[ "$line" == "status "* ]]; then
            status="${line#status }"
        else
            note "$line"
        fi
    done < <(python3 -I "$REPO_ROOT/ci/fuzz-seeds.py" "$@"; echo "status $?")
    if [ "$status" != 0 ] && [ "$found" -eq 0 ]; then
        fail "fuzz: ci/fuzz-seeds.py ended with status ${status:-none} and named nothing; its error is above"
        return 1
    fi
    [ "$found" -eq 0 ]
}

# The breakers of the reading: a helper that fails and names nothing, and
# one that names a failure and what to do.
breaker_fuzz_seeds_silent() {
    mkdir -p "$1/ci"
    printf 'raise SystemExit(3)\n' >"$1/ci/fuzz-seeds.py"
    fuzz_seeds breakers
}
breaker_fuzz_seeds_named() {
    mkdir -p "$1/ci"
    printf 'print("FAIL\\tthe breaker a seed\\tits action")\nraise SystemExit(1)\n' >"$1/ci/fuzz-seeds.py"
    fuzz_seeds breakers
}

# ---------------------------------------------------------------------------
# Stage: effect — §7 levels 3 and 4, the load-bearing acceptance tests
# ---------------------------------------------------------------------------

# Whether this machine can boot atomos's test machines, as `who` (the stage
# that asks) says where it cannot: the hypervisor, its firmware and KVM, and
# the host's programs the tests run around a machine, with whatever the
# caller adds (`<path>:<what it is, for what>`). A skip where one is
# missing, which no row of ci/skips-allowed.tsv allows: a stage that boots
# machines fails on a machine that cannot.
machine_host_ready() {
    local who="$1"
    shift
    # The hypervisor and its firmware where atomos-qemu says they are, the
    # one place their paths are written: the product and the harness start a
    # machine by those paths and never along PATH, so one found on PATH
    # elsewhere is not one they can run. The firmware is OVMF built for
    # Secure Boot, whose empty store atomos's own writer enrols a db key in
    # (roadmap M0.47): no machine starts on any other (decision 0063).
    # Each is read wherever atomos-qemu keeps it: the crate's modules move
    # (B1 moved QEMU into machine.rs), and the check follows the constant,
    # not a file. Exactly one definition each, or the stage says which.
    local qemu_sources=() hypervisor=() constant values value entry
    while IFS= read -r entry; do
        qemu_sources+=("$entry")
    done < <(tracked_files 'crates/atomos-qemu/src/*.rs' | sort)
    for constant in "QEMU:QEMU" "SECURE_FIRMWARE:OVMF built for Secure Boot" "VARIABLES:OVMF's empty variables, to enrol a db key in"; do
        values="$(sed -n "s/^pub const ${constant%%:*}: &str = \"\(.*\)\";$/\1/p" "${qemu_sources[@]}" 2>/dev/null)"
        if [ -z "$values" ] || [ "$(printf '%s\n' "$values" | wc -l)" -ne 1 ]; then
            fail "$who: atomos-qemu's src/ names the path ${constant%%:*} $(printf '%s\n' "$values" | grep -c .) times, where the effect stage needs it once"
            action "keep each of QEMU, SECURE_FIRMWARE and VARIABLES one \`pub const NAME: &str = \"/path\";\` line in crates/atomos-qemu/src/, or change this check with it"
            return 1
        fi
        value="$values"
        hypervisor+=("$value:${constant#*:}")
    done
    for entry in "${hypervisor[@]}"; do
        if [ ! -e "${entry%%:*}" ]; then
            skip "$who: ${entry#*:} (${entry%%:*}) is not installed"
            return 1
        fi
    done
    if [ ! -e /dev/kvm ]; then
        skip "$who: /dev/kvm is unavailable (nested virtualisation is required)"
        return 1
    fi

    # What booting a machine needs from this one. None of it is a build
    # dependency -- §3 is about what an operator's build reaches for, and a
    # build reaches for none of this -- but a machine without them cannot run
    # the acceptance tests, and saying which one is missing is the difference
    # between a skip and a puzzle. Not the kernel, its modules, busybox or
    # systemd's stub: the image takes its stub from its own packages, and
    # atomos-testkit's tests boot trixie's, fetched by hash.
    local needs=(
        # The VM's disks: filesystems somebody else made for it to mount, and
        # the pool it leaves behind, read back off the qcow2.
        "/usr/sbin/mkfs.ext4:e2fsprogs, for a filesystem the VM mounts"
        "/usr/sbin/mkfs.btrfs:btrfs-progs, for a filesystem the VM mounts"
        "/usr/bin/btrfs:btrfs-progs, to check the pool the VM leaves"
        "/usr/bin/qemu-img:qemu-img, to read a disk back"
        "/usr/bin/partx:util-linux's partx, to find a pool on a disk"
        # A version put on trial: its UKI put on a test disk's ESP again as
        # one systemd-boot counts the starts of (decision 0078).
        "/usr/bin/mdel:mtools' mdel, to take a UKI off a test disk's ESP"
        "/usr/bin/mcopy:mtools' mcopy, to put a UKI on a test disk's ESP as counted"
        # A machine's TPM given a state before it first starts: its minimum
        # version, another system's owner authorization, a counter run ahead
        # (decision 0078).
        "/usr/bin/tpm2_nvdefine:tpm2-tools, to give a test machine's TPM a state"
        # What a package's scripts dated in an image's root, read out of it.
        "/usr/bin/unsquashfs:squashfs-tools' unsquashfs, to read a file out of an image's root"
        # The host key a machine's sshd answers with, asked as a client that
        # has never seen it is told it (Q-128).
        "/usr/bin/ssh-keyscan:openssh-client's ssh-keyscan, to ask a machine its host key"
        # An origin a kiosk may go to whose certificate nobody vouches for.
        "/usr/bin/openssl:openssl, to serve a page over TLS with a certificate of its own"
        # A machine's TPM: every PC atomos runs on has one, and every machine
        # a test starts has swtpm for one (decision 0063).
        "/usr/bin/swtpm:swtpm, a TPM for a virtual machine"
        # And what manufactures it as a PC's TPM is: its endorsement keys,
        # their certificates and its PCR banks.
        "/usr/bin/swtpm_setup:swtpm-tools' swtpm_setup, to manufacture a virtual machine's TPM"
        # The relay QEMU starts for each connection a machine opens to the
        # address it takes its updates from (decision 0067).
        "/usr/bin/socat:socat, to carry a machine's connection to the test's update server"
        # And what the caller asks for besides.
        "$@"
    )
    for entry in "${needs[@]}"; do
        if [ ! -e "${entry%%:*}" ]; then
            skip "$who: ${entry#*:} (${entry%%:*}) is not installed"
            return 1
        fi
    done
}

# The programs a release ships, built the way they ship into the checkout's
# target/release by the one entry point (`cargo xtask release programs`,
# decision 0318) -- with the atomos Desktop's tree and the atomos Manual
# beside them -- and the bill of each program's crates laid as a release
# lays it: what the effect stage's acceptance tests start, and the candidate
# the bench measures. `who` is the stage that asks, which says what failed;
# the words after it are the checkout's driver, the run's own where none is
# named (the bench names the version before's own, `cargo xtask`). Status 1
# where anything did.
release_built() {
    local who="$1"
    shift
    local -a driver=("$@")
    [ ${#driver[@]} -gt 0 ] || driver=("$ATOMOS_CI_DRIVER")
    if ! cargo_step "the programs a release ships, the way they ship" cargo \
         "${driver[@]}" release programs --target-dir "$REPO_ROOT/target"; then
        return 1
    fi
    # And every list a release lays beside them, as a release lays it
    # (ci/release-flags.sh's release_lists): the crates each program is
    # built from, which `atomos` names beneath each program in an image's
    # bill of materials (M4.102).
    # shellcheck source=ci/release-flags.sh
    . "$REPO_ROOT/ci/release-flags.sh"
    if ! release_lay "$REPO_ROOT" "$REPO_ROOT/target"; then
        fail "$who: the lists a release lays could not be laid beside the programs (above)"
        action "ci/release-flags.sh's release_lay names the list that failed, and its step what failed in it"
        return 1
    fi
}

# L3 and L4: the setting is effective, and the whole stack does what it should.
# A machine is booted, which is why this is the release tier.
stage_effect() {
    crates_placed
    if ! have_workspace; then skip "L3-L4 tests: no workspace yet"; return; fi
    # The acceptance tests are the test targets gated on the qemu feature,
    # and nothing else (§5d rule 33): the driver's, from cargo metadata and
    # each test file's head (`cargo xtask suites effect`, atomos_ci::suites),
    # a line a target -- its crate, the features it is built with, its name.
    # Running the whole workspace here instead would report "acceptance
    # tests passed" on the strength of unit tests that the `unit` stage has
    # already run -- a green line for work that did not happen, which is the
    # one thing §10 is about.
    local targets=() listing
    if ! listing="$("$ATOMOS_CI_DRIVER" suites effect)"; then
        fail "L3-L4 tests: the acceptance test targets could not be read; the driver said why above"
        action "cargo xtask suites effect says why"
        return 1
    fi
    [ -n "$listing" ] && mapfile -t targets <<<"$listing"

    if [ ${#targets[@]} -eq 0 ]; then
        skip "L3-L4 tests: none are written yet"
        return
    fi
    machine_host_ready "L3-L4 tests" || return
    # The programs a release ships, built here rather than from inside a
    # test: a cargo build nested in a cargo test waits on the outer run's
    # lock on the target directory, which made the acceptance tests pass most
    # of the time. Every one, from the one set (`cargo xtask release
    # programs`, decision 0318): what the test images carry -- atomos-init,
    # atomos-testd, the keyring, the pools' and the updates' programs and the
    # rest -- and atomos itself, which a guest runs to write an image onto a
    # disk as root, where a loop device is its own (§5d rule 33). The tests
    # hand each to every command they run, so that the `atomos` cargo builds
    # for them never looks beside itself in target/debug, where nothing this
    # stage built is (2026-12-17): the stage is whole on a checkout of its
    # own. Built as a release ships them, by the one entry point: the
    # release step asks it again and takes these very bytes.
    release_built "L3-L4 tests" || return
    # And the programs no image carries yet and the tools of the build
    # host's that a machine's test runs (the table's set `tested`,
    # ci/release-flags.sh's release_tested_programs): built as they would
    # ship, by the one entry point with the release's flags, in cargo builds
    # of their own, one a profile, after the release's, so that the programs
    # a release ships keep the features cargo unified for them, and their
    # bytes; the release step never asks for these, and no package carries
    # them. A test takes one only through the table
    # (atomos_testkit::measured::program), which names one built for no test.
    if ! cargo_step "the programs no image carries and the tools that a machine's test runs, as they would ship" cargo \
         "$ATOMOS_CI_DRIVER" release programs --tested --target-dir "$REPO_ROOT/target"; then
        return
    fi
    local tested package profile directory
    local -A by_profile=()
    if ! tested="$(release_tested_programs "$REPO_ROOT")"; then
        fail "L3-L4 tests: the programs a machine's test runs could not be read from crates/atomos-programs/programs.tsv"
        return
    fi
    while read -r package profile _; do
        [ -n "$package" ] && by_profile[$profile]+="${by_profile[$profile]:+ }$package"
    done <<<"$tested"
    # And the crates each of those programs is built from, beside the
    # release's (release_lay's crates): what `atomos` names beneath a program
    # it lays into an image, which a machine's test lays them into too. A
    # tool has no directory in an image (`-`), and no list.
    local named="" invocations=()
    while read -r package _ directory; do
        if [ -z "$package" ] || [ "$directory" = - ]; then
            continue
        fi
        named+="${named:+ }$package=$package"
    done <<<"$tested"
    # One cargo build a profile, as the entry point built them above.
    for profile in "${!by_profile[@]}"; do
        invocations+=("${by_profile[$profile]}")
    done
    # A tool alone names no program, and lists nothing.
    if [ -n "$named" ] && ! crates_listed "$REPO_ROOT" "$REPO_ROOT/target/release/crates" "$named" "${invocations[@]}"; then
        fail "L3-L4 tests: the crates of the programs a machine's test runs could not be listed beside them (above)"
        return
    fi

    # One of these builds a whole image before it boots it, so it needs the
    # archive the packages come from. A machine that cannot reach it gets a
    # named skip rather than a failure about something it cannot fix -- the
    # same answer the mechanism stage gives for the registry.
    local archive_reachable=1
    if ! timeout 10 bash -c 'exec 3<>/dev/tcp/deb.debian.org/80' 2>/dev/null; then
        archive_reachable=0
    fi

    # The recipes the tests' images build from source -- OpenZFS, the XDP
    # program -- built before the first test into the store they share, by
    # the driver's job of its own name, which says what each recipe was and
    # writes its time down unjudged, and held to at the stage's end: a test
    # that built one itself fails the stage, named
    # (crates/atomos-ci/src/recipes.rs).
    if [ "$archive_reachable" -eq 0 ]; then
        skip "L3-L4: the recipes job builds from the archive, and deb.debian.org is not reachable"
    elif ! "$ATOMOS_CI_DRIVER" recipes warm "$REPO_ROOT/target/release/atomos" "$REPO_ROOT/examples" "$REPO_ROOT/target/tmp" "$TIMES/recipes.tsv" "$KEPT"; then
        fail "L3-L4 tests: the recipes they build from could not be built before them (above)"
        return
    fi

    # Debian's programs a guest of an acceptance test asks -- iw, on the
    # kernel's simulated radios (decision 0360, atomos-testkit's
    # tests/qemu/radios.rs) -- pinned and laid out as
    # the mechanism stage lays them (decision 0077), and named to the
    # tests; where they cannot be laid out, a test that asks them says so.
    if oracle_environment; then
        local -x ATOMOS_ORACLES="$ORACLE_ENVIRONMENT"
    fi

    local target
    for target in "${targets[@]}"; do
        local crate features name
        IFS=$'\t' read -r crate features name <<<"$target"
        # atomos-cli's acceptance test is the whole chain -- configuration,
        # packages, image, boot -- so it is the one that needs an archive.
        if [ "$crate" = "atomos-cli" ] && [ "$archive_reachable" -eq 0 ]; then
            skip "L3-L4: $crate/$name builds an image, and deb.debian.org is not reachable"
            continue
        fi
        # atomos-testkit's boot trixie's own kernel, busybox and stub, fetched
        # once and kept under the target directory: without the archive they
        # run from what is kept, and with nothing kept they cannot run.
        if [ "$crate" = "atomos-testkit" ] && [ "$archive_reachable" -eq 0 ] \
           && ! compgen -G "$REPO_ROOT/target/tmp/debian-parts/*/*" >/dev/null; then
            skip "L3-L4: $crate/$name boots Debian's kernel, deb.debian.org is not reachable, and none is kept"
            continue
        fi
        acceptance_tests "$crate" "$name" "$features" || true
    done
    if [ "$archive_reachable" -eq 0 ]; then
        skip "L3-L4: the store of recipes is held to the recipes job's only where it ran, and deb.debian.org is not reachable"
    elif ! "$ATOMOS_CI_DRIVER" recipes held "$REPO_ROOT/target/tmp"; then
        fail "L3-L4 tests: a test built a recipe the recipes job had not (above)"
    fi
    # The claims the tests' machines answered, which each test's record
    # keeps passed or failed (roadmap M0.268), are not yet judged here:
    # `cargo xtask claims counted` reads them from the test daemons'
    # transcripts, which the kernel's messages cannot tear, and the stage
    # calls it once a whole effect run's records have been read by it
    # (roadmap M0.268, Left). A check does not land before what it needs.
}

# How many acceptance tests run at once at most (Q-188, round 15's 3.3):
# three threads of the machine's each, one at least -- five at a time on
# sixteen, seven per cent more work for six minutes less (measurement 0076)
# -- or as many as ATOMOS_ACCEPTANCE_JOBS says: a cap on their number, never
# on their memory. Their memory is the driver's to count (`cargo xtask
# acceptance`, atomos_ci::admission, Q-288): each machine by all it is given
# and its QEMU's own, reserved before it starts, in the room the run's own
# control group and the host leave it, which the driver reads itself as the
# run starts and the host's free memory again at every grant.
acceptance_jobs() {
    local threads
    threads="$(nproc 2>/dev/null || printf 4)"
    ACCEPTANCE_JOBS="${ATOMOS_ACCEPTANCE_JOBS:-$(( threads / 3 < 1 ? 1 : threads / 3 ))}"
}

# How many of atomos's test machines run that this run did not start --
# another checkout's, booted beside the stage (round 16): a QEMU whose
# command line names a test's directory, and none of whose parents is the
# run, $1. Read from /proc by the shell alone, a process's name first, so
# that a look is one process however many there are; one that ends while it
# is read is not counted.
machines_beside() {
    local own="$1" stat line pid parent count=0 args
    for stat in /proc/[0-9]*/stat; do
        { read -r line <"$stat"; } 2>/dev/null || continue
        line="${line#*(}"
        case "${line%%)*}" in qemu-system-*) ;; *) continue ;; esac
        pid="${stat#/proc/}"
        pid="${pid%/stat}"
        { mapfile -d '' args <"/proc/$pid/cmdline"; } 2>/dev/null || continue
        case "${args[*]}" in *atomos-qemu-*) ;; *) continue ;; esac
        parent="$pid"
        while [ -n "$parent" ] && [ "$parent" -gt 1 ] && [ "$parent" != "$own" ]; do
            { read -r line <"/proc/$parent/stat"; } 2>/dev/null || break
            # pid (name) state ppid ...: the name may hold spaces and
            # parentheses, so what follows its last is read.
            read -r _ parent _ <<<"${line##*) }"
        done
        [ "$parent" = "$own" ] || count=$((count + 1))
    done
    printf '%s\n' "$count"
}

# machines_beside every half minute into $2 for as long as the run, $1, is
# there: what an acceptance stage over its time shared the machine with,
# said rather than guessed -- and a run that is ended takes the looking with
# it within half a minute, rather than leaving it to look for ever.
sample_beside() {
    local own="$1" into="$2"
    while kill -0 "$own" 2>/dev/null; do
        machines_beside "$own" >>"$into"
        sleep 30
    done
}

# How long each of the rest may run, by the times kept in `file`: the CI's
# one deadline rule (decision 0144, point 4), the driver's own
# (atomos_ci::deadline, asked as `cargo xtask deadlines`) -- three times the
# most it took in its last five runs in the tier that came out one of
# `counted` (a list, a space between), `floor` at the least, and
# `unmeasured` where none did, past which it is taken for hung; a run
# counted that `hung` raises it no further than `unmeasured`, or three times
# the most a run that did not hang took -- the deadline and its name, a
# line each. The driver's jobs are held to the same rule.
deadlines_of() {
    local file="$1" floor="$2" unmeasured="$3" counted="$4"
    shift 4
    [ -f "$file" ] || file=/dev/null
    printf '%s\n' "$@" | "$ATOMOS_CI_DRIVER" deadlines "$file" "$KEPT" "$floor" "$unmeasured" "$counted"
}

# Whether a scope of the person's own bounds a program's memory, asked in
# the job's environment, where both buses are closed (atomos_ci::task::
# NO_BUS): `systemd-run --user --scope` reaches the service manager through
# its own socket, $XDG_RUNTIME_DIR/systemd/private, not the session bus
# (`--wait` would need the bus, and no stage asks for it). Says `bounded`
# where a scope's memory.max is the bound asked for; `none` where there is
# no service manager of the person's to ask, with or without the session
# bus; `blocked` where it answers only once the session bus is the
# person's again -- the closed bus would then leave a stage unbounded; and
# `unbounded` where the scope runs without its bound.
user_scope_bound() {
    local said
    if said="$(systemd-run --user --scope --slice-inherit -q -p MemoryMax=64M -- \
        sh -c 'cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max"' 2>/dev/null)"; then
        if [ "$said" = 67108864 ]; then echo bounded; else echo unbounded; fi
    elif env -u DBUS_SESSION_BUS_ADDRESS systemd-run --user --scope --slice-inherit -q true 2>/dev/null; then
        echo blocked
    else
        echo none
    fi
}

# The innermost slice below the user's service manager of the group a
# process's cgroup file $1 (`/proc/<pid>/cgroup`) names, by its unit's name,
# which says its whole place (systemd.slice(5)); nothing where the process
# runs in no slice of the manager's.
manager_slice() {
    awk -F/ '/^0::/ { for (i = 2; i <= NF; i++) {
            if ($i ~ /^user@[0-9]+\.service$/) managed = 1
            else if (managed && $i ~ /\.slice$/) slice = $i
        } } END { print slice }' "$1"
}

# The shell that calls it, $BASHPID, moved into a scope of the user's
# service manager named $1 (a unit `$1.scope`), its control group delegated
# to it (`Delegate=yes`): the scope `systemd-run --user --scope` makes for
# the program it starts, asked for here for a shell that runs on and keeps
# everything it knows, by the manager's StartTransientUnit with its process
# named. Waited for until the scope is active, its start job done, as
# systemd-run waits for it, ten seconds at most: the manager attaches the
# process again as the job ends, and a process moved to a group of the
# scope's own before then was put back into the scope (2026-12-22).
# Against its siblings it weighs $2 units (`CPUWeight=`, a unit's default
# 100 each, 10000 at most): its delegation turns the processor controller
# on among them, which until then shared the processors thread by thread,
# and a run of twenty tests weighed as one unit got 3 to 11 of 64
# processors beside two gates, its builds past their deadlines
# (atomos-build5, 2026-12-22). In the run's own slice (below) its siblings
# are the run's own units; against another gate on the machine it is the
# runs' slices that weigh, each its own (the build VMs' tools give each run
# one).
# Asked over the user's own bus, at its socket in $XDG_RUNTIME_DIR, not at
# the address the job's environment names, which is closed for the
# programs the tests start (atomos_ci::task::NO_BUS): the scope is the
# CI's own, and busctl speaks only to a bus, never to the manager's
# private socket, which systemd-run and systemctl reach without one.
# It is made in the slice of the manager's the shell runs in (`Slice=`,
# manager_slice), where there is one: a scope asked for without one is
# made in the manager's app.slice, outside the bound of the run that asked
# for it, and the machines of a gate's tests were held to no bound of the
# gate's slice (atomos-build12, 2026-12-26: the scope of a gate's run lay
# in app.slice; atomos-build23 the same day: its guests took the host's
# whole memory). In the run's slice, machines that pass its bound are
# killed by the kernel there, not elsewhere on the host.
delegated_scope() {
    local unit="$1.scope" self="$BASHPID" listed="" until=$((SECONDS + 10)) slice
    local weight=$(( $2 * 100 > 10000 ? 10000 : $2 * 100 ))
    local placed=(4)
    slice="$(manager_slice "/proc/$self/cgroup")"
    [ -n "$slice" ] && placed=(5 Slice s "$slice")
    if ! busctl --address="unix:path=$XDG_RUNTIME_DIR/bus" --quiet call \
        org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager StartTransientUnit 'ssa(sv)a(sa(sv))' "$unit" fail \
        "${placed[@]}" PIDs au 1 "$self" Delegate b true CollectMode s inactive-or-failed \
        CPUWeight t "$weight" 0; then
        printf 'the user'"'"'s service manager made no scope %s for a run of tests\n' "$unit" >&2
        return 1
    fi
    until systemctl --user --quiet is-active "$unit" \
        && read -r listed <"/proc/$self/cgroup" && [ "${listed##*/}" = "$unit" ]; do
        if [ "$SECONDS" -ge "$until" ]; then
            printf 'the shell %s was not in the active %s within ten seconds of asking: %s\n' \
                "$self" "$unit" "${listed:-}" >&2
            return 1
        fi
        sleep 0.1
    done
}

# `tests`, in order, run in `dir` by `binary` with what each said in
# `results`, each to its deadline by the times kept in `history`, by the
# driver (`cargo xtask acceptance`, atomos_ci::admission): ACCEPTANCE_JOBS
# at a time at most, and only as many as the run's room holds, which the
# driver reads from the run's own control group and the host
# (atomos_ci::admission::room) -- each test admitted by the most it held or
# reserved in `memory` before, the next that fits where the next in order
# does not, one at least, and each machine it starts admitted by all it is
# given and its QEMU's own, which it reserves at the driver before QEMU
# starts and waits for room for. What each held, its time and
# the time it waited for room are in `results`/<test>.done. MOST_AT_ONCE is
# the most that ran together. With `--ignored` first, the tests are
# ignored ones, a measurement's, and run as such.
#
# The run is laid out as laid_out lays it: in a scope of its own, every test
# in its groups; where there is no service manager, the tests run in the
# stage's own group, unmeasured; where there is one, but its scopes bound
# nothing in the job's environment, the stage fails rather than run them
# unmeasured.
run_acceptance() {
    local ignored=""
    if [ "$1" = --ignored ]; then
        ignored="$1"
        shift
    fi
    local dir="$1" binary="$2" results="$3" memory="$4" history="$5"
    shift 5
    local tests=("$@")
    # An acceptance test's: a quarter of an hour at the least; where it
    # never passed, an hour (no limit holds the tier as a whole, F14), in
    # the release tier a night's eight -- the release tier's own tests and
    # every pairwise variant disturbed and broken run there alone: the long
    # run went 4,270 s and 5,369 s before it failed (atomos-build, 12-22 and
    # 12-23), and a variant took up to 4,454 s by itself (v6, 2026-12-24).
    local unmeasured=3600
    [ "$TIER" = release ] && unmeasured=28800
    local deadlines
    deadlines="$(deadlines_of "$history" 900 "$unmeasured" "ok high moved" "${tests[@]}")" || {
        fail "acceptance: the tests' deadlines could not be drawn"
        return
    }
    MOST_AT_ONCE=0
    local most="$results/most-at-once" ended=0
    laid_out acceptance "$ACCEPTANCE_JOBS" "$most" \
        admitted "$dir" "$binary" "$results" "$memory" "$ignored" <<<"$deadlines" || ended=$?
    case "$ended" in
        "$UNLAID")
            fail "the acceptance tests' scope could not be laid out (above), and none of them ran"
            return ;;
        "$UNRUN")
            fail "acceptance: the driver could not run the tests (above)"
            rm -f -- "$most"
            return ;;
        "$UNBOUNDED")
            fail "acceptance: a scope of the person's own is $SCOPE_BOUND in the job's environment, where both buses are closed"
            action "systemd-run --user --scope reaches the service manager by its own socket; see user_scope_bound"
            return ;;
    esac
    if ! read -r MOST_AT_ONCE 2>/dev/null <"$most"; then
        fail "how many acceptance tests ran at once could not be written down in $(rel "$most")"
        MOST_AT_ONCE=0
    fi
    rm -f -- "$most"
}

# A run of the driver's that admits tests -- `<command> <laid> <argument>...`,
# its tests on standard input -- in a scope of its own named for $1, which
# weighs $2 units against its siblings, what it answers written to $3: in
# the scope laid for its tests ($4 handed the scope's path as its first
# argument), or in none (`-`) where the user has no service manager. Where
# the user has one, the run is one scope of it, delegated, and its tree
# laid there by the driver (`cargo xtask control-groups`,
# atomos_ci::control_groups): every test, with the machines it boots itself
# through atomos-testkit, in a group of its own under tests/, born there,
# and the programs it runs to their end -- its image builds, and `atomos
# test` with the machines that boots, which belong under tests/ and are not
# yet there (roadmap M0.410) -- in one under builds/, at a tenth of the
# weight and three quarters of the machine at most, so that a machine that
# boots, and is timed, gets the processors it asks for, and the host room to
# serve it, whatever the builds beside it do (QA's effect runs of
# 2026-12-22: the desktop at 41.8 s and 39.9 s past its 30 s beside twenty
# builds, 8.1 s alone). What a test left running when it ends -- a machine
# its test, killed at its deadline, could not stop -- is killed with its
# groups before its memory is given back, and the scope is stopped once the
# run ends, with whatever is left in it. Where there is one, but its scopes
# bound nothing in the job's environment (user_scope_bound), nothing runs,
# rather than unmeasured. Ends 0 where the run ran; UNLAID where the scope
# or its tree could not be laid, and nothing ran; UNRUN where the driver
# could not run the tests; UNBOUNDED where the scopes bound nothing, which
# SCOPE_BOUND then says (user_scope_bound). Only the run is handed the
# standard input.
laid_out() {
    local name="$1" weight="$2" answer="$3"
    shift 3
    SCOPE_BOUND="$(user_scope_bound </dev/null)"
    case "$SCOPE_BOUND" in
        bounded) ;;
        none)
            "$1" - "${@:2}" >"$answer" || return "$UNRUN"
            return 0 ;;
        *) return "$UNBOUNDED" ;;
    esac
    LAID_RUNS=$((${LAID_RUNS:-0} + 1))
    local unit="atomos-$name-$BASHPID-$LAID_RUNS" ended=0
    (
        # However the run ends -- the stage's group signalled, its bound
        # reached -- its scope is stopped with all that is still in it: the
        # builds run in process groups of their own, which a signal to the
        # stage's group does not reach.
        # The stop's own SIGTERM, which reaches this shell too as it leaves
        # the scope, ignored, so that the run ends with its own status.
        # shellcheck disable=SC2064 # the unit of this run, fixed as it starts
        trap "trap '' TERM; systemctl --user stop --no-block '$unit.scope' 2>/dev/null" EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        # The machine's processors, which the builds are held to three
        # quarters of, counted before the scope, which is then the shell's
        # and the driver's alone.
        processors="$(nproc)" || exit "$UNLAID"
        delegated_scope "$unit" "$weight" </dev/null || exit "$UNLAID"
        # Named outside the command's substitution, whose own shell
        # $BASHPID would be there; the driver run in that shell's place
        # (exec), so that the scope holds the two alone: a redirection
        # keeps bash from doing so itself, and lay refuses a third.
        runner="$BASHPID"
        laid_in="$(exec "$ATOMOS_CI_DRIVER" control-groups lay "$runner" "$processors" </dev/null)" \
            || exit "$UNLAID"
        "$1" "$laid_in" "${@:2}" >"$answer" || exit "$UNRUN"
    ) || ended=$?
    systemctl --user stop "$unit.scope" 2>/dev/null
    return "$ended"
}

# What laid_out's run ends with where its scope or its tree could not
# be laid, and no test ran; and where the driver could not run them.
UNLAID=70
UNRUN=71
UNBOUNDED=72

# The driver's run of the tests whose deadlines and names are on standard
# input (`cargo xtask acceptance`): in the scope laid at $1, or in none
# where it is `-`, in the crate's directory $2, by the test program $3,
# what each said in $4, each admitted by the memory kept in $5, ignored
# ones where $6 is `--ignored`. It answers the most that ran at once.
admitted() {
    local laid="$1" dir="$2" binary="$3" results="$4" memory="$5" ignored="$6"
    ATOMOS_TIER="$TIER" "$ATOMOS_CI_DRIVER" acceptance "$memory" "$KEPT" "$ACCEPTANCE_JOBS" \
        "$laid" "$dir" "$binary" "$results" ${ignored:+"$ignored"}
}

# The tests of the test program $1 a stage runs, one name a line: every
# test it lists but those it ignores -- an ignored test run by its name
# without --ignored is not run, and its program exits 0, so a test the
# listing carries in was taken for passed (§5d rule 33) -- or, with
# `--ignored` as $2, the ignored ones alone, which the measurements stage
# runs with --ignored, and with `--module <module>` after it, those of the
# module alone. Which they are is the driver's (`cargo xtask gating`), the
# one reading of a program's listing, which is handed every argument after
# the program; one that cannot be read or made fails, and so does a module
# that holds none, never a run of no tests. Listed told the tier, as each
# test is run told it: a program that makes its tests as it runs lists
# those of the tier (the pairwise variants, every one in the release tier).
tests_to_run() {
    local ignored listed=1 gated=1
    ignored="$(mktemp)" || return 1
    if ATOMOS_TIER="$TIER" "$1" --list --ignored --format terse >"$ignored" 2>/dev/null; then
        ATOMOS_TIER="$TIER" "$1" --list --format terse 2>/dev/null \
            | "$ATOMOS_CI_DRIVER" gating "${@:2}" "$ignored"
        listed="${PIPESTATUS[0]}" gated="${PIPESTATUS[1]}"
    fi
    rm -f "$ignored"
    [ "$listed" -eq 0 ] && [ "$gated" -eq 0 ]
}

# The acceptance tests of one target, ACCEPTANCE_JOBS at a time, each a
# process of its own (Q-188): built once, listed, each run alone with its time
# kept, and every time said, slowest first -- what the suite costs is a number
# in the log of every run rather than a guess. One that fails says what it
# said. Each runs as cargo runs it, in its crate's directory; cargo itself is
# not run per test, since it holds the target directory while a test runs.
acceptance_tests() {
    local crate="$1" name="$2" directory
    local what="L3-L4: $crate/$name"
    if ! directory="$(crate_directory "$crate")"; then
        fail "$what: $crate is no crate of the workspace"
        return 1
    fi
    # Built with the features its gate names, $3 (`cargo xtask suites
    # effect`): `qemu`, so that the mechanism stage does not try to boot
    # anything, and `network` too where the tests fetch what they boot from
    # Debian's archive (atomos-testkit, trixie's own kernel, busybox and
    # stub).
    local built binary features="$3"
    built="$(mktemp)"
    if ! cargo test -p "$crate" --test "$name" --features "$features" --no-run \
         --message-format=json >"$built" 2>/dev/null; then
        rm -f "$built"
        fail "$what did not build"
        action "cargo test -p $crate --test $name --features $features --no-run says why"
        return 1
    fi
    binary="$(grep -F '"kind":["test"]' "$built" | grep -F "\"name\":\"$name\"" \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
    rm -f "$built"
    if [ -z "$binary" ] || [ ! -x "$binary" ]; then
        fail "$what: cargo built no test program to run"
        return 1
    fi
    local tests=() listing
    if ! listing="$(tests_to_run "$binary")"; then
        fail "$what: its tests could not be listed"
        action "$binary --list --format terse, and with --ignored, say why"
        return 1
    fi
    [ -n "$listing" ] && mapfile -t tests <<<"$listing"
    if [ ${#tests[@]} -eq 0 ]; then
        skip "$what: the qemu feature compiled nothing in"
        return 0
    fi
    # Named alone, the stage leaves the release tier's own tests out; the
    # release tier boots them with every other.
    if [ "$TIER" != release ]; then
        mapfile -t tests < <(grep -Fxv -f <(printf '%s\n' "${RELEASE_TIER_TESTS[@]}") \
            <<<"$(printf '%s\n' "${tests[@]}")" || true)
    fi
    if [ ${#tests[@]} -eq 0 ]; then
        note "$what: none of its tests is the $TIER tier's"
        return 0
    fi
    # One part of the stage (`cargo xtask ci --part <index>/<count>
    # effect`): the driver divides the target's tests by the tree's measured
    # times, the same on every machine, checks that each is in one part,
    # writes the whole division beside the job for the run's events, and
    # answers this part's (docs/ci.md, "The effect stage in parts"). What
    # the part ran is written beside it below, for the verdict to hold to
    # the part's share.
    if [ -n "${ATOMOS_CI_PART:-}" ]; then
        if ! listing="$(printf '%s\n' "${tests[@]}" | "$ATOMOS_CI_DRIVER" parts select \
            "$ATOMOS_CI_PART" "$crate/$name" "$REPO_ROOT/ci/test-times.tsv")"; then
            fail "$what: its tests could not be divided into parts; the driver said why above"
            return 1
        fi
        tests=()
        [ -n "$listing" ] && mapfile -t tests <<<"$listing"
        if [ ${#tests[@]} -eq 0 ]; then
            note "$what: none of its tests is part $ATOMOS_CI_PART's"
            "$ATOMOS_CI_DRIVER" parts ran "$crate/$name" </dev/null || return 1
            return 0
        fi
    fi
    # The slowest first, by the median of the last five times each passed in
    # this tier: started last, a test of five minutes ends five minutes after
    # everything else. Never by a run that failed -- a test that stopped in
    # seconds is not a quick one, and started last it is the whole tail. One
    # not timed yet goes first of all, as it may be the slowest. A history of
    # an older form, whose first line is not HISTORY_HEADER, times none.
    local history="$TIMES/acceptance-$crate-$name.tsv"
    if [ -f "$history" ]; then
        mapfile -t tests < <(printf '%s\n' "${tests[@]}" \
            | awk -F '\t' -v tier="$KEPT" -v header="$HISTORY_HEADER" '
                NR == FNR {
                    if (FNR == 1) current = ($0 == header)
                    # A run of any of its cases, kept as <test>[<case>].
                    test = $6; sub(/\[[^][]+\]$/, "", test)
                    if (current && $2 == tier && ($5 == "ok" || $5 == "high" || $5 == "moved")) {
                        n[test]++; took[test, n[test]] = $4
                    }
                    next
                }
                {
                    m = 0
                    for (i = (n[$0] > 5 ? n[$0] - 4 : 1); i <= n[$0]; i++) last[++m] = took[$0, i]
                    if (m == 0) { print 1e9 "\t" $0; next }
                    # Sorted by insertion, a handful of values.
                    for (i = 2; i <= m; i++)
                        for (j = i; j > 1 && last[j - 1] > last[j]; j--) {
                            t = last[j]; last[j] = last[j - 1]; last[j - 1] = t
                        }
                    print last[int(m / 2) + 1] "\t" $0
                }' "$history" - \
            | LC_ALL=C sort -t "$(printf '\t')" -k1,1gr | cut -f2)
    fi

    local results started memory="$TIMES/memory-$crate-$name.tsv"
    # Under the build directory, not /tmp: a run that fills a temporary
    # directory that is memory still says how each test came out.
    mkdir -p "$REPO_ROOT/target/acceptance-results"
    results="$(mktemp -d -p "$REPO_ROOT/target/acceptance-results")"
    # How many at once at most; the room is the driver's, read as they start (Q-288).
    acceptance_jobs
    started="$(date +%s.%N)"
    local beside="$results/beside" sampler
    sample_beside "$$" "$beside" &
    sampler=$!
    # Each told the tier, for what a test leaves out outside the release
    # tier: in the release tier nothing is left out (Q-189).
    run_acceptance "$REPO_ROOT/$directory" "$binary" "$results" "$memory" "$history" \
        "${tests[@]}"
    kill "$sampler" 2>/dev/null
    wait "$sampler" 2>/dev/null
    local wall shared
    wall="$(awk -v a="$(date +%s.%N)" -v b="$started" 'BEGIN { print a - b }')"
    shared="$(awk '$1 > 0 { n++ } END { if (n) printf "%d of %d", n, NR }' "$beside" 2>/dev/null)"

    local test key status seconds peak waited failed=0 sum=0 times=() grew=() asked=() again=()
    local -A held=() first=() room_waits=()
    for test in "${tests[@]}"; do
        if [ ! -f "$results/$test.done" ]; then
            fail "$what: $test did not finish"
            failed=$((failed + 1))
            continue
        fi
        read -r status seconds peak waited _ <"$results/$test.done"
        # A test whose end could not be written down -- a full disk -- is no
        # test that passed.
        if ! [[ "$status" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9.]+$ && "$waited" =~ ^[0-9.]+$ ]]; then
            fail "$what: $test did not say how it came out"
            failed=$((failed + 1))
            continue
        fi
        # A test that picked its case as it ran is kept and judged under
        # its case's name beside its own, <test>[<case>]: each case takes a
        # time of its own (atomos_testkit::case).
        key="$test"
        if [ -s "$results/$test.case" ]; then
            key="$test[$(<"$results/$test.case")]"
        fi
        # What it held or reserved at the most, kept for the next run to
        # admit it by; the time it waited for room, which is no time of its
        # own, said beside its time.
        if awk -v w="$waited" 'BEGIN { exit !(w >= 0.05) }'; then
            room_waits[$test]="$(awk -v w="$waited" 'BEGIN { printf "%.1f", w }') s waited for room for its machines"
        fi
        if [[ "$peak" =~ ^[0-9]+$ ]]; then
            keep_time "$memory" "$peak" "$([ "$status" -eq 0 ] && echo ok || echo failed)" "$test"
            held[$key]="$(awk -v m="$peak" 'BEGIN { printf "%5.1f GiB", m / 1024 }')"
        fi
        sum="$(awk -v a="$sum" -v b="$seconds" 'BEGIN { print a + b }')"
        asked+=("$key $seconds $([ "$status" -eq 0 ] && echo ok || echo failed)")
        local reason
        while IFS= read -r reason; do
            skip "$what: $test: $reason"
        done < <(sed -n 's/^skipped: //p' "$results/$test.log")
        if [ "$status" -ne 0 ]; then
            cat "$results/$test.log" >&2
            fail "$what: $test failed after $(awk -v s="$seconds" 'BEGIN { printf "%.1f", s }') s"
            failed=$((failed + 1))
        fi
    done
    # A part says which tests it ran to their end, for the verdict over the
    # parts to hold to its share of the division.
    if [ -n "${ATOMOS_CI_PART:-}" ]; then
        local finished=()
        for test in "${tests[@]}"; do
            [ -f "$results/$test.done" ] && finished+=("$test")
        done
        if ! printf '%s\n' "${finished[@]}" | "$ATOMOS_CI_DRIVER" parts ran "$crate/$name"; then
            fail "$what: the tests it ran could not be written for the verdict; the driver said why above"
            failed=$((failed + 1))
        fi
    fi
    # Each time held to the test's own on this machine (Q-269, Q-286):
    # judged by the driver's judge (`cargo xtask judge`, decision 0200)
    # before the run is kept, which says how it is kept. A test more than
    # twice its level is run again at once, on the same tree, and fails
    # where it is so again (acceptance_again); above its level, or with its
    # level moved, it is said (decision 0358) -- each with the phase of it
    # that grew the most: each test's record in the run's evidence
    # (atomos-testkit's evidence module) held to the history of its phases,
    # which the judge keeps (roadmap M0.268).
    # The records are where the test harness puts them in a run: in the
    # directory the driver names its run's records (ATOMOS_CI_RECORDS).
    local verdicts="" records="$ATOMOS_CI_RECORDS/${binary##*/}"
    if [ ${#asked[@]} -gt 0 ]; then
        # A judge that could not judge is a failure, not a run with no
        # verdict: its times would be kept unjudged.
        if ! verdicts="$(printf '%s\n' "${asked[@]}" \
            | "$ATOMOS_CI_DRIVER" judge "$history" "$KEPT" "${ATOMOS_CI_TREE:--}" \
                "$records" "$TIMES/phases-$crate-$name.tsv")"; then
            fail "$what: the tests' times could not be judged"
            failed=$((failed + 1))
            verdicts=""
        fi
    fi
    local line verdict kept words
    for line in "${asked[@]}"; do
        read -r test seconds status <<<"$line"
        verdict="" kept="$status" words=""
        if [ -n "$verdicts" ]; then
            IFS=$'\t' read -r _ verdict kept words < <(awk -F '\t' -v t="$test" '$1 == t' <<<"$verdicts")
        fi
        keep_time "$history" "$seconds" "${kept:-$status}" "$test"
        case "$verdict" in
            slow-again)
                fail "$what: $test took $seconds s, $words"
                failed=$((failed + 1))
                ;;
            slow)
                again+=("${test%%\[*}")
                # shellcheck disable=SC2034 # read by acceptance_again, by its name
                first[${test%%\[*}]="$seconds"
                ;;
            high | moved) grew+=("$test took $seconds s, $words") ;;
        esac
        # In awk, which writes a point whatever the locale: the shell's printf
        # reads 12.3 as no number at all under a German one.
        times+=("$(awk -v s="$seconds" -v h="${held[$test]:-        -}" -v t="$test" \
            'BEGIN { printf "%8.1f s %s  %s", s, h, t }')${words:+  ($words)}${room_waits[$test]:+  (${room_waits[$test]})}")
    done
    rm -rf "$results"
    local most="$MOST_AT_ONCE"
    # Outside the driver no tree is named, and no run is the same tree's.
    if [ ${#again[@]} -gt 0 ] && [ "${ATOMOS_CI_TREE:--}" != - ] && ! acceptance_again "$what" "$REPO_ROOT/crates/$crate" \
        "$binary" "$memory" "$history" first "${again[@]}"; then
        failed=$((failed + 1))
    fi
    MOST_AT_ONCE="$most"
    note "$what: ${#tests[@]} tests in $(awk -v s="$wall" 'BEGIN { printf "%.0f", s }') s, \
up to $MOST_AT_ONCE at a time of $ACCEPTANCE_JOBS in the room the driver said above \
($(awk -v s="$sum" 'BEGIN { printf "%.0f", s }') s one after another); each, slowest first, \
with the most it held or reserved:"
    # Sorted as numbers with a point, which a German locale reads as a
    # thousands separator.
    printf '%s\n' "${times[@]}" | LC_ALL=C sort -rn | while IFS= read -r line; do
        note "  $line"
    done
    if [ -n "$shared" ]; then
        printf '        %sshared: machines another run started were booted beside these tests, \
in %s half-minute looks%s\n' "$YELLOW" "$shared" "$OFF"
    fi
    local line
    for line in "${grew[@]}"; do
        printf '        %slonger: %s%s\n' "$YELLOW" "$line" "$OFF"
    done
    if [ "$failed" -gt 0 ]; then
        return 1
    fi
    note "$what passed (${#tests[@]} tests)"
    return 0
}

# The acceptance tests $7... of the test program $3, each more than twice
# its level, run again at once on the same tree and judged again, the first
# run kept before them (decision 0358; the coordinator's ruling of
# 2026-12-25): one slow again fails; each says both its times, its first
# from the associative array named $6, by the test's name. $1 names them in
# what is said, $2 is the crate's directory, $4 and $5 the files of memory
# and times; it fails where one failed, did not end, or was slow again.
acceptance_again() {
    local what="$1" dir="$2" binary="$3" memory="$4" history="$5"
    local -n before="$6"
    shift 6
    local tests=("$@") results test key status seconds peak failed=0 asked=() verdicts=""
    local -A of=()
    results="$(mktemp -d -p "$REPO_ROOT/target/acceptance-results")"
    run_acceptance "$dir" "$binary" "$results" "$memory" "$history" "${tests[@]}"
    for test in "${tests[@]}"; do
        if ! read -r status seconds peak 2>/dev/null <"$results/$test.done" \
            || ! [[ "$status" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9.]+$ ]]; then
            fail "$what: $test, run again as it took ${before[$test]} s, did not say how it came out"
            failed=$((failed + 1))
            continue
        fi
        key="$test"
        if [ -s "$results/$test.case" ]; then
            key="${test}[$(<"$results/$test.case")]"
        fi
        of[$key]="$test"
        if [ "$status" -ne 0 ]; then
            cat "$results/$test.log" >&2
            fail "$what: $test, run again as it took ${before[$test]} s, failed after $seconds s"
            failed=$((failed + 1))
        fi
        asked+=("$key $seconds $([ "$status" -eq 0 ] && echo ok || echo failed)")
    done
    if [ ${#asked[@]} -gt 0 ] && ! verdicts="$(printf '%s\n' "${asked[@]}" \
        | "$ATOMOS_CI_DRIVER" judge "$history" "$KEPT" "${ATOMOS_CI_TREE:--}")"; then
        fail "$what: the times of the tests run again could not be judged"
        failed=$((failed + 1))
        verdicts=""
    fi
    local line verdict kept words both
    for line in "${asked[@]}"; do
        read -r key seconds status <<<"$line"
        verdict="" kept="$status" words=""
        if [ -n "$verdicts" ]; then
            IFS=$'\t' read -r _ verdict kept words < <(awk -F '\t' -v t="$key" '$1 == t' <<<"$verdicts")
        fi
        keep_time "$history" "$seconds" "${kept:-$status}" "$key"
        both="$key took ${before[${of[$key]}]} s, then $seconds s run again at once on the same tree"
        case "$verdict" in
            slow-again)
                fail "$what: $both, $words"
                failed=$((failed + 1))
                ;;
            "" | failed) ;;
            *) note "$what: $both: $words" ;;
        esac
    done
    rm -rf "$results"
    [ "$failed" -eq 0 ]
}

# ---------------------------------------------------------------------------
# Stage: measurements — what asks the world outside the host, kept, never gating
# ---------------------------------------------------------------------------

# The measurements that ask services outside the host (§5d rule 33): the
# ignored tests of each target a crate's `real-world` feature turns on --
# today atomos-cli's acceptance target -- built with it, which no other
# stage builds them with, in the one module that feature brings,
# `real_world` -- DoT to the real Quad9 among them (measurement 0176). A
# target's other measurements are a person's waits, each taken by hand on a
# quiet machine reserved for it (§5d rule 45: the desktop's time to serve,
# measurement 0208), never on the machine a release tier shares with its
# other stages. Each is run as an acceptance test
# is, by its name and with --ignored, in its run's control groups; what it said is
# said here, in the run's log, and its time and how it came out are kept in
# the history beside the acceptance tests'. A gate's verdict never depends on
# the world outside the host (§7): a measurement that fails is said, as a
# measurement's result, and fails nothing. What fails the stage is what is
# the tree's own -- a target that does not build, a listing that cannot be
# read -- or a run that never said how it came out, or that its program
# never ran. The programs a release ships are built as the effect stage
# builds them, with the same command: after it, cargo finds them built and
# compiles nothing, and the release step's check that it compiles nothing
# anew holds (ci/release-package.sh). Built with fewer packages, the
# features cargo unifies would differ, and so would the bytes in
# target/release -- so a run of this stage alone needs GTK as the effect
# stage does.
stage_measurements() {
    crates_placed
    if ! have_workspace; then skip "the measurements: no workspace yet"; return; fi
    machine_host_ready "the measurements" || return
    if ! cargo_step "the programs a release ships, the way they ship" cargo \
         "$ATOMOS_CI_DRIVER" release programs --target-dir "$REPO_ROOT/target"; then
        return
    fi
    # The targets the measurements' feature runs (§5d rule 33): the driver's,
    # from cargo metadata (`cargo xtask suites measurements`), a line a
    # crate -- the crate, its feature, the targets it turns on -- each run
    # here and nowhere else (crates/atomos-ci/tests/checks.rs holds that).
    local listing words crate directory feature name built binary what failed=0
    if ! listing="$("$ATOMOS_CI_DRIVER" suites measurements)"; then
        fail "the measurements: their targets could not be read; the driver said why above"
        action "cargo xtask suites measurements says why"
        return 1
    fi
    if [ -z "$listing" ]; then
        note "the measurements: none is written"
        return 0
    fi
    while IFS=$'\t' read -r -a words; do
        crate="${words[0]}" feature="${words[1]}"
        if ! directory="$(crate_directory "$crate")"; then
            fail "the measurements of $crate: no crate of the workspace"
            failed=$((failed + 1))
            continue
        fi
        for name in "${words[@]:2}"; do
            what="the measurements of $crate/$name"
            built="$(mktemp)"
            if ! cargo test -p "$crate" --test "$name" --features "$feature" --no-run \
                 --message-format=json >"$built" 2>/dev/null; then
                rm -f "$built"
                fail "$what did not build"
                action "cargo test -p $crate --test $name --features $feature --no-run says why"
                failed=$((failed + 1))
                continue
            fi
            binary="$(grep -F '"kind":["test"]' "$built" | grep -F "\"name\":\"$name\"" \
                | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
            rm -f "$built"
            if [ -z "$binary" ] || [ ! -x "$binary" ]; then
                fail "$what: cargo built no test program to run"
                failed=$((failed + 1))
                continue
            fi
            local tests=() listed
            # The driver refuses a module that lists none, so that a module
            # renamed or moved fails here rather than leave the stage
            # nothing to run.
            if ! listed="$(tests_to_run "$binary" --ignored --module real_world)"; then
                fail "$what: its measurements could not be listed"
                action "$binary --list --format terse, and with --ignored, say why; the measurements that ask services outside the host live in the module real_world ($directory/tests/qemu/real_world.rs)"
                failed=$((failed + 1))
                continue
            fi
            [ -n "$listed" ] && mapfile -t tests <<<"$listed"
            if [ ${#tests[@]} -eq 0 ]; then
                note "$what: none is written"
                continue
            fi
            local results history="$TIMES/measurements-$crate-$name.tsv"
            mkdir -p "$REPO_ROOT/target/acceptance-results"
            results="$(mktemp -d -p "$REPO_ROOT/target/acceptance-results")"
            acceptance_jobs
            run_acceptance --ignored "$REPO_ROOT/$directory" "$binary" "$results" \
                "$TIMES/memory-measurements-$crate-$name.tsv" "$history" "${tests[@]}"
            local test status seconds
            for test in "${tests[@]}"; do
                if ! read -r status seconds _ 2>/dev/null <"$results/$test.done" \
                    || ! [[ "$status" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9.]+$ ]]; then
                    fail "$what: $test did not say how it came out"
                    failed=$((failed + 1))
                    continue
                fi
                # Run, and not passed over: an ignored test asked for by its
                # name without --ignored is not run, and its program exits 0,
                # its summary counting it ignored.
                if [ "$status" -eq 0 ] && ! grep -Eq '^test result: .* 0 ignored;' "$results/$test.log"; then
                    sed 's/^/          /' "$results/$test.log" >&2
                    fail "$what: $test was not run (its program's output above names no run of it)"
                    failed=$((failed + 1))
                    continue
                fi
                keep_time "$history" "$seconds" "$([ "$status" -eq 0 ] && echo ok || echo failed)" "$test"
                sed 's/^/          /' "$results/$test.log"
                if [ "$status" -eq 0 ]; then
                    note "measured: $test, in $(awk -v s="$seconds" 'BEGIN { printf "%.0f", s }') s"
                else
                    printf '        %smeasured, and it failed (status %s, no gate): %s, in %s s -- what it said is above%s\n' \
                        "$YELLOW" "$status" "$test" "$(awk -v s="$seconds" 'BEGIN { printf "%.0f", s }')" "$OFF"
                fi
            done
            rm -rf "$results"
        done
    done <<<"$listing"
    [ "$failed" -eq 0 ]
}

# ---------------------------------------------------------------------------
# Stage: mutation — a mutant that survives is a missing test (round 14)
# ---------------------------------------------------------------------------

# What the mutants are made of (Q-326):
# - changed, the release tier's: every file of the workspace, mutated only
#   where the code changed since the last release -- MUTATION_BASE, main by
#   default, which moves to every release;
# - core: the core alone, whole (§7);
# - all: every file of the workspace, whole -- what a machine given to it runs
#   round after round, which is no tier.
MUTATION_SCOPE="${ATOMOS_MUTATION_SCOPE:-}"
MUTATION_BASE="${ATOMOS_MUTATION_BASE:-main}"

# How many runs it takes to try every mutant once: one -- the whole core is
# under two hours of this machine's, four at a time (measurement 0062). A
# machine that runs shorter splits it, a part a run by the day of the week.
MUTATION_SHARDS="${ATOMOS_MUTATION_SHARDS:-1}"

# How many mutants are built and tested at once: each its own copy of the
# workspace and its own build directory, each test run already parallel.
MUTATION_JOBS="${ATOMOS_MUTATION_JOBS:-4}"

# The memory all of them may hold together: four compilers and their tests
# take under ten gigabytes, and the rest of the machine keeps the rest.
MUTATION_MEMORY="${ATOMOS_MUTATION_MEMORY:-24G}"

stage_package() {
    # The release's Debian package (decision 0069): made of the effect
    # stage's programs, made again from a second checkout compiled anew and
    # compared, read with dpkg-deb, installed with apt on a new Debian 13 that
    # mmdebstrap lays in a user namespace, used, purged, and held to lintian:
    # ci/package-check.sh, which leaves the package it checked, of today's
    # nightly version, in target/package-check/checked for the release step.
    # A release stage: no lower tier runs it. Nothing in it is skipped: what
    # could not run -- a tool, the effect stage's programs, the archive --
    # fails it as a failed check does, since a release is not let through
    # with a package that was not checked.
    local said status=0
    said="$(mktemp)"
    "$REPO_ROOT/ci/package-check.sh" >"$said" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        sed 's/^/        /' "$said"
    else
        sed 's/^/        /' "$said" >&2
        if [ "$status" -eq 2 ]; then
            fail "the package could not be checked (ci/package-check.sh said why above)"
            action "install what it names with ci/host-setup.sh, or run the effect stage first"
        else
            fail "the package failed a check (ci/package-check.sh)"
            action "read what it said above, and the machine's log under target/package-check"
        fi
    fi
    rm -f "$said"
}

stage_readme() {
    # The README's way to atomos (§8, the owner's of 2026-12-17), followed on
    # a new Debian 13 machine booted from Debian's cloud image: the source
    # cloned -- the commit under test, from a bundle Git there answers the
    # workspace's repository with -- the host set up, the programs built,
    # the package made and installed with apt, every command as the README
    # writes it; then the atomos installed so names the commit and checks an
    # example. ci/readme-install.sh. A release stage, and as the package's,
    # nothing in it is skipped: a README whose way was not followed is not
    # let through.
    local said status=0
    said="$(mktemp)"
    "$REPO_ROOT/ci/readme-install.sh" >"$said" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        sed 's/^/        /' "$said"
    else
        sed 's/^/        /' "$said" >&2
        if [ "$status" -eq 2 ]; then
            fail "the README's way could not be followed here (ci/readme-install.sh said why above)"
            action "install what it names, or put the pinned Debian 13 image in place with the command it names"
        else
            fail "the README's way fails on a new Debian 13 (ci/readme-install.sh)"
            action "read what it said above and the machine's log under /var/tmp/atomos-distros/work/readme-install; mend the README or what it runs"
        fi
    fi
    # The README's host step has a second form, a gate host's slots (§2):
    # ci/host-setup.sh --slots made twice on a second new Debian 13 and held
    # to what it promises. ci/slots-install.sh.
    status=0
    "$REPO_ROOT/ci/slots-install.sh" >"$said" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        sed 's/^/        /' "$said"
    else
        sed 's/^/        /' "$said" >&2
        if [ "$status" -eq 2 ]; then
            fail "a gate host's slots could not be made here (ci/slots-install.sh said why above)"
            action "install what it names, or put the pinned Debian 13 image in place with the command it names"
        else
            fail "a gate host's slots fail on a new Debian 13 (ci/slots-install.sh)"
            action "read what it said above and the machine's output under /var/tmp/atomos-distros/work/slots-install; mend ci/host-setup.sh"
        fi
    fi
    rm -f "$said"
}

stage_mutation() {
    if ! have_workspace; then skip "mutation: no workspace yet"; return; fi
    if ! command -v cargo-mutants >/dev/null 2>&1; then
        skip "mutation: cargo-mutants is not installed (ci/host-setup.sh installs it)"
        return
    fi
    # A mutant can make a loop that never ends and a list that never stops
    # growing: one grew for thirteen minutes before it was stopped. Run in a
    # scope of the user's own with a bound, the kernel stops that one program
    # -- a test that fails -- and nothing else on the machine.
    local bound
    bound="$(user_scope_bound)"
    case "$bound" in
        bounded) ;;
        none)
            skip "mutation: no user scope to bound the mutants' memory (systemd-run --user)"
            return ;;
        *)
            fail "mutation: a scope of the person's own is $bound in the job's environment, where both buses are closed"
            action "systemd-run --user --scope reaches the service manager by its own socket; see user_scope_bound"
            return ;;
    esac
    # Where a line every test runs is still a line no test checks, a mutant
    # says so: over what changed since the last release in the release tier,
    # over the core (round 14) where the stage is named alone, over all of it
    # on a machine given to it.
    local scope="${MUTATION_SCOPE:-core}"
    [ -z "$MUTATION_SCOPE" ] && [ "$TIER" = release ] && scope=changed
    local files=() path
    case "$scope" in
        core)
            core_paths || return
            for path in "${CORE_PATHS[@]}"; do
                files+=(--file "$path")
            done ;;
        all) ;;
        changed)
            local diff="$REPO_ROOT/target/mutants-since-release.diff"
            mkdir -p "$REPO_ROOT/target"
            if ! git -C "$REPO_ROOT" diff --no-ext-diff "$MUTATION_BASE...HEAD" -- '*.rs' >"$diff" 2>/dev/null; then
                fail "mutation: cannot tell what changed since the last release ($MUTATION_BASE)"
                action "name the last release with ATOMOS_MUTATION_BASE"
                return
            fi
            if [ ! -s "$diff" ]; then
                note "mutation: no Rust changed since the last release ($MUTATION_BASE)"
                return
            fi
            files+=(--in-diff "$diff") ;;
        *)
            fail "mutation: unknown scope \"$scope\" (changed, core or all)"
            return ;;
    esac
    local shard="${ATOMOS_MUTATION_SHARD:-$(( $(date +%u) % MUTATION_SHARDS ))}"
    local out="$REPO_ROOT/target/mutants" home="$REPO_ROOT/target/mutants-home"
    # The mutants' temporary directory: on a disk, as the acceptance tests'
    # workspaces are (§10), since the copies of the workspace go there and
    # /tmp is memory; and at a path as short wherever the checkout lies,
    # one of its own a run: made by mktemp, exclusively, of mode 0700 and
    # under a name nobody can foresee, as /var/tmp is every user's to write
    # in and a name fixed there is one another user can make first. Left
    # behind by a run that was stopped, it goes with systemd-tmpfiles' age
    # for /var/tmp. The tests make the directories of the
    # sockets they reach by path in it (atomos_testkit::shallow, §5d rule
    # 31), which a socket's address holds only where its path is short --
    # nested twice, a display's harness in a test's, with 32 bytes left for
    # a socket's name -- and read paths in it back whole. In the build
    # directory, as it was, a checkout 86 bytes deep failed those tests
    # before any mutant was made; a short link to it under /tmp made the
    # paths short as given, but not as resolved -- `pwd`, `canonicalize`
    # and `..` -- and a test of the manual's build then copied a tree into
    # itself; /var/tmp/atomos-mutants-<12 digits> left too little room for
    # the nested display (2026-12-21).
    local work
    # Again: only what the last run did not catch, for whoever wrote the tests
    # for what survived it -- the last run's answers kept for that.
    local again=()
    if [ -n "${ATOMOS_MUTATION_AGAIN:-}" ] && [ -d "$out/mutants.out" ]; then
        again=(--iterate)
    else
        rm -rf -- "$out"
    fi
    # What a test a mutant stopped left: directories it had closed to show a
    # refusal among them, which its end would have opened again.
    chmod -R u+rwx -- "$home" 2>/dev/null
    rm -rf -- "$home"
    mkdir -p "$out" "$home"
    if ! work="$(mktemp -d /var/tmp/mutants-XXXXXXXX)"; then
        fail "mutation: no temporary directory of the run's own could be made under /var/tmp (§10)"
        return
    fi

    # Each mutant is code nobody wrote, run with the tests' rights: its own
    # home under the build directory and its own temporary directory, so
    # that a path a mutant got wrong is a path in there.
    # In a scope of its own, which is stopped when the run is done: a test a
    # mutant hung is killed, and what it started in the sandbox's namespaces,
    # waiting on a pipe nobody writes, is left behind -- and goes with the
    # scope.
    local status=0 scope="atomos-mutation-$$"
    # The kernel stops the one program past the bound, and the scope goes on:
    # systemd would otherwise stop all of it with that one.
    systemd-run --user --scope --slice-inherit -q --unit="$scope" \
        -p MemoryMax="$MUTATION_MEMORY" -p MemorySwapMax=0 -p OOMPolicy=continue -- \
        env CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
        HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" \
        XDG_DATA_HOME="$home/.local/share" TMPDIR="$work" \
        cargo mutants --workspace "${files[@]}" --shard "$shard/$MUTATION_SHARDS" \
        "${again[@]}" -j "$MUTATION_JOBS" --output "$out" </dev/null >"$out/run.log" 2>&1 \
        || status=$?
    systemctl --user stop "$scope.scope" 2>/dev/null || true
    # The copies of the workspace and what the tests left: gone with the
    # run, as /var/tmp is no build directory a sweep empties.
    chmod -R u+rwx -- "$work" 2>/dev/null
    rm -rf -- "$work"
    local results="$out/mutants.out"

    # cargo-mutants: 0 every mutant caught, 2 one survived, 3 one ran into the
    # time it was given -- caught, as a test that never ends is a test that
    # does not pass -- and 4 the tests failing before anything was changed.
    case "$status" in
        0|2|3) ;;
        4)
            fail "mutation: the tests do not pass on the unchanged workspace"
            action "see $(rel "$out")/run.log"
            return ;;
        *)
            fail "mutation: cargo mutants stopped with status $status"
            action "see $(rel "$out")/run.log"
            return ;;
    esac

    local mutant missed=0
    while IFS= read -r mutant; do
        [ -n "$mutant" ] || continue
        fail "a mutant survived the tests: $mutant"
        missed=$((missed + 1))
    done <"$results/missed.txt"
    if [ "$missed" -gt 0 ]; then
        action "write the test that tells it from the code, or name it in .cargo/mutants.toml with why nothing can"
        action "rerun one: cargo mutants --file <its file> --re '<what it changed>'"
    fi
    local caught timeouts unviable
    caught="$(grep -c . "$results/caught.txt" 2>/dev/null)"
    timeouts="$(grep -c . "$results/timeout.txt" 2>/dev/null)"
    unviable="$(grep -c . "$results/unviable.txt" 2>/dev/null)"
    note "$scope, shard $shard of $MUTATION_SHARDS: ${caught:-0} caught, ${timeouts:-0} by running out of time, ${unviable:-0} that do not compile, $missed survived"
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

# One stage, as the driver runs it: its findings and skips counted, each skip
# said into ATOMOS_CI_SKIPS for the driver's summary; its time is the
# driver's to keep.
run_stage() {
    local stage="$1"; shift
    local began took
    began="$(date +%s.%N)"
    FINDINGS=0
    STAGE_SKIPS=0
    SKIP_REASONS=()
    STAGE_NAME="$stage"
    TEST_BATCH_FILE="$(mktemp)" && printf '0\n' >"$TEST_BATCH_FILE" || TEST_BATCH_FILE=""
    TEST_SET_FILE="$(mktemp)" && printf '0\n' >"$TEST_SET_FILE" || TEST_SET_FILE=""
    printf '\n%s== %s%s\n' "$BOLD" "$stage" "$OFF"
    "stage_$stage" "$@"
    [ -z "$TEST_BATCH_FILE" ] || rm -f -- "$TEST_BATCH_FILE"
    [ -z "$TEST_SET_FILE" ] || rm -f -- "$TEST_SET_FILE"
    TEST_BATCH_FILE=""
    TEST_SET_FILE=""
    took="$(seconds_since "$began")"
    if [ "$STAGE_SKIPS" -gt 0 ]; then
        for reason in "${SKIP_REASONS[@]}"; do SKIPPED_STAGES+=("$reason"); done
    fi
    if [ "$FINDINGS" -eq 0 ]; then
        if [ "$STAGE_SKIPS" -gt 0 ]; then
            printf '  %sok%s    %s %s(%d skipped, %s s)%s\n' "$GREEN" "$OFF" "$stage" "$DIM" \
                "$STAGE_SKIPS" "$took" "$OFF"
        else
            printf '  %sok%s    %s %s(%s s)%s\n' "$GREEN" "$OFF" "$stage" "$DIM" "$took" "$OFF"
        fi
        return 0
    fi
    printf '  %s%d finding(s) in stage %s%s\n' "$RED" "$FINDINGS" "$stage" "$OFF" >&2
    return 1
}

is_stage() {
    local candidate
    for candidate in "${STAGES[@]}"; do
        [ "$candidate" = "$1" ] && return 0
    done
    return 1
}

# One check's breakers, as its stage asks them first, and nothing of the
# check over the tree: what a check's mender runs, and what the driver's
# tests run (atomos-xtask's tests/breakers.rs) -- the one entry besides the
# stages, until CI-5 ports the runner (decision 0200's
# amendment of 2026-12-23). Under the driver alone, as a stage: the test
# steps' breakers ask it, and without it would say their check cannot fail.
if [ "${1:-}" = --breakers ]; then
    if [ -z "${ATOMOS_CI_DRIVER:-}" ]; then
        printf 'ci/legacy.sh --breakers: ATOMOS_CI_DRIVER names no driver, which the test steps'"'"' breakers ask; name its program there (cargo xtask'"'"'s)\n' >&2
        exit 3
    fi
    listed=0
    for row in "${BREAKERS[@]}"; do
        [ "${row%%|*}" = "${2:-}" ] && listed=$((listed + 1))
    done
    if [ "$listed" -eq 0 ]; then
        printf 'ci/legacy.sh --breakers: no row of the breaker list is a breaker of %s\n' "${2:-}" >&2
        exit 3
    fi
    ask_breakers "$2" || exit 1
    if [ "$BREAKERS_ASKED" -ne "$listed" ]; then
        fail "$2: $BREAKERS_ASKED of its $listed breaker(s) asked (§10)"
        exit 1
    fi
    note "$2: its $listed breaker(s) asked, each seen"
    exit 0
fi

# The driver's environment, which a run by hand does not have.
if [ -z "$TIMES" ] || [ -z "$KEPT" ] || [ -z "$TIER" ] || [ -z "${ATOMOS_CI_SKIPS:-}" ] \
    || [ -z "${ATOMOS_CI_DRIVER:-}" ]; then
    printf 'ci/legacy.sh runs the stages the CI driver plans; run `cargo xtask ci` or ci/run-all.sh\n' >&2
    exit 3
fi
if [ $# -lt 1 ] || ! is_stage "$1"; then
    printf 'ci/legacy.sh: unknown stage: %s\n' "${1:-}" >&2
    exit 3
fi

# §5d rule 34: a property test runs its tier's case count, which the
# testkit's configuration reads from ATOMOS_PROPTEST_CASES (rule 51) -- never
# proptest's own PROPTEST_CASES, which proptest lays over every block and so
# over a test's own count too. Every tier runs proptest's own 256 until the
# cost of more in the release tier is measured; set by hand, it overrides it
# for a run.
ATOMOS_PROPTEST_CASES="${ATOMOS_PROPTEST_CASES:-256}"
export ATOMOS_PROPTEST_CASES

stage="$1"; shift
status=0
run_stage "$stage" "$@" || status=1
if [ "${#SKIPPED_STAGES[@]}" -gt 0 ]; then
    printf '%s\n' "${SKIPPED_STAGES[@]}" >"$ATOMOS_CI_SKIPS"
fi
[ "$status" -ne 0 ] && exit 1
[ "${#SKIPPED_STAGES[@]}" -gt 0 ] && exit 2
exit 0
