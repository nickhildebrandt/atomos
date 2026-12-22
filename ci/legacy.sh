#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The stages of the pipeline not yet ported to the CI's driver (decision
# 0200): each a job of `cargo xtask ci`, which runs this script once a job
# -- never by hand: run the stages with `ci/run-all.sh <stage>` --
#
#   bash ci/legacy.sh <stage> [arguments]   one stage, as the driver plans it
#   bash ci/legacy.sh --sweep               the build directories swept
#
# and hands it, in its environment, the tier the run behaves as
# (ATOMOS_CI_TIER), the tier its times are kept under (ATOMOS_CI_KEPT),
# where they are kept (ATOMOS_CI_HISTORY), whether a skip is a failure
# (ATOMOS_CI_STRICT), the file a skip is said into (ATOMOS_CI_SKIPS), the
# cores the driver's ledger granted the stage (ATOMOS_CI_JOB_CORES), which
# its checks run side by side on, the driver itself, for the judge of
# times, the deadline of each test step and acceptance test and the tests
# a program runs (ATOMOS_CI_DRIVER: `judge`, `deadlines`, `gating`), and a
# system bus where nothing listens (DBUS_SYSTEM_BUS_ADDRESS, CONTRIBUTING
# §7), which every program a stage starts inherits. Run by itself it
# refuses: `ci/run-all.sh` and `cargo xtask ci` are the pipeline.
#
# Exit codes, a stage's: 0 it passed, 2 it passed but something was
# skipped, 1 it failed, 3 a usage error.
#
# A stage leaves this script whole when it is ported, its findings shown
# identical to the driver's, in the same commit; the script goes with the
# last of them (decision 0200's slice CI-8).

set -uo pipefail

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

# Stages in execution order: cheap and fast first, so a typo fails in seconds
# rather than after a QEMU boot.
STAGES=(commit format lint unsafe deps secrets docs contract clippy docbuild affected mechanism coverage flakes fuzz effect package readme outstanding measurements mutation)

# Which tier runs which stage, and what a whole run of each is, is the
# driver's (crates/atomos-ci/src/model.rs, decision 0200); TIER is the one it
# hands each job.
# The acceptance tests of ageing, which the release tier boots with every other
# (P3), and the effect stage named alone leaves out.
AGEING_TESTS=(a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds)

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

# One run's time of `name`, which came out `result`, kept in `file`, under the
# tier the run's times are kept under.
keep_time() {
    local file="$1" seconds="$2" result="$3" name="$4" commit
    commit="$(git rev-parse --short HEAD 2>/dev/null || printf -- -)"
    mkdir -p "$(dirname "$file")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date +%s)" "$KEPT" "$commit" "$seconds" "$result" \
        "$name" >>"$file"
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

# The workspace crates, and only those: §5 governs the direction between them.
# A cargo project outside the workspace -- fuzz/ is one -- is not a crate of
# the workspace and must not be reported as one.
crate_manifests() {
    tracked_files 'crates/*/Cargo.toml'
}

crate_roots() { rust_sources | grep -E '/src/(lib|main)\.rs$' || true; }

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
# the environment its row names. Removed when the breaker is done.
# ---------------------------------------------------------------------------

# The breaker list: one row a breaker -- the check that asks it, the function
# that lays its tree (its first argument) and runs the check there, the
# environment it runs under ("-": the run's own), and what the check's
# failure says. A check asks its rows first (ask_breakers); a row whose check
# never asks is a breaker nothing runs, which check_breaker_list refuses.
BREAKERS=(
    "skip|breaker_skip_unlisted|-|no row of ci/skips-allowed.tsv allows it: the breaker's check: python3 is not installed"
    "flakes_rounds|breaker_flakes_silent|-|ci/flakes.py ended with status 3 and named no test"
    "flakes_rounds|breaker_flakes_named|-|flakes: the breaker a test"
    "fuzz_seeds|breaker_fuzz_seeds_silent|-|ci/fuzz-seeds.py ended with status 3 and named nothing"
    "fuzz_seeds|breaker_fuzz_seeds_named|-|→ its action"
    "check_one_commit_message|breaker_message_unseen|LC_ALL=C|carries an invisible formatting character"
    "check_dropped_languages|breaker_languages_unnamed|-|drops fr from crates/atomos-alpha/po/LINGUAS"
    "check_dropped_languages|breaker_languages_staged|LC_ALL=C|drops fr from crates/atomos-alpha/po/LINGUAS"
    "check_dropped_languages|breaker_languages_list_removed|-|drops de fr it from crates/atomos-alpha/po/LINGUAS"
    "check_dropped_languages|breaker_languages_named_not_dropped|-|names languages atomos-alpha does not drop: fr"
    "check_dropped_languages|breaker_languages_other_app|-|drops fr from crates/atomos-alpha/po/LINGUAS"
    "check_dropped_languages|breaker_languages_trailer_without_app|-|a Languages-Dropped trailer names no app's crate"
    "check_dropped_languages|breaker_languages_unreadable|-|its languages could not be judged"
    "check_block_commits|breaker_block_commits_range|-|subject is not a Conventional Commit"
    "check_block_commits|breaker_block_commits_staged|-|write the trailer \"Languages-Dropped: atomos-alpha fr\""
    "check_block_commits|breaker_block_commits_unstaged|-|crates/atomos-alpha/po/LINGUAS: a change to it is not staged"
    "check_shipped_languages|breaker_shipped_languages_unsaid|-|atomos-beta ships none of its 1 catalogue(s), and its port document does not say why"
    "check_shipped_languages|breaker_shipped_languages_said_stale|-|says its po/LINGUAS names no language, and it names 1"
    "check_language|breaker_language_letter|LC_ALL=C|contains non-ASCII letters"
    "check_language|breaker_language_unseen|LC_ALL=C|contains an invisible formatting character"
    "check_language|breaker_language_encoding|LC_ALL=C|is not UTF-8"
    "check_language|breaker_language_corpus_letter|LC_ALL=C|fuzz/corpus/read_x/seed.txt contains non-ASCII letters"
    "check_dependency_direction|breaker_direction_renamed|-|atomos-gettext depends on atomos-textdomain, which §5 does not permit"
    "check_dependency_direction|breaker_direction_target|-|atomos-gettext depends on atomos-textdomain, which §5 does not permit"
    "check_epoch_unshipped|breaker_epoch_shipped|-|atomos-cli, a program a release ships, links atomos-epoch (atomos-cli -> atomos-tool -> atomos-epoch)"
    "check_crate_table|breaker_crate_table_unlisted|-|atomos-beta, a member of the workspace (crates/atomos-beta), has no row in the table of §5"
    "check_crate_table|breaker_crate_table_stale|-|the table of §5 has a row for atomos-gamma, which is no member of the workspace"
    "check_crate_table|breaker_crate_table_twice|-|the table of §5 has 2 rows for atomos-alpha"
    "check_crate_table|breaker_crate_table_outside|-|crates/atomos-gamma holds a crate that is no member of the workspace"
    "check_crate_table|breaker_crate_table_renamed|-|atomos-beta-renamed, a member of the workspace (crates/atomos-beta), has no row in the table of §5"
    "check_crate_table|breaker_crate_table_shape|-|a line of the table of §5 is no row of the form"
    "check_crate_table|breaker_crate_table_hollow|-|the workspace names the member crates/atomos-beta, which holds no Cargo.toml"
    "check_crate_table|breaker_crate_table_moved|-|CONTRIBUTING.md has no §5, whose table lists every crate"
    "check_hardening|breaker_hardening_lone_section|-|writes a unit's section itself"
    "check_hardening|breaker_hardening_socket|-|writes a unit's section itself"
    "check_hardening|breaker_hardening_unreadable|-|could not be read as the build compiles it, so it is held a unit writer"
    "check_hardening|breaker_hardening_switch|-|a switch to relax hardening exists"
    "check_hardening|breaker_hardening_moved|-|crates/atomos-modules is not there"
    "check_no_external_commands|breaker_commands_alias|-|crates/atomos-alpha/src/lib.rs:1 invokes an external command"
    "check_no_external_commands|breaker_commands_libc|-|crates/atomos-alpha/src/lib.rs:2 invokes an external command"
    "check_no_external_commands|breaker_commands_after_a_url|-|crates/atomos-alpha/src/lib.rs:2 invokes an external command"
    "check_no_external_commands|breaker_commands_block_import|-|crates/atomos-alpha/src/lib.rs:1 invokes an external command"
    "check_no_external_commands|breaker_commands_tests_module|-|crates/atomos-alpha/src/tests/mod.rs:1 invokes an external command"
    "check_no_external_commands|breaker_commands_after_tests|-|crates/atomos-alpha/src/lib.rs:5 invokes an external command"
    "check_no_external_commands|breaker_commands_in_a_body|-|crates/atomos-alpha/src/lib.rs:2 invokes an external command"
    "check_no_external_commands|breaker_commands_libc_renamed|-|crates/atomos-alpha/src/lib.rs:1 invokes an external command"
    "check_no_external_commands|breaker_commands_attribute_in_a_string|-|crates/atomos-alpha/src/lib.rs:3 invokes an external command"
    "check_no_external_commands|breaker_commands_transient_unit|-|crates/atomos-alpha/src/lib.rs:2 asks the service manager to start a program"
    "check_no_external_commands|breaker_commands_transient_unit_in_files|-|crates/atomos-files/src/launcher.rs:3 asks the service manager to start a program"
    "check_no_external_commands|breaker_commands_transient_unit_in_shell|-|crates/atomos-shell/src/launch.rs:3 asks the service manager to start a program"
    "check_test_levels|breaker_test_levels_moved|-|crates/atomos-modules/src is not there"
    "check_schema_words|breaker_schema_words_moved|-|crates/atomos-config/src/schema is not there"
    "check_field_kinds|breaker_field_kinds_moved|-|crates/atomos-config/src/schema is not there"
    "check_expectation_coverage|breaker_expectation_coverage_moved|-|crates/atomos-config/src/schema is not there"
    "check_documented_schema_fields|breaker_documented_schema_fields_moved|-|crates/atomos-config/src/schema is not there"
    "check_modules_resolve_nothing|breaker_resolution_moved|-|crates/atomos-modules/src is not there"
    "check_modules_resolve_nothing|breaker_resolution_grouped|-|crates/atomos-modules/src/lib.rs:1 resolves something itself"
    "check_modules_resolve_nothing|breaker_resolution_renamed|-|crates/atomos-modules/src/lib.rs:1 resolves something itself"
    "check_protocol_code_checked_in|breaker_protocol_macro|-|crates/atomos-alpha/src/lib.rs:2 generates protocol code at build time"
    "check_protocol_code_checked_in|breaker_protocol_dependency|-|crates/atomos-alpha/Cargo.toml:4 depends on wayland-protocols"
    "check_protocol_code_checked_in|breaker_protocol_renamed|-|crates/atomos-alpha/Cargo.toml:3 depends on wayland-scanner"
    "check_protocol_code_checked_in|breaker_protocol_table|-|crates/atomos-alpha/Cargo.toml:3 depends on wayland-protocols"
    "check_protocol_code_checked_in|breaker_protocol_dotted|-|crates/atomos-alpha/Cargo.toml:3 depends on wayland-protocols"
    "check_protocol_code_checked_in|breaker_protocol_quoted|-|crates/atomos-alpha/Cargo.toml:3 depends on wayland-scanner"
    "check_protocol_code_generated|breaker_generated_edited|-|crates/atomos-wayland-protocols/src/generated is not what its pins generate"
    "check_protocol_code_generated|breaker_generated_extra|-|crates/atomos-wayland-protocols/src/generated is not what its pins generate"
    "check_protocol_code_generated|breaker_generated_xml|-|crates/atomos-wayland-protocols/src/generated is not what its pins generate"
    "check_protocol_code_generated|breaker_generated_elsewhere|-|crates/atomos-alpha/src/generated/mod.rs is generated code outside crates/atomos-wayland-protocols"
    "check_modules_leave_the_record|breaker_record_moved|-|crates/atomos-modules/src is not there"
    "check_modules_leave_the_record|breaker_record_taken|-|crates/atomos-modules/src/lib.rs:2 takes the record its step is checked against"
    "check_kit_inhibitor|breaker_kit_inhibitor_moved|-|crates/atomos-desktop-kit/src/inhibit.rs is not there"
    "check_kit_inhibitor|breaker_kit_inhibitor_app_call|-|crates/atomos-alpha/src/lib.rs holds the session off by itself"
    "check_kit_inhibitor|breaker_kit_inhibitor_asked_by_name|-|crates/atomos-alpha/src/window/mod.rs holds the session off by itself"
    "check_kit_inhibitor|breaker_kit_inhibitor_in_the_kit|-|crates/atomos-desktop-kit/src/operations.rs holds the session off by itself"
    "check_breaker_list|breaker_list_unbroken_check|-|check_without_breakers has no breakers"
    "check_skips_allowed|breaker_skips_allow_a_tool|-|allows a check whose tool is missing"
    "check_skips_allowed|breaker_skips_printed_by_a_test|-|crates/atomos-alpha/tests/a.rs:2 prints a skip of its own"
    "check_host_tools|breaker_host_tools_uninstalled|-|cargo-frobnicate, which ci/tools.tsv does not list"
    "check_host_tools|breaker_host_tools_unpinned|-|cargo-frobnicate, which ci/tools.tsv does not list"
    "check_property_names|breaker_property_names_twin|-|round_trips names another test or module too"
    "check_property_names|breaker_property_names_held|-|round_trips_once holds round_trips"
    "check_test_programs|breaker_test_programs_broken|-|the test programs' runner: the planted rule is broken"
    "check_test_programs|breaker_test_programs_silent|-|ci/test-programs.py check said nothing of its planted cases"
    "check_test_programs|breaker_test_programs_moved|-|ci/test-programs.py is not there"
    "check_test_steps|breaker_test_steps_uncounted|-|was not refused, saying: cargo ran 2 program(s), and ci/test-programs.py recorded 1"
    "check_test_steps|breaker_test_steps_doc_tests|-|was not refused, saying: doc tests are run by rustdoc"
    "check_test_steps|breaker_test_steps_without_cargo|-|was not refused, saying: could not be recorded: its command starts no cargo"
    "check_test_steps|breaker_test_steps_asked_again|-|was asked of cargo again"
    "check_test_steps|breaker_test_steps_clash_unseen|-|did not run first, built again"
    "check_test_steps|breaker_test_steps_jobs_unread|-|a count of programs at once that is no count did not fail its step"
    "check_test_steps|breaker_test_steps_history_of_the_tree|-|were not kept in one history of the machine"
    "check_test_steps|breaker_test_steps_failure_passes|-|a step whose test failed passed"
    "check_test_steps|breaker_test_steps_hang_passes|-|a step whose test hung passed"
    "check_test_steps|breaker_test_steps_silence_passes|-|a step the runner said nothing of passed"
    "check_test_steps|breaker_test_steps_interrupt_unpassed|-|an interrupt of the steps' run left a test program running"
    "check_test_steps|breaker_test_steps_nested|-|a batch of test steps begun inside an open one was not refused"
    "check_own_binaries|breaker_own_binaries_named|-|crates/atomos-alpha/tests/a.rs:1 names the test build's directory"
    "check_own_binaries|breaker_own_binaries_stale|-|lists crates/atomos-alpha/tests/a.rs, which names no path of the test build's directory any more"
    "check_own_binaries|breaker_own_binaries_moved|-|crates is not there"
    "check_side_by_side|breaker_side_by_side_apart|-|said a check's failure apart from the notes around it"
    "check_side_by_side|breaker_side_by_side_clobbered|-|the planted checks were counted as counted 3 1 1, not 2 findings and 2 skips"
    "check_side_by_side|breaker_side_by_side_left_running|-|an interrupt of the stage left a check's process running"
    "check_side_by_side|breaker_side_by_side_asked_each|-|was said 3 times in one stage, not once"
    "check_links|breaker_links_reference|-|links to \"missing.md\": no such file"
    "check_links|breaker_links_undefined|-|uses the reference [nowhere], which no line defines"
    "check_links|breaker_links_encoding|-|latin.md is not UTF-8"
    "check_links|breaker_links_encoding|-|z.md:1 links to \"gone.md\": no such file"
    "check_links|breaker_links_spaced_name|-|a page.md:1 links to \"gone.md\": no such file"
    "check_fuzz_lock|breaker_fuzz_lock_moved|-|fuzz/Cargo.toml is not there"
    "check_temporary_exceptions|breaker_temporary_outlived|-|crates/a/src/b.rs outlived M0.7, which removes it and has landed"
    "check_temporary_exceptions|breaker_temporary_expired|-|crates/a/src/b.rs expired on 2026-01-01"
    "check_temporary_exceptions|breaker_temporary_too_long|-|more than 92 days ahead"
    "check_temporary_exceptions|breaker_temporary_unplanned|-|removed by M0.80, which the roadmap does not hold"
    "check_temporary_exceptions|breaker_temporary_no_day|-|until: 2027-02-30 is no day of the calendar"
    "check_temporary_exceptions|breaker_temporary_no_row|-|row: 0.8 is no roadmap row"
    "check_temporary_exceptions|breaker_temporary_unpaired|-|and not the row that removes it"
    "check_temporary_exceptions|breaker_temporary_misspelt|-|out of place or misspelt"
    "check_temporary_exceptions|breaker_temporary_reordered|-|has \`row: M0.8\` out of place or misspelt"
    "check_temporary_exceptions|breaker_temporary_before_lines|-|has \`line: 3\` out of place or misspelt"
    "check_temporary_exceptions|breaker_temporary_in_prose|-|says the row that removes crates/a/src/b.rs in its prose"
    "check_temporary_exceptions|breaker_temporary_unsaid|-|calls the exception of crates/a/src/b.rs temporary, and says neither"
    "check_temporary_exceptions|breaker_temporary_empty_column|-|line 1 has an empty column"
    "check_temporary_exceptions|breaker_temporary_shifted_row|-|outlived M0.9, which removes it and has landed"
    "check_temporary_exceptions|breaker_temporary_no_share|-|says no share done: soon"
    "check_temporary_exceptions|breaker_temporary_moved|-|docs/planning/roadmap.md is not there"
    "check_machine_figures|breaker_machine_figures_risen|-|raises the figure of crates/a/src/x.rs from 1 to 2 against HEAD, without the owner's grant"
    "check_machine_figures|breaker_machine_figures_grant_reused|-|raises the figure of crates/a/src/x.rs from 1 to 2 against HEAD, without the owner's grant"
    "check_machine_figures|breaker_machine_figures_grant_ahead|-|is a grant after today"
    "check_machine_figures|breaker_machine_figures_grant_no_day|-|names no day of the calendar"
    "check_machine_figures|breaker_machine_figures_no_base|ATOMOS_AFFECTED_BASE=nowhere|the base nowhere is no commit"
    "check_machine_figures|breaker_machine_figures_moved|-|ci/coverage-machines.tsv is not there"
    "check_api_standard|breaker_api_standard_moved|-|docs/api/standard.md is not there"
    "check_database_standards|breaker_database_standards_moved|-|docs/database/design.md is not there"
    "check_database_standards|breaker_database_standards_unnamed|-|docs/database/access.md: DDS-999 is named but is no rule of the standard"
    "check_database_standards|breaker_database_standards_twice|-|DAS-001 is the id of 2 rows"
    "check_manual_style|breaker_manual_style_moved|-|manual/.vale.ini is not there"
    "check_manual|breaker_manual_moved|-|manual/book.toml is not there"
    "check_one_colour_policy|breaker_colour_by_default|-|clap has its color feature in a program a release ships"
    "check_one_colour_policy|breaker_colour_renamed|-|clap has its color feature in a program a release ships"
    "check_one_colour_policy|breaker_colour_through_a_member|-|clap has its color feature in a program a release ships"
    "check_one_colour_policy|breaker_colour_unlocked|-|because --locked was passed to prevent this"
    "check_one_colour_policy|breaker_colour_nothing_shipped|-|could not be read (ci/release-flags.sh): FileNotFoundError"
    "check_published_or_adopted|breaker_sources_quoted_patch|-|Cargo.toml has a [patch] table, which no rule allows"
    "check_published_or_adopted|breaker_sources_configured_patch|-|.cargo/config.toml has patch, which no rule allows"
    "check_published_or_adopted|breaker_sources_outside|-|x 1.0.0 from"
    "check_published_or_adopted|breaker_sources_no_member|-|atomos-b 0.0.0 from"
    "check_published_or_adopted|breaker_sources_fuzz_member|-|calloop 0.14.5 from"
    "check_tracing_without_log|breaker_tracing_with_log|-|tracing has its log feature in ./Cargo.lock"
    "check_tracing_without_log|breaker_tracing_no_lock|-|fuzz/Cargo.lock is missing"
    "check_manual_in_a_browser|breaker_manual_browser_unbuilt|-|target/manual/check/first is not there"
    "check_manual_in_a_browser|breaker_manual_browser_stale|-|was built before this run's check, which built nothing"
    "check_sockets_out_of_reach|breaker_sockets_within_reach|LC_ALL=C|a socket's address holds a path below it"
    "check_one_power_writer|breaker_power_writer_code|-|crates/atomos-alpha/src/lib.rs:2 names a power setting's file"
    "check_one_power_writer|breaker_power_writer_script|-|image/tune.sh:2 names a power setting's file"
    "check_one_power_writer|breaker_power_writer_rule|-|image/50-governor.rules:1 names a power setting's file"
    "check_one_power_writer|breaker_power_writer_beside|-|crates/atomos-powertop/src/lib.rs:1 names a power setting's file"
    "check_macros|breaker_macros_unlisted|-|crates/atomos-alpha/src/lib.rs defines 1 macro(s) and is on no row"
    "check_macros|breaker_macros_procedural|-|crates/atomos-alpha/Cargo.toml is a crate of procedural macros"
    "check_macros|breaker_macros_moved|-|ci/macros.tsv is not there"
)

ask_breakers() {
    # A breaker's own run of the check asks none: the check is what is asked.
    [ -n "${ASKING_BREAKER:-}" ] && return 0
    local check="$1" row asks lay environment expected tree said status=0
    for row in "${BREAKERS[@]}"; do
        IFS='|' read -r asks lay environment expected <<<"$row"
        [ "$asks" = "$check" ] || continue
        if ! tree="$(mktemp -d)"; then
            fail "$check's breaker $lay could not lay its tree: mktemp failed (§10)"
            status=1
            continue
        fi
        # shellcheck disable=SC2030 # the subshell's own, on purpose
        said="$(
            ASKING_BREAKER=1
            REPO_ROOT="$tree"
            FINDINGS=0
            # Git's hooks run with the repository's own GIT_DIR, index and
            # the like set: the tree's Git is the tree's alone.
            # shellcheck disable=SC2046 # one name a word, as git says them
            unset $(git rev-parse --local-env-vars)
            cd "$tree" && git init -q . || exit 1
            [ "$environment" = - ] || export "${environment?}"
            "$lay" "$tree" 2>&1 >/dev/null
            printf '\nfindings %d\n' "$FINDINGS"
        )"
        rm -rf -- "$tree"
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
# without one. The list only shrinks: a check given breakers leaves it, and a
# check that is not on it asks its breakers or fails check_breaker_list. A
# check whose helper asks its own FIXED cases is here all the same: its
# shell half -- the call, and the reading of what was said -- has none.
AWAITING_BREAKERS=(
    check_adopted check_allow_comments check_anyhow check_attributes
    check_bounded_programs check_build_sweep check_cache_epoch check_core_paths
    check_cryptography_dependents check_cut_to_atomos check_data_places
    check_dependency_docs check_derive_order check_desktop_conformance
    check_documented_examples check_documented_transcripts check_error_bindings
    check_error_causes check_error_chains check_error_impls check_error_names
    check_executables_written_apart check_gtk_macros
    check_identifier_words check_import_groups check_item_docs
    check_licence_boundary check_licence_fence check_license_headers
    check_linked_from_debian check_long_files check_manifests
    check_module_contract check_module_docs check_module_golden_cases
    check_module_names check_no_async check_no_configuration_from_code
    check_no_unwrap check_one_hypervisor_command_line check_one_way_of_speaking
    check_parser_names check_processor_target check_property_cases
    check_public_surfaces check_readme check_released_ports
    check_revision_statement check_shared_helpers check_stale_components
    check_string_errors check_test_durations check_test_gates
    check_test_helpers check_test_kinds check_test_modules check_test_names
    check_text_methods check_toolchain check_uninterrupted_streams
    check_version_identity check_warnings_catalogue
)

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
                || fail "$name asks its breakers and is still in AWAITING_BREAKERS: take it off, the list only shrinks (§10)"
        elif [ -z "${awaiting[$name]:-}" ]; then
            fail "$name has no breakers, and is not one of the checks written before every check had them (§10)"
            action "give it breakers in BREAKERS and have it call ask_breakers $name first"
        fi
    done < <(declare -F)
    for name in "${AWAITING_BREAKERS[@]}"; do
        declare -F "$name" >/dev/null || fail "AWAITING_BREAKERS names $name, which is no function of ci/legacy.sh: take it off (§10)"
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
# 3's outstanding checks, as stage_outstanding says them, and the variants
# no machine can boot yet, as the acceptance tests say them. A row with no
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
    allowed+=("L3-L4 tests: atomos-cli/qemu: every_variant: a-sealed-router: its networks' secrets are in a vault a TPM opens, which the installer seals and is not built")
    for reason in "${allowed[@]}"; do
        skip_allowed "$reason" "$list" >/dev/null \
            || fail "ci/skips-allowed.tsv refuses what the pipeline skips by design: \"$reason\" (§10)"
    done

    # A test that says `skipped: ` passes where it did not run, and the run
    # reads the line as a skip: a test runs, or fails. The two that leave a
    # case out by design: the variants no machine can boot yet, whose reason
    # the list allows, and the long run, which the pipeline itself leaves
    # out but in the release tier, where it runs (AGEING_TESTS).
    local printers=" crates/atomos-cli/tests/acceptance/variants.rs crates/atomos-cli/tests/qemu.rs "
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

# A UTF-8 locale, for the checks that read characters: under C or POSIX,
# grep -P takes \x{...} for an error and \p{Cf} for nothing, and a check of
# letters or invisible characters reads every file as clean (D3). The first
# of C.UTF-8 and the others the system has whose grep then reads a
# zero-width space as one, kept in UTF8_LOCALE; a failure where there is
# none, which those checks fail on. Called in the shell itself, never in a
# command substitution, so that what it found is kept for the next call.
UTF8_LOCALE=""
utf8_locale() {
    if [ -z "$UTF8_LOCALE" ]; then
        local candidate
        for candidate in C.UTF-8 C.utf8 en_US.UTF-8 en_US.utf8 $(locale -a 2>/dev/null | grep -iE '\.utf-?8$'); do
            if [ "$(printf 'a\xe2\x80\x8bb\n' | LC_ALL="$candidate" grep -cP '\p{Cf}' 2>/dev/null)" = 1 ]; then
                UTF8_LOCALE="$candidate"
                break
            fi
        done
    fi
    [ -n "$UTF8_LOCALE" ]
}

# grep -P over characters, in a UTF-8 locale, with grep's own answer kept:
# 0 found, 1 found nothing, anything else a failure of grep's -- which is
# said, and never read as "found nothing" (D3). The lines it found on
# standard output, as grep says them.
grep_characters() {
    local status=0
    if ! utf8_locale; then
        printf 'no UTF-8 locale in which grep -P reads characters\n' >&2
        return 2
    fi
    LC_ALL="$UTF8_LOCALE" grep "$@" || status=$?
    return "$status"
}

# ---------------------------------------------------------------------------
# Stage: commit — §9 Conventional Commits, and never an AI authorship trailer
# ---------------------------------------------------------------------------

COMMIT_TYPES='feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert'
COMMIT_SUBJECT_MAX=72

check_one_commit_message() {
    local label="$1" message="$2" subject
    subject="$(printf '%s\n' "$message" | head -1)"

    # The second line has to be blank. Without this a subject that ran over two
    # lines passed -- the first line was short enough and well formed, and git
    # joined both into one long subject afterwards. It happened here.
    local second; second="$(printf '%s\n' "$message" | sed -n '2p')"
    if [ -n "${second// }" ]; then
        fail "$label: the line after the subject is not blank (§9)"
        note "found:    $second"
        action "git joins the two into one subject; leave a blank line after it"
    fi

    if ! grep -qE "^(${COMMIT_TYPES})(\([a-z0-9._-]+\))?!?: [^ ].*$" <<<"$subject"; then
        fail "$label: subject is not a Conventional Commit (§9)"
        note "found:    $subject"
        action "write it as <type>(<scope>): <subject>, type one of: ${COMMIT_TYPES//|/, }"
    fi
    local status=0
    grep_characters -qP '\p{Cf}' <<<"$message" || status=$?
    case "$status" in
        0) fail "$label: carries an invisible formatting character (a zero-width space, a direction mark)"
           action "retype the line; what git shows is not what it stores" ;;
        1) ;;
        *) fail "$label: its invisible characters could not be looked for: grep -P answered $status (§10)"
           action "install a UTF-8 locale (C.UTF-8 comes with libc-bin); grep's error is above" ;;
    esac
    if [ "${#subject}" -gt "$COMMIT_SUBJECT_MAX" ]; then
        fail "$label: subject is ${#subject} characters, the limit is $COMMIT_SUBJECT_MAX (§9)"
        action "shorten the subject; the detail belongs in the body, which says why"
    fi
    # Any trailer that credits someone -- Co-Authored-By, Assisted-by,
    # Generated-by, Signed-off-by -- naming a model, an assistant or the
    # company behind one.
    if grep -qiE '^[a-z][a-z-]*-by:.*\b(claude|gpt|chatgpt|copilot|assistant|anthropic|openai|gemini|llm|ai)\b' <<<"$message"; then
        fail "$label: carries an AI co-author trailer (§9, without exception)"
        action "remove the trailer and amend the commit"
    fi
    if grep -qiE '\b(generated|written|authored|assisted|created|made) (with|by|using) [^.]*\b(claude|chatgpt|gpt-?[0-9.]*|copilot|gemini|openai|anthropic|an? (ai|llm|language model))\b|\bai[- ](generated|assisted|written|authored)\b|🤖' <<<"$message"; then
        fail "$label: mentions AI authorship (§9, without exception)"
        action "remove the reference and amend the commit"
    fi
}

# The commit message's breaker: a zero-width space in its body, read under
# the C locale (D3).
breaker_message_unseen() {
    check_one_commit_message breaker "$(printf 'fix: a subject\n\nzero\xe2\x80\x8bwidth\n')"
}

# The trailer by which a commit names the languages it takes out of an
# app's po/LINGUAS, one trailer per app: the app's crate, then its
# languages, as LINGUAS writes them --
#   Languages-Dropped: atomos-calculator ab af am
# -- in the message's closing trailer block, as git reads trailers, with
# why in the body. A trailer, not the body's prose: a language's code is
# often an English word ("it", "is", "as", "an", "or", "no").
LANGUAGES_DROPPED_TRAILER="Languages-Dropped"

# Whether <path> is tracked at <commit>, or in the index where <commit> is
# empty: 0 it is, 1 it is not, 2 git could not say -- which is said on
# standard error and never read as "not there" (§10): a tree git cannot
# read would otherwise pass for an app removed, or a list without
# languages.
tracked_at() {
    local commit="$1" path="$2" listed status=0
    if [ -z "$commit" ]; then
        listed="$(git -C "$REPO_ROOT" --literal-pathspecs ls-files --cached -- "$path")" || status=$?
    else
        listed="$(git -C "$REPO_ROOT" ls-tree --name-only "$commit" -- "$path")" || status=$?
    fi
    if [ "$status" -ne 0 ]; then
        printf 'git cannot list %s at %s: it answered %d\n' "$path" "${commit:-the index}" "$status" >&2
        return 2
    fi
    [ -n "$listed" ]
}

# The languages a LINGUAS names, sorted, on one line: <path> at <commit>,
# or in the index where <commit> is empty, its comments left out; nothing
# where the file is not there. Git's error is said, and the status is 2,
# never a list without languages (§10).
linguas_languages() {
    local commit="$1" path="$2" written status=0
    tracked_at "$commit" "$path" || { status=$?; [ "$status" -eq 1 ] && return 0; return 2; }
    written="$(git -C "$REPO_ROOT" cat-file blob "$commit:$path")" || status=$?
    if [ "$status" -ne 0 ]; then
        printf 'git cannot read %s at %s: it answered %d\n' "$path" "${commit:-the index}" "$status" >&2
        return 2
    fi
    sed -E 's/#.*//' <<<"$written" | tr -s '[:space:]' '\n' | sed '/^$/d' \
        | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//'
}

# What a change drops from the apps' po/LINGUAS against what its message's
# Languages-Dropped trailers name, a line a difference, tab-separated:
#   drops <path> <languages dropped> <app> <languages named>
#   names <crate> <languages named>    (a crate that drops none of them)
#   unnamed <the trailer's value>      (a trailer that names no crate)
# and nothing where they agree. The change is <before> against <after>, a
# commit, or the index where <after> is empty. What git cannot answer is
# said on standard error, and the status is 2: the caller fails on it, and
# never reads a half-made list as the whole (§10). An app whose crate is
# gone with its LINGUAS is a removal, not a drop; so is a crate renamed,
# its LINGUAS read as the new app's -- a rename that also drops languages
# is not seen, a case accepted for how rare a renamed app is.
languages_unnamed() {
    local before="$1" after="$2" message="$3"
    local changed compared=(--cached "$before")
    [ -z "$after" ] || compared=("$before" "$after")
    if ! changed="$(git -C "$REPO_ROOT" diff --no-renames --name-only "${compared[@]}" -- "$LINGUAS_PATHSPEC")"; then
        printf 'git cannot compare %s with %s\n' "$before" "${after:-the index}" >&2
        return 2
    fi
    local trailers line key crate languages
    local -A trailed=() dropping=()
    if ! trailers="$(git -C "$REPO_ROOT" interpret-trailers --parse <<<"$message")"; then
        printf 'git interpret-trailers cannot read the trailers\n' >&2
        return 2
    fi
    while IFS= read -r line; do
        key="${line%%:*}"
        [ "${key,,}" = "${LANGUAGES_DROPPED_TRAILER,,}" ] || continue
        read -r crate languages <<<"${line#*:}"
        # A crate's name, as Cargo allows one here: an empty word would be
        # no key of the table at all, and bash would end the list unsaid.
        if ! [[ "$crate" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
            printf 'unnamed\t%s\n' "${line#*: }"
            continue
        fi
        trailed["$crate"]="${trailed[$crate]:-} $languages"
    done <<<"$trailers"
    local path app was is dropped given status
    while IFS= read -r path; do
        [ -z "$path" ] && continue
        app="${path#crates/}"
        app="${app%%/*}"
        status=0
        tracked_at "$after" "crates/$app/Cargo.toml" || status=$?
        [ "$status" -ne 2 ] || return 2
        [ "$status" -eq 0 ] || continue
        was="$(linguas_languages "$before" "$path")" || return 2
        is="$(linguas_languages "$after" "$path")" || return 2
        dropped="$(LC_ALL=C comm -23 <(tr ' ' '\n' <<<"$was") <(tr ' ' '\n' <<<"$is") | sed '/^$/d' | tr '\n' ' ' | sed 's/ $//')"
        [ -n "$dropped" ] || continue
        dropping["$app"]=1
        given="$(tr -s ' ' '\n' <<<"${trailed[$app]:-}" | sed '/^$/d' | LC_ALL=C sort -u | tr '\n' ' ' | sed 's/ $//')"
        [ "$given" = "$dropped" ] || printf 'drops\t%s\t%s\t%s\t%s\n' "$path" "$dropped" "$app" "$given"
    done <<<"$changed"
    for crate in "${!trailed[@]}"; do
        [ -n "${dropping[$crate]:-}" ] || printf 'names\t%s\t%s\n' "$crate" "${trailed[$crate]# }"
    done
}

# R9.5 of the desktop's rulebook, and §9: a change that takes languages out
# of an app's po/LINGUAS names exactly those, in its message's
# Languages-Dropped trailers. A message new to the port that no catalogue
# translates empties LINGUAS when it is blessed, unless po/untranslated.tsv
# lists it; three apps once stopped shipping any language that way, the
# commit saying nothing of it (1513339e9). The change is the commit's
# against its parent. For a message not yet committed (the commit-msg
# hook) it is the index's against HEAD -- or against HEAD's parent, which
# an amended commit will have and which the hook cannot tell apart: a
# message exact against either passes there, and the stage judges the
# commit itself against its parent. A change git cannot read fails: the
# check never passes what it did not see.
check_dropped_languages() {
    local label="$1" message="$2" before="$3" after="$4" amended="${5:-}"
    [ -n "$before" ] || return 0
    local said again status=0 kind first second third fourth
    said="$(languages_unnamed "$before" "$after" "$message")" || status=$?
    if [ "$status" -ne 0 ]; then
        fail "$label: its languages could not be judged: reading the change ended with status $status, git's answer above (the desktop's rulebook, R9.5; §9, §10)"
        action "make the commits and the index readable (git fsck says what is missing) and run the stage again"
        return
    fi
    [ -n "$said" ] || return 0
    if [ -n "$amended" ] && again="$(languages_unnamed "$amended" "$after" "$message")" && [ -z "$again" ]; then
        return 0
    fi
    # The named languages last: tabs are blanks to read, and an empty
    # field between two would be skipped.
    while IFS=$'\t' read -r kind first second third fourth; do
        case "$kind" in
            drops)
                fail "$label: drops $second from $first, and its message does not name exactly those (the desktop's rulebook, R9.5; §9)"
                note "named:    ${fourth:-nothing}"
                action "list each message new in the port in po/untranslated.tsv and bless the translations again; or, where a language is to go, write the trailer \"$LANGUAGES_DROPPED_TRAILER: $third $second\" and say why in the body" ;;
            names)
                fail "$label: names languages $first does not drop: $second (the desktop's rulebook, R9.5; §9)"
                action "a $LANGUAGES_DROPPED_TRAILER trailer names what the change takes out of LINGUAS, nothing else" ;;
            unnamed)
                fail "$label: a $LANGUAGES_DROPPED_TRAILER trailer names no app's crate: \"${first:-}\" (the desktop's rulebook, R9.5; §9)"
                action "write it as \"$LANGUAGES_DROPPED_TRAILER: <the app's crate> <languages>\", one trailer per app" ;;
        esac
    done <<<"$said"
}

# A breaker's tree with the app atomos-alpha shipping the languages given,
# staged.
lay_languages() {
    local tree="$1"
    shift
    mkdir -p "$tree/crates/atomos-alpha/po"
    : >"$tree/crates/atomos-alpha/Cargo.toml"
    printf '# SPDX-License-Identifier: GPL-3.0-or-later\n' >"$tree/crates/atomos-alpha/po/LINGUAS"
    [ $# -eq 0 ] || printf '%s\n' "$@" >>"$tree/crates/atomos-alpha/po/LINGUAS"
    git -C "$tree" add -A
}

# A commit in a breaker's tree, by a name of its own and no address.
commit_laid() {
    git -C "$1" -c user.name=breaker -c user.email= -c commit.gpgsign=false \
        commit -q --no-verify -m "$2"
}

# The dropped languages' breakers. A drop the body names in prose alone,
# after a drop its trailer names, which must pass: a check that refused
# every drop would refuse that one, and say nothing of fr.
breaker_languages_unnamed() {
    lay_languages "$1" de fr it
    commit_laid "$1" "feat: three languages"
    lay_languages "$1" de fr
    commit_laid "$1" "$(printf 'fix: it out\n\nIts catalogue is incomplete.\n\n%s: atomos-alpha it\n' "$LANGUAGES_DROPPED_TRAILER")"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
    [ "$FINDINGS" -eq 0 ] || return
    lay_languages "$1" de
    commit_laid "$1" "$(printf 'fix: fr out\n\nThe fr catalogue is incomplete.\n')"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
}
# A drop staged, its message not yet committed, naming another language;
# after HEAD amended with its own message, which must pass: against HEAD it
# names a language the index does not drop, against HEAD's parent it is
# exact.
breaker_languages_staged() {
    local named
    named="$(printf 'fix: it out\n\n%s: atomos-alpha it\n' "$LANGUAGES_DROPPED_TRAILER")"
    lay_languages "$1" de fr it
    commit_laid "$1" "feat: three languages"
    lay_languages "$1" de fr
    commit_laid "$1" "$named"
    check_dropped_languages breaker "$named" HEAD "" HEAD~1
    [ "$FINDINGS" -eq 0 ] || return
    lay_languages "$1" de
    check_dropped_languages breaker "$named" HEAD "" HEAD~1
}
# LINGUAS removed while its app stays; after an app removed whole, its
# crate with its LINGUAS, and a test's fixture list removed, which must
# pass: a removal drops nothing, and a fixture is no app's list.
breaker_languages_list_removed() {
    lay_languages "$1" de fr it
    mkdir -p "$1/crates/atomos-beta/po"
    : >"$1/crates/atomos-beta/Cargo.toml"
    printf 'de\nnl\n' >"$1/crates/atomos-beta/po/LINGUAS"
    mkdir -p "$1/crates/atomos-alpha/tests/fixture/po"
    printf 'eo\n' >"$1/crates/atomos-alpha/tests/fixture/po/LINGUAS"
    git -C "$1" add -A
    commit_laid "$1" "feat: two apps"
    git -C "$1" rm -q -r crates/atomos-beta crates/atomos-alpha/tests
    commit_laid "$1" "refactor: no beta, and no fixture"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
    [ "$FINDINGS" -eq 0 ] || return
    git -C "$1" rm -q crates/atomos-alpha/po/LINGUAS
    commit_laid "$1" "fix: no list"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
}
# A drop named under another app's trailer.
breaker_languages_other_app() {
    lay_languages "$1" de fr
    commit_laid "$1" "feat: two languages"
    lay_languages "$1" de
    commit_laid "$1" "$(printf 'fix: fr out\n\nIts catalogue is incomplete.\n\n%s: atomos-beta fr\n' "$LANGUAGES_DROPPED_TRAILER")"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
}
# A trailer that names no crate, beside a drop: an empty word once ended
# the reading unsaid, and the drop passed with it.
breaker_languages_trailer_without_app() {
    lay_languages "$1" de fr
    commit_laid "$1" "feat: two languages"
    lay_languages "$1" de
    commit_laid "$1" "$(printf 'fix: fr out\n\nIts catalogue is incomplete.\n\n%s:\n' "$LANGUAGES_DROPPED_TRAILER")"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
}
# A drop from a LINGUAS whose former content git cannot read: its object
# gone, as from a damaged or partial clone. Read as "no list before", the
# drop would pass.
breaker_languages_unreadable() {
    local object
    lay_languages "$1" de fr it
    commit_laid "$1" "feat: three languages"
    lay_languages "$1" de
    commit_laid "$1" "fix: two out"
    object="$(git -C "$1" rev-parse HEAD~1:crates/atomos-alpha/po/LINGUAS)"
    rm -f -- "$1/.git/objects/${object:0:2}/${object:2}"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
}
# A trailer naming a language the change does not drop.
breaker_languages_named_not_dropped() {
    lay_languages "$1" de
    commit_laid "$1" "feat: one language"
    lay_languages "$1" de fr
    commit_laid "$1" "$(printf 'feat: fr in\n\n%s: atomos-alpha fr\n' "$LANGUAGES_DROPPED_TRAILER")"
    check_dropped_languages breaker "$(git -C "$1" log -1 --format=%B)" HEAD~1 HEAD
}

# One commit's message, and the languages it drops (§9, R9.5).
judge_commit() {
    local sha="$1" label="$2" message
    message="$(git -C "$REPO_ROOT" log -1 --format='%B' "$sha")"
    check_one_commit_message "$label" "$message"
    check_dropped_languages "$label" "$message" "$(git -C "$REPO_ROOT" rev-parse -q --verify "$sha^")" "$sha"
}

# Every commit of a revision range, each judged by its message and the
# languages it drops; how many, in JUDGED -- in this shell, never in a
# command substitution, whose findings would be lost with it. A range git
# cannot list fails, and is never read as one without commits (§10).
JUDGED=0
judge_commits() {
    local range="$1" listed status=0 sha
    JUDGED=0
    listed="$(git -C "$REPO_ROOT" rev-list "$range")" || status=$?
    if [ "$status" -ne 0 ]; then
        fail "the commits of $range could not be listed: git rev-list answered $status (§9, §10)"
        action "name a range that exists; for the tiers, a base that exists in ATOMOS_AFFECTED_BASE"
        return 1
    fi
    while IFS= read -r sha; do
        [ -z "$sha" ] && continue
        judge_commit "$sha" "${sha:0:8}"
        JUDGED=$((JUDGED + 1))
    done <<<"$listed"
}

# The apps' language lists, as a pathspec: `*` one directory, never more
# (git's own `*` crosses `/`, and would take a test's fixture for an app).
LINGUAS_PATHSPEC=':(glob)crates/*/po/LINGUAS'

# §9 and R9.5 over the block, in every tier: its own commits, those since
# affected_base, each judged. A branch's run never judges a commit develop
# already has, which was judged when it landed, and which a rule new since
# would fail in every block branched from it; a clean checkout of develop
# judges its last commit, the one the run gates, as `affected` tests it.
# A block with no commit yet and a change in the tree has no message to
# judge: its staged change is judged against HEAD as the commit-msg hook
# judges it, with an empty message, so that a staged drop of languages is
# a finding whose action names the trailer its commit is to carry; and a
# LINGUAS changed but not staged fails, since the index is what is judged
# and what will be committed, and blessing writes the tree.
check_block_commits() {
    ask_breakers check_block_commits || return
    if ! git -C "$REPO_ROOT" rev-parse -q --verify HEAD >/dev/null; then
        note "no commits yet"
        return 0
    fi
    local base range unstaged path status=0
    base="$(affected_base)"
    range="$base..HEAD"
    # The root commit, where there is no last but one.
    if [ "$base" = HEAD~1 ] && ! git -C "$REPO_ROOT" rev-parse -q --verify HEAD~1 >/dev/null; then
        range=HEAD
    fi
    judge_commits "$range" || return
    if [ "$JUDGED" -gt 0 ]; then
        note "$JUDGED commit(s) of the block, since $(git -C "$REPO_ROOT" rev-parse --short "$base" 2>/dev/null || printf 'the root'), judged"
        return
    fi
    if [ -z "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
        note "no commit of the block since $(git -C "$REPO_ROOT" rev-parse --short "$base"), and no change"
        return
    fi
    unstaged="$(git -C "$REPO_ROOT" diff --no-renames --name-only -- "$LINGUAS_PATHSPEC")" || status=$?
    if [ "$status" -ne 0 ]; then
        fail "the tree's lists of languages could not be compared with the index: git answered $status (§9, §10)"
        return
    fi
    while IFS= read -r path; do
        [ -z "$path" ] && continue
        fail "$path: a change to it is not staged, and the stage judges the staged change, which is what will be committed (the desktop's rulebook, R9.5; §9)"
        action "stage it: git add $path"
    done <<<"$unstaged"
    check_dropped_languages "the staged change" "" "$(git -C "$REPO_ROOT" rev-parse HEAD)" ""
    note "no commit of the block yet: its staged change judged against HEAD, without a message"
}

# The block's breakers. Its commits since it left develop, the second
# wrong: after one right commit on develop's wrong tip, which must pass --
# develop's tip is not the block's. A check that judged HEAD alone would
# pass the second; one that judged develop's tip would fail the first.
breaker_block_commits_range() {
    unset ATOMOS_AFFECTED_BASE
    git -C "$1" symbolic-ref HEAD refs/heads/develop
    lay_languages "$1" de
    commit_laid "$1" "$(printf 'feat: one language\nwithout a blank line\n')"
    git -C "$1" checkout -q -b block
    lay_languages "$1" de fr
    commit_laid "$1" "feat: fr in"
    check_block_commits
    [ "$FINDINGS" -eq 0 ] || return
    lay_languages "$1" de fr it
    commit_laid "$1" "Added it"
    lay_languages "$1" de fr it nl
    commit_laid "$1" "feat: nl in"
    check_block_commits
}
# A block not yet committed, on develop's tip, its staged change dropping
# a language: the finding names the trailer.
breaker_block_commits_staged() {
    unset ATOMOS_AFFECTED_BASE
    git -C "$1" symbolic-ref HEAD refs/heads/develop
    lay_languages "$1" de fr
    commit_laid "$1" "feat: two languages"
    lay_languages "$1" de
    check_block_commits
}

# A block not yet committed whose LINGUAS drop is in the tree alone, as
# blessing writes it, and not staged.
breaker_block_commits_unstaged() {
    unset ATOMOS_AFFECTED_BASE
    git -C "$1" symbolic-ref HEAD refs/heads/develop
    lay_languages "$1" de fr
    commit_laid "$1" "feat: two languages"
    printf 'de\n' >"$1/crates/atomos-alpha/po/LINGUAS"
    check_block_commits
}

stage_commit() {
    ask_breakers check_one_commit_message || return
    ask_breakers check_dropped_languages || return
    if [ $# -ge 1 ] && [ -f "$1" ]; then
        check_one_commit_message "$(basename "$1")" "$(cat "$1")"
        check_dropped_languages "$(basename "$1")" "$(cat "$1")" \
            "$(git -C "$REPO_ROOT" rev-parse -q --verify HEAD)" "" \
            "$(git -C "$REPO_ROOT" rev-parse -q --verify HEAD^)"
    elif [ $# -ge 1 ]; then
        judge_commits "$1" || return
        note "$JUDGED commit(s) of $1 judged"
    else
        check_block_commits
    fi
}

# ---------------------------------------------------------------------------
# Stage: contract — the paragraphs that are pure static properties of the tree
# ---------------------------------------------------------------------------

# §1's narrow allowlist: proper names that must be spelled correctly. The tz
# database's country table spells four countries -- the Aland Islands, Cote
# d'Ivoire, Curacao and Reunion -- with the letters their names have, and it
# is read as it ships rather than transliterated. Adding a path here is a
# visible diff.
LANGUAGE_ALLOWLIST=("crates/atomos-config/data/iso3166.tab")
# The desktop's places, written as libgweather writes them (decisions 0108
# and 0206): proper names, which libgweather's catalogue looks up by those
# very letters.
LANGUAGE_ALLOWLIST+=("crates/atomos-places/data/locations.tsv")
# A message catalogue is a translation by definition: atomos Desktop ships
# every language (docs/desktop/rules.md section 9, decision 0105), so a
# catalogue -- a desktop crate's po/<language>.po, or a test's catalogue
# fixture -- is the one kind of file whose text is not English. The patterns
# name the place and the extension, nothing wider.
LANGUAGE_PATTERNS=("crates/atomos-*/po/*.po" "crates/atomos-*/tests/fixtures/translation/*.po"
                   # The authors of what a desktop crate ports, by their names
                   # as they spell them (§11, decision 0103).
                   "crates/atomos-*/ATTRIBUTION.md"
                   # The Wayland protocols' XML, byte for byte as upstream
                   # releases it and pinned so: its authors' names as they
                   # spell them (roadmap M22.74).
                   "crates/atomos-wayland-protocols/protocols/*.xml")
# Letters that are symbols, not words: the constants pi and tau, and the
# prefix micro (Greek mu and the micro sign), as a calculator's keys, units
# and expressions write them. Spelled as escapes, so this file stays ASCII.
LANGUAGE_SYMBOLS='\x{3C0}\x{3C4}\x{3BC}\x{B5}'
# The invisible characters a translation is written with: the soft hyphen,
# the zero-width space that parts the words of Khmer and Lao, which have no
# space between them, the joiners and non-joiners of Persian and of the
# scripts of India, the word joiner, and the marks, embeddings and isolates
# of bidirectional text a catalogue of Hebrew, Arabic or Persian sets around
# a word in Latin letters (Unicode's UAX #9 and UAX #14). In a catalogue
# alone -- displayed text, never compiled or compared -- and no other; a
# byte-order mark is a fault there too.
LANGUAGE_MARKS='\x{AD}\x{61C}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}\x{2066}-\x{2069}'

check_language() {
    # §1: English throughout. Non-ASCII *letters* are the signal; typographic
    # characters are fine in English prose. Every file in the tree that is
    # text, whatever it is called -- a hook, a fixture, a data table. Read in
    # a UTF-8 locale whatever the run's (grep_characters): under C, grep -P
    # found no letter and no invisible character in any file (D3).
    ask_breakers check_language || return
    if ! utf8_locale; then
        fail "no UTF-8 locale here in which grep -P reads characters, so §1 cannot be checked"
        action "install one: C.UTF-8 comes with Debian's libc-bin"
        return
    fi
    local read=0 status
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        local allowed entry
        allowed=0
        for entry in "${LANGUAGE_ALLOWLIST[@]}"; do [ "$relpath" = "$entry" ] && allowed=1; done
        # shellcheck disable=SC2053 # the right side is a pattern on purpose
        for entry in "${LANGUAGE_PATTERNS[@]}"; do [[ "$relpath" == $entry ]] && allowed=1; done
        # -I: a binary file -- a compressed layer -- is not a text in any
        # language. Binary is a NUL among its bytes, as the C locale has grep
        # say: a UTF-8 one would take a text in another encoding for binary
        # too, and pass it unread.
        LC_ALL=C grep -qI . "$file" 2>/dev/null || continue
        # A text is UTF-8, or no check of its characters can read it.
        local broken
        status=0
        broken="$(grep_characters -naxv -m3 '.*' "$file" 2>&1)" || status=$?
        case "$status" in
            # A fuzz corpus entry that is not UTF-8 is bytes a parser is fed,
            # invalid on purpose, and no text; one that is, is held to the
            # rest of §1 as every text is.
            0) [[ "$relpath" == fuzz/corpus/* ]] && continue
               fail "$relpath is not UTF-8 (§1)"
               note "line(s) $(cut -d: -f1 <<<"$broken" | tr '\n' ' ')"
               action "write it in UTF-8; what another encoding holds no check reads"
               continue ;;
            1) ;;
            *) fail "$relpath could not be read for its encoding: grep answered $status: $broken (§1)"
               continue ;;
        esac
        read=$((read + 1))
        # Characters that are there and cannot be seen -- a zero-width space,
        # a direction override -- are a different fault from a letter: text
        # that reads one way and compiles or compares another. No allowlist
        # reaches them.
        local unseen invisible='\p{Cf}'
        [ "$allowed" -eq 1 ] && [[ "$relpath" == *.po ]] && invisible="(?![$LANGUAGE_MARKS])\\p{Cf}"
        status=0
        unseen="$(grep_characters -nIP -m3 "$invisible" "$file" 2>&1)" || status=$?
        case "$status" in
            0) fail "$relpath contains an invisible formatting character"
               while IFS= read -r hit; do note "${hit%%:*}"; done <<<"$unseen"
               action "remove it; if it was meant, write what it means in words" ;;
            1) ;;
            *) fail "$relpath could not be read for invisible characters: grep answered $status: $unseen (§1)" ;;
        esac
        [ "$allowed" -eq 1 ] && continue
        local hits
        status=0
        hits="$(grep_characters -nIP -m3 "(?=[^\\x00-\\x7F])(?![$LANGUAGE_SYMBOLS])\\p{L}" "$file" 2>&1)" || status=$?
        case "$status" in
            0) fail "$relpath contains non-ASCII letters (§1: English throughout, no exempt path)"
               while IFS= read -r hit; do note "$hit"; done <<<"$hits"
               action "rewrite the passage in English" ;;
            1) ;;
            *) fail "$relpath could not be read for its letters: grep answered $status: $hits (§1)" ;;
        esac
    done < <(tracked_files)
    note "$read text files are UTF-8 and English throughout"
}

# The language check's breakers, each read under the C locale (D3): a
# letter of another language, a zero-width space, a text in Latin-1, and a
# letter in a fuzz seed that is UTF-8, which is a text like any other.
breaker_language_letter() {
    printf 'caf\xc3\xa9\n' >"$1/notes.txt"
    check_language
}
breaker_language_unseen() {
    printf 'zero\xe2\x80\x8bwidth\n' >"$1/notes.txt"
    check_language
}
breaker_language_corpus_letter() {
    mkdir -p "$1/fuzz/corpus/read_x"
    printf 'caf\xc3\xa9\n' >"$1/fuzz/corpus/read_x/seed.txt"
    check_language
}
breaker_language_encoding() {
    printf 'caf\xe9\n' >"$1/notes.txt"
    check_language
}

# The current stable Rust release, as the release server says, or nothing.
#
# rustup asks the server about a stable toolchain it has, and answers "up to
# date: V" or "update available: V -> W". Without one it says nothing about
# stable, so the server's own manifest is asked instead. Whether the local
# stable is current is not the question -- an up-to-date stable beside an old
# pin is exactly what has to fail.
current_stable() {
    local line=""
    command -v rustup >/dev/null 2>&1 && line="$(timeout 60 rustup check 2>/dev/null | grep -E '^stable-')"
    case "$line" in
        *"->"*) sed -E 's/.*-> ([0-9]+\.[0-9]+\.[0-9]+).*/\1/' <<<"$line"; return ;;
        *"up to date"*) sed -E 's/.*up to date ?: ([0-9]+\.[0-9]+\.[0-9]+).*/\1/' <<<"$line"; return ;;
    esac
    command -v curl >/dev/null 2>&1 || return 0
    { curl -sf --max-time 30 https://static.rust-lang.org/dist/channel-rust-stable.toml || true; } \
        | awk '/^\[pkg\.rust\]$/ { found = 1; next }
               found && /^version = / { match($0, /[0-9]+\.[0-9]+\.[0-9]+/); print substr($0, RSTART, RLENGTH); exit }'
}

check_toolchain() {
    # §2: a concrete current stable release, and nothing unstable anywhere.
    local pin="$REPO_ROOT/rust-toolchain.toml" channel
    if [ ! -f "$pin" ]; then
        fail "rust-toolchain.toml is missing (§2)"
        action "pin the toolchain to the current stable release"
        return
    fi
    channel="$(grep -E '^[[:space:]]*channel[[:space:]]*=' "$pin" | head -1 | sed -E 's/.*"(.*)".*/\1/')"
    case "$channel" in
        stable|beta|nightly|nightly-*|beta-*)
            fail "toolchain channel is \"$channel\" (§2 requires a concrete stable version)"
            action "write a version such as \"1.98.1\"; a floating channel makes a bump invisible" ;;
        [0-9]*.[0-9]*) note "toolchain pinned to $channel" ;;
        *) fail "toolchain channel \"$channel\" is not a recognised stable version (§2)" ;;
    esac

    local latest; latest="$(current_stable)"
    if [ -z "$latest" ]; then
        skip "toolchain currency: the current stable release could not be learned (no network, or neither rustup nor curl)"
    elif [ "$channel" = "$latest" ]; then
        note "and $latest is the current stable release"
    else
        fail "pinned to $channel but current stable is $latest (§2: the MSRV is current stable)"
        action "rustup update stable, then raise the pin in its own commit"
    fi

    while IFS= read -r file; do
        grep -qE '^[[:space:]]*#!\[feature\(' "$file" || continue
        fail "$(rel "$file") uses #![feature(...)] (§2 forbids depending on unstable features)"
        action "find a stable formulation; nightly is not an option here"
    done < <(rust_sources)
}

# The crates of the atomos Desktop that port GNOME (§11, decision 0103):
# licensed GPL-3.0-or-later from their first commit, as their manifests say.
# One list, so that adding one is a visible diff here; the deps stage holds
# it to the manifests and to what links them (ci/licence-boundary.py).
GPL_CRATES=(atomos-calculator atomos-calculator-model)
GPL_CRATES+=(atomos-clocks atomos-clocks-model atomos-clocks-interface atomos-clocks-alarms)
GPL_CRATES+=(atomos-places atomos-weather atomos-weather-model)
GPL_CRATES+=(atomos-sound-recorder atomos-sound-recorder-model)
GPL_CRATES+=(atomos-archive-manager atomos-archive-manager-model)
GPL_CRATES+=(atomos-compositor atomos-multiprecision atomos-giac)
GPL_CRATES+=(atomos-text-editor atomos-text-editor-model)
GPL_CRATES+=(atomos-system-monitor atomos-system-monitor-model)
GPL_CRATES+=(atomos-system-settings atomos-system-settings-model)
GPL_CRATES+=(atomos-files atomos-files-model atomos-files-thumbnailer)
GPL_CRATES+=(atomos-console atomos-console-model atomos-console-host)
GPL_CRATES+=(atomos-image-viewer-model atomos-picture atomos-picture-loader)
GPL_CRATES+=(atomos-camera atomos-camera-model)
GPL_CRATES+=(atomos-polkit-agent atomos-polkit-agent-model)
GPL_CRATES+=(atomos-shell atomos-shell-model atomos-notifications)
GPL_CRATES+=(atomos-settingsd)
GPL_CRATES+=(atomos-document-scanner atomos-document-scanner-model atomos-scanner-interface)
GPL_CRATES+=(atomos-shell-interface)

# The crates of the atomos Desktop that run on GLib's main loop (§14,
# decision 0103): the apps, their kit and their harness, which alone may be
# async on it: every GPL crate but the compositor, which runs its own
# event loop, synchronous (decisions 0112 and 0149), and the numbers the
# Calculator counts with, which run on no loop at all (decision 0131), and
# Giac's binding, which runs in a helper process of its own (decision 0204),
# the Console's host service, a synchronous D-Bus service on atomos-dbus
# (decision 0150), and the settings daemon, which waits in poll(2) without
# GLib (decision 0215), and so are not exempt -- so that an app added to
# GPL_CRATES is one here as well.
DESKTOP_CRATES=(atomos-desktop-kit atomos-desktop-testkit)
for crate in "${GPL_CRATES[@]}"; do
    case "$crate" in
        atomos-compositor | atomos-multiprecision | atomos-giac | atomos-console-host | atomos-settingsd) ;;
        *) DESKTOP_CRATES+=("$crate") ;;
    esac
done

# The licence a source file carries (§11): GPL-3.0-or-later in a crate of
# GPL_CRATES, and in the fuzz target that feeds one; Apache-2.0 everywhere
# else.
licence_of() {
    local relpath="${1#"$REPO_ROOT"/}" crate
    for crate in "${GPL_CRATES[@]}"; do
        case "$relpath" in crates/"$crate"/*) printf 'GPL-3.0-or-later'; return ;; esac
    done
    case "$relpath" in
        fuzz/targets/*)
            if grep -qE "(^|[^a-z_])($(printf '%s|' "${GPL_CRATES[@]//-/_}" | sed 's/|$//'))::" "$1"; then
                printf 'GPL-3.0-or-later'; return
            fi ;;
    esac
    printf 'Apache-2.0'
}

check_license_headers() {
    # §11: every source file carries the licence notice -- the scripts and the
    # hooks as well as the Rust, in each one's comment syntax -- and the
    # notice is its crate's licence: GPL-3.0-or-later where it ports GNOME
    # (decision 0103), Apache-2.0 everywhere else.
    local carried=0
    while IFS= read -r file; do
        local opening licence; opening="$(head -5 "$file")"
        licence="$(licence_of "$file")"
        if grep -qx "\(//\|#\) SPDX-License-Identifier: $licence" <<<"$opening"; then
            carried=$((carried + 1))
            continue
        fi
        if grep -q 'SPDX-License-Identifier:' <<<"$opening"; then
            fail "$(rel "$file") carries another licence than its crate's, $licence (§11, decision 0103)"
        else
            fail "$(rel "$file") is missing the SPDX licence header (§11)"
        fi
        case "$file" in
            *.rs) action "add: // SPDX-License-Identifier: $licence" ;;
            *) action "add, below the #! line: # SPDX-License-Identifier: $licence" ;;
        esac
    done < <(rust_sources; tracked_files '*.sh' '.githooks/*')
    note "$carried sources and scripts carry their licence notice, GPL-3.0-or-later in ${#GPL_CRATES[@]} crate(s) of the atomos Desktop"
}

check_anyhow() {
    # §6: anyhow lives only at the CLI boundary.
    while IFS= read -r manifest; do
        [ "$(basename "$(dirname "$manifest")")" = "atomos-cli" ] && continue
        grep -qE '^[[:space:]]*anyhow[[:space:]]*(=|\.)' "$manifest" || continue
        fail "$(rel "$manifest") depends on anyhow (§6 allows it only in atomos-cli)"
        action "define the crate's own error type with thiserror"
    done < <(crate_manifests)

    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        case "$relpath" in crates/atomos-cli/*) continue ;; esac
        grep -qE '(^|[^[:alnum:]_])anyhow::' "$file" || continue
        fail "$relpath uses anyhow:: (§6 confines it to atomos-cli)"
        action "return a typed error; the CLI is where context is added"
    done < <(rust_sources)
    note "anyhow appears nowhere outside atomos-cli"
}

# The desktop's rulebook, §23: every app built on the kit -- a crate whose
# own dependencies name atomos-desktop-kit, the test kit aside -- is held to
# the interaction patterns by the test kit's one call,
# atomos_desktop_testkit::conformance::violations, which its tests make, so
# that no app picks the checks it passes and no new app is left out. The
# session's components on the kit, which are no apps, are named here, each
# with why: the polkit agent has no window of an app's, no menu, no entry
# and no help (decision 0244).
check_desktop_conformance() {
    local manifest crate apps=0
    local -a components=(crates/atomos-polkit-agent)
    while IFS= read -r manifest; do
        crate="$(dirname "$(rel "$manifest")")"
        [ "$crate" = crates/atomos-desktop-testkit ] && continue
        [[ " ${components[*]} " == *" $crate "* ]] && continue
        awk '/^\[/ { section = $0 }
             section == "[dependencies]" && /^atomos-desktop-kit[[:space:]]*=/ { found = 1 }
             END { exit !found }' "$manifest" || continue
        apps=$((apps + 1))
        if ! grep -rqE 'conformance::violations\(' "$REPO_ROOT/$crate/tests" 2>/dev/null; then
            fail "$crate is an app on the desktop's kit, and its tests make no atomos_desktop_testkit::conformance::violations call (the desktop's rulebook, §23)"
            action "call it on the app's main window in its window tests, and assert the list empty -- or the exact departures a later step removes, said beside it"
        fi
    done < <(crate_manifests)
    note "$apps app(s) on the desktop's kit, each held to the rulebook's interaction patterns by the test kit's conformance check"

    # Help opens the manual where a desktop session's module lays it: the
    # kit, a family that depends on nothing of atomos (decision 0103), and
    # the configuration name the directory each, and say the same one.
    local kit laid
    kit="$(sed -n 's/^pub const DIRECTORY: &str = "\(.*\)";$/\1/p' "$REPO_ROOT/crates/atomos-desktop-kit/src/help.rs")"
    laid="$(sed -n 's/^pub const MANUAL: &str = "\(.*\)";$/\1/p' "$REPO_ROOT/crates/atomos-config/src/schema/desktop.rs")"
    if [ -z "$kit" ] || [ "$kit" != "$laid" ]; then
        fail "the desktop's Help opens the manual at '$kit' (atomos-desktop-kit's help::DIRECTORY), and a desktop session lays it at '$laid' (atomos-config's schema::desktop::MANUAL)"
        action "name one directory in both"
    else
        note "Help opens the manual where a desktop session lays it, $kit"
    fi
}

# R9.5 of the desktop's rulebook: an app ships the languages its
# po/LINGUAS names. Where that list names none beside catalogues, the app's
# port document -- the one that begins "The porting specification of
# `<app>`" -- says so, and why, in the words of SHIPPED_NONE followed by
# the reason; and says it only while it is so. The Clocks shipped none of
# their 83 catalogues from their port on, and nothing said it.
SHIPPED_NONE='`po/LINGUAS` names no language:'
check_shipped_languages() {
    ask_breakers check_shipped_languages || return
    local list po app catalogues languages candidate document flat apps=0 none=0 found="$FINDINGS"
    local documents=()
    mapfile -t documents < <(tracked_files 'docs/desktop/ports/*.md')
    while IFS= read -r list; do
        [ -z "$list" ] && continue
        po="$(dirname "$list")"
        app="$(basename "$(dirname "$po")")"
        apps=$((apps + 1))
        catalogues="$(tracked_files ":(glob)$(rel "$po")/*.po" | grep -c .)"
        languages="$(sed -E 's/#.*//' "$list" | tr -s '[:space:]' '\n' | grep -c .)"
        document=""
        for candidate in "${documents[@]}"; do
            if grep -qF "The porting specification of \`$app\`" "$candidate"; then
                document="$candidate"
                break
            fi
        done
        flat=""
        [ -z "$document" ] || flat="$(tr -s '[:space:]' ' ' <"$document")"
        if [ "$languages" -gt 0 ]; then
            if [[ "$flat" == *"$SHIPPED_NONE"* ]]; then
                fail "$(rel "$document") says its po/LINGUAS names no language, and it names $languages (the desktop's rulebook, R9.5)"
                action "take the sentence out: $app ships its languages now"
            fi
            continue
        fi
        [ "$catalogues" -gt 0 ] || continue
        none=$((none + 1))
        if [ -z "$document" ]; then
            fail "$app ships none of its $catalogues catalogue(s), and no port document names it (the desktop's rulebook, R9.5)"
            action "write its port document (the playbook, step 0.2), and say there why no language ships: \"$SHIPPED_NONE <why>\""
        elif [[ "$flat" != *"$SHIPPED_NONE "[![:space:]]* ]]; then
            fail "$app ships none of its $catalogues catalogue(s), and its port document does not say why (the desktop's rulebook, R9.5)"
            action "bless the translations once each message new in the port is listed in po/untranslated.tsv; or say in $(rel "$document") why none ships: \"$SHIPPED_NONE <why>\""
        fi
    done < <(tracked_files "$LINGUAS_PATHSPEC")
    [ "$FINDINGS" -gt "$found" ] || note "$apps app(s) with a LINGUAS, $none of them shipping no language, each said why"
}

# The shipped languages' breakers. An app with a catalogue and an empty
# LINGUAS whose port document gives no reason; after another such app
# whose document gives one, wrapped over two lines as Markdown is, and a
# test's fixture list, which must pass -- a check that missed the wrapped
# reason, or took the fixture for an app, would fail it, and name another
# app.
breaker_shipped_languages_unsaid() {
    local app
    mkdir -p "$1/docs/desktop/ports"
    for app in atomos-alpha atomos-beta; do
        mkdir -p "$1/crates/$app/po"
        printf '# SPDX-License-Identifier: GPL-3.0-or-later\n' >"$1/crates/$app/po/LINGUAS"
        : >"$1/crates/$app/po/de.po"
    done
    mkdir -p "$1/crates/atomos-alpha/tests/fixture/po"
    : >"$1/crates/atomos-alpha/tests/fixture/po/LINGUAS"
    : >"$1/crates/atomos-alpha/tests/fixture/po/de.po"
    printf 'The porting specification of `atomos-alpha`.\n\n- `po/LINGUAS` names no\n  language: every catalogue is older than the port.\n' \
        >"$1/docs/desktop/ports/alpha.md"
    printf 'The porting specification of `atomos-beta`.\n\n- `po/LINGUAS` names no language: every catalogue is older than the port.\n' \
        >"$1/docs/desktop/ports/beta.md"
    check_shipped_languages
    [ "$FINDINGS" -eq 0 ] || return
    printf 'The porting specification of `atomos-beta`.\n\n- `po/LINGUAS` names no language:\n' \
        >"$1/docs/desktop/ports/beta.md"
    check_shipped_languages
}
# A port document that says no language ships, beside a LINGUAS naming one.
breaker_shipped_languages_said_stale() {
    mkdir -p "$1/crates/atomos-alpha/po" "$1/docs/desktop/ports"
    printf 'de\n' >"$1/crates/atomos-alpha/po/LINGUAS"
    : >"$1/crates/atomos-alpha/po/de.po"
    printf 'The porting specification of `atomos-alpha`.\n\n`po/LINGUAS` names no language: none is complete.\n' \
        >"$1/docs/desktop/ports/alpha.md"
    check_shipped_languages
}

check_kit_inhibitor() {
    ask_breakers check_kit_inhibitor || return
    # The rulebook's R23.15 (decision 0209): what a person's work holds off,
    # an app on the desktop's kit holds by the kit's one inhibitor, through
    # GTK's session path, and lets go of by its drop. An app's own call of
    # GTK's inhibit, or an `Inhibit` asked by name of the session manager,
    # a portal or logind, would be a second path that nothing lets go of on
    # every path. Read: the kit's sources but its inhibitor's, and those of
    # every crate whose dependencies name the kit -- not a service of the
    # system's, whose inhibitors are its own, nor the test kit, whose fakes
    # answer `Inhibit`.
    local kit=crates/atomos-desktop-kit inhibitor=crates/atomos-desktop-kit/src/inhibit.rs
    [ -f "$REPO_ROOT/$inhibitor" ] || { missing "$inhibitor" "the kit inhibitor's check"; return; }
    local manifest crate source hit read=0 crates=()
    while IFS= read -r manifest; do
        crate="$(rel "$(dirname "$manifest")")"
        [ "$crate" = crates/atomos-desktop-testkit ] && continue
        if [ "$crate" = "$kit" ] || awk '/^\[/ { section = $0 }
             section == "[dependencies]" && /^atomos-desktop-kit[[:space:]]*=/ { found = 1 }
             END { exit !found }' "$manifest"; then
            crates+=("$crate")
        fi
    done < <(crate_manifests)
    for crate in "${crates[@]}"; do
        while IFS= read -r source; do
            source="$(rel "$source")"
            [ "$source" = "$inhibitor" ] && continue
            read=$((read + 1))
            hit="$(grep -nE '(\.|::)(un)?inhibit\(|"Inhibit"' "$REPO_ROOT/$source" | head -n 1)"
            [ -z "$hit" ] && continue
            fail "$source holds the session off by itself (the desktop's rulebook, R23.15): $hit"
            action "hold the kit's atomos_desktop_kit::inhibit::Inhibitor for as long as the reason lasts"
        done < <(tracked_files "$crate/src/*.rs")
    done
    note "$read source(s) of ${#crates[@]} crate(s) on the desktop's kit, holding the session off by the kit's inhibitor alone (R23.15)"
}

# The kit inhibitor check's breakers: a tree of the kit, with its inhibitor,
# and an app on it.
kit_inhibitor_tree() {
    mkdir -p "$1/crates/atomos-desktop-kit/src" "$1/crates/atomos-alpha/src/window"
    printf '[package]\nname = "atomos-desktop-kit"\n' >"$1/crates/atomos-desktop-kit/Cargo.toml"
    printf '//! The inhibitor.\npub fn hold(a: &gtk::Application) -> u32 { a.inhibit(None::<&gtk::Window>, gtk::ApplicationInhibitFlags::IDLE, None) }\n' \
        >"$1/crates/atomos-desktop-kit/src/inhibit.rs"
    printf '[package]\nname = "atomos-alpha"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    printf '//! An app.\n' >"$1/crates/atomos-alpha/src/lib.rs"
}
breaker_kit_inhibitor_moved() {
    kit_inhibitor_tree "$1"
    rm -- "$1/crates/atomos-desktop-kit/src/inhibit.rs"
    check_kit_inhibitor
}
breaker_kit_inhibitor_app_call() {
    kit_inhibitor_tree "$1"
    printf '//! An app.\npub fn f(a: &gtk::Application) { let _ = a.inhibit(None::<&gtk::Window>, gtk::ApplicationInhibitFlags::IDLE, None); }\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_kit_inhibitor
}
breaker_kit_inhibitor_asked_by_name() {
    kit_inhibitor_tree "$1"
    printf '//! A window.\npub const METHOD: &str = "Inhibit";\n' >"$1/crates/atomos-alpha/src/window/mod.rs"
    check_kit_inhibitor
}
breaker_kit_inhibitor_in_the_kit() {
    kit_inhibitor_tree "$1"
    printf '//! Operations.\npub fn f(a: &gtk::Application, c: u32) { a.uninhibit(c); }\n' \
        >"$1/crates/atomos-desktop-kit/src/operations.rs"
    check_kit_inhibitor
}

check_no_async() {
    # §14: synchronous with threads; async is confined to atomos-oci and does
    # not cross that crate boundary -- and to the atomos Desktop's crates,
    # whose futures run on GLib's own main loop, the one a GTK program is
    # (decision 0103): no executor of their own, and no runtime crate below.
    local async_crate="crates/atomos-oci"
    while IFS= read -r file; do
        local relpath desktop=0 crate; relpath="$(rel "$file")"
        case "$relpath" in "$async_crate"/*) continue ;; esac
        for crate in "${DESKTOP_CRATES[@]}"; do
            case "$relpath" in crates/"$crate"/*) desktop=1 ;; esac
        done
        [ "$desktop" -eq 1 ] && continue
        if grep -qE '(^|[^[:alnum:]_])async[[:space:]]+(fn|move|\{)' "$file"; then
            fail "$relpath declares async (§14 keeps the engine tree synchronous)"
            action "the engine waits on processes, not on sockets; use threads"
        fi
        if grep -qE '\.await([^[:alnum:]_]|$)' "$file"; then
            fail "$relpath uses .await (§14 keeps the engine tree synchronous)"
        fi
    done < <(rust_sources)

    while IFS= read -r manifest; do
        case "$(dirname "$(rel "$manifest")")" in "$async_crate") continue ;; esac
        # zbus and its executor among them: atomos speaks D-Bus through its
        # own client, synchronous (decision 0150, amending decision 0041),
        # and §15.8 is withdrawn.
        grep -qE '^[[:space:]]*(tokio|async-std|smol|futures|zbus|zvariant|async-io|async-executor)[[:space:]]*(=|\.)' "$manifest" || continue
        fail "$(rel "$manifest") pulls in an async runtime (§14 confines that to atomos-oci)"
    done < <(crate_manifests)

    if [ -d "$REPO_ROOT/$async_crate" ] && \
       grep -rqE '^[[:space:]]*pub[[:space:]]+async[[:space:]]+fn' "$REPO_ROOT/$async_crate" 2>/dev/null; then
        fail "atomos-oci exposes a public async fn (§14: it must look synchronous from outside)"
        action "keep the runtime inside; expose blocking functions"
    fi

    note "the tree outside atomos-oci and the desktop's crates is synchronous; no crate pulls in a runtime"
}

check_allow_comments() {
    # §10, §5d rule 23: a suppression says why in its own `reason`, which
    # clippy's allow_attributes(_without_reason) hold for `allow`; this holds
    # it for `expect` too, the attribute read to its closing `)]`. §3's one
    # `allow(unsafe_code)` keeps its comment on the same line instead.
    local suppressions=0
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        while IFS=: read -r line verdict; do
            [ -z "$line" ] && continue
            suppressions=$((suppressions + 1))
            [ "$verdict" = ok ] && continue
            fail "$relpath:$line suppresses a lint without its reason (§5d rule 23)"
            action "write #[expect(lint, reason = \"...\")]: why this specific case is sound, not that the lint is noisy"
        done < <(awk '
            function close_attr() { print start ":" (ok ? "ok" : "missing"); open = 0 }
            !open && /#!?\[(allow|expect)\(/ {
                open = 1; start = NR; ok = 0
                if ($0 ~ /#!?\[allow\(unsafe_code\)\]/) { ok = ($0 ~ /\/\//); close_attr(); next }
            }
            open { if ($0 ~ /reason[[:space:]]*=/) ok = 1; if ($0 ~ /\)\]/) close_attr() }
        ' "$file")
    done < <(rust_sources)
    if [ "$suppressions" -eq 0 ]; then
        note "no lint is suppressed anywhere"
    else
        note "$suppressions suppressed lint(s), each with its reason"
    fi
}

check_dependency_direction() {
    # §5: the direction between the crates. The table lives here, in one
    # place; adding an edge is a deliberate, reviewable diff.
    #
    # atomos-testkit is on the right-hand side of one line, the other
    # harness's: the harness is only ever a development dependency (§5d rule
    # 3), and what the product needs from it is the product's -- atomos-qemu's,
    # which the harness uses. atomos-desktop-testkit is a harness too, and
    # waits by atomos-testkit's timeouts (§5d rule 35); a harness may be
    # built on the harness.
    ask_breakers check_dependency_direction || return
    local crates_seen=0 edges_seen=0 build_only="atomos-revision"
    local allowed_table=(
        # atomos-vault is on this line because the vault is *edited* through
        # the command-line tool (master prompt section 20) and because the
        # check step resolves every `vault:` reference against it. The rule §5
        # states is about what the target-side crates may depend on -- nothing
        # from the build side -- and that is unchanged: the edge points the
        # other way.
        # And what carries a disk `atomos install` writes, read by the check
        # of a pool's members' own reading of sysfs (Q-370).
        # And `atomos scan`'s feeds, matching and report (round 16, M4.3).
        # And the manifest `atomos publish` signs, and the push and the
        # report, as the machine reads them (decisions 0067 and 0098). And
        # another system's ESP, written in place by the
        # FAT32 code PID 1 repairs it with (§5).
        # And its last word, an error said with every cause under it as
        # every program says one (§5d rule 39).
        # And the agent every machine runs, which it ships and whose layout
        # the delivery names (decision 0086).
        # And what an image needs of a machine's hardware and what this
        # machine has, which the installer and doctor hold it to (Q-318).
        # And the proxy the build machine's environment names, read as the
        # one HTTPS client takes it, for the invocation's fetch scheduler
        # (PF-3).
        # And a directory taken away whole, as the oracles' tree is (§5d
        # rule 41): a leaf. And the journal's shipper, whose certificate the
        # build issues anew from the days before its end it warns of
        # (decision 0122).
        "atomos-cli: atomos-config atomos-engine atomos-modulekit atomos-modules atomos-cache atomos-oci atomos-image atomos-qemu atomos-vault atomos-settings atomos-output atomos-tui atomos-provider-simulator atomos-mounts atomos-pools atomos-update atomos-feeds atomos-ingress atomos-node atomos-init atomos-version atomos-cryptography atomos-scan atomos-journal atomos-test-world atomos-hardware atomos-https atomos-brake atomos-removal atomos-syscall atomos-error atomos-syscall-process atomos-secret atomos-password-policy"
        # The project file lists its administrators with their keys
        # (decision 0057): read with the vault's reader of keys and
        # signatures, a leaf that reaches nothing of the build. And an error
        # made text, said with every cause under it (§5d rule 39): a leaf.
        # And the DNS threat feeds' catalogue and a name as a feed's reader
        # reads it, which the configuration derives a machine's protection
        # from (decision 0089). And the XDP program's attachments and
        # budgets, read as atomos-ingress reads them, which the configuration
        # derives a machine's from (decision 0086).
        # And what an image needs of a machine's hardware, which each part
        # of a configuration contributes to (Q-318): a leaf both sides reach.
        # And the velocity brake's catalogue and limits, which the project's
        # `brake` block is read into (decision 0097).
        # And the YAML every file of a project is written in, read by
        # atomos's own reader (decision 0126): a leaf.
        "atomos-config: atomos-vault atomos-cryptography atomos-journal atomos-feeds atomos-test-world atomos-ingress atomos-hardware atomos-brake atomos-syscall atomos-yaml atomos-error atomos-syscall-process atomos-secret atomos-password-policy"
        # And where atomos-ingress lies on a machine, which the build puts it
        # at (decision 0086).
        # And what an image needs of a machine's hardware, which the record
        # carries and the proof signs (Q-318).
        # And where the updater's writer finds the brake's clock reading, and
        # the commands its unit reads it with (decision 0097).
        # And Debian's packages and an image's layers read, and a test's
        # written, by the one tar reader and writer (decision 0135).
        # And where a value of the configuration was written, which a
        # refusal names (decision 0126).
        # And the test world's names in DNSSEC's canonical order and form,
        # by DNS's one codec (decision 0271).
        "atomos-engine: atomos-config atomos-modulekit atomos-cache atomos-oci atomos-image atomos-template atomos-journal atomos-epoch atomos-cryptography atomos-dns atomos-test-world atomos-ingress atomos-hardware atomos-brake atomos-yaml atomos-syscall atomos-archive atomos-error atomos-syscall-process atomos-secret"
        "atomos-modulekit: atomos-config atomos-graph"
        # The vulnerability scan (round 16): its feeds kept in the store every
        # build's results are, fetched over the one HTTPS client, and Debian's
        # order of versions and a moment as a record writes it from the
        # engine; its digests and encodings atomos-cryptography's (decision
        # 0074). Build side: nothing on a device reaches it.
        # And an error made text, said with every cause under it (§5d rule
        # 39).
        # And OSV's archive of advisories, read by the one ZIP reader
        # (decision 0135).
        "atomos-scan: atomos-cache atomos-config atomos-engine atomos-https atomos-cryptography atomos-archive atomos-error atomos-epoch"
        # And an error made text, said with every cause under it (§5d rule
        # 39): a leaf. And the response policy zones and the fetcher's
        # settings, written by the threats module as the fetcher reads them
        # (decision 0089). And the keys the journal's verification key is
        # escrowed to, written as the keyring's escrow reads them (Q-439).
        # And the XDP program's sources, which the ingress module compiles,
        # and the names its unit and loader share (decision 0086). And the
        # journal shipper's settings, written by the telemetry module as the
        # shipper reads them (roadmap M7.5).
        # And a package's two tar archives, written by the one tar writer in
        # ustar, which dpkg reads (decision 0135). And where the wake
        # broker's socket is, which the desktop's units name (decision 0138).
        "atomos-modules: atomos-config atomos-modulekit atomos-oci atomos-template atomos-epoch atomos-cryptography atomos-journal atomos-feeds atomos-vault atomos-ingress atomos-yaml atomos-node atomos-archive atomos-wake atomos-error atomos-brake atomos-hardware atomos-image"
        "atomos-cache: atomos-cryptography atomos-syscall"
        # And an error made text, said with every cause under it (§5d rule
        # 39): the fetch scheduler's stop names what stopped it whole. And
        # the cache's lock a file arriving in a place of it is written under,
        # which its collection takes part in (PF-3).
        # And a layer's tar, read by the one tar reader (decision 0135).
        "atomos-oci: atomos-cache atomos-https atomos-cryptography atomos-syscall atomos-archive atomos-error atomos-secret"
        # The ESP read and written in place, its long names and the disk it
        # goes through: atomos-init's, the lower crate, which PID 1 repairs
        # the ESP with before mounting it, as atomos-pools reads a partition
        # table by PID 1's reader (§5). And a GPT's and btrfs's checksums
        # by the one CRC-32 (§5d rule 28).
        "atomos-image: atomos-cryptography atomos-init atomos-crc"
        # The machine the harness boots on, and what a program is linked
        # against, read by atomos-image; and a failure to accept a
        # connection, waited out as atomos-journal decides it, in what it
        # serves a guest. §5 lets it depend on atomos-init, the other crate
        # it boots, too; it links it not, and the edge is added here when it
        # does. And the TLS of the publisher a scan's tests fetch from, as
        # the policy's server profile says it (decision 0074), and the ZIP
        # archive it publishes OSV's records in, by the one writer (decision
        # 0135; the review of M4.74, 2026-12-21, item 2). And the D-Bus bus
        # of a test's own: atomos's own broker, which it hosts, and its
        # client (the owner, 2026-12-22; CONTRIBUTING §7).
        "atomos-testkit: atomos-qemu atomos-image atomos-journal atomos-cryptography atomos-syscall atomos-error atomos-syscall-process atomos-archive atomos-secret atomos-bus atomos-dbus"
        "atomos-init: atomos-journal atomos-version atomos-syscall atomos-error"
        # The check of a pool's members (Q-370): a table's entries by PID 1's
        # own reader, what carries a disk by the one definition the
        # installer and the inventory read (atomos-hardware's leaf, decision
        # 0099), and nothing from the build side.
        "atomos-pools: atomos-init atomos-journal atomos-version atomos-cryptography atomos-hardware atomos-syscall atomos-error"
        # The updater (decision 0067): the slots of a table by the image
        # crate's pure reader, which udev's slot-of reads the boot disk with,
        # the HTTPS client it fetches over, the vault's reader of keys and
        # signatures, the policy's SHA-256, and PID 1's reader of
        # systemd-boot's variables; nothing from the build side.
        # And what a version needs of the machine's hardware, which it is
        # held to before anything is written (Q-318): a leaf. And the velocity
        # brake it executes for a publish (decision 0097).
        "atomos-update: atomos-image atomos-https atomos-journal atomos-vault atomos-version atomos-cryptography atomos-init atomos-hardware atomos-brake atomos-syscall atomos-error atomos-syscall-process atomos-secret"
        # The velocity brake (decision 0097): pure, both sides -- the
        # approvals' signatures by the vault's reader, the ledger's chain by
        # the policy's SHA-256, an error said whole; nothing from the build
        # side.
        "atomos-brake: atomos-vault atomos-cryptography atomos-error"
        # The TLS checker's handshake (Q-249): the basics in the policy's
        # crate, the judging in the daemon; and a failure to accept a
        # connection, waited out and said as every program that serves a
        # socket does. And the XDP program's loader and frames' layout, which
        # it asks the kernel's verdicts and the attached program's tag with,
        # and the statements Kea's start reads (decision 0086). And the
        # Landlock ABI a helper needs, which the kernel is held to (decision
        # 0139).
        # And DHCP's messages, read and written by the one codec the
        # machine's client speaks (decision 0137): the server a breaker and
        # the prober run, the flood's discoveries and their answers. And
        # the one reader of a process's control group, by its pidfd, which
        # places the machine's processes in their units (decision 0216).
        # And DNS's messages, read and written by the one codec every
        # client of the machine's speaks (decision 0271): the provider's
        # zone server and the world's resolver.
        "atomos-testd: atomos-cryptography atomos-dns atomos-confinement atomos-journal atomos-mounts atomos-version atomos-test-world atomos-ingress atomos-hardware atomos-syscall atomos-dhcp atomos-error atomos-syscall-process atomos-secret atomos-peer"
        # And an error made text, said with every cause under it (§5d rule
        # 39): a leaf both sides reach.
        "atomos-vault: atomos-cryptography atomos-journal atomos-error atomos-secret"
        # The keyring holds the open vault (Q-115): the vault's own reader, and
        # nothing from the build side; and NetworkManager and systemd asked
        # over D-Bus through atomos's own client (decision 0150); and which
        # system unit asks it, by the asker's pidfd (decision 0216).
        "atomos-keyring: atomos-vault atomos-journal atomos-version atomos-cryptography atomos-syscall atomos-dbus atomos-error atomos-secret atomos-peer"
        # The dynamic DNS client (decision 0038): its update and its
        # signature's framing by DNS's one codec (decision 0271).
        "atomos-dyndns: atomos-https atomos-journal atomos-version atomos-cryptography atomos-dns atomos-syscall atomos-error atomos-syscall-process atomos-secret"
        # The login daemon (roadmap M22.16): PAM through atomos-syscall
        # (DQ-12), systemd asked over D-Bus through atomos's own client
        # (decision 0150), and the one password policy, its list and its
        # throttle (decision 0270); nothing from the build side.
        "atomos-login: atomos-cryptography atomos-dbus atomos-error atomos-journal atomos-password-policy atomos-peer atomos-syscall atomos-syscall-process atomos-varlink atomos-version atomos-secret"
        # The fetcher of the DNS threat feeds (decision 0089): the HTTPS
        # client it fetches over, and the policy's SHA-256 a zone's serial is
        # taken from; nothing from the build side. A zone's answer read by
        # DNS's one codec (decision 0271).
        "atomos-feeds: atomos-https atomos-journal atomos-version atomos-cryptography atomos-dns atomos-syscall atomos-error atomos-syscall-process atomos-secret"
        # The XDP ingress program's loader, its attaching units, the teller
        # of its clients and Kea's reader of what it protects (decision
        # 0086): what each says, and its version; nothing from the build
        # side.
        "atomos-ingress: atomos-journal atomos-version atomos-syscall atomos-error atomos-syscall-process"
        # The journal's shipper, the agent every machine runs (Q-366, roadmap
        # M7.5): the HTTPS client it ships over with the machine's
        # certificate, the policy's TLS, the journal's reader of its files,
        # and its version; nothing from the build side.
        "atomos-node: atomos-cryptography atomos-https atomos-journal atomos-version atomos-syscall atomos-error atomos-syscall-process atomos-secret"
        # The broker of a person's wake (decision 0138): what it says, its
        # version, the judgment of a caller by its pidfd, and the timers and
        # poll(2) it holds a wake by; nothing from the build side.
        "atomos-wake: atomos-journal atomos-peer atomos-syscall atomos-version atomos-error atomos-syscall-process"
        # A peer's identity by its pidfd (rulebook R22.35, decision 0216):
        # the kernel's interface alone, and the files it reads.
        "atomos-peer: atomos-syscall atomos-syscall-process"
        # The settings daemon of a person's session (decision 0215): the
        # buses it serves and calls over, the power service's Varlink, what
        # it says, its version, the poll(2) and timer it waits on, and
        # ext-idle-notify-v1's generated client; nothing from the build side.
        "atomos-settingsd: atomos-dbus atomos-journal atomos-syscall atomos-varlink atomos-version atomos-error atomos-syscall-process atomos-wayland-protocols"
        # One HTTPS client (Q-237): both sides ask over it, so it depends on
        # nothing of this project but the policy's TLS client.
        "atomos-https: atomos-cryptography atomos-secret"
        # The hypervisor a machine under test runs on: the machine described
        # once and told to QEMU, its firmware's paths and QMP, which atomos
        # test and the harness both start a machine by; depending on nothing
        # of this project.
        "atomos-qemu: atomos-error"
        # PPPoE and PPP, the protocol both ends of a provider's line speak
        # (decision 0145): the codec and RFC 1661's automaton, pure. A leaf,
        # written once for the product's client and the test's provider.
        "atomos-pppoe:"
        # The Network Manager's PPPoE client (M21.9): a pure automaton on
        # the protocol, with the policy's randomness and CHAP's MD5, and the
        # one form errors are said in.
        "atomos-network-pppoe: atomos-cryptography atomos-pppoe atomos-secret"
        # The provider a machine under test dials, simulated (Q-157): run by
        # atomos test and the acceptance tests on the host, on the same
        # protocol, the policy's randomness and MD5, and the machine's
        # description, for what a card is plugged into to reach it.
        "atomos-provider-simulator: atomos-cryptography atomos-pppoe atomos-qemu atomos-secret"
        # A file format, read by the installer, by the build for a machine whose
        # wiring is known in advance, and by the target at every boot. It
        # depends on nothing: whoever may read the settings may not inherit half
        # the build through them -- and the policy's digest, a leaf.
        # And the network plan it writes for the Network Manager (decision
        # 0121), a leaf. And the YAML reader the configuration is read with,
        # a leaf (decision 0126).
        "atomos-settings: atomos-cryptography atomos-network-plan atomos-yaml atomos-error"
        # The network plan (decision 0121): its types, its reader and its
        # writer, shared by the settings' writer and the Network Manager. A
        # leaf: whoever reads a plan inherits nothing through it.
        "atomos-network-plan:"
        # The Network Manager (decision 0121): the plan it drives the kernel
        # towards, a journal line and systemd told as every service does,
        # and what it says to --version; nothing from the build side. And
        # the model's interface, org.atomos.NetworkManager, over atomos's
        # own Varlink (decision 0136), its caller named by atomos-peer
        # (decision 0216). And Wi-Fi (roadmap M21.12): wpa_supplicant over
        # atomos's own D-Bus client (decision 0150), and a card's address on
        # each network derived by the policy's HKDF.
        "atomos-network-manager: atomos-network-plan atomos-journal atomos-version atomos-syscall atomos-varlink atomos-error atomos-syscall-process atomos-peer atomos-dbus atomos-cryptography atomos-secret"
        # Varlink, synchronous (decision 0136): its messages, a connection
        # that passes descriptors beside them, a client and the service
        # interface. A leaf but for the kernel's interface, which every
        # Varlink service and client of atomos's may reach.
        "atomos-varlink: atomos-syscall atomos-syscall-process"
        # The power service (decision 0202): what it says and systemd told,
        # the kernel's announcements of its devices and its loop's poll, the
        # interface it serves over Varlink, its caller named by atomos-peer
        # (decision 0216), and its version; nothing from the build side.
        "atomos-power: atomos-journal atomos-syscall atomos-varlink atomos-version atomos-error atomos-syscall-process atomos-peer"
        # DHCPv4 and the IPv4 address a link learns (decision 0137): the
        # codec, the client, the option policy, conflict detection and
        # link-local, shared by the Network Manager's engines, the test
        # daemon's server and the installer's probe. It decides and does
        # nothing, and says an error with its causes as every crate does.
        # Option 119's names read and written by DNS's one codec (decision
        # 0271).
        "atomos-dhcp: atomos-dns atomos-error"
        # DNS's wire format, read and written once (decision 0271): names
        # and their compression, the header, questions, records and a
        # transaction signature's framing, for every crate that speaks DNS.
        # It does no input or output and no cryptography: a leaf.
        "atomos-dns:"
        # The location service (decision 0201): its interface over
        # atomos's own Varlink, the kernel's interface for its socket and
        # loop, a lookup over atomos's HTTPS, the machine's randomness for
        # its offset, a journal line and what it says to --version, and the
        # judgment of a caller by its pidfd; nothing from the build side.
        "atomos-location: atomos-cryptography atomos-https atomos-journal atomos-peer atomos-syscall atomos-varlink atomos-version atomos-error atomos-syscall-process atomos-secret"
        # The portal front end (decision 0227): the session's bus it serves
        # on, the unit a caller runs in read by its pidfd, the kernel's
        # descriptors a file is trashed by, the journal and the version
        # every program has, and an error said whole -- nothing from the
        # build side, no GLib.
        "atomos-portal: atomos-dbus atomos-error atomos-journal atomos-peer atomos-syscall atomos-syscall-process atomos-version"
        # A person's own Secret Service (decision 0242): the seal and the
        # API's transfer from the one cryptography crate, the session bus
        # and its own peers' connections through atomos-dbus, the caller
        # judged and named by its pidfd through atomos-peer, an error said
        # whole; atomos-keyring's family, and nothing of the machine's vault.
        "atomos-secret-service: atomos-cryptography atomos-dbus atomos-error atomos-journal atomos-peer atomos-syscall atomos-version atomos-secret"
        # The one entry to the workspace's own tasks, `cargo xtask`
        # (decision 0200): the CI's driver and nothing else. Nothing
        # depends on it.
        "atomos-xtask: atomos-ci"
        # The CI's driver (decision 0200): its stages planned on the
        # machine's measured cores and memory, the programs it starts
        # supervised by the one module allowed to start one (§15.15), its
        # rules read from the index, what it does shown as every tool shows
        # it, its last word said as every program's is (§5d rule 39), and
        # its signals, its jobs' groups and its reaping made through the
        # calls beneath atomos-syscall. Beside the pipeline, the desktop's
        # fluidity harness, whose commands its `frametrace` task gives their
        # grammar, as every tool of the project lives in the CI folder
        # (decision 0225). A fold's locks and the resolved features read
        # and written with atomos-cargo, a leaf (R9-4). No crate of the
        # product: the commit-msg hook builds it from a tree whose product
        # may not build (decision 0059). Nothing depends on it but cargo
        # xtask.
        "atomos-ci: atomos-cargo atomos-conformance atomos-error atomos-output atomos-syscall-process atomos-frametrace"
        # The repository's rules as pure functions over a tree (decision
        # 0200): a leaf, read by the driver and by nothing shipped.
        "atomos-conformance:"
        # The fluidity harness (decision 0225): on the right-hand side of
        # atomos-ci's line alone, whose `frametrace` task runs it, so that
        # no crate of a build depends on it -- the desktop's QEMU suites
        # judge their traces with it -- and saying what it judged as every
        # tool does. No crate of the product, so that the driver builds
        # while the product does not.
        "atomos-frametrace: atomos-output"
        # The hardware test harness (decision 0263): a program copied to a
        # machine under test for one run, never installed -- uinput's
        # requests through the kernel's interface, the fluidity harness's
        # recorder and judgement for its latency claims, wpa_supplicant asked
        # over the system bus by atomos's own client (decision 0150), the
        # kernel's mount table by its one reader for the rollback's ESP, and
        # what every program says. Nothing depends on it: cargo xtask hardware starts
        # it on the machine, as a file.
        "atomos-hardware-harness: atomos-dbus atomos-error atomos-frametrace atomos-mounts atomos-syscall atomos-syscall-process atomos-version"
        # The workspace's tasks that link the product, never shipped
        # (decision 0070), started by cargo xtask (decision 0200): the
        # manual built from atomos-cli's grammar (decision 0071), shown as
        # every tool shows what it does, and its last word said as every
        # program's is (§5d rule 39); the oracles' Debian packages pinned
        # and laid out by the engine's resolver, archive and extractor, from
        # the archive the modules describe (decision 0077), a laid-out
        # environment named by the policy's digest (decision 0074); the
        # requirements page ends with what each part of a machine adds to
        # what its image needs, from the configuration's one list (Q-318).
        # An earlier list's tree taken away whole, as the command line takes
        # a kept version away (§5d rule 41). A page's front matter and the
        # terminology, read as every YAML file of the project is (decision
        # 0126). The desktop's message catalogues, written as MO files and
        # merged into each app's desktop entry, as msgfmt would (decision
        # 0105). The website's pages rendered by the template engine atomos
        # renders with (decision 0030, §8b). A screenshot's PNG framing read,
        # and its pictures' written, by the one reader of it (decision 0251).
        # The Wayland protocols' code generated from its pins and updated
        # from a release's tarball, read by the archive reader (roadmap
        # M22.74). Nothing depends on it.
        "atomos-manual-build: atomos-cli atomos-output atomos-engine atomos-modulekit atomos-modules atomos-oci atomos-cryptography atomos-config atomos-removal atomos-yaml atomos-error atomos-gettext atomos-jinja atomos-png atomos-wayland-scanner atomos-archive"
        # Rendering, with no process and no filesystem: the pure half of §15.7.
        # It depends on nothing of this project but the engine it renders
        # with, and the modules that render something pull it in rather than
        # reimplementing a substitution each.
        # And an error made text, said with every cause under it (§5d rule
        # 39): a leaf. And the YAML reader the configuration is read with,
        # whose events say where a printed value landed (decision 0126).
        "atomos-template: atomos-jinja atomos-yaml atomos-error"
        # The template engine, atomos's own (decision 0030): a language, and
        # nothing it could reach a process, a file or the network through.
        "atomos-jinja:"
        # atomos's own YAML reader (decision 0126): a language too, read on
        # both sides of the workspace, with nothing it could reach a
        # process, a file or the network through.
        "atomos-yaml:"
        # atomos's one XML reader (decision 0248): a scanner's documents and
        # a project file's, read under the caller's bounds -- a leaf, with
        # nothing it could reach a process, a file or the network through.
        "atomos-xml:"
        # How every tool shows what it does, and how every tool asks (§6b):
        # leaves but for the kernel's interface (a terminal's size, its echo)
        # and, for the asking, the box a typed secret is kept in (decision
        # 0156), so that every tool can use them and none of them can reach
        # into what it shows. The one that shows takes the size beneath
        # atomos-syscall, so that the CI's driver shows its work while
        # atomos-syscall does not build (decision 0200).
        "atomos-output: atomos-syscall-process"
        "atomos-tui: atomos-syscall atomos-syscall-process atomos-secret"
        # The kernel's interface (decision 0125): every system call atomos
        # makes beyond the standard library's, and with the crate beneath
        # it the one place whose unsafe code makes them (§3, §15.1). A leaf
        # any crate may reach, PID 1's among them, depending on nothing of
        # this project but that crate.
        "atomos-syscall: atomos-syscall-process atomos-secret"
        # A process's own calls -- the error number, its signals, the groups
        # and children it ends and waits for, its mask, its terminal --
        # moved beneath atomos-syscall, raw module and all, so that the CI's
        # driver links them without it (decision 0200). A leaf.
        "atomos-syscall-process:"
        # D-Bus as atomos speaks it (decision 0150): the codec, the bus's
        # grammar and the synchronous client, over the kernel's sockets and
        # nothing else, so that every program that links no GLib -- the
        # keyring, a broker -- may reach it.
        "atomos-dbus: atomos-syscall atomos-syscall-process"
        # The weather forecasts of a desktop machine (decision 0206): MET
        # Norway's over atomos's HTTPS, served over Varlink, its caller named
        # by atomos-peer (decision 0216).
        "atomos-forecasts: atomos-error atomos-https atomos-journal atomos-peer atomos-syscall atomos-syscall-process atomos-varlink atomos-version"
        # atomos's own D-Bus broker, its core (decision 0228): the codec it
        # reads and writes every message by, the sockets and the wait it
        # runs on, and the journal's line a refusal is said in -- reached by
        # no crate but its program (M22.37).
        "atomos-bus: atomos-dbus atomos-syscall atomos-error atomos-syscall-process"
        # The confinement of the desktop's helpers (decision 0139): the
        # launcher and the layers a helper lays itself, over the kernel's
        # interface, saying a layer it could not lay as the journal reads
        # it -- a leaf -- and nothing else of this project.
        "atomos-confinement: atomos-journal atomos-syscall atomos-error atomos-syscall-process"
        # Scanning (decision 0224): DNS-SD asked once, its one datagram socket
        # read through the cryptography crate's Uninterrupted; eSCL, handed
        # the agent the one HTTPS client made, its documents read by the one
        # XML reader, and reaching nothing else of this project; and the
        # scan service over both, its key judged, its interface Varlink, its
        # caller named by atomos-peer (decision 0216), its waits the
        # kernel's. Both name and read through DNS's one
        # codec (decision 0271).
        "atomos-mdns: atomos-cryptography atomos-dns atomos-syscall atomos-syscall-process"
        "atomos-escl: atomos-xml"
        "atomos-scand: atomos-cryptography atomos-dns atomos-error atomos-escl atomos-https atomos-journal atomos-mdns atomos-peer atomos-syscall atomos-syscall-process atomos-varlink atomos-version"
        # What both sides of §5 need and no crate both may reach holds (§5d
        # rule 28): an error said as one line (§5d rule 39), in a leaf every
        # crate may reach and the CI's driver reaches without the product
        # (decision 0200); a journal line's priority, whose serving loop
        # says its failures through that leaf; the kernel's mount table,
        # read; and the world file a test hands the prober with the line
        # every file it is handed is written in. Leaves but the journal's.
        "atomos-error:"
        "atomos-journal: atomos-error"
        "atomos-mounts:"
        "atomos-test-world:"
        # A directory taken away whole (§5d rule 41): the command line's kept
        # versions and test runs, and the oracles' tree. A leaf.
        "atomos-removal:"
        # The one dependency model's engine (decision 0159): the order, its
        # cycles, closures and the structure function, pure. A leaf the
        # registry orders its modules with and the modules' build script
        # closes their reach and their foundation with.
        "atomos-graph:"
        # The composition model's vocabulary and record (decision 0264, as
        # 0275 amends it): what an image is made of, kept as a graph on the
        # engine, its digest taken through the one cryptography crate. A
        # leaf of the build side, which every deriver, check and bill of
        # materials of the composition will read.
        "atomos-composition: atomos-graph atomos-cryptography"
        # The one CRC-32 (§5d rule 28): the IEEE and Castagnoli polynomials
        # from tables made at compile time. A leaf, so that a GPT's, a PNG's,
        # a ZIP's and btrfs's checksums are one code below any edge.
        "atomos-crc:"
        # The one reader of a PNG's framing (decision 0251): the signature
        # and the chunks, each held to its bounds and its CRC-32. Below every
        # reader and writer of a PNG -- the Image Viewer's metadata, the
        # manual's pictures, an OpenRaster project's layers -- and above the
        # one CRC-32 alone.
        "atomos-png: atomos-crc"
        # The decisions of atomos's own replication (decision 0127): the
        # fencing token, the Lease's belief, whom a copy is pulled from, the
        # snapshots' grid. A leaf, which decides and does nothing.
        "atomos-replication:"
        # PostgreSQL's protocol and atomos's own lexer of its SQL (decision
        # 0158): a leaf, which reads and writes and does no input or output.
        "atomos-pgwire:"
        # The pooler's engine (decision 0158): sessions and connections, the
        # state carried between them, the fence; bytes in, actions out.
        "atomos-pooler: atomos-pgwire atomos-error atomos-secret"
        # What an image needs of a machine's hardware and what a machine has,
        # read from its kernel, and the one comparison of the two (Q-318):
        # the build derives the one, the installer, the updater and doctor
        # hold a machine to it. A leaf, depending on nothing of this project.
        "atomos-hardware:"
        # What the build scripts share (§5d rule 8): only ever a build
        # dependency, of atomos-engine, atomos-modules and atomos-scan; its
        # closures on the one dependency model's engine (decision 0159),
        # over the workspace as atomos-cargo reads it.
        "atomos-epoch: atomos-cargo atomos-graph atomos-error"
        # Cargo's files read -- a manifest, the lock, the resolved features
        # -- the resolved features written, and FNV-1a (R9-4): a leaf, which
        # the cache epochs' crate and the CI's driver both read with.
        "atomos-cargo:"
        # What every program says to --version (decision 0068): a leaf, so
        # that every program may say it; its build script alone reads the
        # revision the tooling states, through atomos-revision -- only ever a
        # build dependency, and a leaf -- and says the error it stops on as
        # every program does, through atomos-error (§5d rule 39).
        "atomos-version: atomos-revision atomos-error"
        "atomos-revision:"
        # The one place atomos's own code chooses cryptography (decision
        # 0074): a leaf every crate but PID 1 may reach, and which reaches
        # nothing of this project but atomos-error, the leaf whose one form
        # it says an OpenSSL error in (§5d rule 39) -- atomos-init stays free
        # of OpenSSL -- and atomos-secret, whose box every secret it makes,
        # takes or hands back is held in.
        "atomos-cryptography: atomos-error atomos-secret"
        # A secret in memory, the one way (decision 0156, amended
        # 2026-12-22): the box every crate holds its secrets in, and the one
        # reader of a credential systemd hands a service. A leaf, on nothing
        # of this project and no OpenSSL, so that every crate reaches it --
        # PID 1's system calls and the programs that link no OpenSSL among
        # them.
        "atomos-secret:"
        # The atomos Desktop (decision 0103): a family nothing else of atomos
        # depends on. GNU gettext's catalogues, a file format both a test and
        # the build write: a leaf. The C library's message domains bound, the
        # third unsafe exception crate (§3, decision 0120): a leaf. The kit
        # every app is built on: the identity its about dialog shows, an
        # error said whole (§5d rule 39), the app's domain bound, and the
        # one message type its key tables and its own messages are named by
        # (rule 28), the catalogues' leaf. An
        # app's model depends on no GTK and nothing of this project but the
        # catalogues' leaf, whose printf filler is the desktop's one (rules
        # R9.2), and the kernel's interface; its program on its model, the kit and the same leaves. The harness,
        # atomos-desktop-testkit, is on no line's right-hand side: it is only
        # ever a development dependency (§5d rule 3); it is built on the
        # harness of atomos-testkit, whose timeouts it waits by, says the
        # errors its checks find whole, as the kit does, and holds an app
        # to the kit's program: its common keys, widths and smallest size.
        "atomos-gettext:"
        "atomos-textdomain:"
        # The desktop's one motion, its duration and curves, which the kit
        # and the compositor both move by (decision 0257): a leaf.
        "atomos-motion:"
        "atomos-desktop-kit: atomos-gettext atomos-journal atomos-motion atomos-textdomain atomos-version atomos-error"
        "atomos-desktop-testkit: atomos-desktop-kit atomos-gettext atomos-testkit atomos-error"
        # The Calculator's numbers: GMP, MPFR and MPC behind the fourth
        # unsafe exception crate (§3, decision 0131), a leaf, which the
        # Calculator's model alone depends on.
        "atomos-multiprecision:"
        # Giac, Debian's computer algebra, behind the fifth unsafe exception
        # crate (§3, decision 0204), a leaf: only the helper process that
        # runs it links it, and the model's tests (a development dependency).
        "atomos-giac:"
        # The Calculator's model: its history's search by the desktop's one
        # matching (decision 0205).
        "atomos-calculator-model: atomos-gettext atomos-matching atomos-multiprecision"
        "atomos-calculator: atomos-calculator-model atomos-desktop-kit atomos-gettext atomos-journal atomos-version atomos-error"
        # The desktop's places, libgweather's table, its reader and its
        # search (decisions 0108 and 0206), the search by the desktop's one
        # matching (decision 0205): which the Clocks', the Weather's and
        # their programs read as one table.
        "atomos-places: atomos-matching"
        "atomos-clocks-model: atomos-gettext atomos-places"
        "atomos-clocks-interface: atomos-clocks-model atomos-gettext"
        "atomos-clocks-alarms: atomos-clocks-interface atomos-clocks-model atomos-gettext atomos-journal atomos-syscall atomos-textdomain atomos-version atomos-error atomos-syscall-process atomos-shell-interface atomos-shell-model"
        "atomos-clocks: atomos-clocks-interface atomos-clocks-model atomos-desktop-kit atomos-gettext atomos-journal atomos-places atomos-version atomos-syscall atomos-error atomos-syscall-process atomos-shell-interface atomos-shell-model"
        # The Weather (decision 0206): its model reads the forecast
        # service's answer and the places; the program asks the service
        # over atomos's own Varlink, the protocol of the system layer the
        # service belongs to.
        "atomos-weather-model: atomos-gettext atomos-matching atomos-places"
        "atomos-weather: atomos-weather-model atomos-desktop-kit atomos-error atomos-gettext atomos-journal atomos-places atomos-shell-interface atomos-shell-model atomos-varlink atomos-version"
        # The Sound Recorder: its search by the desktop's one matching
        # (decision 0205).
        "atomos-sound-recorder-model: atomos-gettext atomos-matching"
        "atomos-sound-recorder: atomos-desktop-kit atomos-gettext atomos-journal atomos-sound-recorder-model atomos-version atomos-error"
        # The Image Viewer's model (M22.27 extended by the editor research):
        # GTK-free, as every model is; a PNG's chunks walked by the one
        # reader of its framing.
        "atomos-image-viewer-model: atomos-png"
        # The image editor's project file, OpenRaster (roadmap M22.119):
        # its ZIP the one ZIP's (decision 0135), its PNG chunks walked by
        # the one reader of a PNG's framing (decision 0251) and a layer's
        # rendered pixels summed by the one cryptography's SHA-256 (decision
        # 0074), its documents read by the one XML reader. Apache-2.0 and
        # GTK-free, so that the Image Viewer's model and its sandboxed
        # reader both may depend on it.
        "atomos-openraster: atomos-archive atomos-cryptography atomos-png atomos-xml"
        # The decode helper (decision 0247): the client on the helpers'
        # launcher, which starts it, on the one metadata reader, which reads
        # again the record it hands over (decision 0233), and on the
        # kernel's interface, which checks a frame's sealed memory; the
        # helper on the client's protocol, which it answers, on the same
        # reader, which it runs, and on the confinement it lays.
        "atomos-picture: atomos-confinement atomos-image-viewer-model atomos-syscall atomos-syscall-process"
        "atomos-picture-loader: atomos-confinement atomos-image-viewer-model atomos-picture atomos-syscall"
        # The tar and ZIP formats, read and written by atomos itself
        # (decision 0135): a leaf, depending on nothing of this project, so
        # that every reader of an archive -- the Archive Manager's model,
        # the build's, the scan's -- is the one reader under one set of
        # bounds.
        "atomos-archive:"
        "atomos-archive-manager-model: atomos-syscall atomos-archive atomos-matching atomos-syscall-process"
        "atomos-archive-manager: atomos-archive-manager-model atomos-desktop-kit atomos-gettext atomos-journal atomos-version atomos-error"
        # The compositor (decision 0112): Mesa behind the graphics exception
        # crate, on the kernel's interface alone, which asks a client's
        # DMA-BUF what it is and how long before EGL imports it (decision
        # 0113, amended 2026-12-22); its event loop, calloop adopted, on
        # the kernel's interface (decision 0149); the Wayland protocol,
        # Smithay's frontend adopted, whose listening socket is a source of
        # the loop and says a refused connection as the journal's accepting
        # does, and draws its activation tokens from the one place atomos
        # draws randomness (Q-204); and the program on them, GPL as it ports Mutter, which
        # nothing else depends on, speaking to logind over the system bus
        # through atomos-dbus (decision 0150).
        "atomos-graphics: atomos-syscall"
        "atomos-event-loop: atomos-syscall atomos-syscall-process"
        "atomos-wayland: atomos-cryptography atomos-event-loop atomos-journal atomos-syscall atomos-error atomos-syscall-process atomos-wayland-protocols"
        "atomos-compositor: atomos-event-loop atomos-graphics atomos-journal atomos-motion atomos-wayland atomos-wayland-protocols atomos-syscall atomos-dbus atomos-error atomos-syscall-process atomos-peer"
        # The Wayland protocols' code, checked in (roadmap M22.74): the
        # generator adopted from wayland-scanner, its pins read as every
        # YAML file of the project is and their XML held to its SHA-256;
        # and the generated code, on nothing of this project, whose test
        # alone holds it to the generator.
        "atomos-wayland-scanner: atomos-cryptography atomos-yaml"
        "atomos-wayland-protocols:"
        # The shell (Q-641): its model on the catalogues' leaf alone, its
        # program -- GPL as it ports gnome-shell -- on the kit, the kernel's
        # interface (the sockets the compositor hands it, the clock's
        # timer) and the model; the protocol it speaks, atomos_shell_v1, as
        # its client side is generated and checked in with every protocol's
        # (roadmap M22.74).
        "atomos-shell-model: atomos-gettext"
        "atomos-shell-interface: atomos-shell-model"
        "atomos-shell: atomos-shell-model atomos-shell-interface atomos-desktop-kit atomos-gettext atomos-error atomos-journal atomos-syscall atomos-syscall-process atomos-version atomos-wayland-protocols"
        "atomos-notifications: atomos-dbus atomos-event-loop atomos-error atomos-journal atomos-syscall-process atomos-version"
        # A bill of materials held to CycloneDX's own JSON Schema (decision
        # 0119): on no line's right-hand side, so that it is only ever a
        # development dependency -- atomos-engine's tests hold every bill a
        # build writes to it -- and depending on nothing of this project.
        "atomos-cyclonedx:"
        # The Text Editor: the model on nothing of this project, the program
        # GPL as it ports GNOME Text Editor, on the desktop kit, and on the
        # kernel's interface, which opens an .editorconfig file without waiting.
        "atomos-text-editor-model: atomos-matching"
        "atomos-text-editor: atomos-text-editor-model atomos-desktop-kit atomos-gettext atomos-journal atomos-matching atomos-syscall atomos-version atomos-error atomos-syscall-process"
        # How every list, filter and search of the desktop matches what a
        # person types (decision 0205): a leaf, which decides and does
        # nothing, Apache-2.0, so that the shell, Files, the search service
        # and every app's model match by one folding and one score. The
        # central search's names index, on it, on the kernel's interface --
        # file handles, a file system's identifier, fanotify's events, and
        # the error number they fail with -- and on the feed's protocol, the
        # client side of the privileged step's library. The privileged step
        # itself, on the kernel's interface, the kernel's mount table, by
        # which it judges a home and the datasets beneath it, Varlink, which
        # it speaks, atomos-peer, which names who connected, and the leaves every program says its version, its
        # journal's priority and its errors through -- and on nothing of the
        # session's.
        "atomos-matching:"
        # The one password policy (decision 0270): SHA-256 of its list from
        # the policy's crate, the folding of names from atomos-matching; its
        # judgement and its list decide and do nothing, its throttle writes
        # the one file it is given, and both sides ask it.
        "atomos-password-policy: atomos-cryptography atomos-matching atomos-secret"
        "atomos-search: atomos-matching atomos-search-feed atomos-syscall atomos-syscall-process"
        "atomos-search-feed: atomos-error atomos-journal atomos-mounts atomos-peer atomos-syscall atomos-syscall-process atomos-varlink atomos-version"
        # The System Monitor: the model reads the kernel's files under /proc
        # and the mount table through the one parser of each, and signals a
        # process through its pidfd, so it alone stands on the kernel's
        # interface; its search by the desktop's one matching (decision
        # 0205); the program on its model and the desktop kit, GPL as it
        # ports GNOME System Monitor.
        "atomos-system-monitor-model: atomos-gettext atomos-matching atomos-mounts atomos-syscall atomos-syscall-process"
        "atomos-system-monitor: atomos-system-monitor-model atomos-desktop-kit atomos-gettext atomos-journal atomos-version atomos-error"
        # The `PulseAudio` native protocol (decision 0241): a client's
        # packets written and read without a socket, each event loop's
        # connection its user's own. A leaf, Apache-licensed as it ports no
        # code, below the Settings' Sound page and the shell's volume.
        "atomos-pulseaudio:"
        # The Settings (decision 0217): the model on the catalogues' leaf, the
        # `PulseAudio` protocol's (decision 0241) and the desktop's one matching,
        # by which its search folds (decision 0205); the program on its model,
        # the kit and the same leaves, on the Varlink message, which it speaks
        # with the system services that own its settings -- the power service and
        # the Network Manager -- over GIO's sockets on the main loop, and on the
        # kernel's interface, which opens the person's picture and asks what was
        # opened.
        "atomos-system-settings-model: atomos-gettext atomos-matching atomos-pulseaudio"
        "atomos-system-settings: atomos-desktop-kit atomos-error atomos-gettext atomos-journal atomos-pulseaudio atomos-syscall atomos-syscall-process atomos-system-settings-model atomos-varlink atomos-version"
        # Files: the model on the kernel's interface, which its operations
        # write through, and on the helpers' launcher, which starts the one
        # helper it allows -- the thumbnailer, which decodes an image it
        # must not trust (decision 0139), and on the desktop's one matching,
        # by which its search folds (decision 0205); the helper on the model, whose
        # protocol it speaks, and on the confinement it lays; the program
        # GPL as it ports GNOME Files, on the desktop kit.
        "atomos-files-model: atomos-confinement atomos-gettext atomos-matching atomos-mounts atomos-syscall atomos-syscall-process"
        "atomos-files-thumbnailer: atomos-confinement atomos-files-model"
        "atomos-files: atomos-error atomos-files-model atomos-desktop-kit atomos-gettext atomos-journal atomos-version"
        # The Console (roadmap M22.24): the model on nothing of this
        # project; the host's service, which starts the person's shell
        # outside the app's sandbox, on the model, the D-Bus client of the
        # programs without GLib (decision 0150), the journal and the
        # kernel's interface, which opens the pseudo-terminal, and the name
        # of a shell's unit, defined in atomos-peer beside the reader the
        # portal tells a terminal's shell by (decision 0227); and the
        # program on the model and the kit -- never on the service, which
        # it reaches over the session bus.
        "atomos-console-model:"
        "atomos-console-host: atomos-console-model atomos-dbus atomos-error atomos-journal atomos-peer atomos-syscall atomos-syscall-process"
        "atomos-console: atomos-console-model atomos-desktop-kit atomos-error atomos-gettext atomos-journal atomos-syscall atomos-version"
        # The Camera: the model on the desktop's message type alone, the
        # program GPL as it ports GNOME Camera, on the desktop kit.
        "atomos-camera-model: atomos-gettext"
        "atomos-camera: atomos-camera-model atomos-desktop-kit atomos-error atomos-gettext atomos-journal atomos-version"
        # The polkit agent (decision 0244): the model on the desktop's
        # message type alone; the program GPL as it ports GNOME Shell's
        # agent, on the desktop kit, the peer's session (decision 0216), the
        # journal and the kernel's interface for its own user and signals.
        "atomos-polkit-agent-model: atomos-gettext atomos-secret"
        "atomos-polkit-agent: atomos-desktop-kit atomos-error atomos-gettext atomos-journal atomos-peer atomos-polkit-agent-model atomos-syscall atomos-syscall-process atomos-secret"
        # The Document Scanner (M22.25, decision 0246): the model on the
        # desktop's message type alone (R3.1); the scan service's client
        # apart, on the model's records and the Varlink it speaks with the
        # service (decision 0224), as the Clocks' interface stands apart
        # from theirs; the program GPL as it ports GNOME Document Scanner,
        # on both and the kit.
        "atomos-document-scanner-model: atomos-gettext"
        "atomos-scanner-interface: atomos-document-scanner-model atomos-varlink"
        "atomos-document-scanner: atomos-desktop-kit atomos-document-scanner-model atomos-error atomos-gettext atomos-journal atomos-scanner-interface atomos-version"
    )
    # The edges as Cargo reads them (D6): a dependency renamed with
    # `package =`, one under [target.'cfg(...)'.dependencies], one inherited
    # from the workspace, each by the crate it is -- which an awk reading
    # [dependencies] for lines that begin `atomos-` passed. Every edge a
    # manifest declares, optional ones included; the development
    # dependencies apart, which are in no build (§5).
    have_python "the dependency direction" || return
    local metadata edges
    if ! metadata="$(cd "$REPO_ROOT" && cargo metadata --format-version 1 --no-deps --offline 2>&1)"; then
        fail "the dependency direction: cargo metadata could not read the workspace: ${metadata:0:400}"
        return
    fi
    if ! edges="$(python3 -I -c '
import json, sys

metadata = json.load(sys.stdin)
members = {package["name"] for package in metadata["packages"]}
for package in sorted(metadata["packages"], key=lambda package: package["name"]):
    print("crate", package["name"], package["manifest_path"], sep="\t")
    for dependency in package["dependencies"]:
        if dependency["name"] in members and dependency["kind"] != "dev":
            print("edge", package["name"], dependency["kind"] or "normal", dependency["name"], sep="\t")
' <<<"$metadata")"; then
        fail "the dependency direction: Cargo's metadata could not be read; python's error is above"
        return
    fi
    local record crate manifest kind dep allowed found entry
    while IFS=$'\t' read -r record crate manifest; do
        [ "$record" = crate ] || continue
        found=0
        crates_seen=$((crates_seen + 1))
        for entry in "${allowed_table[@]}"; do
            if [ "${entry%%:*}" = "$crate" ]; then allowed="${entry#*: }"; found=1; break; fi
        done
        if [ "$found" -eq 0 ]; then
            fail "$(rel "$manifest") declares crate \"$crate\", not one of the crates in §5"
            action "either rename it or amend §5 and this table together"
            continue
        fi
        while IFS=$'\t' read -r _ _ kind dep; do
            [ -z "$dep" ] && continue
            edges_seen=$((edges_seen + 1))
            # What a build script alone may use is never linked into what is
            # built: atomos-revision (decision 0068) only ever under
            # [build-dependencies]. atomos-epoch's rule is its purpose, held
            # by check_epoch_unshipped (decision 0252).
            case " $build_only " in
                *" $dep "*)
                    if [ "$kind" != "build" ]; then
                        fail "$crate depends on $dep under [dependencies], and $dep is only ever a build dependency"
                        action "list it under [build-dependencies], for the build script that reads it"
                    fi ;;
            esac
            case " $allowed " in
                *" $dep "*) ;;
                *) fail "$crate depends on $dep, which §5 does not permit"
                   case "$dep" in
                       atomos-testkit) action "list it under [dev-dependencies]: the harness is in no build (§5d rule 3), and what the product needs from it moves into the product" ;;
                       *) action "invert the dependency, or move the shared type down into a crate both may see" ;;
                   esac ;;
            esac
        done < <(grep -P "^edge\t\Q$crate\E\t" <<<"$edges" | sort -u)
    done <<<"$edges"
    if [ "$crates_seen" -ne ${#allowed_table[@]} ]; then
        fail "§5 names ${#allowed_table[@]} crates and the workspace has $crates_seen"
        action "the table here and the members in Cargo.toml are two halves of one statement; change both"
    fi
    # Normal and build dependencies only: a development dependency is in no
    # build, and may reach what its tests need (§5).
    note "$crates_seen crates, $edges_seen internal edge(s) a build links, all permitted by §5; development dependencies are in no build and not held to it"
}

# The direction's breakers: an edge §5 does not permit, renamed with
# `package =`, and declared for a target alone (D6). A workspace of two of
# the table's leaves, under this repository's toolchain: the catalogues'
# reader, which depends on no crate of atomos, made to depend on the
# message domains' binder.
direction_breakers_workspace() {
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$1/"
    printf '[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n' >"$1/Cargo.toml"
    local crate
    for crate in atomos-gettext atomos-textdomain; do
        mkdir -p "$1/crates/$crate/src"
        : >"$1/crates/$crate/src/lib.rs"
        printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2024"\n' "$crate" \
            >"$1/crates/$crate/Cargo.toml"
    done
}
breaker_direction_renamed() {
    direction_breakers_workspace "$1"
    printf '\n[dependencies]\ndomains = { package = "atomos-textdomain", path = "../atomos-textdomain" }\n' \
        >>"$1/crates/atomos-gettext/Cargo.toml"
    check_dependency_direction
}
breaker_direction_target() {
    direction_breakers_workspace "$1"
    printf '\n[target.%s.dependencies]\natomos-textdomain = { path = "../atomos-textdomain" }\n' "'cfg(unix)'" \
        >>"$1/crates/atomos-gettext/Cargo.toml"
    check_dependency_direction
}

# §5, decision 0252: atomos-epoch is never linked into anything shipped --
# what the build scripts share to work out a cache epoch, and the
# workspace's one reader of a lock, which the CI's driver, shipping
# nothing, reads a fold's locks with. The programs a release ships, the
# Debian package's and the atomos Desktop's (ci/release-flags.sh), and
# every crate of the workspace they link, following normal dependencies
# alone: none is atomos-epoch. A build script's dependencies are linked
# into the build script, never into the program.
check_epoch_unshipped() {
    ask_breakers check_epoch_unshipped || return
    have_python "the crates a release links" || return
    # shellcheck source=ci/release-flags.sh
    . "$PIPELINE_ROOT/ci/release-flags.sh"
    local shipped metadata said
    if ! shipped="$(release_programs "$REPO_ROOT")"; then
        fail "the crates a release links: the programs a release ships could not be read from crates/atomos-cli/Cargo.toml"
        return
    fi
    shipped+=$'\n'"$(release_desktop_programs)"
    if ! metadata="$(cd "$REPO_ROOT" && cargo metadata --format-version 1 --no-deps --offline 2>&1)"; then
        fail "the crates a release links: cargo metadata could not read the workspace: ${metadata:0:400}"
        return
    fi
    if ! said="$(SHIPPED="$shipped" python3 -I -c '
import json, os, sys

metadata = json.load(sys.stdin)
members = {package["name"]: package for package in metadata["packages"]}
roots = sorted({line.split()[0] for line in os.environ["SHIPPED"].splitlines()
                if line.split() and line.split()[0] in members})
print("NOTE", len(roots))
for root in roots:
    # The first way to each crate the program links, breadth first.
    way = {root: [root]}
    queue = [root]
    while queue:
        crate = queue.pop(0)
        for dependency in members[crate]["dependencies"]:
            name = dependency["name"]
            if name in members and dependency["kind"] is None and name not in way:
                way[name] = way[crate] + [name]
                queue.append(name)
    if "atomos-epoch" in way:
        print("FAIL", root, " -> ".join(way["atomos-epoch"]), sep="\t")
' <<<"$metadata")"; then
        fail "the crates a release links: Cargo's metadata could not be read; python's error is above"
        return
    fi
    local record root way roots=0
    while IFS=$'\t' read -r record root way; do
        case "$record" in
            NOTE*) roots="${record#NOTE }" ;;
            FAIL)
                fail "$root, a program a release ships, links atomos-epoch ($way)"
                action "atomos-epoch is never linked into anything shipped (decision 0252): take it as a build dependency, for the build script that reads it" ;;
        esac
    done <<<"$said"
    note "$roots program(s) a release ships, none linking atomos-epoch"
}

# Its breaker: a workspace whose command line, a program the Debian package
# ships, links atomos-epoch through a crate between.
breaker_epoch_shipped() {
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$1/"
    printf '[workspace]\nmembers = ["crates/*"]\nresolver = "3"\n' >"$1/Cargo.toml"
    local crate
    for crate in atomos-cli atomos-tool atomos-epoch; do
        mkdir -p "$1/crates/$crate/src"
        printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2024"\n' "$crate" \
            >"$1/crates/$crate/Cargo.toml"
    done
    : >"$1/crates/atomos-tool/src/lib.rs"
    : >"$1/crates/atomos-epoch/src/lib.rs"
    printf 'fn main() {}\n' >"$1/crates/atomos-cli/src/main.rs"
    printf '\n[dependencies]\natomos-tool = { path = "../atomos-tool" }\n\n[package.metadata.deb]\nassets = [["target/release/atomos-cli", "usr/lib/atomos/", "755"]]\n' \
        >>"$1/crates/atomos-cli/Cargo.toml"
    printf '\n[dependencies]\natomos-epoch = { path = "../atomos-epoch" }\n' >>"$1/crates/atomos-tool/Cargo.toml"
    check_epoch_unshipped
}

# §4 ("The one cryptography crate"), decision 0074: atomos-cryptography is
# the one crate that chooses cryptography. ci/cryptography.py holds the rule
# on what Cargo resolved for both workspaces with every feature on -- every
# edge into a cryptography crate, under whatever name, section, target or
# feature, and through whatever crate pulled it in -- and on every Rust file
# of a crate that has such an edge, read as tokens: each is a row of
# ci/cryptography-dependents.tsv in the narrowest scope that admits it, every
# cryptography crate of either lock is a row of ci/cryptography-crates.tsv,
# and the policy hands none of OpenSSL's types on. A row of atomos's own
# code that the affected stage's base has not fails: the list only shrinks.
# It asks itself fixed cases and a breaker for each way around first.
check_cryptography_dependents() {
    have_python "the cryptography dependents" || return
    local scratch said status=0
    scratch="$(mktemp -d)"
    if ! (cd "$REPO_ROOT" && cargo metadata --format-version 1 --locked --offline --all-features >"$scratch/metadata.json" 2>"$scratch/error") \
        || ! (cd "$REPO_ROOT/fuzz" && cargo metadata --format-version 1 --locked --offline --all-features >"$scratch/fuzz.json" 2>>"$scratch/error"); then
        fail "the cryptography dependents: cargo metadata could not say what is resolved: $(head -c 400 "$scratch/error")"
        rm -r "$scratch"
        return
    fi
    local base=()
    if git -C "$REPO_ROOT" show "$(affected_base):ci/cryptography-dependents.tsv" >"$scratch/base.tsv" 2>/dev/null; then
        base=("$scratch/base.tsv")
    else
        note "the affected stage's base has no ci/cryptography-dependents.tsv: no row is new against it"
    fi
    said="$(python3 -I "$REPO_ROOT/ci/cryptography.py" dependents "$REPO_ROOT" "$scratch/metadata.json" "$scratch/fuzz.json" "${base[@]}")" || status=$?
    rm -r "$scratch"
    if [ "$status" -eq 2 ]; then
        fail "the cryptography dependents: ci/cryptography.py could not read what it checks; its error is above"
        return
    fi
    if [ "$status" -ne 0 ]; then
        local where why
        while IFS=$'\t' read -r where why; do
            [ -z "$where" ] && continue
            if [ "$where" = FAIL ]; then
                fail "the cryptography dependents: $why"
                action "ci/cryptography.py's fixed cases and breakers say what it must answer; mend the rule, not the case"
                continue
            fi
            fail "$where: $why"
        done <<<"$said"
        action "atomos-cryptography holds what a crate asks for (decision 0074); what moves there later is a row of ci/cryptography-dependents.tsv with the item that moves it"
        return
    fi
    local rows crates
    rows="$(grep -cvE '^(#|$)' "$REPO_ROOT/ci/cryptography-dependents.tsv")"
    crates="$(grep -cvE '^(#|$)' "$REPO_ROOT/ci/cryptography-crates.tsv")"
    note "cryptography is atomos-cryptography's alone, but for the $rows row(s) of ci/cryptography-dependents.tsv, each with what ends it; $crates cryptography crate(s) in the locks, each with its kind"
}

# The sweep of the build directories (sweep_build_directories) runs before
# any stage, where a finding fails nothing; its planted directories are held
# here: units superseded and alternatives, each field of a slot, the grace
# from the last use, a dependency's, a stopped build's, rustdoc's unit of two
# fingerprints, incremental states with their units, links, cargo 1.99's
# layout, a directory a build holds, a run going, a cargo command or a
# program of the build directory running, a clock that jumped, the bound.
check_build_sweep() {
    have_python "the build directories' sweep" || return
    local said status=0
    said="$(timeout 300 python3 -I "$REPO_ROOT/ci/build-sweep.py" check)" || status=$?
    said_by_planted_cases "the build directories' sweep" ci/build-sweep.py "$status" "$said" \
        "ci/build-sweep.py's breakers say what it must remove and keep; mend the rule, not the case"
}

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

# How a step's test programs run side by side (decision 0144): before any
# step relies on it, ci/test-programs.py runs planted programs and holds
# itself to what it must do -- every program run as recorded and said in
# cargo's order, a failure said by name, a program past its deadline ended
# with its group and named, the slowest first and one never timed before
# them, no more at once than the machine's cores and a program's measured
# need leave room for, the oracle groups' arguments taken over exactly, what
# cargo hands its runner noted whole, and a signal ending every group.
check_test_programs() {
    ask_breakers check_test_programs || return
    have_python "the test programs' runner" || return
    local runner="$REPO_ROOT/ci/test-programs.py" said status=0
    [ -f "$runner" ] || { missing ci/test-programs.py check_test_programs; return; }
    said="$(timeout 300 python3 -I "$runner" check)" || status=$?
    said_by_planted_cases "the test programs' runner" "ci/test-programs.py check" "$status" "$said" \
        "ci/test-programs.py's breakers say what it must do; mend the runner, not the case"
}

# check_test_programs's breakers: a runner whose planted steps find a rule
# broken, one that passes saying nothing, and none at all.
breaker_test_programs_broken() {
    mkdir -p "$1/ci"
    printf 'print("FAIL\\tthe planted rule is broken")\nraise SystemExit(1)\n' >"$1/ci/test-programs.py"
    check_test_programs
}
breaker_test_programs_silent() {
    mkdir -p "$1/ci"
    printf 'raise SystemExit(0)\n' >"$1/ci/test-programs.py"
    check_test_programs
}
breaker_test_programs_moved() {
    check_test_programs
}

check_processor_target() {
    # §5: everything this workspace compiles assumes x86-64-v3, Rust and C
    # alike. One file says so; this keeps it saying so.
    local config="$REPO_ROOT/.cargo/config.toml"
    if [ ! -f "$config" ]; then
        fail ".cargo/config.toml is gone, so nothing says which processor the code assumes (§5)"
        return
    fi
    local target missing=0
    for target in x86_64-unknown-linux-gnu; do
        if ! awk -v section="[target.$target]" '
                $0 == section { inside = 1; next }
                /^\[/ { inside = 0 }
                inside && /target-cpu=x86-64-v3/ { found = 1 }
                END { exit !found }' "$config"; then
            fail ".cargo/config.toml does not give $target target-cpu=x86-64-v3 (§5)"
            missing=1
        fi
        if ! grep -qE "^CFLAGS_${target//-/_}[[:space:]]*=.*-march=x86-64-v3" "$config"; then
            fail ".cargo/config.toml does not compile $target's C with -march=x86-64-v3 (§5)"
            missing=1
        fi
    done
    [ "$missing" -eq 0 ] && note "Rust and C assume x86-64-v3 for both targets"
}

check_cache_epoch() {
    # §13: a behavioural change to a module must not be served from the cache.
    #
    # This used to look for a hand-raised number and never once fired: it
    # compared against a path that has never existed
    # (crates/atomos-modules/src/modules) and a range that is always empty on a
    # repository with one branch and no remote. The number is now computed at
    # compile time from each module's source, the modules it calls, the crates
    # underneath and the package version -- see crates/atomos-modules/build.rs
    # -- so the mistake it was watching for cannot be made.
    #
    # What is left to enforce is that the mechanism stays the mechanism: no
    # module may answer with a literal, because a literal is a number somebody
    # then has to remember. That is a property of the source and is checked
    # here, on every run, rather than against a base revision.
    local generator="crates/atomos-modules/build.rs"
    if [ ! -f "$REPO_ROOT/$generator" ]; then
        fail "$generator is gone, so nothing computes the cache epochs (§13)"
        action "a module's epoch is derived from its sources; without this it is a number again"
        return
    fi

    local checked=0
    while IFS= read -r module; do
        [ -z "$module" ] && continue
        local relpath; relpath="$(rel "$module")"
        grep -q 'fn cache_epoch' "$module" || continue
        checked=$((checked + 1))
        # The one accepted body, on the line after the signature.
        if ! grep -A 1 'fn cache_epoch' "$module" | grep 'crate::epochs::of(ID)' >/dev/null; then
            fail "$relpath answers cache_epoch with something other than its generated number (§13)"
            action "return crate::epochs::of(ID); a literal is a number somebody has to remember to change"
        fi
        # The same for whether a module installs packages (Q-082): a literal
        # "false" on a module that does install is the silent pin the state of
        # the archive exists to prevent.
        if ! grep -A 1 'fn installs_packages' "$module" | grep 'crate::epochs::installs(ID)' >/dev/null; then
            fail "$relpath does not answer installs_packages with the generated answer (Q-082)"
            action "return crate::epochs::installs(ID); whether a module installs is worked out from what it reaches"
        fi
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' | sort)

    note "$checked module(s) take their cache epoch and whether they install from their own sources"
}

# The breakers of the checks that read the modules' sources and the
# schema, each over a tree where what it reads moved away, as a move of
# folders once made them pass with "nothing yet" (D5, D8).
breaker_test_levels_moved() {
    check_test_levels
}
breaker_schema_words_moved() {
    check_schema_words
}
breaker_field_kinds_moved() {
    check_field_kinds
}
breaker_expectation_coverage_moved() {
    check_expectation_coverage
}
breaker_documented_schema_fields_moved() {
    check_documented_schema_fields
}

check_test_levels() {
    ask_breakers check_test_levels || return
    # §7's headline: no module without tests. This used to look for a directory
    # per module under crates/atomos-modules/src/modules, which has never
    # existed -- so it reported "no modules yet" while twenty of them sat in the
    # directory above, and it never once fired.
    #
    # What it checks now is the thing that is true of this layout: every module
    # is named by at least one test. Where the assertion has to reach -- L3, L4,
    # the running machine -- is enforced where the levels live: the derived
    # expectations, the daemon that answers them on a booted machine, and the
    # test in atomos-config that refuses a setting with no live claim.
    local module_src="$REPO_ROOT/crates/atomos-modules/src"
    local tests="$REPO_ROOT/crates/atomos-modules/tests"
    [ -d "$module_src" ] || { missing crates/atomos-modules/src "the test levels' check"; return; }

    local inspected=0
    while IFS= read -r module; do
        [ -z "$module" ] && continue
        local id; id="$(sed -nE 's/^pub const ID: &str = "([^"]+)".*/\1/p' "$module" | head -1)"
        [ -z "$id" ] && continue
        inspected=$((inspected + 1))
        # Named means the id as a string or the module by its Rust path -- not
        # the letters anywhere: `time` was "named" by every `timeout`.
        local stem; stem="$(basename "$module" .rs)"
        grep -rqF "\"$id\"" "$tests" 2>/dev/null && continue
        grep -rqE "atomos_modules::(\{[^}]*\b)?$stem\b" "$tests" 2>/dev/null && continue
        fail "module \"$id\" is named by no test (§7)"
        action "no module without tests; a module nothing names is one nothing exercises"
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' | sort)

    note "$inspected module(s), each named by at least one test"
}

# The baseline's table on the unit module's page, as `Directive=value` lines.
# A row may name several directives: with one value it is each one's, with as
# many values as directives they pair in order.
documented_baseline() {
    sed -n '/^Every unit gets these/,/^And these/p' "$1" \
        | grep -E '^\| `' | while IFS='|' read -r _ names values _; do
            local -a n v
            mapfile -t n < <(grep -oE '`[^`]+`' <<<"$names" | tr -d '`')
            mapfile -t v < <(grep -oE '`[^`]+`' <<<"$values" | tr -d '`')
            local i
            for i in "${!n[@]}"; do
                if [ "${#v[@]}" -eq 1 ]; then
                    printf '%s=%s\n' "${n[$i]}" "${v[0]}"
                else
                    printf '%s=%s\n' "${n[$i]}" "${v[$i]:-?}"
                fi
            done
        done | sort -u
}

check_hardening() {
    # §12: every service atomos writes carries the baseline. Units are rendered
    # in Rust, by one module (§5a), so that is what is held here: no other
    # source writes a [Service] section, and the one that does names every
    # directive of the baseline. Whether systemd then reads each of them is the
    # systemd oracle's question, in the mechanism stage.
    ask_breakers check_hardening || return
    local modules="$REPO_ROOT/crates/atomos-modules"
    [ -d "$modules" ] || { missing crates/atomos-modules "the §12 baseline's check"; return; }
    # The unit module is a directory: its mod.rs holds the baseline, and each
    # file of it writes units.
    local writer="crates/atomos-modules/src/systemd/mod.rs" writers="crates/atomos-modules/src/systemd/"
    # The others: the test daemon's, in a test image's own layer, which the
    # baseline would stop from answering what it is asked; and the claims'
    # breakers, which lay a drop-in over a unit on a machine under test for a
    # moment and take it away again (Q-230), all of them written in one place
    # -- no image carries one. The keyring's units and the updater's are the
    # unit module's since 2026-12-22 (roadmap M4.103), and the build writes
    # none.
    local excepted=("crates/atomos-engine/src/deliver.rs" "crates/atomos-config/src/expectations/mod.rs")
    # What the baseline is, as a reader is told: the table on the unit module's
    # page. The code is held to it and it to the code, so a directive leaves
    # the baseline only in a diff that says so on the page as well.
    local page="docs/modules/systemd-unit.md"

    local file relpath line
    while IFS= read -r line; do
        # What could not be read fails here, where a finding counts: the
        # reader runs in a process of its own, whose findings are lost.
        case "$line" in
            unread-grep\ *)
                fail "the unit writers could not be read: grep answered ${line#unread-grep } (§12)"
                continue ;;
            unread\ *)
                fail "$(rel "${line#unread }") could not be read as the build compiles it, so it is held a unit writer (§12)"
                action "a file the check cannot read is no file it may pass"
                continue ;;
        esac
        file="${line#writes }"
        relpath="$(rel "$file")"
        if [[ "$relpath" == "$writers"* ]] || [[ " ${excepted[*]} " == *" $relpath "* ]]; then
            continue
        fi
        fail "$relpath writes a unit's section itself (§5a, §12)"
        action "a unit goes through systemd::install, a packaged unit's conditions through systemd::condition"
    # Unit text, not the Rust type `&[Service]`: the header of any section a
    # unit file has, beside a quote or a written-out line break, or alone on
    # a line of a string that spans lines -- which, like [Socket] and
    # [Timer], went unseen before (D5). grep's own answer is read: 1 is
    # no file, anything above it a failure.
    done < <(unit_writers)

    # A switch, in what any crate builds: a field or a variable of the
    # configuration's, the units' or anyone's. Read as the build compiles
    # it: before, a comment was to be left out by a pattern that could not
    # match grep -rn's `path:line:` lines, and only atomos-modules was read
    # (D5).
    # The files that say it at all first, then each as the build reads it.
    local switching='(disable|skip|no)_hardening|hardening[[:space:]]*[:=][[:space:]]*(false|off)'
    local switches="" switch files status=0 candidates
    mapfile -t files < <(tracked_files 'crates/*/src/*.rs')
    if [ "${#files[@]}" -gt 0 ]; then
        candidates="$(grep -lE "$switching" -- "${files[@]}")" || status=$?
        [ "$status" -le 1 ] || fail "the switches to relax hardening could not be looked for: grep answered $status (§12)"
    fi
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        switch="$(production_code "$file" | grep -nE "$switching")"
        [ -n "$switch" ] && switches+="$(rel "$file"):${switch%%:*} "
    done <<<"${candidates:-}"
    if [ -n "$switches" ]; then
        fail "a switch to relax hardening exists (§12 allows no such flag, field or variable): $switches"
        action "remove it; the escape hatch is a low-level module, not an option"
    fi

    if [ ! -f "$REPO_ROOT/$writer" ]; then
        fail "$writer is gone, and with it the one place the §12 baseline is written"
        return
    fi
    if [ ! -f "$REPO_ROOT/$page" ]; then
        fail "$page is gone, and with it the statement of what the §12 baseline is"
        return
    fi
    local documented written
    documented="$(documented_baseline "$REPO_ROOT/$page")"
    written="$(sed -n '/^const BASELINE:/,/^];/p' "$REPO_ROOT/$writer" \
        | sed -nE 's/^[[:space:]]*\("([A-Za-z]+)", "([^"]*)"\),.*/\1=\2/p' | sort -u)"
    if [ -z "$documented" ] || [ -z "$written" ]; then
        fail "the baseline could not be read from $([ -z "$documented" ] && echo "$page" || echo "$writer")"
        action "the page keeps it in the table under \"Every unit gets these\"; the code in const BASELINE"
        return
    fi
    local pair
    while IFS= read -r pair; do
        fail "$writer's baseline does not write $pair, which $page says every unit gets (§12)"
        action "hardening is the default; a service that genuinely needs it relaxed is a named exception, not a missing line"
    done < <(comm -23 <(printf '%s\n' "$documented") <(printf '%s\n' "$written"))
    while IFS= read -r pair; do
        fail "$writer writes $pair into every unit, and $page does not say so (§8)"
        action "add it to the table, with why"
    done < <(comm -13 <(printf '%s\n' "$documented") <(printf '%s\n' "$written"))
    [ "$documented" = "$written" ] && \
        note "one unit writer, and its baseline is the $(wc -l <<<"$written") directives its page lists"
}

# The sources that write a unit file's section, a line each: `writes
# <path>`; `unread <path>` for a file that could not be read as the build
# compiles it, and `unread-grep <status>` where grep could not read them --
# both said to the caller, which fails them: this runs in a process of its
# own, where a finding of its own would be lost (fail closed).
unit_writers() {
    local header='\[(Unit|Service|Socket|Timer|Path|Mount|Automount|Swap|Slice|Scope|Install)\]'
    local pattern="(\"|\\\\n)${header}|${header}\\\\n|^[[:space:]]*${header}[[:space:]]*\$"
    local files candidates file status=0
    mapfile -t files < <(tracked_files 'crates/*/src/*.rs')
    [ "${#files[@]}" -gt 0 ] || return 0
    candidates="$(grep -lE "$pattern" -- "${files[@]}")" || status=$?
    [ "$status" -le 1 ] || printf 'unread-grep %s\n' "$status"
    # Read as the build compiles it: a test's text that reads a unit back
    # puts nothing in an image.
    local code
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        if ! code="$(production_code "$file")"; then
            printf 'unread %s\n' "$file"
            continue
        fi
        grep -qE "$pattern" <<<"$code" && printf 'writes %s\n' "$file"
    done <<<"$candidates"
    return 0
}

# The hardening check's breakers: a section alone on a line of a raw string,
# a socket unit, a switch behind a comment's line, and the modules moved.
breaker_hardening_lone_section() {
    mkdir -p "$1/crates/atomos-modules/src" "$1/crates/atomos-alpha/src"
    printf 'pub const UNIT: &str = r"\n' >"$1/crates/atomos-alpha/src/lib.rs"
    printf '[Unit]\nDescription=x\n";\n' >>"$1/crates/atomos-alpha/src/lib.rs"
    check_hardening
}
breaker_hardening_unreadable() {
    mkdir -p "$1/crates/atomos-modules/src" "$1/crates/atomos-alpha/src"
    printf 'pub const UNIT: &str = "[Service]\\nExecStart=/bin/true\\n";\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    # The build's reading of a file failing, as an unreadable file makes it.
    production_code() { return 2; }
    check_hardening
}
breaker_hardening_socket() {
    mkdir -p "$1/crates/atomos-modules/src" "$1/crates/atomos-alpha/src"
    printf 'pub const UNIT: &str = "[Socket]\\nListenStream=80\\n";\n' >"$1/crates/atomos-alpha/src/lib.rs"
    check_hardening
}
breaker_hardening_switch() {
    mkdir -p "$1/crates/atomos-modules/src" "$1/crates/atomos-config/src"
    printf '// a line before it\npub struct Service {\n    pub disable_hardening: bool,\n}\n' \
        >"$1/crates/atomos-config/src/lib.rs"
    check_hardening
}
breaker_hardening_moved() {
    mkdir -p "$1/crates/modules/src"
    check_hardening
}

# §8: a schema field that is not mentioned in the documentation breaks the
# build. A field nobody wrote about is a field nobody can use -- it exists, it
# validates, it does something, and the only way to find it is to read the
# source, which is exactly what the documentation is for.
#
# Mentioned is a low bar on purpose. Whether the mention is any good is a
# question for a reader; whether it exists at all is a question a script can
# answer, and the two failures are different sizes.
check_documented_schema_fields() {
    ask_breakers check_documented_schema_fields || return
    have_python "documented schema fields" || return
    local schema="$REPO_ROOT/crates/atomos-config/src/schema"
    local pages="$REPO_ROOT/docs/schema"
    [ -d "$schema" ] || { missing crates/atomos-config/src/schema "the documented schema fields' check"; return; }
    [ -d "$pages" ] || { missing docs/schema "the documented schema fields' check"; return; }

    local prose
    prose="$(cat "$pages"/*.md 2>/dev/null)"
    local documented=0
    while IFS= read -r field; do
        [ -z "$field" ] && continue
        # The leaf: the documentation writes `hostname` under a heading about
        # the system block rather than spelling out `hostname`.
        local leaf="${field##*.}"
        # A here-string rather than a pipe: `grep -q` stops at the first
        # match and closes the pipe, `printf` takes a SIGPIPE, and under
        # `pipefail` the whole pipeline then reports failure -- so every field
        # would read as undocumented, which is exactly what it did.
        if grep -qE "(^|[^a-z0-9_.])${leaf}([^a-z0-9_]|$)" <<<"$prose"; then
            documented=$((documented + 1))
            continue
        fi
        fail "schema field \"$field\" appears nowhere in docs/schema/ (§8)"
        action "write what it does and show it in an example; being in a table is not being shown"
    done < <(schema_fields "$schema")
    note "$documented schema field(s) appear in the documentation"
}

# Every field of every struct the schema deserialises, as the dotted path a
# configuration writes it under: `firewall.routes.to`, not `to`. Shared by the
# checks that ask different questions about the same list.
#
# The path is walked down through the field types, because a leaf alone is
# ambiguous: `to` was "covered" by `files.to` while nothing claimed anything
# about a route's destination.
#
# Walked from the files a user writes, each its entry point: a machine's
# file, read as `MachineFile` (atomos-config's project module), whose
# networks are what the machine has on the project's; and the project file,
# `Project`. What atomos assembles from them -- `Config`, a machine's
# `Network` -- is read from no text, has no `Deserialize`, and is not walked.
# Each path is the file's own, as that file writes it: `networks.range` is the
# project's, `networks.socket` a machine's, and a path both files write --
# `tests.on` -- is one row of each file's, never the two merged.
#
# A struct no entry point reaches fails the walk rather than being guessed
# at: a struct read from text that no entry point names is a file a user
# writes that nothing checks. The variables block, read on its own before
# the rest of a file can be rendered, is reached by both files' `variables`.
schema_fields() {
    local src
    src="$(dirname "$1")"
    python3 - "$1" "$src/project" <<'PYEOF'
import os, re, sys

FIELD = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?([a-z_][a-z0-9_]*)\s*:\s*([^=].*?),?\s*$")
RENAME = re.compile(r'#\[serde\([^)]*rename\s*=\s*"([^"]+)"')
SKIP = re.compile(r'#\[serde\([^\]]*\bskip(_deserializing)?\b')
DEFAULT = re.compile(r'#\[serde\([^\]]*\bdefault\b')
TEXT = re.compile(r'"(?:[^"\\]|\\.)*"')
# With SCHEMA_FIELDS_REQUIRED set, each line is the file, the path and
# whether the file has to write it, apart by tabs: `required` where serde
# has no default for it and its type is no Option, else `optional`. Without,
# each path once, whichever file writes it.
REQUIRED = bool(os.environ.get("SCHEMA_FIELDS_REQUIRED"))

# The files a user writes: each its struct, and what the table calls it.
ENTRIES = [
    ("MachineFile", "machine"),
    ("Project", "project"),
]
# Read on its own, before the file it is a block of can be rendered: the
# variables block, which both files reach as `variables`.
ALONE = {"JustTheBlock"}


def sources(path):
    """The Rust files at `path`: a file, or every file under a directory."""
    if os.path.isfile(path):
        yield path
    for dirpath, _, names in os.walk(path):
        for name in names:
            if name.endswith(".rs"):
                yield os.path.join(dirpath, name)


structs, parameters, required = {}, {}, {}
for root in sys.argv[1:]:
    for source in sources(root):
        try:
            text = open(source, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        # Only structs serde fills in are schema shapes. A value type with a
        # hand-written Deserialize -- or none at all -- has fields that never
        # appear in the YAML.
        for m in re.finditer(r"struct\s+(\w+)(<[^>]*>)?\s*\{(.*?)\n\}", text, re.S):
            # What is above the struct, back to the item before it, its
            # strings left out: an attribute's text may hold a brace.
            above = TEXT.sub('""', text[max(0, m.start() - 400):m.start()]).rsplit("}", 1)[-1]
            if not re.search(r"#\[derive\([^)]*\bDeserialize\b", above):
                continue
            # A type parameter with a default stands for its default where an
            # entry point does not say what it stands for.
            parameters[m.group(1)] = dict(re.findall(r"(\w+)\s*=\s*(\w+)", m.group(2) or ""))
            # A struct serde defaults as a whole has every field optional.
            whole = DEFAULT.search(above)
            fields, pending, skipped, defaulted = [], None, False, False
            for line in m.group(3).splitlines():
                if DEFAULT.search(line):
                    defaulted = True
                r = RENAME.search(line)
                if r:
                    pending = r.group(1)
                    continue
                # A field serde skips is never in the YAML: what the build
                # binds to a configuration, or records as it assembles one.
                if SKIP.search(line):
                    skipped = True
                    continue
                f = FIELD.match(line)
                if f:
                    if not skipped:
                        fields.append((pending or f.group(1), f.group(2)))
                        required[(m.group(1), pending or f.group(1))] = not (
                            whole or defaulted or f.group(2).startswith("Option<")
                        )
                    pending, skipped, defaulted = None, False, False
            structs[m.group(1)] = fields

rows, reached = [], set()


def walk(name, prefix, chain, given, file):
    reached.add(name)
    bound = {**parameters.get(name, {}), **given}
    for field, kind in structs.get(name, []):
        kind = re.sub(r"\b\w+\b", lambda w: bound.get(w.group(0), w.group(0)), kind)
        path = prefix + field
        rows.append((file, path, bool(required.get((name, field)))))
        # The schema struct a field holds, through whatever wraps it:
        # `Vec<Spanned<Route>>` is a list of routes.
        inner = [t for t in re.findall(r"[A-Z]\w*", kind) if t in structs and t not in chain]
        if inner:
            walk(inner[0], path + ".", chain | {inner[0]}, {}, file)


unread = False
for name, file in ENTRIES:
    if name not in structs:
        print(f"the entry point {name} is no struct serde fills in", file=sys.stderr)
        unread = True
        continue
    walk(name, "", {name}, {}, file)
for name in sorted(set(structs) - reached - ALONE):
    print(f"the struct {name} is read from text, and no file a user writes reaches it", file=sys.stderr)
    unread = True
if unread:
    sys.exit(1)

if REQUIRED:
    for file, path, needed in sorted(set(rows)):
        print(f"{file}\t{path}\t{'required' if needed else 'optional'}")
else:
    for path in sorted({path for _, path, _ in rows}):
        print(path)
PYEOF
}

# The rules' words (docs/schema/rules.md): every key of the schema is a
# whole English word in snake_case, and none is a word the glossary names as
# the one not to use -- `ip` where `address` is the word, a flag spelled
# `enable_` or `no_` where the property is named positively.
check_schema_words() {
    ask_breakers check_schema_words || return
    have_python "the schema's words" || return
    local schema="$REPO_ROOT/crates/atomos-config/src/schema"
    [ -d "$schema" ] || { missing crates/atomos-config/src/schema "the schema words' check"; return; }
    local refused
    refused="$(schema_fields "$schema" | python3 -c '
import re, sys
NOT = {"ip", "cmd", "exec", "src", "dst", "source_address", "interval", "period",
       "retention", "max_age", "max_size", "deadline", "egress", "ingress", "comment",
       "allowed_from", "expose", "account"}
for path in sys.stdin.read().split():
    for word in path.split("."):
        if not re.fullmatch(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", word):
            print(f"{path}: {word} is not a word in snake_case")
        elif word in NOT or re.match(r"(enable|disable|no|use)_", word):
            print(f"{path}: {word} is a word the rules name the one not to use")
')"
    if [ -n "$refused" ]; then
        while IFS= read -r line; do
            fail "schema field $line"
            action "take the glossary's word in docs/schema/rules.md#the-glossary, or name the property positively"
        done <<<"$refused"
        return
    fi
    note "every key of the schema is a word of the rules'"
}

# The rulebook's defaults (docs/schema/rules.md, "Defaults and absence"):
# every field of the schema is a row of docs/schema/fields.md with its kind
# and what its absence means, a required one says why, and only what cannot
# be guessed is required. ci/field-kinds.py asks itself its breakers first.
check_field_kinds() {
    ask_breakers check_field_kinds || return
    have_python "the fields' kinds" || return
    local schema="$REPO_ROOT/crates/atomos-config/src/schema"
    local table="$REPO_ROOT/docs/schema/fields.md"
    [ -d "$schema" ] || { missing crates/atomos-config/src/schema "the field kinds' check"; return; }
    local walk said status=0 kind why
    walk="$(SCHEMA_FIELDS_REQUIRED=1 schema_fields "$schema")" || {
        fail "the schema fields could not be listed"
        action "run the walk in schema_fields by hand to see why"
        return
    }
    said="$(python3 -I "$REPO_ROOT/ci/field-kinds.py" check "$table" <<<"$walk")" || status=$?
    if [ "$status" -ne 0 ]; then
        while IFS=$'\t' read -r kind why; do
            [ -z "$why" ] && continue
            fail "docs/schema/fields.md: $why"
        done <<<"$said"
        action "one row per field, its kind of the rules', and Refused: with why where it must be written (docs/schema/rules.md#defaults-and-absence)"
        return
    fi
    note "every field of the schema is a row of docs/schema/fields.md, with its kind and what its absence means"
}

check_expectation_coverage() {
    ask_breakers check_expectation_coverage || return
    have_python "expectation coverage" || return
    # CONTRIBUTING.md §7 / master prompt section 23: every schema field either
    # produces at least one derived expectation, or is listed as unassertable
    # with a reason. A field in neither place is a silent gap -- nothing breaks
    # when a new field is simply never checked, which is exactly why this is a
    # build failure rather than a warning.
    local schema="$REPO_ROOT/crates/atomos-config/src/schema"
    local derivation="$REPO_ROOT/crates/atomos-config/src/expectations"
    local exempt="$REPO_ROOT/docs/unassertable-schema-fields.md"

    [ -d "$schema" ] || { missing crates/atomos-config/src/schema "the expectation coverage's check"; return; }

    if [ ! -d "$derivation" ]; then
        fail "the schema exists but $(rel "$derivation") does not (§7)"
        action "expectation derivation is not optional; it is where the schema becomes checkable"
        return
    fi

    local fields
    fields="$(schema_fields "$schema")" || {
        fail "the schema fields could not be listed"
        action "run the walk in schema_fields by hand to see why"
        return
    }

    local uncovered
    uncovered="$(FIELDS="$fields" python3 - "$derivation" "$exempt" <<'PYEOF'
import os, re, sys

derivation_dir, exempt_file = sys.argv[1], sys.argv[2]

# A field is covered when the derivation names its path in a string literal:
# "hostname". That is the same string §6 requires an expectation to
# carry so a failure can point at the declaration, so the check binds to
# something the code has to get right anyway -- rather than to the field name
# appearing anywhere, which a `use` path or a comment would satisfy. The whole
# path, not its last part: `kiosk.command` says nothing about a variable's
# `command`.
#
# An escape is stepped over rather than stopped at: a literal with `\n` in it
# would otherwise end the match early and pair every quote after it wrongly.
# Any character after the backslash, a newline too -- a string continued on
# the next line is a backslash and a newline.
LITERAL = re.compile(r'"((?:[^"\\]|\\[\s\S])*)"')

claimed = set()
for dirpath, _, names in os.walk(derivation_dir):
    for n in names:
        if not n.endswith(".rs"):
            continue
        try:
            text = open(os.path.join(dirpath, n), encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        claimed.update(LITERAL.findall(text))

# A field is exempt where a row of the table names it in its first column,
# one or several. Not where a reason mentions it: the `links` row's reason
# naming `links.port`, from which a claim comes, exempts nothing.
exempt = set()
try:
    for row in open(exempt_file, encoding="utf-8"):
        if row.startswith("|"):
            exempt.update(re.findall(r"`([a-z_][a-z0-9_.]*)`", row.split("|")[1]))
except OSError:
    pass

for field in os.environ["FIELDS"].split():
    if field not in claimed and field not in exempt:
        print(field)
PYEOF
)"

    if [ -z "$uncovered" ]; then
        note "every schema field is either derived into an expectation or listed as unassertable"
        return
    fi
    while IFS= read -r field; do
        [ -z "$field" ] && continue
        fail "schema field \"$field\" has no derived expectation and is not listed as unassertable (§7)"
        action "derive an expectation for it, including the negative cases, or add it to docs/unassertable-schema-fields.md with a reason"
    done <<<"$uncovered"
}

check_no_external_commands() {
    # §3: everything the tool does, it does inside its own binary. A linked
    # library is a dependency we pin, audit and ship; an invoked command is a
    # dependency we hope for -- a different version on the operator's machine,
    # or an absent one, changes the result or fails the build far from where it
    # was declared.
    #
    # Tests are exempt: a test runs on our machines and may invoke a reference
    # implementation as an oracle. A build runs on the operator's and may not.
    #
    # libc's system and popen start a program, through a shell, as surely
    # as Command does, and passed the pattern before (D4). A name imported
    # under another -- `use std::process::{Stdio, Command as C}` -- or a
    # glob of the module is read from the use declarations themselves
    # (rust_imports), whatever lines they span.
    # A word whole: `process::ChildStatus`, a child's end as atomos-syscall
    # says it, starts nothing.
    local pattern='process::Command\b|process::Child\b|Command::new|\bexec(v|vp|ve|vpe|l|lp|le)\b|\bfexecve\b|posix_spawn|\blibc::(system|popen)\b|\bpidfd_spawn\b'
    local starters='std::process::(Command|Child|\*)|std::os::unix::process::(CommandExt|\*)|libc::(system|popen|exec[a-z]*|fexecve|posix_spawn[a-z_]*|\*)'
    # The handover is not an invocation. §3 forbids a build depending on another
    # program being installed; `atomos-init` is PID 1 on the target and its last
    # act is to *become* the real init -- no child, no PATH lookup, and nothing
    # to be installed that the image did not put there. The master prompt names
    # `exec` among the five calls it is allowed. So the files the handover
    # passes through -- atomos-init's system calls, and atomos-syscall's
    # `execv` and the unsafe call under it (decision 0125) -- keep the bans
    # that are about starting a program and lose the one that is about
    # replacing this one -- for `execv` alone, as decision 0009 grants it: an
    # absolute path, so no `execvp` and its PATH lookup, and no other member of
    # the family. Three paths, so widening them is a visible diff here.
    local handover_paths=" crates/atomos-init/src/sys.rs crates/atomos-syscall/src/process.rs crates/atomos-syscall/src/raw/process.rs "
    local handover_pattern='process::Command|process::Child|Command::new|\bexec(vp|ve|vpe|l|lp|le)\b|\bfexecve\b|posix_spawn|\blibc::(system|popen)\b'

    # The desktop's helpers (§3's clause for the sandbox helper, decision
    # 0139). A helper is not an external command: it is a program of the
    # image's own, started by its absolute path to do one piece of work in
    # a confinement it lays itself, and nothing on the machine is hoped for.
    # Its start is one primitive -- atomos-syscall's `pidfd_spawn`, the C
    # library's pidfd_spawn(3) with an explicit map of descriptors and the
    # caller's environment, no PATH -- defined in two files and called from
    # one, atomos-confinement's launcher, where Command and the exec family stay
    # refused. Any other file that calls it is refused as one that runs a
    # command; the two that define it keep every other ban. Three paths,
    # so widening them is a visible diff here. A crate reaches the launcher
    # only through a row of the direction table that names atomos-confinement
    # (§5), which is a visible diff of its own.
    local spawn_paths=" crates/atomos-syscall/src/spawn.rs crates/atomos-syscall/src/raw/spawn.rs "
    local spawn_pattern='process::Command|process::Child|Command::new|\bexec(v|vp|ve|vpe|l|lp|le)\b|\bfexecve\b'
    local launcher_path="crates/atomos-confinement/src/launch.rs"
    local launcher_pattern='process::Command|process::Child|Command::new|\bexec(v|vp|ve|vpe|l|lp|le)\b|\bfexecve\b|posix_spawn'

    # The sandbox is the other side of the same distinction (§3, §14, §15.4,
    # §15.5). What it starts is not a program the build hopes is installed: it
    # is a copy of this binary, the two set-user-ID helpers the fourth
    # exception names at the paths the distribution installs them, and
    # whatever the package module was told to run *from the image being
    # built*. The list is one path, so widening it is a visible diff here --
    # which is the point.
    local sandbox_path="crates/atomos-engine/src/sandbox/mod.rs"

    # The QEMU driver, which is the harness rather than the tool. §3 is about
    # what an operator's *build* reaches for, and a build reaches for none of
    # this: atomos-testkit is in no image, is only ever a development
    # dependency (§5d rule 3, held by the direction table), and is linked into
    # no product binary. It moved out of a test file so that two acceptance
    # tests could share one driver instead of two copies (§11c), and the
    # exemption moved with it -- one path, so widening it is a visible diff
    # here.
    local harness_path="crates/atomos-testkit/src/qemu.rs"

    # The harness's writer of executables (§5d rule 36), for the same reason:
    # a test's program is written by a process of its own, `install`, so that
    # no fork of the test process carries it open for writing. In no image and
    # in no product binary; one path again.
    local writer_path="crates/atomos-testkit/src/executable.rs"

    # The harness's runner of a program a test runs to its end: the owner's
    # decision of 2026-12-20 (Q-520) that put snapbox's place in
    # atomos-testkit, recorded in decision 0072's amendment of that day.
    # `atomos` as a reader of the manual runs it, typed its input, what it
    # says kept, within a deadline that ends its process group. In no
    # image, linked into no product binary, only ever a development
    # dependency (§5d rule 3); one path again.
    local runner_path="crates/atomos-testkit/src/run.rs"

    # The assertion daemon, for the same reason and a narrower one. §3 is about
    # what an operator's build reaches for; this runs on the target, in a test
    # image only (§5), and *running programs to see what the machine says* is
    # the whole of its job -- §7 asks for the live `hostname` rather than the
    # file. One path again.
    local daemon_path="crates/atomos-testd/src/answer.rs"

    # The resolution phase, which is the seventh granted exception (§15.7): a
    # variable may be filled by running a command on the build machine, and this
    # is the one file that does it. Everything the exception asks for is here --
    # an explicit argument list, an absolute program so there is no PATH lookup,
    # a fixed environment, standard input closed, the command in the build log --
    # and nothing else in the build may start a process. One path, so widening it
    # is a visible diff here.
    local resolution_path="crates/atomos-engine/src/variables.rs"

    # The sixteenth granted exception (§15.16, Q-641): the compositor starts
    # the shell's components -- one program at an absolute path, no PATH
    # lookup and no shell, its environment written whole, handed the two
    # sockets the compositor connected itself, started again with R22.38's
    # backoff -- through the same primitive as the helpers' launcher,
    # `pidfd_spawn` with its explicit map of descriptors, the second caller
    # §3 names; Command, the exec family and posix_spawn stay refused there
    # as in the launcher. The one file that does; one path again.
    local supervisor_path="crates/atomos-compositor/src/shell/supervisor.rs"

    # The ninth granted exception (§15.9): `atomos test` starts QEMU, swtpm
    # as each machine's TPM and swtpm_setup, which manufactures it, at the
    # paths Debian installs them, for the image under test and the machines
    # beside it -- the one file that does, and those three programs alone,
    # each by the constant atomos-qemu names it by: any other start in the
    # file's code outside its tests is refused as anywhere else. A build
    # never does. One path and three programs, so widening either is a
    # visible diff here.
    # The atomos Desktop's harness, for the reason the QEMU driver is
    # excepted: in no image and linked into no product binary, only ever a
    # development dependency (§5d rule 3). It starts the headless compositor
    # and the bus a test of a window draws and registers on, and the test
    # binary again with the environment written whole (decision 0104) --
    # each under setpriv, so that none outlives a killed harness. The
    # command itself atomos-testkit's runner builds (`run::orphanless`);
    # this file names Command and Child to start it and to wait for it, and
    # builds none. One path.
    local desktop_display_path="crates/atomos-desktop-testkit/src/display.rs"
    # And the harness's run of the test binary again, which atomos-testkit's
    # `run::orphanless` builds under setpriv: harness.rs starts what it is
    # handed and waits for it, a Child by its name, and builds no command
    # of its own.
    local desktop_harness_path="crates/atomos-desktop-testkit/src/harness.rs"

    # The seccomp table of Linux's system calls (decision 0139): each line
    # a name and its number, `execve` and `execveat` among them as data a
    # filter is made of, invoking nothing. Its entries alone are let pass,
    # by their exact form; anything else in the file is held to the rule.
    # One path and one form. And the set of calls no helper's list may name,
    # `execve` and `execveat` first among them: a name alone on its line,
    # its reason on the next.
    local system_call_table_path="crates/atomos-syscall/src/seccomp/table.rs"
    local system_call_entry='^[[:space:]]*\("[a-z0-9_]+", [0-9]+\),$'
    local refused_calls_path="crates/atomos-confinement/src/system_calls.rs"
    local refused_call_entry='^[[:space:]]*"[a-z0-9_]+",$'

    # The fifteenth granted exception (§15.15): the CI's driver starts the
    # tools of ci/tools.tsv and its own stages, the one module of
    # atomos-ci that does -- a group of its own, standard input closed, a
    # fixed environment and a deadline. In no image and linked into no
    # product binary; the rule of atomos-conformance holds every other file
    # of the tooling crates to it. One path again.
    local ci_path="crates/atomos-ci/src/process.rs"

    # And the rule of §15.15 itself, which names every way of starting a
    # program as its data and its breakers' text, and starts none: the
    # text it names is read here as code. The rule reads this file from
    # its syntax tree as it reads every file of the tooling crates, where a
    # string is a string, so the file is held all the same. One path again.
    local conformance_path="crates/atomos-conformance/src/programs.rs"

    local testing_path="crates/atomos-cli/src/testing/qemu.rs"
    local testing_programs='Command::new\((QEMU|SWTPM|SWTPM_SETUP)\)'

    # The Console's host-spawn service (§3's clause for it, the rulebook's
    # R22.34): the person's service manager starts a shell -- the person's
    # login shell, or the command the Console was asked to run -- as a
    # transient unit of the person's own, for a caller R22.35 admits. No
    # program starts it: the service asks the manager over the bus, in one
    # file, by the method's one constant there. Any other source of a
    # build that names the method -- the call, or its name to call it by --
    # is refused, as a way to start a program that §3's pattern cannot see.
    local host_spawn_path="crates/atomos-console-host/src/shell.rs"
    local host_spawn_pattern='StartTransientUnit|start_transient_unit'

    ask_breakers check_no_external_commands || return
    local build_paths=0
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        # A crate's integration tests and benchmarks, which are crates of
        # their own that no build links: a directory called tests anywhere
        # else may be a module of the build's (D4).
        [[ "$relpath" =~ ^crates/[^/]+/(tests|benches)/ ]] && continue
        build_paths=$((build_paths + 1))
        local applies="$pattern"
        case "$handover_paths" in *" $relpath "*) applies="$handover_pattern" ;; esac
        case "$spawn_paths" in *" $relpath "*) applies="$spawn_pattern" ;; esac
        [ "$relpath" = "$launcher_path" ] && applies="$launcher_pattern"
        [ "$relpath" = "$supervisor_path" ] && applies="$launcher_pattern"
        [ "$relpath" = "$sandbox_path" ] && continue
        [ "$relpath" = "$harness_path" ] && continue
        [ "$relpath" = "$writer_path" ] && continue
        [ "$relpath" = "$runner_path" ] && continue
        [ "$relpath" = "$daemon_path" ] && continue
        [ "$relpath" = "$resolution_path" ] && continue
        [ "$relpath" = "$ci_path" ] && continue
        [ "$relpath" = "$conformance_path" ] && continue
        local code path alias
        if ! code="$(production_code "$file")"; then
            fail "$relpath could not be read as the build compiles it (§3)"
            continue
        fi
        if [ "$relpath" != "$host_spawn_path" ]; then
            while IFS=: read -r line text; do
                [ -z "$line" ] && continue
                fail "$relpath:$line asks the service manager to start a program (§3)"
                note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
                action "a transient unit is started in $host_spawn_path alone, for a caller R22.35 admits"
            done < <(grep -nE "$host_spawn_pattern" <<<"$code")
        fi
        # What a use declaration brings in that starts a program, under its
        # name or another, and the C library under another name, whose
        # system and popen the pattern then cannot see. The one file of
        # §15.9 and the Desktop's harness name Command and Child to start
        # their programs, by the lines below; under another name, nowhere.
        # Read only where the code names a process or the C library at all:
        # every path of the kind says one or the other.
        local imports=""
        if grep -qE '\b(process|libc)\b' <<<"$code"; then
            imports="$(production_code "$file" bare | rust_imports)"
        fi
        while IFS=$'\t' read -r line path alias; do
            [ -z "$line" ] && continue
            if ! [[ "$path" =~ ^($starters)$ ]] && ! { [ -n "$alias" ] && [[ "$path" =~ (^|::)libc$ ]]; }; then
                continue
            fi
            if [ -z "$alias" ] && [[ "$path" =~ ^std::process::(Command|Child)$ ]] \
                && { [ "$relpath" = "$testing_path" ] || [ "$relpath" = "$desktop_display_path" ]; }; then
                continue
            fi
            [ -z "$alias" ] && [ "$path" = std::process::Child ] && [ "$relpath" = "$desktop_harness_path" ] && continue
            [ -z "$alias" ] && [ "$path" = libc::execv ] && [[ "$handover_paths" == *" $relpath "* ]] && continue
            fail "$relpath:$line invokes an external command (§3)"
            note "  use $path${alias:+ as $alias}"
            action "do it in the binary; a build must not depend on another program being installed"
        done <<<"$imports"
        # Inside a #[cfg(test)] module the same exemption applies.
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            # Its three programs started, in the one file of §15.9:
            # nothing else there.
            if [ "$relpath" = "$testing_path" ]; then
                printf '%s' "$text" | grep -E "$testing_programs" >/dev/null && continue
            fi
            if [ "$relpath" = "$system_call_table_path" ]; then
                printf '%s' "$text" | grep -qE "$system_call_entry" && continue
            fi
            if [ "$relpath" = "$refused_calls_path" ]; then
                printf '%s' "$text" | grep -qE "$refused_call_entry" && continue
            fi
            fail "$relpath:$line invokes an external command (§3)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "do it in the binary; a build must not depend on another program being installed"
        done < <(grep -nE "$applies" <<<"$code")
    done < <(rust_sources)
    note "$build_paths build-path source(s) invoke no external command"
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

# The §3 check's breakers, one an evasion the research of 2026-12-20 found
# (D4): Command under another name, in a group; libc's system; a call after
# a URL on its line; libc's system in a group that spans lines; a module
# called tests that a build compiles; a call after a module of tests whose
# raw string holds a brace, which once held the module open to the end; and
# the review's three of 2026-12-21: a use in a function's body, the C library
# under another name, and a string saying #[cfg(test)] before a module.
# The host-spawn service's method named outside its one file: a program
# started by the service manager, which no pattern of a command sees.
breaker_commands_transient_unit() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf '/// The manager starts it.\npub const START: &str = "StartTransientUnit";\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
# Files opens a file in an app by D-Bus activation (decision 0238), never
# by a unit of its own making: the method named in its launcher is seen.
breaker_commands_transient_unit_in_files() {
    mkdir -p "$1/crates/atomos-files/src"
    printf '//! A launcher.\n/// The manager starts it.\npub const START: &str = "StartTransientUnit";\n' \
        >"$1/crates/atomos-files/src/launcher.rs"
    check_no_external_commands
}
# The shell's dock and search launch by D-Bus activation too (decision
# 0238): the method named in the shell's launch module is seen.
breaker_commands_transient_unit_in_shell() {
    mkdir -p "$1/crates/atomos-shell/src"
    printf '//! A launch.\n/// The manager starts it.\npub const START: &str = "StartTransientUnit";\n' \
        >"$1/crates/atomos-shell/src/launch.rs"
    check_no_external_commands
}
breaker_commands_alias() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'use std::process::{Command as Run, Stdio};\npub fn f() {\n    let _ = Run::new("sh").stdin(Stdio::null());\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_libc() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'pub fn f() {\n    let _ = unsafe { libc::system(c"true".as_ptr()) };\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_after_a_url() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'pub fn f() {\n    let _ = ("http://example.org", std::process::Command::new("sh"));\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_block_import() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'use libc::{\n    c_int,\n    system,\n};\npub fn f() -> c_int {\n    unsafe { system(c"true".as_ptr()) }\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_in_a_body() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf '#[rustfmt::skip]\nfn f() { use std::process::{Command as C}; let _ = C::new("sh"); }\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_libc_renamed() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'use libc as c;\npub fn f() -> i32 {\n    unsafe { c::system(c"true".as_ptr()) }\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_attribute_in_a_string() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'const S: &str = "#[cfg(test)]";\nmod evil {\n    pub fn f() { let _ = std::process::Command::new("sh"); }\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_after_tests() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf '#[cfg(test)]\nmod tests {\n    const OPEN: &str = r#"a"{"#;\n}\npub fn f() { let _ = std::process::Command::new("sh"); }\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_no_external_commands
}
breaker_commands_tests_module() {
    mkdir -p "$1/crates/atomos-alpha/src/tests"
    printf 'pub fn f() { let _ = std::process::Command::new("sh"); }\n' \
        >"$1/crates/atomos-alpha/src/tests/mod.rs"
    check_no_external_commands
}

check_stale_components() {
    # §5c: what atomos removed stays removed. ci/stale-components.py reads
    # ci/stale-components.tsv -- each removed component by its terms, which
    # a file names in any case and any convention a name is written in, and
    # the decision that took its place -- over every file git knows or would
    # add, but the history it lists (the decision records, the measurements,
    # the questions, the owner's decisions, the plans a later round
    # superseded, the roadmap's record of what was dropped), and finds every
    # mention that no allowance of ci/stale-components-allowed.tsv covers: an
    # excerpt of the file that names the component as its refusal, a
    # comparison, a dated record or a homonym. A malformed line of either
    # table is a failure, as is an allowance that covers nothing. It asks
    # itself its FIXED cases first -- the revivals a review once slipped past
    # a spelling list -- then puts one back into a file allowed to name the
    # component, its breaker.
    have_python "the removed components" || return
    local found
    if ! found="$(python3 -I "$REPO_ROOT/ci/stale-components.py" "$REPO_ROOT")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "removed components: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the removed components could not be looked for: ci/stale-components.py failed (§5c)"
        action "its FIXED cases and its breaker say what it must answer; mend the reading, not the case"
        return
    fi
    local count=0 kind where what refused=0
    while IFS=$'\t' read -r kind where what; do
        case "$kind" in
            "")
                ;;
            "inspected "*)
                count="${kind#inspected }" ;;
            NAMED)
                refused=$((refused + 1))
                fail "$where names $what, which atomos removed: $(stale_decision "$what")"
                action "take it out; history belongs in docs/decisions or docs/planning/decided.md, and a refusal, comparison, dated record or homonym goes on ci/stale-components-allowed.tsv as the excerpt that names it, with why" ;;
            UNUSED)
                refused=$((refused + 1))
                fail "$where allows a mention that is not there: $what"
                action "take the line out: the list only shrinks" ;;
            ROW)
                refused=$((refused + 1))
                fail "$where: $what" ;;
            HISTORY)
                refused=$((refused + 1))
                fail "ci/stale-components.py counts $where as history, and $what"
                action "take it out of HISTORY there" ;;
            *)
                refused=$((refused + 1))
                fail "ci/stale-components.py said what it has no word for: $kind $where $what" ;;
        esac
    done <<<"$found"
    if [ "$refused" -eq 0 ]; then
        note "every removed component named nowhere but the history and its allowances, $count file(s) read (§5c)"
    fi
}

# The decision that removed `component`, as ci/stale-components.tsv says it.
stale_decision() {
    awk -F'\t' -v component="$1" '$1 == component { print $3 }' "$REPO_ROOT/ci/stale-components.tsv"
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

# M22.74, the owner's decision of 2026-12-21: the Wayland protocols' code is
# generated once, by `cargo xtask wayland regenerate`, into the files
# crates/atomos-wayland-protocols checks in -- never at build time by a
# macro, which no reader of the repository can read and no review sees
# change. wayland-scanner's macros called anywhere, or a dependency on
# wayland-scanner or on wayland-protocols, whose modules are those macros'
# output, bring the generation at build time back. wayland-client and
# wayland-server run the scanner for their own core modules inside
# themselves; of those, only wayland-client's client side of the core is
# used, as the display and registry its connection hands out are its own.
check_protocol_code_checked_in() {
    ask_breakers check_protocol_code_checked_in || return
    local found=0 read=0 file line text name
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        read=$((read + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            found=$((found + 1))
            fail "$(rel "$file"):$line generates protocol code at build time (M22.74)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "pin the protocol's XML in crates/atomos-wayland-protocols/protocols/pins.yaml and run cargo xtask wayland regenerate"
        done < <(grep -nE 'generate_(server_code|client_code|interfaces)[[:space:]]*!' "$file")
    done < <(tracked_files '*.rs' | sort)
    # A key bare, quoted or dotted (`wayland-protocols.workspace = true`),
    # a package renamed, and a table of its own, in either kind of string.
    local q="[\"']?"
    local dependency="^[[:space:]]*$q(wayland-scanner|wayland-protocols)$q[[:space:]]*[.=]|package[[:space:]]*=[[:space:]]*$q(wayland-scanner|wayland-protocols)$q|dependencies\\.$q(wayland-scanner|wayland-protocols)$q\\]"
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        read=$((read + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            found=$((found + 1))
            name="$(grep -oE 'wayland-(scanner|protocols)' <<<"$text" | head -n 1)"
            fail "$(rel "$file"):$line depends on $name, which generates protocol code at build time (M22.74)"
            action "depend on atomos-wayland-protocols, whose code is checked in"
        done < <(grep -nE "$dependency" "$file")
    done < <(tracked_files 'Cargo.toml' '*/Cargo.toml' | sort)
    [ "$found" -eq 0 ] &&
        note "no protocol code generated at build time: $read file(s) call no scanner macro and depend on no scanner (M22.74)"
}

# The breakers of the checked-in protocol code: a macro called, the crate
# depended on, under another name, as a table of its own, by a dotted key
# and by a quoted one.
breaker_protocol_macro() {
    mkdir -p "$1/crates/atomos-alpha/src"
    printf 'pub mod protocol {\n    wayland_server::generate_server_code!("x.xml");\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_protocol_code_checked_in
}
breaker_protocol_dependency() {
    mkdir -p "$1/crates/atomos-alpha"
    printf '[package]\nname = "atomos-alpha"\n[dependencies]\nwayland-protocols = { workspace = true }\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    check_protocol_code_checked_in
}
breaker_protocol_renamed() {
    mkdir -p "$1/crates/atomos-alpha"
    printf '[package]\n[dependencies]\nscanner = { package = "wayland-scanner", version = "0.31" }\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    check_protocol_code_checked_in
}
breaker_protocol_table() {
    mkdir -p "$1/crates/atomos-alpha"
    printf '[package]\nname = "atomos-alpha"\n[target.x86_64-unknown-linux-gnu.dependencies.wayland-protocols]\nversion = "0.32"\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    check_protocol_code_checked_in
}
breaker_protocol_dotted() {
    mkdir -p "$1/crates/atomos-alpha"
    printf '[package]\n[dependencies]\nwayland-protocols.workspace = true\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    check_protocol_code_checked_in
}
breaker_protocol_quoted() {
    mkdir -p "$1/crates/atomos-alpha"
    printf '[package]\n[dependencies]\n"wayland-scanner" = "0.31"\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    check_protocol_code_checked_in
}

# M22.74: the protocols' checked-in code is what its pins generate, byte for
# byte -- the XML each held to its SHA-256, every file generated there and
# no other -- as `cargo xtask wayland check` compares it, writing nothing,
# through the program it hands the task to.
# And generated code is in that crate alone: coverage does not measure a
# `src/generated/` (CONTRIBUTING.md 7) because this check holds it to its
# generator, so a `src/generated/` of any other crate would be code no test
# reaches and none holds. The generator is this checkout's own, built once;
# a breaker's tree is compared by it.
check_protocol_code_generated() {
    WAYLAND_GENERATOR_ROOT="${WAYLAND_GENERATOR_ROOT:-$REPO_ROOT}"
    ask_breakers check_protocol_code_generated || return
    local held=crates/atomos-wayland-protocols file elsewhere=0 said
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        case "$(rel "$file")" in "$held"/src/generated/*) continue ;; esac
        elsewhere=$((elsewhere + 1))
        fail "$(rel "$file") is generated code outside $held, which no check holds to its generator (M22.74)"
        action "generate it into $held from pinned XML, or write it by hand outside src/generated/"
    done < <(tracked_files 'crates/*/src/generated/*' | sort)
    [ -d "$REPO_ROOT/$held/src/generated" ] || { missing "$held/src/generated" "the generated code's check"; return; }
    if ! said="$(cd "$WAYLAND_GENERATOR_ROOT" && nice -n 19 cargo build --quiet --locked --package atomos-manual-build 2>&1)"; then
        fail "the generator of the protocols' code does not build (M22.74)"
        note "  $(printf '%s' "$said" | tail -n 3 | tr '\n' ' ' | cut -c1-200)"
        return
    fi
    if ! said="$(cd "$WAYLAND_GENERATOR_ROOT" && nice -n 19 cargo run --quiet --locked --package atomos-manual-build -- \
        wayland check --crate "$REPO_ROOT/$held" 2>&1)"; then
        fail "$held/src/generated is not what its pins generate, byte for byte (M22.74)"
        note "  $(printf '%s' "$said" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"
        action "run cargo xtask wayland regenerate; change the generator or the pins, never its output"
        return
    fi
    [ "$elsewhere" -eq 0 ] &&
        note "$held/src/generated is what its pins generate, byte for byte, and no other crate holds generated code (M22.74)"
}

# The breakers of the generated code's check: the protocols' crate as this
# checkout holds it, its code then edited, added to, or its XML changed;
# and generated code in another crate.
generated_crate_copy() {
    local from="$WAYLAND_GENERATOR_ROOT/crates/atomos-wayland-protocols"
    mkdir -p "$1/crates/atomos-wayland-protocols/src" &&
        cp -R "$from/protocols" "$1/crates/atomos-wayland-protocols/" &&
        cp -R "$from/src/generated" "$1/crates/atomos-wayland-protocols/src/"
}
breaker_generated_edited() {
    generated_crate_copy "$1"
    printf '// edited by hand\n' >>"$1/crates/atomos-wayland-protocols/src/generated/mod.rs"
    check_protocol_code_generated
}
breaker_generated_extra() {
    generated_crate_copy "$1"
    printf '//! Not generated.\n' >"$1/crates/atomos-wayland-protocols/src/generated/extra.rs"
    check_protocol_code_generated
}
breaker_generated_xml() {
    generated_crate_copy "$1"
    printf '<!-- changed -->\n' >>"$1/crates/atomos-wayland-protocols/protocols/xdg-shell.xml"
    check_protocol_code_generated
}
breaker_generated_elsewhere() {
    generated_crate_copy "$1"
    mkdir -p "$1/crates/atomos-alpha/src/generated"
    printf '//! Written by hand.\n' >"$1/crates/atomos-alpha/src/generated/mod.rs"
    check_protocol_code_generated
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
    local pattern='atomos_config::read\(|block_of\(|atomos_yaml::(read\(|events::)'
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

check_no_unwrap() {
    # §6: outside test code nothing calls `unwrap` or `expect`. A panic is an
    # error with no file, no line and no remedy, and the message §6 asks for
    # is exactly what it skips. Clippy's own lints would say the same, but
    # they cannot tell a test helper from a build path, so the rule is held
    # here, on the code a build compiles.
    #
    # The test kit is the one crate excepted: it is the harness the acceptance
    # tests drive, in no image and linked into no product binary -- only ever
    # a development dependency (§5d rule 3) -- and a test that cannot start
    # its machine has nothing better to do than stop and say why. One path.
    local harness="crates/atomos-testkit/"
    local inspected=0
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        case "$relpath" in "$harness"*) continue ;; esac
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            fail "$relpath:$line can panic where it should say what went wrong (§6)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "return the error with the file, the line and the remedy; or show the case cannot arise and handle it anyway"
        done < <(production_code "$file" | grep -nE '\.unwrap\(\)|\.expect\(' || true)
    done < <(tracked_files 'crates/*/src/*.rs')
    note "$inspected source(s) outside the test kit call neither unwrap nor expect outside tests"
}

check_error_causes() {
    # §6 and §5d rule 22: an error says its cause once. A thiserror message
    # that prints the field it also returns as source() -- by #[source], by
    # #[from], or by the name `source` -- repeats that cause in every printed
    # chain, once per layer above it. The message, its arguments and the
    # fields are spread over lines a grep cannot join, so a few lines of
    # Python read them: comments blanked, the inside of every literal masked
    # where brackets are counted.
    have_python "the causes error messages print" || return
    local sources=() found
    mapfile -t sources < <(rust_sources)
    if ! found="$(python3 -I -c '
import re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|\"(?:[^\"\\]|\\.)*\")"
                   r"|(\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
literal = re.compile(r"\s*(r(#*)\".*?\"\2|\"(?:[^\"\\]|\\.)*\")", re.S)
attribute = re.compile(r"\s*#\s*\[")
declared = re.compile(r"\s*(?:pub(?:\([^)]*\))?\s+)?(struct\s+|enum\s+)?(\w+)(?:<[^>{(]*>)?\s*([({]?)")

def read(text):
    code, masked, last = [], [], 0
    for m in token.finditer(text):
        code.append(text[last:m.start()])
        masked.append(text[last:m.start()])
        blank = re.sub(r"[^\n]", " ", m.group(0))
        code.append(blank if m.group(1) else m.group(0))
        masked.append(blank if m.group(1) else re.sub(r"[^\n]", "_", m.group(0)))
        last = m.end()
    return "".join(code + [text[last:]]), "".join(masked + [text[last:]])

def closing(masked, at):
    depth = 0
    for j in range(at, len(masked)):
        depth += masked[j] in "([{"
        depth -= masked[j] in ")]}"
        if depth == 0:
            return j
    return len(masked)

def fields(body):
    parts, depth, start = [], 0, 0
    for j, c in enumerate(body):
        if c in "([{<":
            depth += 1
        elif c in ")]}" or (c == ">" and body[j - 1] != "-"):
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(body[start:j])
            start = j + 1
    return [part for part in parts + [body[start:]] if part.strip()]

def returned(body, named):
    found = set()
    for index, field in enumerate(fields(body)):
        marks = set(re.findall(r"#\s*\[\s*(\w+)", field))
        name = re.search(r"(\w+)\s*:(?!:)", re.sub(r"#\s*\[[^\]]*\]", "", field)) if named else None
        label = name.group(1) if name else str(index)
        if marks & {"source", "from"} or label == "source":
            found.add(label)
    return found

def printed(code, masked, start, end):
    said = literal.match(code, start, end)
    if not said:
        return set()
    text = said.group(1).replace("{{", "").replace("}}", "")
    rest = masked[said.end():end]
    named = set(re.findall(r"(?:^|,)\s*(\w+)\s*=(?![=>])", rest))
    names = set(re.findall(r"\{(\w+)(?::[^}]*)?\}", text)) - named
    return names | set(re.findall(r"(?<![\w)\].])\.(\w+)", rest))

messages = 0
for path in paths:
    code, masked = read(open(path, encoding="utf-8").read())
    for m in re.finditer(r"#\s*\[\s*error\s*\(", masked):
        end = closing(masked, m.end() - 1)
        if code[m.end():end].strip() == "transparent":
            continue
        j = closing(masked, masked.index("[", m.start())) + 1
        while further := attribute.match(masked, j):
            j = closing(masked, further.end() - 1) + 1
        item = declared.match(masked, j)
        if not item or (item.group(1) or "").startswith("enum"):
            continue
        messages += 1
        if not item.group(3):
            continue
        opened = item.end() - 1
        body = masked[opened + 1:closing(masked, opened)]
        twice = sorted(returned(body, item.group(3) == "{") & printed(code, masked, m.end(), end))
        if twice:
            line = masked.count("\n", 0, m.start()) + 1
            shown = ", ".join("{" + field + "}" for field in twice)
            where = path.removeprefix(root + "/")
            print(f"{where}:{line} {item.group(2)} prints {shown} in its message and returns it as source() as well")
print(messages)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the error messages could not be read (§6)"
        return
    fi
    local count="${found##*$'\n'}" findings=0 line
    while IFS= read -r line; do
        [ "$line" = "$count" ] && continue
        findings=$((findings + 1))
        fail "$line (§6: an error says its cause once)"
        action "take the field out of #[error(...)] and keep it as source() where the cause is an error a caller may inspect; print it and return no source where it is a text only read"
    done <<<"$found"
    if [ "$findings" -eq 0 ]; then
        note "$count error message(s), none printing what it returns as source()"
    fi
}

check_error_names() {
    # §5d rule 16: a module's main error type is `Error`, and another beside
    # it is named for its condition -- `Unresolved`, `Malformed` -- never with
    # an `Error` suffix: `config::Error`, as std has `io::Error`, rather than
    # `config::ConfigError`. Test code names its own as it likes.
    local inspected=0
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            fail "$relpath:$line names a type ...Error (§5d rule 16)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "name the module's main error Error, and one beside it for its condition -- Unresolved, Malformed -- never with an Error suffix"
        done < <(production_code "$file" \
            | grep -nE '(^|[^[:alnum:]_])(struct|enum|union|type)[[:space:]]+[[:alnum:]_]+Error([^[:alnum:]_]|$)' || true)
    done < <(tracked_files 'crates/*/src/*.rs')
    note "$inspected source(s) name no type ...Error but Error itself outside tests"
}

check_error_impls() {
    # §5d rules 16 and 22: every error type derives thiserror::Error, which
    # writes the impl the same way everywhere and says the cause once (§6).
    # An impl written by hand is on ci/hand-written-errors.tsv with its
    # reason, or fails; an entry whose impl is gone fails too, so that the
    # list only shrinks. Every trait named `Error` counts, by any path, but
    # serde's `de::Error` and `ser::Error`, which a deserializer's error type
    # implements beside the derive (decision 0126): they make no error type
    # by hand.
    local listed="$REPO_ROOT/ci/hand-written-errors.tsv"
    local -A excepted=()
    local entry reason inspected=0 written=0
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$reason" ]; then
                fail "ci/hand-written-errors.tsv lists $entry without its reason (§5d rule 22)"
                action "say, after a tab, why the derive cannot be used there and what would end the exception"
            fi
            excepted["$entry"]=0
        done <"$listed"
    fi
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            if [ -n "${excepted[$relpath]+listed}" ]; then
                excepted["$relpath"]=1
                written=$((written + 1))
                continue
            fi
            fail "$relpath:$line implements Error by hand (§5d rule 22)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "derive thiserror::Error: the message in #[error(...)], the cause a #[source] field"
        done < <(production_code "$file" \
            | grep -nE '(^|[^[:alnum:]_])impl([[:space:]]*<[^>]*>)?[[:space:]]+([[:alnum:]_]+::)*Error[[:space:]]+for[[:space:]]' \
            | grep -vE '(^|[^[:alnum:]_])(serde::)?(de|ser)::Error[[:space:]]+for[[:space:]]' || true)
    done < <(tracked_files 'crates/*/src/*.rs')
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/hand-written-errors.tsv lists $entry, which implements no Error by hand (§5d rule 22)"
        action "take the line out: the list only shrinks"
    done
    note "$inspected source(s) derive every error with thiserror, $written impl(s) by hand on ci/hand-written-errors.tsv"
}

check_string_errors() {
    # §5d rule 22: a library's error is a type of its own crate. A String or a
    # &str cannot be matched, has no source() and carries no place (§6). A
    # function in a library crate's src/ that returns one -- Result<_, String>,
    # Result<_, &str>, also inside io::Result<...> or an impl Fn it returns --
    # is on ci/string-errors.tsv or fails; atomos-cli and test code are the
    # rule's exceptions, and so is a program's own module beside a library --
    # one its src/main.rs declares and its src/lib.rs does not, as
    # atomos-testd's are beside the reader its fuzz target links (§5d rule
    # 4). An entry whose function returns a typed error, or is
    # gone, fails too, so that the list only shrinks. A signature spans lines
    # and nests its generics, which a grep cannot follow, so a few lines of
    # Python read it: comments blanked, the inside of every literal masked,
    # #[cfg(test)] items and modules blank.
    have_python "the string errors of the libraries" || return
    local listed="$REPO_ROOT/ci/string-errors.tsv"
    local -A excepted=()
    local sources=() file crate entry function reason
    local module
    while IFS= read -r file; do
        crate="$(rel "$file")"; crate="${crate#crates/}"; crate="${crate%%/*}"
        [ "$crate" = atomos-cli ] && continue
        [ -f "$REPO_ROOT/crates/$crate/src/lib.rs" ] || continue
        module="$(rel "$file")"; module="${module#crates/"$crate"/src/}"
        module="${module%%/*}"; module="${module%.rs}"
        if [ -f "$REPO_ROOT/crates/$crate/src/main.rs" ] \
            && grep -qE "^mod $module;" "$REPO_ROOT/crates/$crate/src/main.rs" \
            && ! grep -qE "^(pub )?mod $module;" "$REPO_ROOT/crates/$crate/src/lib.rs"; then
            continue
        fi
        sources+=("$file")
    done < <(tracked_files 'crates/*/src/*.rs')
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry function reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$function" ] || [ -z "$reason" ]; then
                fail "ci/string-errors.tsv lists $entry without its function or its slice (§5d rule 22)"
                action "write <path>, a tab, the function, a tab, the slice that gives it a type"
            fi
            excepted["$entry"$'\t'"$function"]=0
        done <"$listed"
    fi
    local found
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
testing = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
outlined = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")
owner = re.compile(r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(impl|trait)\b([^{;]*)\{", re.M)
stringly = re.compile(r"(?:std::string::)?String|&\s*(?:\x27\w+\s+)?str")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        blank = re.sub(r"[^\n]", " ", m.group(0))
        out.append(blank if m.group(1) else re.sub(r"[^\n]", "_", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

def closing(code, at):
    depth = 0
    for j in range(at, len(code)):
        depth += code[j] in "([{"
        depth -= code[j] in ")]}"
        if depth == 0:
            return j
    return len(code)

def angled(code, at):
    depth = 0
    for j in range(at, len(code)):
        depth += code[j] == "<"
        depth -= code[j] == ">" and code[j - 1] != "-"
        if depth == 0:
            return j + 1
    return len(code)

def arguments(code, at):
    parts, depth, start = [], 0, at + 1
    for j in range(at, len(code)):
        if code[j] in "<([{":
            depth += 1
        elif code[j] in ")]}" or (code[j] == ">" and code[j - 1] != "-"):
            depth -= 1
            if depth == 0:
                return [part for part in parts + [code[start:j]] if part.strip()]
        elif code[j] == "," and depth == 1:
            parts.append(code[start:j])
            start = j + 1
    return parts

def outside_tests(code):
    for m in reversed(list(testing.finditer(code))):
        j = m.end()
        while j < len(code) and code[j] not in "{;":
            j += 1
        end = closing(code, j) if j < len(code) and code[j] == "{" else j
        code = code[:m.start()] + re.sub(r"[^\n]", " ", code[m.start():end + 1]) + code[end + 1:]
    return code

def test_files(code, path):
    stem, folder = os.path.splitext(os.path.basename(path))[0], os.path.dirname(path)
    if stem not in ("lib", "main", "mod"):
        folder = os.path.join(folder, stem)
    for m in outlined.finditer(code):
        yield os.path.join(folder, m.group(1) + ".rs")
        yield os.path.join(folder, m.group(1), "mod.rs")

def owned(code):
    blocks = []
    for m in owner.finditer(code):
        head = m.group(2)
        if m.group(1) == "trait":
            head = head.split(":")[0]
        elif head.lstrip().startswith("<"):
            head = head.lstrip()[angled(head.lstrip(), 0):]
        head = re.split(r"\bfor\b", head)[-1]
        head = re.sub(r"<.*", "", re.sub(r"\bwhere\b.*", "", head, flags=re.S), flags=re.S)
        words = re.findall(r"\w+", head)
        blocks.append((m.end() - 1, closing(code, m.end() - 1), words[-1] + "::" if words else ""))
    return blocks

def returned(code, at):
    j = at
    if code.startswith("<", j):
        j = angled(code, j)
    j = code.find("(", j)
    if j < 0:
        return ""
    j = end = closing(code, j) + 1
    depth = 0
    while end < len(code) and not (code[end] in "{;" and depth == 0):
        depth += code[end] in "(["
        depth -= code[end] in ")]"
        end += 1
    signature = code[j:end]
    return re.split(r"\bwhere\b", signature.split("->", 1)[1])[0] if "->" in signature else ""

sources, excluded = {}, set()
for path in paths:
    sources[path] = masked(open(path, encoding="utf-8").read())
    excluded.update(test_files(sources[path], path))
inspected = 0
for path, code in sources.items():
    if path in excluded or re.match(r"\s*#!\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", code):
        continue
    inspected += 1
    code = outside_tests(code)
    blocks = owned(code)
    for m in re.finditer(r"\bfn\s+(\w+)\s*", code):
        given = returned(code, m.end())
        if any(len(pair) == 2 and stringly.fullmatch(pair[1].strip())
               for pair in (arguments(given, r.end() - 1) for r in re.finditer(r"\bResult\s*<", given))):
            inside = [block for block in blocks if block[0] < m.start() < block[1]]
            name = (max(inside)[2] if inside else "") + m.group(1)
            line = code.count("\n", 0, m.start()) + 1
            where = path.removeprefix(root + "/")
            print(f"{where}\t{name}\t{line}")
print(inspected)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the libraries' function signatures could not be read (§5d rule 22)"
        return
    fi
    local count="${found##*$'\n'}" path name line returning=0 listing=0
    while IFS=$'\t' read -r path name line; do
        [ "$path" = "$count" ] && continue
        returning=$((returning + 1))
        if [ -n "${excepted["$path"$'\t'"$name"]+listed}" ]; then
            excepted["$path"$'\t'"$name"]=1
            listing=$((listing + 1))
            continue
        fi
        fail "$path:$line $name returns a String or a &str as its error (§5d rule 22)"
        action "return an error of the crate's own, an enum Error made with thiserror, each variant named for its condition and saying its cause once"
    done <<<"$found"
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/string-errors.tsv lists ${entry#*$'\t'} in ${entry%%$'\t'*}, which returns no string error (§5d rule 22)"
        action "take the line out: the list only shrinks"
    done
    note "$count library source(s) outside atomos-cli and tests: $returning function(s) return a string error, $listing of them on ci/string-errors.tsv"
}

check_test_helpers() {
    # §5d rule 30: a helper two test files of one crate need is written once,
    # in that crate's tests/common/. A name a crate's tests/ defines at the top
    # level of two files -- a fn, a struct or an enum -- fails, whether the two
    # are one helper copied or two meanings under one name: the first moves
    # into tests/common/, the second is named for what each is. Not counted:
    # a #[test] function, main in a harness = false target, and tests/common/
    # itself, which is where the shared one lives. An exception is on
    # ci/test-helpers.tsv with its reason; an entry no longer defined twice
    # fails too, so that the list only shrinks. Comments and literals are
    # masked first, so that a fn in a string or a comment is not one.
    have_python "the test helpers" || return
    local listed="$REPO_ROOT/ci/test-helpers.tsv"
    local -A excepted=()
    local entry name reason
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry name reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$name" ] || [ -z "$reason" ]; then
                fail "ci/test-helpers.tsv lists $entry without its name or its reason (§5d rule 30)"
                action "write <crate>, a tab, the name, a tab, why the two files cannot share one helper"
            fi
            excepted["$entry"$'\t'"$name"]=0
        done <"$listed"
    fi
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*/tests/*.rs')
    if ! found="$(python3 -I -c '
import collections, os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
item = re.compile(r"^(?:pub(?:\([^)]*\))?[ \t]+)?(?:const[ \t]+)?(?:async[ \t]+)?(?:unsafe[ \t]+)?"
                  r"(?:extern[ \t]+)?(fn|struct|enum)[ \t]+(\w+)", re.M)
testing = re.compile(r"#\s*\[\s*(?:\w+\s*::\s*)*test\s*[\](]")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

def unharnessed(crate):
    """The files of the crate whose test target runs without the harness."""
    manifest = open(os.path.join(root, "crates", crate, "Cargo.toml"), encoding="utf-8").read()
    files = set()
    for target in re.split(r"(?m)^\[\[test\]\]", manifest)[1:]:
        target = re.split(r"(?m)^\[", target)[0]
        if not re.search(r"(?m)^harness\s*=\s*false", target):
            continue
        path = re.search(r"(?m)^path\s*=\s*\"([^\"]+)\"", target)
        name = re.search(r"(?m)^name\s*=\s*\"([^\"]+)\"", target)
        if path:
            files.add(os.path.normpath(path.group(1)))
        elif name:
            files.add(os.path.join("tests", name.group(1) + ".rs"))
    return files

defined = collections.defaultdict(set)
inspected = 0
for path in paths:
    relative = os.path.relpath(path, root)
    crate, inside = relative.split(os.sep)[1], os.path.join(*relative.split(os.sep)[2:])
    # The shared helpers are what the rule asks for; a golden of Rust -- the
    # output of a generator, which a test compiles (rule 32) -- is no test.
    if inside.startswith((os.path.join("tests", "common") + os.sep, os.path.join("tests", "golden") + os.sep)):
        continue
    inspected += 1
    code = masked(open(path, encoding="utf-8").read())
    lines = code.split("\n")
    for m in item.finditer(code):
        name = m.group(2)
        at = code.count("\n", 0, m.start())
        above = at - 1
        attributes = []
        while above >= 0 and lines[above][:1] in ("#", " ", "\t", ")", "]") and lines[above].strip() != "}":
            attributes.append(lines[above])
            above -= 1
        if m.group(1) == "fn" and testing.search("\n".join(attributes)):
            continue
        if name == "main" and inside in unharnessed(crate):
            continue
        defined[(crate, name)].add(inside.removeprefix("tests" + os.sep))
for (crate, name), files in sorted(defined.items()):
    if len(files) > 1:
        print(f"{crate}\t{name}\t" + "\t".join(sorted(files)))
print(inspected)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the tests' helpers could not be read (§5d rule 30)"
        return
    fi
    local count="${found##*$'\n'}" crate files twice=0 listing=0
    while IFS=$'\t' read -r crate name files; do
        [ "$crate" = "$count" ] && continue
        [ -z "$name" ] && continue
        twice=$((twice + 1))
        if [ -n "${excepted["$crate"$'\t'"$name"]+listed}" ]; then
            excepted["$crate"$'\t'"$name"]=1
            listing=$((listing + 1))
            continue
        fi
        local said; said="$(printf '%s' "$files" | sed -e 's/\t/, /g' -e 's/\(.*\), /\1 and /')"
        fail "crates/$crate/tests: $name is defined in $said (§5d rule 30)"
        action "one helper copied: move it into tests/common/ and use it from there; two meanings under one name: name each for what it is"
    done <<<"$found"
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/test-helpers.tsv lists ${entry#*$'\t'} in ${entry%%$'\t'*}, which its tests no longer define twice (§5d rule 30)"
        action "take the line out: the list only shrinks"
    done
    note "$count test source(s) outside tests/common/: $twice name(s) defined in two files of a crate, $listing of them on ci/test-helpers.tsv"
}

check_test_modules() {
    # §5d rules 20 and 29: a source file under src/ has at most one test
    # module, #[cfg(test)] mod tests, and it is the file's last item; topics
    # are modules nested inside it, and it imports by name, never super::*.
    # A test function outside it fails -- clippy's tests_outside_test_module
    # cannot say so, since it fires on every test of an integration test --
    # and so does a file of tests of its own (#![cfg(test)]): its tests are a
    # topic of the module. The name tests is reserved for that module: a
    # module, a file or a directory under src/ named tests that is not the
    # #[cfg(test)] mod tests fails. Comments and literals are masked first,
    # so that a word in a string or a comment is not code.
    have_python "the test modules" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*/src/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
module = re.compile(r"((?:#\s*\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*)"
                    r"(?:pub(?:\s*\([^)]*\))?\s+)?\bmod\s+(\w+)\s*([;{])")
testing = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
test = re.compile(r"#\s*\[\s*(?:\w+\s*::\s*)*test\s*\]")
glob = re.compile(r"\buse\s+super\s*::\s*\*")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

def closing(code, opening):
    depth = 0
    for at in range(opening, len(code)):
        depth += {"{": 1, "}": -1}.get(code[at], 0)
        if depth == 0:
            return at
    return len(code) - 1

def line(code, at):
    return code.count("\n", 0, at) + 1

def fail(where, said, mend):
    print(f"FAIL\t{where} {said}\t{mend}")

read, declared = {}, set()
for path in paths:
    where = os.path.relpath(path, root)
    code = masked(open(path, encoding="utf-8").read())
    modules = []
    for m in module.finditer(code):
        name, form = m.group(2), m.group(3)
        gated = bool(testing.search(m.group(1)))
        end = closing(code, m.end() - 1) if form == "{" else m.end() - 1
        modules.append((name, form, gated, m.start(2), end))
        if gated and name == "tests" and form == ";":
            directory, stem = os.path.split(where)
            if os.path.splitext(stem)[0] not in ("lib", "main", "mod"):
                directory = os.path.join(directory, os.path.splitext(stem)[0])
            declared.update({os.path.join(directory, "tests.rs"), os.path.join(directory, "tests", "mod.rs")})
    read[where] = (code, modules)

for where, (code, modules) in read.items():
    if where in declared:
        for m in glob.finditer(code):
            fail(f"{where}:{line(code, m.start())}", "imports super::* in its test module", "name what the tests use: use super::{...}")
        continue
    inside = where.split(os.sep)[3:]
    if "tests" in [os.path.splitext(part)[0] for part in inside]:
        fail(where, "is named tests and is no #[cfg(test)] mod tests", "the name tests is the test module\x27s alone: name the file for what it holds")
    if re.match(r"\s*#!\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", code):
        fail(f"{where}:1", "is a file of tests of its own (#![cfg(test)])", "move its tests into the mod tests of the file that declares it, as a module nested there")
        continue
    gated = [module for module in modules if module[2]]
    for name, form, _, at, _ in modules:
        if name == "tests" and not any(module[3] == at for module in gated):
            fail(f"{where}:{line(code, at)}", "declares a module named tests that is not under #[cfg(test)]", "the name tests is the test module\x27s alone: name the module for what it holds")
    if len(gated) > 1:
        names = ", ".join(module[0] for module in gated)
        fail(f"{where}:{line(code, gated[1][3])}", f"has {len(gated)} #[cfg(test)] modules ({names})", "gather them into the one mod tests, each topic a module nested inside it")
    for name, _, _, at, _ in gated:
        if name != "tests":
            fail(f"{where}:{line(code, at)}", f"names its test module {name}", "call it tests; a topic is a module nested inside it")
    if gated:
        _, form, _, at, end = gated[-1]
        if code[end + 1:].strip():
            fail(f"{where}:{line(code, at)}", "has items after its test module", "move the test module to the end of the file")
    for _, _, _, at, end in gated:
        for m in glob.finditer(code, at, end + 1):
            fail(f"{where}:{line(code, m.start())}", "imports super::* in its test module", "name what the tests use: use super::{...}")
    spans = [(at, end) for _, form, _, at, end in gated if form == "{"]
    for m in test.finditer(code):
        if not any(start <= m.start() <= end for start, end in spans):
            fail(f"{where}:{line(code, m.start())}", "has a test outside its #[cfg(test)] mod tests", "move it into the file\x27s test module")
print(len(paths))
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the test modules could not be read (§5d rule 29)"
        return
    fi
    local count="${found##*$'\n'}" kind text mend departing=0
    while IFS=$'\t' read -r kind text mend; do
        [ "$kind" = FAIL ] || continue
        departing=$((departing + 1))
        fail "$text (§5d rules 20 and 29)"
        action "$mend"
    done <<<"$found"
    note "$count source(s) under src/: $departing departure(s) from one #[cfg(test)] mod tests, last, imported by name"
}

check_test_names() {
    # §5d rule 21: a test is named as the sentence it proves -- a test per
    # case file or per module too -- and a sentence has three words at the
    # least: the_syntax_cases_render_as_jinja2_does, hostname_writes_its_goldens.
    # A #[test] function, in src/ or in tests/, whose name has fewer fails;
    # clippy::redundant_test_prefix holds the test_ prefix. Comments and
    # literals are masked first, so that a #[test] in a string is not one.
    have_python "the test names" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
test = re.compile(r"#\s*\[\s*(?:\w+\s*::\s*)*test\s*\]\s*(?:#\s*\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*"
                  r"(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

tests = 0
for path in paths:
    code = masked(open(path, encoding="utf-8").read())
    for m in test.finditer(code):
        tests += 1
        name = m.group(1)
        if len([word for word in name.split("_") if word]) < 3:
            where = os.path.relpath(path, root)
            print(f"{where}\t{code.count(chr(10), 0, m.start(1)) + 1}\t{name}")
print(tests)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the test names could not be read (§5d rule 21)"
        return
    fi
    local count="${found##*$'\n'}" path line name short=0
    while IFS=$'\t' read -r path line name; do
        [ "$path" = "$count" ] && continue
        short=$((short + 1))
        fail "$path:$line names a test $name, which is no sentence (§5d rule 21)"
        action "name it as the sentence it proves, three words at the least: what holds, of what"
    done <<<"$found"
    note "$count test(s), $short named in fewer than three words"
}

check_test_gates() {
    # §5d rule 33: a test that asks a program is ignored with the one reason,
    # "an oracle: needs <programs>, and the mechanism stage runs it", which
    # the mechanism stage's oracle groups run, and sits with its topic -- in
    # no file named *_oracle.rs. A measurement, run by hand, is the one other
    # form: "a measurement: run it with --ignored when <when>". Any other
    # reason, and an ignore without one, fails unless ci/ignore-reasons.tsv
    # names the test with why; an entry whose test has one of the two forms
    # now, or is gone, fails too, so that the list only shrinks. A test that
    # needs something outside the machine is behind the feature named for it
    # once per file -- #![cfg(feature = "...")] before the file's first item,
    # or required-features for a harness = false target -- so a cfg(feature
    # anywhere else in a crate's tests/ fails. Comments are blanked first, so
    # that an #[ignore] a comment speaks of is not one. A test of a harness =
    # false target of the atomos Desktop is ignored the same way, by
    # `Test::ignored("<name>", "<reason>", ...)` (decision 0104): its name
    # and reason are read from the call, held to the same two forms.
    have_python "the tests' gates" || return
    local listed="$REPO_ROOT/ci/ignore-reasons.tsv"
    local -A excepted=()
    local entry name reason
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry name reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$name" ] || [ -z "$reason" ]; then
                fail "ci/ignore-reasons.tsv lists $entry without its test or its reason (§5d rule 33)"
                action "write <path>, a tab, the test, a tab, why it is ignored as neither an oracle nor a measurement"
            fi
            excepted["$entry"$'\t'"$name"]=0
        done <"$listed"
    fi
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
ignore = re.compile(r"#\s*\[\s*ignore\s*(?:=\s*\"((?:[^\"\\]|\\.)*)\"\s*)?\]")
harnessed = re.compile(r"\bTest::ignored\(\s*\"(\w+)\"\s*,\s*\"((?:[^\"\\]|\\.)*)\"")
function = re.compile(r"\s*(?:#\s*\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)")
forms = [re.compile(r"an oracle: needs \S.*, and the mechanism stage runs it"),
         re.compile(r"a measurement: run it with --ignored when \S.*")]
gate = re.compile(r"\bcfg(?:_attr)?\s*\(\s*(?:(?:not|any|all)\s*\(\s*)*feature\b")
head = re.compile(r"\s*(?:#!\s*\[(?:[^\[\]]|\[[^\]]*\])*\]\s*)*")

def uncommented(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)) if m.group(1) else m.group(0))
        last = m.end()
    return "".join(out + [text[last:]])

ignored = 0
for path in paths:
    where = os.path.relpath(path, root)
    code = uncommented(open(path, encoding="utf-8").read())
    found = []
    for m in ignore.finditer(code):
        follows = function.match(code, m.end())
        found.append((m.start(), m.group(1), follows.group(1) if follows else "?"))
    # The literals are kept by uncommented(), so the call reads whole. A
    # harnessed test is a target under tests/; the unit tests of the harness
    # build Test values as data, which gate nothing.
    if where.split(os.sep)[2:3] == ["tests"]:
        found += [(m.start(), m.group(2), m.group(1)) for m in harnessed.finditer(code)]
    for start, reason, name in sorted(found):
        ignored += 1
        if reason is not None and any(form.fullmatch(reason) for form in forms):
            print(f"FORMED\t{where}\t{name}")
            if forms[0].fullmatch(reason):
                print(f"ORACLE\t{where}\t{name}\t{where.split(os.sep)[1]}")
        else:
            print(f"IGNORE\t{where}\t{name}\t{code.count(chr(10), 0, start) + 1}\t{reason or str()}")
    # A golden of Rust is the output of a generator, which a test compiles
    # (rule 32), gated as the generator writes it, and no test.
    if where.split(os.sep)[2:3] != ["tests"] or where.split(os.sep)[3:4] == ["golden"]:
        continue
    if where.endswith("_oracle.rs"):
        print(f"FAIL\t{where} keeps oracle tests in a file of their own\tmove them into the file of their topic: an oracle test sits with its topic")
    first = head.match(code).end()
    for m in gate.finditer(code):
        if m.start() < first:
            continue
        print(f"FAIL\t{where}:{code.count(chr(10), 0, m.start()) + 1} gates by a feature below the file\x27s first item\tgate the whole file, #![cfg(feature = \"...\")] at its head, or a harness = false target with required-features")
print(ignored)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the tests' gates could not be read (§5d rule 33)"
        return
    fi
    local count="${found##*$'\n'}" kind path test at said off=0 listing=0 oracles=0
    oracle_groups
    while IFS=$'\t' read -r kind path test at said; do
        case "$kind" in
            FAIL)
                fail "$path (§5d rule 33)"
                action "$test" ;;
            FORMED)
                [ -n "${excepted["$path"$'\t'"$test"]+listed}" ] && excepted["$path"$'\t'"$test"]=2 ;;
            ORACLE)
                oracles=$((oracles + 1))
                # Its crate's name, where another line says the test's.
                oracle_registered "$at" "$test" && continue
                fail "$path ignores $test as an oracle the mechanism stage runs, and none of its oracle groups names it (§5d rule 33)"
                action "add a group \"$at:<programs>:<the test's name or a part of it>\" to oracle_groups in ci/legacy.sh, the programs it needs named" ;;
            IGNORE)
                off=$((off + 1))
                if [ -n "${excepted["$path"$'\t'"$test"]+listed}" ]; then
                    excepted["$path"$'\t'"$test"]=1
                    listing=$((listing + 1))
                    continue
                fi
                if [ -n "$said" ]; then
                    fail "$path:$at ignores $test for \"$said\" (§5d rule 33)"
                else
                    fail "$path:$at ignores $test without a reason (§5d rule 33)"
                fi
                action "#[ignore = \"an oracle: needs <programs>, and the mechanism stage runs it\"], or \"a measurement: run it with --ignored when <when>\"" ;;
        esac
    done <<<"$found"
    for entry in "${!excepted[@]}"; do
        case "${excepted[$entry]}" in
            1) continue ;;
            2) fail "ci/ignore-reasons.tsv lists ${entry#*$'\t'} in ${entry%%$'\t'*}, whose reason has one of the two forms now (§5d rule 33)" ;;
            *) fail "ci/ignore-reasons.tsv lists ${entry#*$'\t'} in ${entry%%$'\t'*}, which ignores no such test (§5d rule 33)" ;;
        esac
        action "take the line out: the list only shrinks"
    done
    note "$count ignored test(s): $off for a reason of neither form, $listing of them on ci/ignore-reasons.tsv; $oracles oracle(s), each named by a group of the mechanism stage"
}

# Whether an oracle group of the mechanism stage (oracle_groups) runs the
# test $2 of the crate $1: a group of the crate that names no test -- it
# runs every ignored one -- or one whose filter is part of the test's name,
# as cargo's filter matches. An oracle no group names is ignored and never
# run: a check nobody notices losing (the review of 2026-12-16, finding 4).
oracle_registered() {
    local group rest
    for group in "${ORACLE_GROUPS[@]}"; do
        [ "${group%%:*}" = "$1" ] || continue
        rest="${group#*:}"
        [ "$rest" = "${rest%%:*}" ] && return 0
        case "$2" in *"${rest#*:}"*) return 0 ;; esac
    done
    return 1
}

check_property_cases() {
    # §5d rule 34: a property test runs the case count of its tier, which
    # proptest reads from PROPTEST_CASES. A file sets its own only with
    # ProptestConfig::with_cases and a comment on the line right above it
    # saying why: the struct's own spelling, { cases: n, .. }, fails, and so
    # does a with_cases without its comment.
    have_python "the property tests' case counts" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
field = re.compile(r"\b(?:ProptestConfig|test_runner\s*::\s*Config)\s*\{[^{}]*\bcases\s*:")
counted = re.compile(r"\bwith_cases\s*\(")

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
        print(f"FAIL\t{where}:{code.count(chr(10), 0, m.start()) + 1} sets a case count as the struct\x27s field\tProptestConfig::with_cases(n), with a comment on the line above saying why")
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

check_error_bindings() {
    # §5d rule 16: an error value is bound as `error` -- `why` only for a
    # String reason passed on as a message -- and nothing is bound as `e` or
    # `err`, an error or anything else: a closure over entries says `entry`,
    # an RSA key's exponent `exponent`. Comments and literals are masked
    # first, an inline format argument kept, so that "{e}" fails as the
    # binding it prints does; another crate's field or method (`.err()`,
    # `key.e()`), a path into an item (`Result::err`) and a lifetime are not
    # bindings.
    have_python "the error bindings" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
argument = re.compile(r"(?<!\{)\{(e|err)(?=[:}])")
binding = re.compile(r"(?<![A-Za-z0-9_\x27.])(?<!::)(e|err)(?![A-Za-z0-9_])")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        kept = re.sub(r"[^\n]", " ", m.group(0))
        if m.group(2):
            for named in argument.finditer(m.group(0)):
                kept = kept[:named.start()] + named.group(0) + kept[named.end():]
        out.append(kept)
        last = m.end()
    return "".join(out + [text[last:]])

for path in paths:
    where = os.path.relpath(path, root)
    code = masked(open(path, encoding="utf-8").read())
    said = set()
    for m in binding.finditer(code):
        place = (code.count(chr(10), 0, m.start()) + 1, m.group(1))
        if place not in said:
            said.add(place)
            print(f"{where}\t{place[0]}\t{place[1]}")
print(len(paths))
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the error bindings could not be read (§5d rule 16)"
        return
    fi
    local count="${found##*$'\n'}" path line name bound=0
    while IFS=$'\t' read -r path line name; do
        [ "$path" = "$count" ] && continue
        bound=$((bound + 1))
        fail "$path:$line binds a value as $name (§5d rule 16)"
        action "bind an error as error, a reason passed on as text as why, and anything else as the word for what it is"
    done <<<"$found"
    note "$count source(s), $bound value(s) bound as e or err"
}

check_text_methods() {
    # §5d rule 18: the word a variant is written with in a file is
    # `fn word(self) -> &'static str`, a value's one text for a person its
    # Display, and the sentence it gives the log beside it `said()`. So an
    # `as_str(self)` or a `name(self)` that returns a `&'static str` fails --
    # it is `word` -- and so does a function called `shown`, `described` or
    # `describe` that returns text, or text where there is any: it is
    # `said`, the value's Display, or a
    # name for what else it makes. Comments and literals are masked first.
    have_python "the text methods" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
word = re.compile(r"\bfn\s+(as_str|name)\s*\(\s*self\s*\)\s*->\s*&\s*\x27static\s+str\b")
said = re.compile(r"\bfn\s+(shown|described|describe)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*->\s*(?:Option\s*<\s*)?(?:String\b|&\s*(?:\x27\w+\s+)?str\b)")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

for path in paths:
    where = os.path.relpath(path, root)
    code = masked(open(path, encoding="utf-8").read())
    for m in word.finditer(code):
        print(f"WORD\t{where}\t{code.count(chr(10), 0, m.start()) + 1}\t{m.group(1)}")
    for m in said.finditer(code):
        print(f"SAID\t{where}\t{code.count(chr(10), 0, m.start()) + 1}\t{m.group(1)}")
print(len(paths))
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the text methods could not be read (§5d rule 18)"
        return
    fi
    local count="${found##*$'\n'}" kind path line name named=0
    while IFS=$'\t' read -r kind path line name; do
        case "$kind" in
            WORD)
                named=$((named + 1))
                fail "$path:$line names a variant's word $name (§5d rule 18)"
                action "call it word: fn word(self) -> &'static str" ;;
            SAID)
                named=$((named + 1))
                fail "$path:$line names a value's text $name (§5d rule 18)"
                action "make it the value's Display, call the sentence for the log said, or name what else it makes" ;;
        esac
    done <<<"$found"
    note "$count source(s), $named text method(s) under another name than word, said or Display"
}

check_identifier_words() {
    # §5d rules 14 and 15: an identifier is made of words -- no abbreviation
    # but the glossary's -- and the words are British English, as the
    # documentation is. A word on the deny list (idx, msg, buf, cfg, err,
    # img), an -ize or -yze stem and an American form of a word whose
    # British one differs (color, center, dialed, armor and the like) fail,
    # unless ci/foreign-words.tsv names the API or the program that fixes
    # them; an entry that covers nothing fails too, so that the list only
    # shrinks. Comments, literals and attributes are masked first; a macro's
    # name and a method called on another value are read where they are
    # defined, not where they are used.
    have_python "the identifiers' words" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, listed, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
attribute = re.compile(r"#!?\[(?:[^\[\]]|\[(?:[^\[\]]|\[[^\]]*\])*\])*\]")
identifier = re.compile(r"(?<![A-Za-z0-9_\x27])[A-Za-z_][A-Za-z0-9_]*")
hump = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+")
abbreviations = {"idx", "msg", "buf", "cfg", "err", "img"}
american = re.compile(
    r"\w*[^s\W]iz(?:e|ed|es|er|ers|ing|ation|ations|able)|\w*yz(?:e|ed|es|er|ing)"
    r"|colors?|colored|coloring|centers?|centered|behaviors?|armor(?:ed|s)?"
    r"|dialed|dialing|labeled|labeling|canceled|canceling|modeled|modeling"
    r"|traveled|traveling|signaled|signaling|leveled|fueled|totaled"
    r"|catalogs?|favors?|favorite|honors?|grays?|fulfills?|enrollment")
english = {"seize", "seized", "seizes", "seizing", "prize", "prizes", "capsize"}

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    code = "".join(out + [text[last:]])
    return attribute.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), code)

def offence(word):
    if word in abbreviations:
        return "an abbreviation the glossary does not list"
    if american.fullmatch(word) and word not in english:
        return "an American spelling"
    return None

entries, files, scoped = {}, {}, {}
if os.path.exists(listed):
    for line in open(listed, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        entry, _, reason = line.partition("\t")
        if not reason:
            print(f"BARE\t{entry}")
        if ":" in entry:
            path, _, run = entry.partition(":")
            scoped.setdefault(path, {})[run] = entry
        elif "/" in entry:
            files[entry] = entry
        else:
            entries[entry] = entry
used = set()

def covered(humps, runs, places):
    for run, entry in runs.items():
        parts = run.split("_")
        exact = run != run.lower()
        for start in range(len(humps) - len(parts) + 1):
            window = humps[start:start + len(parts)]
            if (window if exact else [w.lower() for w in window]) == parts:
                used.add(entry)
                places.update(range(start, start + len(parts)))

for path in paths:
    where = os.path.relpath(path, root)
    if where in files:
        used.add(where)
        continue
    runs = dict(entries)
    runs.update(scoped.get(where, {}))
    code = masked(open(path, encoding="utf-8").read())
    for m in identifier.finditer(code):
        after = code[m.end():m.end() + 2]
        if after.startswith("!") and after != "!=":
            continue
        if code[m.start() - 1:m.start()] == "." and after.startswith("("):
            continue
        humps = hump.findall(m.group(0))
        places = set()
        covered(humps, runs, places)
        for index, part in enumerate(humps):
            why = None if index in places else offence(part.lower())
            if why:
                print(f"WORD\t{where}\t{code.count(chr(10), 0, m.start()) + 1}\t{m.group(0)}\t{part}\t{why}")
                break
for entry in list(entries) + list(files) + [e for runs in scoped.values() for e in runs.values()]:
    if entry not in used:
        print(f"UNUSED\t{entry}")
print(len(paths))
' "$REPO_ROOT" "$REPO_ROOT/ci/foreign-words.tsv" "${sources[@]}")"; then
        fail "the identifiers' words could not be read (§5d rules 14 and 15)"
        return
    fi
    local count="${found##*$'\n'}" kind path line name part why words=0
    while IFS=$'\t' read -r kind path line name part why; do
        case "$kind" in
            WORD)
                words=$((words + 1))
                fail "$path:$line names $name, whose $part is $why (§5d rules 14 and 15)"
                action "write the word out, in British English; a name another API or a program fixes goes on ci/foreign-words.tsv with who fixes it" ;;
            BARE)
                fail "ci/foreign-words.tsv lists $path without who fixes it (§5d rules 14 and 15)"
                action "say, after a tab, which API or program names it so" ;;
            UNUSED)
                fail "ci/foreign-words.tsv lists $path, which no identifier it covers carries (§5d rules 14 and 15)"
                action "take the line out: the list only shrinks" ;;
        esac
    done <<<"$found"
    note "$count source(s), $words identifier(s) with an abbreviation or an American spelling no entry covers"
}

check_module_names() {
    # §5d rule 19: a module that holds one configuration block's logic is
    # named for the block's key, the same under atomos-config's schema/,
    # coherence/ and expectations/; one that holds no block's -- what every
    # image carries, the project's derivation -- is on
    # ci/cross-block-modules.tsv with what it holds, and an entry whose file
    # is gone fails, so that the list only shrinks. And no two sibling
    # modules under a crate's src/ differ only by inflection -- credential
    # and credentials, network and networks.
    local base="$REPO_ROOT/crates/atomos-config/src"
    local listed="$REPO_ROOT/ci/cross-block-modules.tsv"
    local -A blocks=() excepted=()
    local entry reason file stem inspected=0
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$reason" ]; then
                fail "ci/cross-block-modules.tsv lists $entry without what it holds (§5d rule 19)"
                action "say, after a tab, what the module holds that is no one block's"
            fi
            excepted["$entry"]=0
        done <"$listed"
    fi
    for file in "$base"/schema/*.rs "$base"/schema/*/mod.rs; do
        [ -f "$file" ] || continue
        stem="${file#"$base"/schema/}"
        stem="${stem%/mod.rs}"
        blocks["${stem%.rs}"]=1
    done
    for file in "$base"/coherence/*.rs "$base"/coherence/*/mod.rs \
        "$base"/expectations/*.rs "$base"/expectations/*/mod.rs; do
        [ -f "$file" ] || continue
        local relpath; relpath="$(rel "$file")"
        stem="${file#"$base"/*/}"
        stem="${stem%/mod.rs}"
        stem="${stem%.rs}"
        [ "$stem" = mod ] && continue
        inspected=$((inspected + 1))
        [ -n "${blocks[$stem]+block}" ] && continue
        if [ -n "${excepted[$relpath]+listed}" ]; then
            excepted["$relpath"]=1
            continue
        fi
        fail "$relpath is named for no module of schema/ (§5d rule 19)"
        action "name it for the block's key, as schema/ does; a module of no one block goes on ci/cross-block-modules.tsv with what it holds"
    done
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/cross-block-modules.tsv lists $entry, which is no module beside the blocks' (§5d rule 19)"
        action "take the line out: the list only shrinks"
    done
    local directory name other ending twins=0
    local names=()
    while IFS= read -r directory; do
        names=()
        for file in "$directory"/*.rs "$directory"/*/; do
            [ -e "$file" ] || continue
            name="${file%/}"
            name="${name##*/}"
            name="${name%.rs}"
            case "$name" in mod|lib|main) ;; *) names+=("$name") ;; esac
        done
        for name in "${names[@]}"; do
            for other in "${names[@]}"; do
                [ "$name" = "$other" ] && continue
                for ending in s es d ed ing; do
                    if [ "$name" = "$other$ending" ] \
                        || { [ "$ending" = s ] && [ "${other%y}" != "$other" ] \
                            && [ "$name" = "${other%y}ies" ]; }; then
                        twins=$((twins + 1))
                        fail "$(rel "$directory") has the modules $other and $name, which differ only by inflection (§5d rule 19)"
                        action "name each for what it holds, so that the two read as two things"
                        break
                    fi
                done
            done
        done
    done < <(find "$REPO_ROOT"/crates/*/src -type d 2>/dev/null)
    note "$inspected module(s) beside the blocks named for one or listed, $twins sibling pair(s) apart only by inflection"
}

check_parser_names() {
    # §5d rule 17 and §7: a parser is `read(input) -> Result<T, Error>`, and
    # a conversion that can fail only by "not one of these" is FromStr. So a
    # function called parse or from_text that is visible beyond its module --
    # pub, pub(crate), pub(super) -- in a crate's src/ fails; and a fuzz
    # target called read_* that calls no function named read fails, as a
    # target is named for the parser it feeds. Either may be on
    # ci/parser-names.tsv with its reason; an entry that no longer holds
    # fails, so that the list only shrinks. Comments and test code are not
    # read.
    local listed="$REPO_ROOT/ci/parser-names.tsv"
    local -A excepted=()
    local entry reason file relpath line text inspected=0 targets=0 kept=0
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$reason" ]; then
                fail "ci/parser-names.tsv lists $entry without its reason (§5d rule 17)"
                action "say, after a tab, why the name stays and what would end the exception"
            fi
            excepted["$entry"]=0
        done <"$listed"
    fi
    while IFS= read -r file; do
        relpath="$(rel "$file")"
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            if [ -n "${excepted[$relpath]+listed}" ]; then
                [ "${excepted[$relpath]}" -eq 0 ] && kept=$((kept + 1))
                excepted["$relpath"]=1
                continue
            fi
            fail "$relpath:$line names a parser $(printf '%s' "$text" | grep -oE '(parse|from_text)' | head -1) (§5d rule 17)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "call it read, returning Result<T, Error>; a conversion that fails only by not being one of its kind is FromStr"
        done < <(production_code "$file" \
            | grep -nE '(^|[^[:alnum:]_])pub(\([^)]*\))?[[:space:]]+(const[[:space:]]+)?fn[[:space:]]+(parse|from_text)[[:space:]]*[<(]' || true)
    done < <(tracked_files 'crates/*/src/*.rs')
    while IFS= read -r file; do
        relpath="$(rel "$file")"
        targets=$((targets + 1))
        production_code "$file" | grep -E '(^|[^[:alnum:]_])read[[:space:]]*\(' >/dev/null && continue
        if [ -n "${excepted[$relpath]+listed}" ]; then
            excepted["$relpath"]=1
            kept=$((kept + 1))
            continue
        fi
        fail "$relpath is a read_ fuzz target that calls no function named read (§5d rule 17)"
        action "feed it the format's read, or name the target for what it does; one that reads its format through more than one function goes on ci/parser-names.tsv with why"
    done < <(tracked_files 'fuzz/targets/read_*.rs')
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/parser-names.tsv lists $entry, which names no parser otherwise now (§5d rule 17)"
        action "take the line out: the list only shrinks"
    done
    note "$inspected source(s) and $targets read_ fuzz target(s) name a parser read, $kept file(s) excepted on ci/parser-names.tsv"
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
        action "ask org.atomos.Power for the profile, or read the knobs through atomos_power::machine; a second writer overwrites the first"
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

check_long_files() {
    # §5d rule 10 (finding S6): no Rust source is longer than 3,000 lines, the
    # limit rustc's own tidy holds (`LINES = 3000`). A file that must be
    # longer -- a generated table -- is on ci/long-files.tsv with its reason;
    # an entry whose file is no longer over the limit, or is gone, fails, so
    # that the list only shrinks. Every tracked .rs file is counted, tests and
    # fuzz targets as much as src/.
    local listed="$REPO_ROOT/ci/long-files.tsv" limit=3000
    local -A excepted=()
    local entry reason file relpath length inspected=0 kept=0
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$reason" ]; then
                fail "ci/long-files.tsv lists $entry without its reason (§5d rule 10)"
                action "say, after a tab, why the file is that long and what would end the exception"
            fi
            excepted["$entry"]=0
        done <"$listed"
    fi
    while IFS= read -r file; do
        relpath="$(rel "$file")"
        inspected=$((inspected + 1))
        length="$(wc -l <"$file")"
        [ "$length" -gt "$limit" ] || continue
        if [ -n "${excepted[$relpath]+listed}" ]; then
            excepted["$relpath"]=1
            kept=$((kept + 1))
            continue
        fi
        fail "$relpath is $length lines long, over $limit (§5d rule 10)"
        action "split it along its seams, a module a file; a file that must be longer goes on ci/long-files.tsv with why"
    done < <(tracked_files '*.rs')
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/long-files.tsv lists $entry, which is no file over $limit lines now (§5d rule 10)"
        action "take the line out: the list only shrinks"
    done
    note "$inspected Rust source(s), $kept of them over $limit lines and on ci/long-files.tsv"
}

check_public_surfaces() {
    # §5d rule 11 (finding S7): an item has one public path. A library's
    # module is `pub`, and its path is part of the item's name, or private,
    # and its items are re-exported from the module above it -- never both
    # for one item. So a `pub use` in a module a caller can reach, of an item
    # whose own module a caller can reach too, fails: the item would have two
    # names. A crate does not re-export another workspace crate's items -- a
    # caller depends on the crate that owns them -- so a `pub use atomos_*`
    # anywhere in a crate's src/ fails. A foreign type in a public signature
    # is re-exported once, at the crate root, with a comment saying why: a
    # `pub use` of another crate outside the root fails, and one at the root
    # without a comment directly above it. The modules are walked from each
    # lib.rs as rustc walks them -- `mod name;` to name.rs or name/mod.rs,
    # inline modules in place, #[cfg(test)] ones not at all -- after comments
    # and literals are masked.
    have_python "the public surfaces" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*/src/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)"
                   r"|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
item = re.compile(r"((?:#\[[^\]]*\]\s*)*)(pub(?:\s*\([^)]*\))?\s+)?"
                  r"(?:(mod)\s+(\w+)\s*([;{])|(use)\s+([^;]*);)")
WORKSPACE = {os.path.basename(os.path.dirname(os.path.dirname(p))).replace("-", "_")
             for p in paths if re.search(r"/src/(lib|main)\.rs$", p)}

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

def leaves(prefix, text):
    depth, start, parts = 0, 0, []
    for index, character in enumerate(text):
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
        elif character == "," and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    out = []
    for part in (one.strip() for one in parts):
        if not part:
            continue
        if part.endswith("}") and "{" in part:
            head, inner = part.split("{", 1)
            out.extend(leaves(prefix + [s for s in head.strip().split("::") if s], inner[:-1]))
        else:
            part = re.sub(r"\s+as\s+\w+$", "", part)
            out.append(prefix + [s.strip() for s in part.split("::") if s.strip()])
    return out

class Module:
    def __init__(self, path, public):
        self.path, self.public, self.children, self.uses = path, public, {}, []

def body_end(code, opening):
    depth = 0
    for index in range(opening, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(code)

def walk(module, file, code, start, end, directory):
    index, depth = start, 0
    while index < end:
        character = code[index]
        if character in "{}":
            depth += 1 if character == "{" else -1
            index += 1
            continue
        boundary = index == 0 or not re.match(r"\w", code[index - 1])
        m = item.match(code, index) if depth == 0 and boundary and character in "#pmu" else None
        if not m:
            index += 1
            continue
        testing = "cfg(test)" in re.sub(r"\s", "", m.group(1))
        visibility = re.sub(r"\s", "", m.group(2) or "")
        line = code.count("\n", 0, m.start(2) if m.group(2) else (m.start(3) if m.group(3) else m.start(6))) + 1
        if m.group(3):
            name = m.group(4)
            child = Module(module.path + [name], module.public and visibility == "pub")
            if m.group(5) == ";":
                if not testing:
                    module.children[name] = child
                    for candidate in (os.path.join(directory, name + ".rs"),
                                      os.path.join(directory, name, "mod.rs")):
                        if os.path.isfile(candidate):
                            text = masked(open(candidate, encoding="utf-8").read())
                            walk(child, candidate, text, 0, len(text),
                                 os.path.join(directory, name))
                            break
                index = m.end()
                continue
            closing = body_end(code, m.end() - 1)
            if not testing:
                module.children[name] = child
                walk(child, file, code, m.end(), closing, os.path.join(directory, name))
            index = closing + 1
            continue
        if not testing and visibility == "pub":
            tree = re.sub(r"\s+", " ", m.group(7)).strip()
            module.uses.append((file, line, leaves([], tree)))
        index = m.end()

def commented(file, line):
    lines = open(file, encoding="utf-8").read().split("\n")
    at = line - 2
    while at >= 0 and lines[at].strip().startswith("#["):
        at -= 1
    return at >= 0 and lines[at].strip().startswith("//")

def report(kind, at, line, *named):
    print("\t".join([kind, at, str(line)] + ["::".join(path) for path in named]))

def find(top, segments):
    node = top
    for segment in segments:
        node = node.children.get(segment)
        if node is None:
            return None
    return node

def modules(node):
    yield node
    for child in node.children.values():
        yield from modules(child)

uses = 0
for path in sorted(paths):
    where = os.path.relpath(path, root)
    m = re.match(r"crates/([^/]+)/src/(lib|main)\.rs$", where)
    if not m:
        continue
    library = m.group(2) == "lib"
    top = Module([], library)
    text = masked(open(path, encoding="utf-8").read())
    walk(top, path, text, 0, len(text), os.path.dirname(path))
    for module in modules(top):
        for file, line, found in module.uses:
            at = os.path.relpath(file, root)
            for leaf in found:
                uses += 1
                first = leaf[0]
                if first == "crate":
                    absolute = leaf[1:]
                elif first == "self":
                    absolute = module.path + leaf[1:]
                elif first == "super":
                    absolute, rest = list(module.path), list(leaf)
                    while rest and rest[0] == "super":
                        absolute, rest = absolute[:-1], rest[1:]
                    absolute += rest
                elif first in module.children:
                    absolute = module.path + leaf
                elif first in WORKSPACE:
                    report("WORKSPACE", at, line, leaf)
                    continue
                elif first in ("std", "core", "alloc"):
                    continue
                else:
                    if module.path:
                        report("FOREIGN", at, line, leaf)
                    elif not commented(file, line):
                        report("UNSAID", at, line, leaf)
                    continue
                if not library or not module.public:
                    continue
                owner = find(top, absolute[:-1])
                if owner is not None and owner.public and owner.path != module.path:
                    crate = m.group(1).replace("-", "_")
                    report("TWICE", at, line, leaf, [crate] + absolute)
print(uses)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the public surfaces could not be read (§5d rule 11)"
        return
    fi
    local count="${found##*$'\n'}" kind path line what where wrong=0
    while IFS=$'\t' read -r kind path line what where; do
        [ "$kind" = "$count" ] && continue
        wrong=$((wrong + 1))
        case "$kind" in
            TWICE)
                fail "$path:$line re-exports $what, which is public as $where too (§5d rule 11)"
                action "an item has one public path: drop the re-export and call it by its module, or make the module private" ;;
            WORKSPACE)
                fail "$path:$line re-exports $what, another workspace crate's item (§5d rule 11)"
                action "a caller depends on the crate that owns it and names it there" ;;
            FOREIGN)
                fail "$path:$line re-exports $what below the crate root (§5d rule 11)"
                action "a foreign type in a public signature is re-exported once, at the crate root, with a comment saying why" ;;
            UNSAID)
                fail "$path:$line re-exports $what at the root with no comment saying why (§5d rule 11)"
                action "say above it why a caller needs the foreign type through this crate" ;;
        esac
    done <<<"$found"
    note "$count re-exported path(s) in the crates' src/, $wrong of them a second path or another crate's"
}

check_data_places() {
    # §5d rules 7 and 32 (finding S10): what a library compiles in is in its
    # data/, a test's inputs are in tests/fixtures/<topic>/ and its goldens in
    # tests/golden/<id>/, and nothing but Rust is under src/. A crate reads
    # nothing from another crate's src/ or tests/: what two crates need sits
    # in the data/ of the crate that owns it. So a file under a crate's src/
    # that is not a .rs fails; a file under its tests/ that is no .rs and is
    # in neither tests/fixtures/<topic>/ nor tests/golden/<id>/ fails, but
    # for proptest's *.proptest-regressions, which proptest keeps beside the
    # test; and a string literal in a crate's Rust -- an include_str!, an
    # include_bytes!, a path joined -- that climbs (`..`) into
    # atomos-<other>/src or atomos-<other>/tests fails, unless its file is on
    # ci/data-places.tsv with its reason; an entry whose file names no such
    # path, or is gone, fails, so that the list only shrinks. Comments are not
    # read. fuzz/ is no crate of the workspace, and reads fixtures and corpora.
    have_python "the data places" || return
    local listed="$REPO_ROOT/ci/data-places.tsv"
    local -A excepted=()
    local files=() found entry reason
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in ''|'#'*) continue ;; esac
            if [ -z "$reason" ]; then
                fail "ci/data-places.tsv lists $entry without its reason (§5d rule 7)"
                action "say, after a tab, why it reads another crate's source and what would end the exception"
            fi
            excepted["$entry"]=0
        done <"$listed"
    fi
    mapfile -t files < <(tracked_files 'crates/*')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)"
                   r"|r(#*)\"(.*?)\"\2|b?\"((?:[^\"\\]|\\.)*)\""
                   r"|b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27", re.S)
climbing = re.compile(r"\.\./(?:.*/)?(atomos-[a-z0-9-]+)/(src|tests)(?:/|$)")
read = 0
for path in paths:
    where = os.path.relpath(path, root)
    m = re.match(r"crates/([^/]+)/(.*)$", where)
    if not m:
        continue
    crate, inside = m.group(1), m.group(2)
    if inside.startswith("src/") and not inside.endswith(".rs"):
        print(f"SRC\t{where}")
    if inside.startswith("tests/") and not inside.endswith(".rs"):
        placed = re.match(r"tests/(fixtures|golden)/[^/]+/.", inside)
        regressions = re.match(r"tests/[^/]+\.proptest-regressions$", inside)
        if not placed and not regressions:
            print(f"TESTS\t{where}")
    if not where.endswith(".rs"):
        continue
    read += 1
    text = open(path, encoding="utf-8").read()
    for literal in token.finditer(text):
        if literal.group(1):
            continue
        value = literal.group(3) if literal.group(3) is not None else (literal.group(4) or "")
        for climbed in climbing.finditer(value):
            if climbed.group(1) != crate:
                line = text.count(chr(10), 0, literal.start()) + 1
                print(f"CLIMBS\t{where}\t{line}\t{climbed.group(1)}/{climbed.group(2)}")
print(read)
' "$REPO_ROOT" "${files[@]}")"; then
        fail "the data places could not be read (§5d rule 7)"
        return
    fi
    local count="${found##*$'\n'}" kind path line what wrong=0 kept=0
    while IFS=$'\t' read -r kind path line what; do
        [ "$kind" = "$count" ] && continue
        if [ "$kind" = CLIMBS ] && [ -n "${excepted[$path]+listed}" ]; then
            [ "${excepted[$path]}" -eq 0 ] && kept=$((kept + 1))
            excepted["$path"]=1
            continue
        fi
        wrong=$((wrong + 1))
        case "$kind" in
            SRC)
                fail "$path is data under src/ (§5d rule 7)"
                action "what the crate compiles in goes to its data/, a test's input to tests/fixtures/<topic>/" ;;
            TESTS)
                fail "$path is in neither tests/fixtures/<topic>/ nor tests/golden/<id>/ (§5d rule 32)"
                action "move it under the topic of the tests that read it, and follow every path that names it" ;;
            CLIMBS)
                fail "$path:$line reads $what, another crate's (§5d rule 7)"
                action "what two crates need sits in the data/ of the crate that owns it; reach it through that crate's API or a path into its data/" ;;
        esac
    done <<<"$found"
    for entry in "${!excepted[@]}"; do
        [ "${excepted[$entry]}" -eq 1 ] && continue
        fail "ci/data-places.tsv lists $entry, which names no path into another crate's src/ or tests/ now (§5d rule 7)"
        action "take the line out: the list only shrinks"
    done
    note "$count Rust file(s) of the crates read for paths into another crate, $wrong file(s) or path(s) out of place, $kept file(s) on ci/data-places.tsv"
}

check_module_docs() {
    # §5d rule 5 and §8: every file of a crate's src/ opens with the SPDX
    # line and a `//!` saying what it holds -- after the SPDX line and the
    # plain comment beneath it, if any (an adopted file's provenance), and
    # before any code. missing_docs cannot see this: it asks for a module's
    # doc only where the module is exported. A file another includes with
    # `include!("...")` cannot carry an inner doc, which rustc refuses there,
    # and says what it holds in a plain comment instead; it is held to that.
    have_python "the module docs" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
included = set()
for path in paths:
    text = open(path, encoding="utf-8").read()
    for m in re.finditer(r"(?m)^[ \t]*include!\(\s*\"([^\"]+)\"\s*\)", text):
        included.add(os.path.normpath(os.path.join(os.path.dirname(path), m.group(1))))
checked = 0
for path in paths:
    where = os.path.relpath(path, root)
    if not re.match(r"crates/[^/]+/src/", where):
        continue
    checked += 1
    lines = open(path, encoding="utf-8").read().split("\n")
    first, said = None, False
    for line in lines[1:]:
        text = line.strip()
        if text.startswith("//!"):
            first = "inner"
            break
        if text == "" or text == "//" or (text.startswith("//") and not text.startswith("///")):
            said = said or text.startswith("// ")
            continue
        first = "code"
        break
    if os.path.normpath(path) in included:
        if first == "inner" or not said:
            print(f"INCLUDED\t{where}")
    elif first != "inner":
        print(f"MISSING\t{where}")
print(checked)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the module docs could not be read (§5d rule 5)"
        return
    fi
    local count="${found##*$'\n'}" kind path missing=0
    while IFS=$'\t' read -r kind path; do
        case "$kind" in
            MISSING)
                missing=$((missing + 1))
                fail "$path has no //! after its SPDX line (§5d rule 5)"
                action "say, in a //! after the SPDX line and before any code, what the file holds and why it is a module of its own" ;;
            INCLUDED)
                missing=$((missing + 1))
                fail "$path is included with include! and says what it holds in no plain comment (§5d rule 5)"
                action "write what it holds as a // comment after the SPDX line: rustc refuses an inner doc in an included file" ;;
        esac
    done <<<"$found"
    note "$count file(s) of src/, $missing without a module doc"
}

check_item_docs() {
    # §5d rule 13 and §8: every item visible beyond its module -- pub,
    # pub(crate), pub(super), pub(in ...) -- carries a `///`, in every
    # crate's src/ outside its #[cfg(test)] module. missing_docs holds only
    # what a crate exports, and clippy's missing_docs_in_private_items every
    # private item too; no lint draws the line at the module, so this does.
    # An item is a fn, struct, enum, union, trait, type, const, static, an
    # inline mod (whose `//!` inside counts), and a macro_rules! that its
    # file re-exports with `pub(...) use` or marks #[macro_export]. A field
    # is no item, and a `mod name;` is the module docs' to hold. Comments and
    # literals are masked first, a doc comment kept as its marker; a
    # #[doc = "..."] attribute counts as a doc.
    have_python "the item docs" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*/src/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(///(?!/)[^\n]*|/\*\*(?!/).*?\*/)|(//[^\n]*|/\*.*?\*/)"
                   r"|(r(#*)\".*?\"\4|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
item = re.compile(r"(?m)^[ \t]*pub(?:\((?:crate|super|in [^)]*)\))?[ \t]+"
                  r"(?:(?:const|unsafe|async|extern(?:[ \t]+\"[^\"]*\")?)[ \t]+)*"
                  r"(fn|struct|enum|union|trait|type|const|static|mod)[ \t]+(\w+)")
macro = re.compile(r"(?m)^[ \t]*macro_rules![ \t]*(\w+)")
reexport = re.compile(r"(?m)^[ \t]*pub(?:\([^)]*\))?[ \t]+use[ \t]+(?:\w+::)*(\w+)[ \t]*;")
attribute_open = re.compile(r"#!?\[$")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        if m.group(1):
            body = re.sub(r"[^\n]", " ", m.group(0))
            out.append("///" + body[3:])
        else:
            out.append(re.sub(r"[^\n]", " ", m.group(0)))
        last = m.end()
    return "".join(out + [text[last:]])

def tested(code):
    spans = []
    for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", code):
        depth, end = 0, m.end() - 1
        for index in range(m.end() - 1, len(code)):
            if code[index] == "{":
                depth += 1
            elif code[index] == "}":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        spans.append((m.start(), end))
    return spans

def documented(code, start):
    before = code[:start]
    while True:
        before = before.rstrip()
        if before.endswith("]"):
            depth, index = 0, len(before) - 1
            while index >= 0:
                if before[index] == "]":
                    depth += 1
                elif before[index] == "[":
                    depth -= 1
                    if depth == 0:
                        break
                index -= 1
            opening = index - 1
            if opening >= 0 and before[opening] == "#":
                if re.match(r"\[\s*doc\b", before[index:]):
                    return True
                before = before[:opening]
                continue
            return False
        last = before.rsplit("\n", 1)[-1].strip()
        return last.startswith("///")

checked = 0
for path in paths:
    where = os.path.relpath(path, root)
    code = masked(open(path, encoding="utf-8").read())
    spans = tested(code)
    exported = set(reexport.findall(code))
    found = []
    for m in item.finditer(code):
        if any(start <= m.start() <= end for start, end in spans):
            continue
        if "$" in code[m.start():code.find("\n", m.start())]:
            continue
        kind, name = m.group(1), m.group(2)
        if kind == "mod":
            rest = code[m.end():].lstrip()
            if rest.startswith(";"):
                continue
            if rest.startswith("{") and rest[1:].lstrip().startswith("//!"):
                checked += 1
                continue
        found.append((m.start(), kind, name))
    for m in macro.finditer(code):
        if any(start <= m.start() <= end for start, end in spans):
            continue
        head = code[max(0, m.start() - 200):m.start()]
        if m.group(1) in exported or "#[macro_export]" in head.rsplit("\n\n", 1)[-1]:
            found.append((m.start(), "macro", m.group(1)))
    for start, kind, name in found:
        checked += 1
        if not documented(code, start):
            print(f"{where}\t{code.count(chr(10), 0, start) + 1}\t{kind} {name}")
print(checked)
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the item docs could not be read (§5d rule 13)"
        return
    fi
    local count="${found##*$'\n'}" path line name missing=0
    while IFS=$'\t' read -r path line name; do
        [ "$path" = "$count" ] && continue
        missing=$((missing + 1))
        fail "$path:$line has no /// on $name, which is visible beyond its module (§5d rule 13)"
        action "say in a /// what it is or does, and why a caller beyond the module needs it"
    done <<<"$found"
    note "$count item(s) visible beyond their module, $missing without a ///"
}

check_test_durations() {
    # §7 and §5d rule 35 (finding R7): a timeout is a category -- one of
    # atomos-testkit's `Timeout`, named for what a test waits for -- never a
    # literal. A literal `Duration` in test code -- a file of `tests/`, the
    # `#[cfg(test)]` module of a file of `src/` -- is one of three things: a
    # pause the test makes, `sleep(...)`, passed over; a timeout, a bound
    # whose end fails the test, which fails here; or the test's subject -- a
    # duration handed to the code under test, a time computed with, a window
    # whose end is what the test expects, a bound asserted on what the code
    # took -- on ci/test-durations.tsv with why, by file and literal. A row
    # that covers nothing fails, so that the list only shrinks. Comments are
    # masked first, so that a duration a comment names is not one.
    have_python "the test durations" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, listed, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
comment = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
call = re.compile(
    r"(?:(?:std|core)::time::)?(Duration::from_(?:nanos|micros|millis|secs|mins|hours|days|weeks|secs_f32|secs_f64)"
    r"\(\s*[0-9][0-9_]*(?:\.[0-9_]+)?(?:\s*[-+*]\s*[0-9][0-9_]*)*\s*\))")
pause = re.compile(r"sleep\(\s*$")
categories = "crates/atomos-testkit/src/timeout.rs"

def blanked(m):
    return re.sub(r"[^\n]", " ", m.group(0))

rows = {}
for number, row in enumerate(open(listed, encoding="utf-8"), 1):
    row = row.rstrip("\n")
    if not row or row.startswith("#"):
        continue
    fields = row.split("\t")
    if len(fields) != 3 or not fields[2].strip():
        print(f"ROW\t{number}\t{row}")
        continue
    rows[(fields[0], fields[1])] = 0

inspected = 0
for path in paths:
    where = os.path.relpath(path, root)
    if where == categories or not re.match(r"crates/[^/]+/(src|tests)/", where):
        continue
    text = open(path, encoding="utf-8").read()
    code = comment.sub(blanked, text)
    if "/tests/" in where or re.match(r"\s*#!\[cfg\(test\)\]", code):
        start = 0
    else:
        m = re.search(r"#\[cfg\(test\)\]\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+tests\b", code)
        if not m:
            continue
        start = m.start()
    inspected += 1
    for m in call.finditer(code, start):
        if pause.search(code[max(0, m.start() - 40):m.start()]):
            continue
        literal = re.sub(r"\s+", " ", m.group(1))
        if (where, literal) in rows:
            rows[(where, literal)] += 1
            continue
        print(f"LITERAL\t{where}:{code.count(chr(10), 0, m.start()) + 1}\t{literal}")
for (where, literal), seen in sorted(rows.items()):
    if not seen:
        print(f"STALE\t{where}\t{literal}")
print(inspected)
' "$REPO_ROOT" "$REPO_ROOT/ci/test-durations.tsv" "${sources[@]}")"; then
        fail "the durations in tests could not be read (§7, §5d rule 35)"
        return
    fi
    local count="${found##*$'\n'}" kind where what refused=0
    while IFS=$'\t' read -r kind where what; do
        case "$kind" in
            LITERAL)
                refused=$((refused + 1))
                fail "$where waits $what, a literal, where a timeout is a category (§7, §5d rule 35)"
                action "atomos_testkit::timeout::Timeout, named for what is waited for; a duration that is the test's subject goes on ci/test-durations.tsv with why" ;;
            STALE)
                refused=$((refused + 1))
                fail "ci/test-durations.tsv lists $what in $where, which is written there no more (§5d rule 35)"
                action "take the row out: the list only shrinks" ;;
            ROW)
                refused=$((refused + 1))
                fail "ci/test-durations.tsv line $where is not a path, a literal and why: $what"
                action "write it as three columns, separated by tabs" ;;
        esac
    done <<<"$found"
    note "$count file(s) of tests: every timeout a category, $refused literal(s) or row(s) found otherwise"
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

check_uninterrupted_streams() {
    # §5d rule 38 (2026-12-14): a socket given a timeout is read through
    # atomos_cryptography::tls::Uninterrupted, the product's, a test's and
    # the harness's alike. A socket given a timeout is never restarted
    # after a signal -- a stop and a continue fail a read on it as
    # interrupted, handler or none -- and OpenSSL, ureq's transport and a
    # loop of bare reads, unlike the standard library's whole-reads, take
    # that read for a failed one. ci/uninterrupted-streams.py reads every
    # crate's Rust files for a timeout set by hand outside the one module,
    # counts the sockets ci/timed-sockets.tsv admits file by file, and finds
    # a ureq agent made outside atomos-https or a connector of ureq's own
    # anywhere -- ureq's transport reads bare, and its defaults take a
    # proxy from the environment. It asks itself its FIXED cases first.
    have_python "the uninterrupted sockets" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I "$REPO_ROOT/ci/uninterrupted-streams.py" "$REPO_ROOT" \
        "$REPO_ROOT/ci/timed-sockets.tsv" "${sources[@]}")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "uninterrupted sockets: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the sockets given a timeout could not be read: ci/uninterrupted-streams.py failed (§5d rule 38)"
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
            TIMEOUT)
                refused=$((refused + 1))
                fail "$where sets a socket's timeout by hand, which a signal turns into a failed read (§5d rule 38)"
                action "atomos_cryptography::tls::Uninterrupted::new(socket, within), a datagram's receive through its received(); a socket that cannot go through it goes on ci/timed-sockets.tsv with why it is safe" ;;
            AGENT)
                refused=$((refused + 1))
                fail "$where makes a ureq agent, or names a connector of ureq's own, outside atomos-https (§5d rule 38)"
                action "atomos_https::agent(config), or agent_resolving or agent_trusting_only: their TCP step reads through Uninterrupted, their TLS is atomos-cryptography's, and they take no proxy" ;;
            COUNT)
                refused=$((refused + 1))
                fail "ci/timed-sockets.tsv admits $where a count its file does not have: $what (§5d rule 38)"
                action "a new site goes through atomos_cryptography::tls::Uninterrupted; a site gone lowers the row: the list only shrinks" ;;
            ROW)
                refused=$((refused + 1))
                fail "ci/timed-sockets.tsv line $where is not a path, a count and why: $what"
                action "write it as three columns, separated by tabs" ;;
        esac
    done <<<"$found"
    note "$count Rust source(s): $refused socket(s) given a timeout outside atomos_cryptography::tls::Uninterrupted, or ureq agent(s) made outside atomos-https"
}

# A temporary coverage exception (the owner's approvals of 2026-12-21, and
# his condition of 2026-12-22: it goes soon and cannot be forgotten) says
# when it ends and what ends it, each in a column of its own after the path
# -- and after the column naming its lines, where it is an exception of
# some lines alone and has one (`lines:`, which the coverage stage reads
# first): `until: <YYYY-MM-DD>`, the last day it may stand, no more than
# TEMPORARY_HORIZON_DAYS ahead, and `row: M<row>`, the roadmap row whose
# work removes it. It fails every gate that runs the contract stage once
# the day has passed, or once the row is built -- 90 or more in its Done
# column -- while it still stands, so that it goes with the work that made
# it unneeded or is tied anew, with the owner's approval; it is said for
# TEMPORARY_NOTICE_DAYS before its day. A row the roadmap does not hold
# fails as well: a row misspelt would never be built. An entry that calls
# itself temporary without the columns, or says its row in the prose
# ("removed by M<row>", the spelling before 2026-12-22), is refused: nothing
# reads it there, and the entry would stand for ever.
TEMPORARY_HORIZON_DAYS=92
TEMPORARY_NOTICE_DAYS=14
check_temporary_exceptions() {
    ask_breakers check_temporary_exceptions || return
    local exceptions="$REPO_ROOT/ci/coverage-exceptions.tsv" roadmap="$REPO_ROOT/docs/planning/roadmap.md"
    [ -f "$exceptions" ] || { missing ci/coverage-exceptions.tsv "the temporary exceptions' check"; return; }
    [ -f "$roadmap" ] || { missing docs/planning/roadmap.md "the temporary exceptions' check"; return; }
    local today horizon notice line number=0 held=0 path last_day row share at first column where left
    local -a columns
    today="$(date -u +%F)"
    horizon="$(date -u -d "$today + $TEMPORARY_HORIZON_DAYS days" +%F)"
    notice="$(date -u -d "$today + $TEMPORARY_NOTICE_DAYS days" +%F)"
    while IFS= read -r line || [ -n "$line" ]; do
        number=$((number + 1))
        [[ -z "$line" || "$line" == '#'* ]] && continue
        where="ci/coverage-exceptions.tsv line $number"
        # A tab is whitespace to read: two of them would be read as one,
        # and a column left empty would shift the columns after it.
        if [[ "$line" == *$'\t\t'* || "$line" == *$'\t' ]]; then
            fail "$where has an empty column (§7)"
            action "separate the columns by one tab each"
            continue
        fi
        IFS=$'\t' read -r -a columns <<<"$line"
        path="${columns[0]}" last_day="" row=""
        if [[ "${line,,}" =~ removed\ by\ m[0-9] ]]; then
            fail "$where says the row that removes $path in its prose, where nothing reads it (§7)"
            action "write the columns until: <YYYY-MM-DD> and row: M<row> after the path, as §7 says"
        fi
        # The columns before the why: the lines', where there is one, then
        # the expiry's and the row's, in that order and spelt so -- an
        # expiry put before the lines' column would hide it from the
        # coverage stage, which would except the whole file.
        first=1
        # Its spelling is the coverage stage's to hold (ci/coverage.py).
        [[ "${columns[1]:-}" =~ ^[[:space:]]*[Ll][Ii][Nn][Ee][Ss]?[[:space:]]*: ]] && first=2
        for ((at = 1; at < ${#columns[@]}; at++)); do
            column="${columns[at]}"
            if [ "$at" -eq "$first" ] && [[ "$column" == "until: "* ]]; then
                last_day="${column#until: }"
            elif [ "$at" -eq $((first + 1)) ] && [ -n "$last_day" ] && [[ "$column" == "row: "* ]]; then
                row="${column#row: }"
            elif [[ "${column,,}" =~ ^[[:space:]]*(until|row)[[:space:]]*: ]] \
                || { [ "$at" -gt 1 ] && [[ "${column,,}" =~ ^[[:space:]]*lines?[[:space:]]*: ]]; }; then
                fail "$where has \`$column\` out of place or misspelt (§7)"
                action "write until: <YYYY-MM-DD>, then row: M<row>, each a column, after the path and its lines: column"
            fi
        done
        if [ -z "$last_day" ]; then
            if [[ "${line,,}" == *temporar* ]]; then
                fail "$where calls the exception of $path temporary, and says neither its last day nor its row (§7)"
                action "write the columns until: <YYYY-MM-DD> and row: M<row> after the path -- or, for a lasting exception, leave the word out"
            fi
            continue
        fi
        held=$((held + 1))
        if [ -z "$row" ]; then
            fail "$where says until when $path is excepted, and not the row that removes it (§7)"
            action "add the column row: M<row> after until:"
            continue
        fi
        if ! [[ "$last_day" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || [ "$(date -u -d "$last_day" +%F 2>/dev/null)" != "$last_day" ]; then
            fail "$where: until: $last_day is no day of the calendar, written YYYY-MM-DD (§7)"
        elif [ "${today//-/}" -gt "${last_day//-/}" ]; then
            fail "the coverage exception of $path expired on $last_day (§7)"
            action "cover its lines and take it off ci/coverage-exceptions.tsv -- a later day is the owner's to grant"
        elif [ "${last_day//-/}" -gt "${horizon//-/}" ]; then
            fail "the coverage exception of $path stands until $last_day, more than $TEMPORARY_HORIZON_DAYS days ahead, past $horizon (§7)"
            action "a temporary exception ends soon: set until: no later than $horizon"
        elif [ "${last_day//-/}" -le "${notice//-/}" ]; then
            left=$(( ($(date -u -d "$last_day" +%s) - $(date -u -d "$today" +%s)) / 86400 ))
            note "the coverage exception of $path ends on $last_day, in $left day(s): its row $row is to remove it before"
        fi
        if ! [[ "$row" =~ ^M[0-9]+\.[0-9]+$ ]]; then
            fail "$where: row: $row is no roadmap row, written M<milestone>.<item> (§7)"
            continue
        fi
        # The Done column, counted from the row's end: a cell's escaped `\|`
        # is no column's end, and an unescaped one in a code span of the
        # item would shift every column counted from its start.
        share="$(awk -v row="$row" '{ line = $0; gsub(/\\\|/, "", line); sub(/[ \t]+$/, "", line)
                n = split(line, cell, "|"); id = cell[2]; gsub(/ /, "", id) }
            id == row { if (cell[n] == "" && n >= 6) { gsub(/ /, "", cell[n - 2]); print cell[n - 2] } else print "?"; exit }' "$roadmap")"
        if [ -z "$share" ]; then
            fail "the coverage exception of $path is removed by $row, which the roadmap does not hold (§7)"
            action "name the row whose work removes it, as docs/planning/roadmap.md holds it"
        elif ! [[ "$share" =~ ^[0-9]+$ ]]; then
            fail "the roadmap's row $row, which removes the coverage exception of $path, says no share done: $share (§7)"
            action "give the row its Done column, a whole number of per cent"
        elif [ "$share" -ge 90 ]; then
            fail "the coverage exception of $path outlived $row, which removes it and has landed (§7)"
            action "cover the lines and take the exception off ci/coverage-exceptions.tsv -- or, where $row cannot reach them, tie it to the row that can, with the owner's approval"
        fi
    done <"$exceptions"
    note "$held temporary coverage exception(s) read, each to say its last day, no later than $horizon, and the row that removes it"
}

# §5d rule 44 (the owner's decision of 2026-12-21): a macro is for generated
# code and for clear repetition alone, never a language of its own inside
# logic. ci/macros.py reads every crate's Rust files and the fuzz targets for
# `macro_rules!` and the manifests for a crate of procedural macros, and holds
# the files that define macros to ci/macros.tsv -- each with its count, met
# exactly, and why: generated, repetition, or debt to be removed -- a list
# that only shrinks. It asks itself its FIXED cases first. Whether a
# repetition is one review holds.
check_macros() {
    ask_breakers check_macros || return
    have_python "the macros" || return
    [ -f "$REPO_ROOT/ci/macros.tsv" ] || { missing ci/macros.tsv "the macros' check"; return; }
    local sources=() manifests=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    mapfile -t manifests < <(crate_manifests)
    if ! found="$(python3 -I "$PIPELINE_ROOT/ci/macros.py" "$REPO_ROOT" \
        "$REPO_ROOT/ci/macros.tsv" "${sources[@]}" "${manifests[@]}")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "macros: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the macros could not be read: ci/macros.py failed (§5d rule 44)"
        action "its FIXED cases say what it must answer; mend the reading, not the case"
        return
    fi
    local count=0 kind where what refused=0
    while IFS=$'\t' read -r kind where what; do
        case "$kind" in
            "") ;;
            "inspected "*) count="${kind#inspected }" ;;
            NEW)
                refused=$((refused + 1))
                fail "$where $what (§5d rule 44)"
                action "write it as functions, or give it a row of ci/macros.tsv: generated or repetition, and why" ;;
            PROC)
                refused=$((refused + 1))
                fail "$where is $what: the workspace writes none (§5d rule 44)" ;;
            *)
                refused=$((refused + 1))
                fail "ci/macros.tsv: $where $what (§5d rule 44)"
                action "a row names its file, its count and its reason; a macro gone lowers its row, and the list only shrinks" ;;
        esac
    done <<<"$found"
    [ "$refused" -eq 0 ] && note "$count source(s): every macro is on ci/macros.tsv with its count and reason"
}

# A macro on no row, and a crate of procedural macros, in a tree whose list
# holds none; and a tree without its list.
breaker_macros_unlisted() {
    mkdir -p "$1/ci" "$1/crates/atomos-alpha/src"
    printf '# none\n' >"$1/ci/macros.tsv"
    printf 'macro_rules! twice {\n    ($x:expr) => {\n        $x + $x\n    };\n}\n' \
        >"$1/crates/atomos-alpha/src/lib.rs"
    check_macros
}
breaker_macros_procedural() {
    mkdir -p "$1/ci" "$1/crates/atomos-alpha/src"
    printf '# none\n' >"$1/ci/macros.tsv"
    printf '[package]\nname = "atomos-alpha"\n\n[lib]\nproc-macro = true\n' \
        >"$1/crates/atomos-alpha/Cargo.toml"
    printf '\n' >"$1/crates/atomos-alpha/src/lib.rs"
    check_macros
}
breaker_macros_moved() {
    check_macros
}

# The breakers: an exception whose row has landed -- its Done column read
# rightly behind an unescaped bar -- one whose day has passed, one that would
# stand too long, one of a row the roadmap does not hold or whose row says
# no share, the columns misspelt, out of order, empty, alone or wrong, the
# row said in prose or the exception called temporary without its columns,
# and the lists moved.
temporary_roadmap() {
    mkdir -p "$1/ci" "$1/docs/planning"
    printf '| ID | Item | Days | Done | Source |\n|----|------|------|------|--------|\n| M0.7 | a machine measured, `a \\| b` | 1 | 90 | breaker |\n| M0.8 | a machine measured later | 1 | 0 | breaker |\n' \
        >"$1/docs/planning/roadmap.md"
}
temporary_exception() {
    temporary_roadmap "$1"
    printf 'crates/a/src/b.rs\t%s\tline 3 only, temporary (a machine measured)\n' "$2" >"$1/ci/coverage-exceptions.tsv"
}
breaker_temporary_outlived() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"$'\t'"row: M0.7"
    check_temporary_exceptions
}
breaker_temporary_expired() {
    temporary_exception "$1" $'until: 2026-01-01\trow: M0.8'
    check_temporary_exceptions
}
breaker_temporary_too_long() {
    temporary_exception "$1" "until: $(date -u -d '+200 days' +%F)"$'\t'"row: M0.8"
    check_temporary_exceptions
}
breaker_temporary_unplanned() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"$'\t'"row: M0.80"
    check_temporary_exceptions
}
breaker_temporary_no_day() {
    temporary_exception "$1" $'until: 2027-02-30\trow: M0.8'
    check_temporary_exceptions
}
breaker_temporary_no_row() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"$'\t'"row: 0.8"
    check_temporary_exceptions
}
breaker_temporary_unpaired() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"
    check_temporary_exceptions
}
breaker_temporary_misspelt() {
    temporary_exception "$1" "Until:$(date -u -d '+10 days' +%F)"$'\t'"row: M0.8"
    check_temporary_exceptions
}
breaker_temporary_reordered() {
    temporary_exception "$1" "row: M0.8"$'\t'"until: $(date -u -d '+10 days' +%F)"
    check_temporary_exceptions
}
breaker_temporary_before_lines() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"$'\t'"row: M0.8"$'\t'"line: 3"
    check_temporary_exceptions
}
breaker_temporary_in_prose() {
    temporary_roadmap "$1"
    printf 'crates/a/src/b.rs\tline 3 only, temporary; removed by M0.8 (a machine measured)\n' \
        >"$1/ci/coverage-exceptions.tsv"
    check_temporary_exceptions
}
breaker_temporary_unsaid() {
    temporary_roadmap "$1"
    printf 'crates/a/src/b.rs\tline 3 only, Temporary, to go with M0.8\n' >"$1/ci/coverage-exceptions.tsv"
    check_temporary_exceptions
}
breaker_temporary_empty_column() {
    temporary_exception "$1" $'\tline: 3\tuntil: 2027-01-31\trow: M0.8'
    check_temporary_exceptions
}
breaker_temporary_shifted_row() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"$'\t'"row: M0.9"
    printf '| M0.9 | a machine measured, `a | b` unescaped | 1 | 90 | breaker |\n' >>"$1/docs/planning/roadmap.md"
    check_temporary_exceptions
}
breaker_temporary_no_share() {
    temporary_exception "$1" "until: $(date -u -d '+10 days' +%F)"$'\t'"row: M0.9"
    printf '| M0.9 | a machine measured | 1 | soon | breaker |\n' >>"$1/docs/planning/roadmap.md"
    check_temporary_exceptions
}
breaker_temporary_moved() {
    mkdir -p "$1/ci"
    printf 'crates/a/src/b.rs\tuntil: 2027-01-31\trow: M0.7\twhy\n' >"$1/ci/coverage-exceptions.tsv"
    check_temporary_exceptions
}

# A figure of ci/coverage-machines.tsv -- how many lines a file only machines
# reach may be short by -- only falls (the coordinator's rule of 2026-12-22,
# so that a gap the owner granted for a time cannot hide in a figure that
# never expires): against the affected stage's base, a figure that rose
# fails, unless its line carries the owner's grant, a column `granted:
# <YYYY-MM-DD>` no later than today and not on the base's line already -- a
# grant is given for the rise it comes with, and a later rise needs one of its
# own. A file new to the list has no figure to keep; the coverage stage holds
# it to what its machines measure.
# The granted column of a line of the machines' list, its columns the
# arguments, or nothing.
machine_grant() {
    local part
    for part in "${@:5}"; do
        [[ "$part" == granted:* ]] && { printf '%s' "$part"; return; }
    done
}
check_machine_figures() {
    ask_breakers check_machine_figures || return
    local machines="$REPO_ROOT/ci/coverage-machines.tsv"
    [ -f "$machines" ] || { missing ci/coverage-machines.tsv "the machines' figures' check"; return; }
    local base today listed line number=0 path figure grant column at risen=0 held=0
    local -a columns
    local -A before=() granted_before=()
    base="$(affected_base)"
    today="$(date -u +%F)"
    if ! git -C "$REPO_ROOT" rev-parse --verify --quiet "$base^{commit}" >/dev/null; then
        fail "the machines' figures: the base $base is no commit to compare with (§7)"
        action "name a base that exists in ATOMOS_AFFECTED_BASE"
        return
    fi
    if ! listed="$(git -C "$REPO_ROOT" show "$base:ci/coverage-machines.tsv" 2>/dev/null)"; then
        note "the machines' figures: $base holds no ci/coverage-machines.tsv, so no figure has risen against it"
        return
    fi
    while IFS= read -r line || [ -n "$line" ]; do
        [[ -z "$line" || "$line" == '#'* ]] && continue
        IFS=$'\t' read -r -a columns <<<"$line"
        before["${columns[0]}"]="${columns[2]:-}"
        granted_before["${columns[0]}"]="$(machine_grant "${columns[@]}")"
    done <<<"$listed"
    while IFS= read -r line || [ -n "$line" ]; do
        number=$((number + 1))
        [[ -z "$line" || "$line" == '#'* ]] && continue
        IFS=$'\t' read -r -a columns <<<"$line"
        path="${columns[0]}" figure="${columns[2]:-}"
        grant="$(machine_grant "${columns[@]}")"
        for ((at = 4; at < ${#columns[@]}; at++)); do
            column="${columns[at]}"
            [[ "${column,,}" =~ ^[[:space:]]*granted[[:space:]]*: ]] || continue
            if ! [[ "$column" =~ ^granted:\ ([0-9]{4}-[0-9]{2}-[0-9]{2})$ ]] \
                || [ "$(date -u -d "${BASH_REMATCH[1]}" +%F 2>/dev/null)" != "${BASH_REMATCH[1]}" ]; then
                fail "ci/coverage-machines.tsv line $number: \`$column\` names no day of the calendar, written granted: YYYY-MM-DD (§7)"
                grant=""
            elif [ "${BASH_REMATCH[1]//-/}" -gt "${today//-/}" ]; then
                fail "ci/coverage-machines.tsv line $number: \`$column\` is a grant after today, $today (§7)"
                grant=""
            fi
        done
        [[ -n "${before[$path]+set}" && "$figure" =~ ^[0-9]+$ && "${before[$path]}" =~ ^[0-9]+$ ]] || continue
        [ "$figure" -gt "${before[$path]}" ] || continue
        if [ -n "$grant" ] && [ "$grant" != "${granted_before[$path]}" ]; then
            held=$((held + 1))
            note "the machines' figure of $path rose from ${before[$path]} to $figure against $base, by the owner's ${grant#granted: }"
            continue
        fi
        risen=$((risen + 1))
        fail "ci/coverage-machines.tsv raises the figure of $path from ${before[$path]} to $figure against $base, without the owner's grant of the day (§7)"
        action "cover the lines in the machine -- or record the owner's grant beside the figure, granted: <YYYY-MM-DD>, a column after its why"
    done <"$machines"
    note "the machines' figures against $base: $risen risen without a grant, $held by the owner's grant"
}

# The breakers: a figure risen, one risen under the base's grant again, a
# grant after today and one of no day, a base that is no commit, and the list
# moved.
machine_figures_laid() {
    mkdir -p "$1/ci"
    printf 'crates/a/src/x.rs\ta/qemu::t\t1\twhy%s\n' "$2" >"$1/ci/coverage-machines.tsv"
    git -C "$1" add -A
    commit_laid "$1" "test: the machines' list"
    printf 'crates/a/src/x.rs\ta/qemu::t\t%s\twhy%s\n' "$3" "$4" >"$1/ci/coverage-machines.tsv"
}
breaker_machine_figures_risen() {
    machine_figures_laid "$1" "" 2 ""
    check_machine_figures
}
breaker_machine_figures_grant_reused() {
    machine_figures_laid "$1" $'\tgranted: 2026-12-01' 2 $'\tgranted: 2026-12-01'
    check_machine_figures
}
breaker_machine_figures_grant_ahead() {
    machine_figures_laid "$1" "" 2 $'\tgranted: 2999-01-01'
    check_machine_figures
}
breaker_machine_figures_grant_no_day() {
    machine_figures_laid "$1" "" 2 $'\tgranted: 2026-02-30'
    check_machine_figures
}
breaker_machine_figures_no_base() {
    machine_figures_laid "$1" "" 1 ""
    check_machine_figures
}
breaker_machine_figures_moved() {
    check_machine_figures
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

check_error_chains() {
    # §5d rule 39 (2026-12-14): an error reported to a person or a test, or
    # made text, is said with every cause under it, by atomos_error::said.
    # An error says its cause once (§6), as its source when the cause is an
    # error, so its Display alone leaves out why: a sandbox test failed with
    # "the sandbox at .../2330087-0", and the full disk under it was never
    # printed. ci/error-chains.py reads every crate's Rust files for a
    # report -- a panic, an assertion's message, a line on standard output
    # or error, a log line or field, a program's say, a tool's output --
    # and for a format, anyhow's macros or a closure handed a Result's error
    # that writes an error value bare; and (§6) for a cause no error of
    # std::io's or atomos's under an error a secret passes through. It asks
    # itself its FIXED cases first, then puts the incident back into the
    # tree's own file, its breaker.
    have_python "the error chains" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs')
    if ! found="$(python3 -I "$REPO_ROOT/ci/error-chains.py" "$REPO_ROOT" "${sources[@]}")"; then
        local line
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "error chains: ${line#FAIL$'\t'}"
        done <<<"$found"
        fail "the reported errors could not be read: ci/error-chains.py failed (§5d rule 39)"
        action "its FIXED cases and its breaker say what it must answer; mend the reading, not the case"
        return
    fi
    local count=0 kind where name refused=0
    while IFS=$'\t' read -r kind where name; do
        case "$kind" in
            "")
                ;;
            "inspected "*)
                count="${kind#inspected }" ;;
            BARE)
                refused=$((refused + 1))
                fail "$where reports the error $name without the causes under it (§5d rule 39)"
                action "write it as atomos_error::said(&$name) -- said($name.as_ref()) for anyhow's; a String reason is bound as why (§5d rule 16)" ;;
            TEXT)
                refused=$((refused + 1))
                fail "$where makes the error $name text without the causes under it (§5d rule 39)"
                action "make it text with atomos_error::said(&$name) -- said($name.as_ref()) for anyhow's; a String reason is bound as why (§5d rule 16)" ;;
            SECRET)
                refused=$((refused + 1))
                fail "$where: an error a secret passes through holds a cause of type $name, whose message may say the input it was handed (§6)"
                action "say the cause in the error's own message, a string that names no input -- or hold an error of std::io's or of atomos's own"
                ;;
        esac
    done <<<"$found"
    note "$count Rust source(s): $refused error(s) reported or made text without the causes under them, or holding a cause that could say a secret"
}

check_shared_helpers() {
    # §5d rules 8, 27, 28 and 32 (findings S23, S31, S32, S33): a helper two
    # places need is written once.
    #
    # - Bytes become hexadecimal through the `hex` crate (decision 0053):
    #   a format string that is one byte as two hex digits and nothing else,
    #   or a table of the sixteen digits, is a copy of it -- in tests too.
    #   A byte inside a wider format (a hardware address, `%xx`, `\xNN`) is
    #   that format, not a copy.
    # - The kernel's mount table is read by atomos-mounts alone: its path as
    #   a literal anywhere else is a fourth parser on its way.
    # - A journal line's priority is atomos-journal's `Priority`, never a
    #   literal `<N>` at the start of a string in code a build compiles; and
    #   a program that writes to the journal on its standard error writes
    #   through its one `say`, with no other `eprint!` -- atomos-keyring's,
    #   atomos-dyndns's and atomos-login's.
    # - Code two build scripts share is in atomos-epoch: a `fn` or a `const`
    #   defined at the top level of two build scripts fails (`main` aside).
    # - A name a cache keeps something under is atomos-cryptography's one
    #   framed digest (§13): a length fed to a digest by hand, `.update(&(x
    #   .len() as u64).to_le_bytes())`, is the framing written once more,
    #   anywhere but in that digest itself.
    # - And every digest goes through that framing, which the check holds
    #   the other way round: a source a build compiles that computes a
    #   SHA-256 itself -- `digest::sha256`, `digest::Sha256`, OpenSSL's
    #   `sha::` -- outside its tests is a row of ci/digests.tsv, which says
    #   why: the digest of one value's own bytes (`content`), bytes in an
    #   order a standard fixes (`standard`, naming it), or a name a program
    #   outside the workspace computes by the same rule (`shared`, naming
    #   it). A source not
    #   there fails, whatever shape its framing has; a row whose source
    #   computes none fails too, so that the list is what the code does.
    # - A build's record has one writer, atomos-engine's manifest module
    #   (§5d rule 32): a key only the record has, written as a JSON key in a
    #   literal or a `json!` anywhere else, is a record written by hand --
    #   which stage 3 at 0dd5b3f5 found saying nothing of what its image
    #   needs.
    # - systemd's verifier is asked through atomos-testkit's `systemd::verify`
    #   (§5d rule 30): it looks units up where an image has them, never in
    #   the machine's own configuration, whose foreign units -- Defender's
    #   socket on the build VMs -- failed three oracle tests (2026-12-18).
    #   Anywhere else, the program named by a literal -- its name or a path
    #   ending in it -- with a literal "verify" in the same statement, or a
    #   literal that says both, is a verifier that reads the machine's units
    #   again. A name held in a constant first is beyond it; review holds
    #   that.
    have_python "the shared helpers" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    if ! found="$(python3 -I -c '
import collections, os, re, sys

root, listed_at, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\"(.*?)\"\3|b?\"((?:[^\"\\]|\\.)*)\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
byte_as_hex = re.compile(r"\{[A-Za-z0-9_]*:02[xX]\}")
digits = re.compile(r"0123456789(abcdef|ABCDEF)")
mount_table = re.compile(r"/proc/(self|thread-self|[0-9]+)/(mountinfo|mounts)|/proc/mounts")
priority = re.compile(r"<[0-7]>")
journalling = ("crates/atomos-keyring/src/", "crates/atomos-dyndns/src/", "crates/atomos-login/src/")
printing = re.compile(r"\beprint(ln)?!")
say = re.compile(r"\bfn\s+say\s*[(<]")
top_level = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?(fn|const)\s+([A-Za-z0-9_]+)", re.M)
hand_framed = re.compile(r"\.update\(\s*&\(\s*[^;]*?\.len\(\)\s+as\s+u64\s*\)\s*\.to_[lb]e_bytes\(\)\s*\)")
framing = "crates/atomos-cryptography/src/digest.rs"
raw_digest = re.compile(r"\b(?:digest|sha)::(?:\{[^}]*\b(?:sha256|Sha256)\b|(?:sha256|Sha256)\b)")
digest_kinds = ("content", "standard", "shared")
listed = {}
for number, row in enumerate(open(listed_at, encoding="utf-8").read().split("\n"), 1):
    if not row or row.startswith("#"):
        continue
    fields = row.split("\t")
    if len(fields) != 3 or fields[1] not in digest_kinds or not fields[2].strip() or fields[0] in listed:
        print(f"DIGESTROW\tci/digests.tsv\t{number}\t{row}")
        continue
    listed[fields[0]] = fields[1]
computing = set()
record_keys = "outputs|hardware_warnings|initramfs|steps|tooling"
record_key = re.compile(r"\\?\"(" + record_keys + r")\\?\"\s*:")
record_writer = "crates/atomos-engine/src/manifest.rs"
unit_verifier = "crates/atomos-testkit/src/systemd.rs"
analyzer = re.compile(r"(?:\S*/)?systemd-analyze")
analyzed_script = re.compile(r"(?:^|[\s;&|(\x27\"/])systemd-analyze\s+(?:-\S+\s+)*verify\s")

def record_written(text):
    # Each key of a build record written as a JSON key: inside a string
    # literal, or as a literal a `json!` follows with its colon.
    for m in token.finditer(text):
        if not m.group(2):
            continue
        content = m.group(4) if m.group(4) is not None else m.group(5)
        for key in record_key.finditer(content):
            yield m.start(), key.group(1)
        if re.fullmatch(record_keys, content) and re.match(r"\s*:", text[m.end():]):
            yield m.start(), content

def masked(text):
    out, literals, last = [], [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        out.append(re.sub(r"[^\n]", " ", m.group(0)))
        if m.group(2):
            content = m.group(4) if m.group(4) is not None else m.group(5)
            literals.append((m.start(), content))
        last = m.end()
    return "".join(out + [text[last:]]), literals

def line_of(text, at):
    return text.count("\n", 0, at) + 1

def production_end(code):
    # A file of src/ ends its production code where its test module, its
    # last item (§5d rule 29), begins; a file that is test code whole has
    # none.
    if re.match(r"\s*#!\[cfg\(test\)\]", code):
        return 0
    m = re.search(r"#\[cfg\(test\)\]\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+tests\b", code)
    return m.start() if m else len(code)

def body(code, start):
    # The span of the braces that open after `start`.
    at = code.index("{", start)
    depth = 0
    for index in range(at, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return at, index
    return at, len(code)

built = collections.defaultdict(list)
for path in paths:
    where = os.path.relpath(path, root)
    text = open(path, encoding="utf-8").read()
    code, literals = masked(text)
    for at, content in literals:
        if byte_as_hex.fullmatch(content) or digits.fullmatch(content):
            print(f"HEX\t{where}\t{line_of(text, at)}\t{content}")
    if not where.startswith("crates/atomos-mounts/src/"):
        for at, content in literals:
            if mount_table.fullmatch(content):
                print(f"TABLE\t{where}\t{line_of(text, at)}\t{content}")
    if where != record_writer:
        for at, key in record_written(text):
            print(f"RECORD\t{where}\t{line_of(text, at)}\t{key}")
    if where != unit_verifier:
        for at, content in literals:
            # The program by its name or its path, and "verify" a literal
            # of the same statement; or a script that runs it so -- the
            # verb and an argument after it, where a message that names the
            # verifier ends the verb with a colon.
            if analyzer.fullmatch(content):
                end = code.find(";", at)
                said = any(other == "verify" and at < later < (len(code) if end < 0 else end)
                           for later, other in literals)
            else:
                said = analyzed_script.search(content) is not None
            if said:
                print(f"VERIFY\t{where}\t{line_of(text, at)}\tsystemd-analyze verify")
    if where != framing:
        for m in hand_framed.finditer(code):
            print(f"FRAMED\t{where}\t{line_of(text, m.start())}\t{m.group(0)}")
        if re.fullmatch(r"crates/[^/]+/build\.rs", where):
            built_code = code
        elif re.match(r"crates/[^/]+/src/", where):
            built_code = code[:production_end(code)]
        else:
            built_code = ""
        m = raw_digest.search(built_code)
        if m:
            computing.add(where)
            if where not in listed:
                print(f"DIGEST\t{where}\t{line_of(text, m.start())}\t{m.group(0)}")
    if re.fullmatch(r"crates/[^/]+/build\.rs", where):
        for m in top_level.finditer(code):
            if m.group(2) != "main":
                built[(m.group(1), m.group(2))].append(where)
    if not re.match(r"crates/[^/]+/src/", where) or where.startswith("crates/atomos-journal/"):
        continue
    end = production_end(code)
    for at, content in literals:
        if at < end and priority.match(content):
            print(f"PRIORITY\t{where}\t{line_of(text, at)}\t{content[:3]}")
    if where.startswith(journalling):
        spans = [body(code, m.end()) for m in say.finditer(code, 0, end)]
        for m in printing.finditer(code, 0, end):
            if not any(start < m.start() < stop for start, stop in spans):
                print(f"PRINT\t{where}\t{line_of(text, m.start())}\t{m.group(0)}")
for where in sorted(set(listed) - computing):
    print(f"UNDIGESTED\t{where}\t0\tci/digests.tsv")
for (kind, name), scripts in sorted(built.items()):
    if len(scripts) > 1:
        joined = " and ".join(scripts)
        print(f"BUILT\t{kind} {name}\t0\t{joined}")
print(len(paths))
' "$REPO_ROOT" "$REPO_ROOT/ci/digests.tsv" "${sources[@]}")"; then
        fail "the shared helpers could not be looked for (§5d rules 8, 27, 28, 32)"
        return
    fi
    local count="${found##*$'\n'}" kind path line what refused=0
    while IFS=$'\t' read -r kind path line what; do
        case "$kind" in
            HEX)
                refused=$((refused + 1))
                fail "$path:$line writes bytes as hexadecimal by hand, \"$what\" (§5d rule 28)"
                action "hex::encode, or hex::encode_upper: the hex crate is the one place (decision 0053)" ;;
            TABLE)
                refused=$((refused + 1))
                fail "$path:$line names the kernel's mount table, $what, outside atomos-mounts (§5d rule 28)"
                action "read it with atomos_mounts::table(), or a table in hand with atomos_mounts::read" ;;
            PRIORITY)
                refused=$((refused + 1))
                fail "$path:$line writes a journal priority as the digits $what (§5d rule 27)"
                action "name it: atomos_journal::Priority, said through the program's one say" ;;
            PRINT)
                refused=$((refused + 1))
                fail "$path:$line writes to standard error with $what outside the program's say (§5d rule 27)"
                action "say it through say(Priority, ...), the one function the program writes a journal line with" ;;
            BUILT)
                refused=$((refused + 1))
                fail "$what both define $path (§5d rule 8)"
                action "write it once, in atomos-epoch, the build scripts' build-dependency crate" ;;
            DIGEST)
                refused=$((refused + 1))
                fail "$path:$line computes a SHA-256 itself, $what, and ci/digests.tsv does not say why (§13)"
                action "name a thing by its parts with atomos_cryptography::digest::framed; a digest of one value's own bytes, of bytes a standard lays out, or of a name another program computes alike is a row of ci/digests.tsv: the path, content, standard or shared, and why" ;;
            UNDIGESTED)
                refused=$((refused + 1))
                fail "ci/digests.tsv lists $path, which computes no SHA-256 of its own outside its tests (§13)"
                action "take its row out: the list is what the code does" ;;
            DIGESTROW)
                refused=$((refused + 1))
                fail "ci/digests.tsv:$line is no row of a path, content, standard or shared, and why, or names its path twice: $what (§13)"
                action "write it as <path>, a tab, content, standard or shared, a tab, and why" ;;
            FRAMED)
                refused=$((refused + 1))
                fail "$path:$line feeds a length to a digest by hand, $what (§13)"
                action "atomos_cryptography::digest::Framed: a domain, then each field framed by its length, the one way a name is made" ;;
            VERIFY)
                refused=$((refused + 1))
                fail "$path:$line starts $what itself, which reads the machine's own units (§5d rule 30)"
                action "start the command line atomos_testkit::systemd::verify makes: the units looked up where an image has them" ;;
            RECORD)
                refused=$((refused + 1))
                fail "$path:$line writes a build's record by hand, its key \"$what\" (§5d rule 32)"
                action "begin it with atomos_engine::manifest::Manifest::of and write it with .json(); change what it made where a test needs what no build writes" ;;
        esac
    done <<<"$found"
    note "$count source(s): bytes to hex, the mount table, journal priorities, the build scripts' code, a build's record and systemd's verifier each in one place, $refused found elsewhere"
}

check_attributes() {
    # §5d rule 26 and finding S24: `#[non_exhaustive]` is not used inside the
    # workspace -- every crate that matches on an enum is the workspace's own,
    # and an exhaustive match is how a new variant is found everywhere it
    # matters. `#[macro_use]` is not used either: a macro is imported by its
    # path, as any item is, so that a reader finds where it comes from. And
    # an `unreachable!` says in its message why the code cannot get there.
    # Comments and what literals hold are masked first, so that a word in a
    # doc or a golden is not read as the attribute.
    have_python "the attributes" || return
    local sources=() found
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    if ! found="$(python3 -I -c '
import os, re, sys

root, paths = sys.argv[1], sys.argv[2:]
token = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\")"
                   r"|(b?\x27(?:[^\x27\\\n]|\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.))\x27)", re.S)
attribute = re.compile(r"#!?\[\s*(non_exhaustive|macro_use)\b")
silent = re.compile(r"\bunreachable!\s*[(\[{]\s*[)\]}]")

def masked(text):
    out, last = [], 0
    for m in token.finditer(text):
        out.append(text[last:m.start()])
        blank = re.sub(r"[^\n]", " ", m.group(0))
        if not m.group(1):
            # A literal keeps its ends: an unreachable! with a message is
            # not one without.
            blank = m.group(0)[0] + blank[1:-1] + m.group(0)[-1]
        out.append(blank)
        last = m.end()
    return "".join(out + [text[last:]])

for path in paths:
    where = os.path.relpath(path, root)
    code = masked(open(path, encoding="utf-8").read())
    for m in attribute.finditer(code):
        print(f"{m.group(1).upper()}\t{where}\t{code.count(chr(10), 0, m.start()) + 1}")
    for m in silent.finditer(code):
        print(f"SILENT\t{where}\t{code.count(chr(10), 0, m.start()) + 1}")
print(len(paths))
' "$REPO_ROOT" "${sources[@]}")"; then
        fail "the attributes could not be read (§5d rule 26)"
        return
    fi
    local count="${found##*$'\n'}" kind path line refused=0
    while IFS=$'\t' read -r kind path line; do
        case "$kind" in
            NON_EXHAUSTIVE)
                refused=$((refused + 1))
                fail "$path:$line marks a type #[non_exhaustive] (§5d rule 26)"
                action "take it out: every match on it is the workspace's own, and an exhaustive one finds a new variant" ;;
            MACRO_USE)
                refused=$((refused + 1))
                fail "$path:$line imports macros with #[macro_use] (§5d rule 26)"
                action "re-export each macro after its definition with pub(crate) use, and import it by its path where it is used" ;;
            SILENT)
                refused=$((refused + 1))
                fail "$path:$line has an unreachable! that does not say why (§5d rule 26)"
                action "say, in its message, why the code cannot get there" ;;
        esac
    done <<<"$found"
    note "$count source(s), $refused #[non_exhaustive], #[macro_use] or silent unreachable!"
}

check_one_way_of_speaking() {
    # §6b: every tool shows what it does through atomos-output and asks through
    # atomos-tui, and nothing prints around them. The programs that run inside
    # an image answer a serial line, a socket or the unit that runs them
    # rather than a person, and are the named exception; so is the one line
    # the inside of the build sandbox says to the build that started it, which
    # that build says as a warning.
    # And the atomos Desktop's one journal line (§5d rule 27): every app
    # inside an image says it through the kit's `journal::say`, one file;
    # and a helper's one line, that it could not confine itself and ends
    # (decision 0139), in the one file that lays its layers -- a helper
    # links no GTK, so not the kit's.
    local exempt='^crates/atomos-(output|tui|init|testd|keyring|dyndns|login|pools|update|feeds|ingress|network-manager|node|wake|clocks-alarms|location|power|scand|console-host|search-feed|portal|forecasts|settingsd|secret-service)/|^crates/atomos-desktop-kit/src/journal\.rs$|^crates/atomos-confinement/src/layers/mod\.rs$'
    # The compositor is a program inside an image too, which the unit that
    # runs it reads; its journal lines are written in one file, as the kit's.
    exempt="$exempt|^crates/atomos-compositor/src/journal\\.rs\$"
    # The notification daemon is one as well, linking no kit: its version and
    # its journal lines are written in its main.rs alone.
    exempt="$exempt|^crates/atomos-notifications/src/main\\.rs\$"
    # The hardware test harness's program (decision 0263) answers the unit
    # and the controller that started it on a machine under test -- a JSON
    # line on its standard output, a word to standard error -- as the test
    # daemon answers its serial line, never a person; in its main.rs alone.
    exempt="$exempt|^crates/atomos-hardware-harness/src/main\\.rs\$"
    local printing='(^|[^[:alnum:]_])(e?print(ln)?|dbg)!|std::io::std(out|err)\(\)[[:space:]]*\.(write|lock)|write(ln)?![[:space:]]*\([[:space:]]*(std::)?io::std(out|err)\(\)'
    local notice='writeln!\(std::io::stderr\(\), "\{NOTICE\}\{text\}"\)'
    local inspected=0
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        [[ "$relpath" =~ $exempt ]] && continue
        inspected=$((inspected + 1))
        while IFS=: read -r line text; do
            [ -z "$line" ] && continue
            if [ "$relpath" = "crates/atomos-engine/src/sandbox/mod.rs" ] && [[ "$text" =~ $notice ]]; then
                continue
            fi
            fail "$relpath:$line prints around atomos-output (§6b)"
            note "  $(printf '%s' "$text" | sed 's/^[[:space:]]*//' | cut -c1-70)"
            action "say it through atomos_output: a step, a summary, a warning, say!, or the log"
        done < <(production_code "$file" | grep -nE "$printing" || true)
    done < <(tracked_files 'crates/*/src/*.rs')

    # One terminal-interface library, and only where the questions are.
    local tui='^[[:space:]]*(ratatui|crossterm|termion|cursive|dialoguer|inquire|console|indicatif)[[:space:]]*(=|\.)'
    while IFS= read -r manifest; do
        local crate; crate="$(basename "$(dirname "$manifest")")"
        case "$crate" in atomos-tui|atomos-output) continue ;; esac
        awk '/^\[/ { in_deps = ($0 ~ /^\[(build-)?dependencies\]/); next } in_deps' "$manifest" \
            | grep -E "$tui" >/dev/null || continue
        fail "$crate depends on a terminal library itself (§6b keeps them in atomos-tui and atomos-output)"
        action "ask through atomos_tui, show through atomos_output"
    done < <(crate_manifests)
    note "$inspected source(s) outside the two output crates and the in-image daemons print nothing themselves"
}

# Q-230, the module contract's golden cases: every module has a directory of
# them under crates/atomos-modules/tests/golden/, or is on the golden test's
# list of modules that write nothing of their own -- which that test holds
# true of every case it builds.
check_module_golden_cases() {
    local modules="$REPO_ROOT/crates/atomos-modules"
    local golden="$modules/tests/golden" listed="$modules/tests/golden.rs"
    if [ ! -f "$listed" ]; then
        fail "crates/atomos-modules/tests/golden.rs is gone, and with it every module's golden cases (Q-230)"
        return
    fi
    local covered=0 file id
    while IFS= read -r file; do
        id="$(sed -nE 's/^pub const ID: &str = "([^"]+)".*/\1/p' "$file" | head -1)"
        [ -z "$id" ] && continue
        if compgen -G "$golden/$id/*.txt" >/dev/null; then
            covered=$((covered + 1))
        elif sed -n '/^const WRITE_NOTHING/,/^];/p' "$listed" | grep -E "^[[:space:]]*\(?\"$id\"," >/dev/null; then
            covered=$((covered + 1))
        else
            fail "module \"$id\" has no golden cases in crates/atomos-modules/tests/golden/$id/ (Q-230)"
            action "a case in tests/golden.rs, written with ATOMOS_BLESS=1 and read before it is committed"
        fi
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' | sort)
    note "$covered module(s), each with golden cases or writing nothing of its own"
}

# Q-230, the rest of the module contract: a row for every module, naming the
# tests that are its oracle, its virtual-machine scenario and its fault
# injections -- or why it has none, or that it has none yet -- which the test
# holds against the registry and the tests that are there.
check_module_contract() {
    local contract="$REPO_ROOT/crates/atomos-modules/tests/contract.rs"
    if [ ! -f "$contract" ]; then
        fail "crates/atomos-modules/tests/contract.rs is gone, and with it every module's row of the contract (Q-230)"
        return
    fi
    local yet
    yet="$(grep -cE ': Yet,' "$contract")"
    note "every module's oracle, scenario and fault injections named, $yet part(s) not yet"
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
# ledger granted the stage (ATOMOS_CI_JOB_CORES), which it plans beside the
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

# §10 and decision 0144, point 2: a test starts its own crate's binaries by
# CARGO_BIN_EXE_<name> alone, never a binary of the test build's directory --
# target/debug, coverage's llvm-cov-target -- by its path. Steps run side by
# side, and one whose build links that binary anew would replace it under
# the test unseen: the clash rule sees a crate's own binaries, as cargo
# names them, alone. The release build, which the effect stage's acceptance
# tests start, is no test step's. ci/own-binaries.tsv lists a source that
# names such a path for another reason, with why; an entry whose source
# names none any more is refused.
check_own_binaries() {
    ask_breakers check_own_binaries || return
    local listed="$REPO_ROOT/ci/own-binaries.tsv" entry reason path line text found=0 kept=0
    local -A excepted=()
    [ -d "$REPO_ROOT/crates" ] || { missing crates check_own_binaries; return; }
    if [ -f "$listed" ]; then
        while IFS=$'\t' read -r entry reason; do
            case "$entry" in '' | '#'*) continue ;; esac
            [ -n "$reason" ] || fail "ci/own-binaries.tsv lists $entry without its reason (§10)"
            excepted["$entry"]=0
        done <"$listed"
    fi
    while IFS=: read -r path line text; do
        if [ -n "${excepted[$path]+listed}" ]; then
            excepted["$path"]=1
            continue
        fi
        fail "$path:$line names the test build's directory: a test starts its own crate's binaries by CARGO_BIN_EXE_<name> alone (§10, decision 0144)"
        note "  $(sed 's/^[[:space:]]*//' <<<"$text" | cut -c1-70)"
        found=$((found + 1))
    done < <(cd "$REPO_ROOT" && grep -rnE --include='*.rs' 'target/debug/|llvm-cov-target' crates)
    for entry in "${!excepted[@]}"; do
        if [ "${excepted[$entry]}" -eq 0 ]; then
            fail "ci/own-binaries.tsv lists $entry, which names no path of the test build's directory any more: take it off (§10)"
        else
            kept=$((kept + 1))
        fi
    done
    [ "$found" -gt 0 ] \
        || note "no test names the test build's directory but $kept on ci/own-binaries.tsv, each with why"
}

# check_own_binaries's breakers: a test that starts another crate's binary
# by its path in the test build's directory, a listed source that names
# none any more, and no crates to read.
breaker_own_binaries_named() {
    mkdir -p "$1/crates/atomos-alpha/tests"
    printf 'const OTHER: &str = "target/debug/atomos-beta";\n' >"$1/crates/atomos-alpha/tests/a.rs"
    check_own_binaries
}
breaker_own_binaries_stale() {
    mkdir -p "$1/crates/atomos-alpha/tests" "$1/ci"
    printf 'fn a() {}\n' >"$1/crates/atomos-alpha/tests/a.rs"
    printf 'crates/atomos-alpha/tests/a.rs\tonce named one\n' >"$1/ci/own-binaries.tsv"
    check_own_binaries
}
breaker_own_binaries_moved() {
    check_own_binaries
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
        check_module_golden_cases \
        check_module_contract \
        check_language \
        check_no_unwrap \
        check_error_causes \
        check_error_names \
        check_error_impls \
        check_error_bindings \
        check_string_errors \
        check_test_helpers \
        check_test_modules \
        check_test_names \
        check_test_gates \
        check_property_cases \
        check_test_durations \
        check_executables_written_apart \
        check_released_ports \
        check_uninterrupted_streams \
        check_bounded_programs \
        check_macros \
        check_temporary_exceptions \
        check_machine_figures \
        check_error_chains \
        check_text_methods \
        check_identifier_words \
        check_module_names \
        check_parser_names \
        check_long_files \
        check_one_hypervisor_command_line \
        check_one_power_writer \
        check_public_surfaces \
        check_data_places \
        check_module_docs \
        check_item_docs \
        check_attributes \
        check_shared_helpers \
        check_one_way_of_speaking \
        check_no_configuration_from_code \
        check_no_external_commands \
        check_stale_components \
        check_modules_resolve_nothing \
        check_modules_leave_the_record \
        check_protocol_code_checked_in \
        check_protocol_code_generated \
        check_toolchain \
        check_license_headers \
        check_anyhow \
        check_no_async \
        check_desktop_conformance \
        check_shipped_languages \
        check_kit_inhibitor \
        check_allow_comments \
        check_dependency_direction \
        check_epoch_unshipped \
        check_cryptography_dependents \
        check_build_sweep \
        check_test_programs \
        check_test_steps \
        check_side_by_side \
        check_own_binaries \
        check_processor_target \
        check_cache_epoch \
        check_test_levels \
        check_hardening \
        check_expectation_coverage \
        check_schema_words \
        check_field_kinds \
        check_documented_schema_fields \
        check_core_paths \
        check_test_kinds \
        check_readme \
        check_breaker_list \
        check_skips_allowed \
        check_host_tools
    # The flakes stage's own breakers: it can fail, in every gate (§10).
    flakes_rounds --breakers
    # And the fuzz stage's: its seeds' measure and its verdict on AFL's runs.
    fuzz_seeds breakers
}

# §8, the owner's of 2026-12-17: the README, the repository's front door,
# kept current. ci/readme.py holds what reads the tree -- every path it
# names there, the steps a new Debian 13 runs (the release tier's readme
# stage runs them), the clone from the workspace's repository, the programs
# it builds the release's, ci/release-flags.sh's one list handed it, and
# its status table to the roadmap's share done -- and asks itself its FIXED
# cases first; atomos-cli's tests/readme.rs holds every atomos command it
# shows to the command line's own grammar. Its links are the docs stage's,
# as every page's.
check_readme() {
    have_python "the README" || return
    local found shipped
    # shellcheck source=ci/release-flags.sh
    . "$REPO_ROOT/ci/release-flags.sh"
    if ! shipped="$(release_programs "$REPO_ROOT")"; then
        fail "the README: the programs a release ships could not be read (ci/release-flags.sh)"
        return
    fi
    if ! found="$(python3 -I "$REPO_ROOT/ci/readme.py" check "$REPO_ROOT" <<<"$shipped")"; then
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

# docs/test-kinds.md (M0.17): each crate's row says, kind by kind, yes or no
# and why -- and the tree says the same. A crate without a row, a yes the tree
# has no test for and a no it has one for each fail: the table is what a
# reviewer reads, so it may not drift from what is there.
check_test_kinds() {
    local table="$REPO_ROOT/docs/test-kinds.md" crate dir row
    if [ ! -f "$table" ]; then
        fail "docs/test-kinds.md is gone, and with it each crate's test kinds (M0.17)"
        return
    fi
    for dir in "$REPO_ROOT"/crates/*/; do
        crate="$(basename "$dir")"
        row="$(grep -E "^\| $crate \|" "$table" || true)"
        if [ -z "$row" ]; then
            fail "crate $crate has no row in docs/test-kinds.md (M0.17)"
            continue
        fi
        local kinds=(unit integration property fuzz) index=0 cell has said
        while IFS= read -r cell; do
            local kind="${kinds[$index]}"
            index=$((index + 1))
            case "$kind" in
                unit) has="$(grep -rlE '#\[test\]' "$dir/src" 2>/dev/null | head -n 1)" ;;
                integration) has="$(find "$dir/tests" -maxdepth 1 -name '*.rs' 2>/dev/null | head -n 1)" ;;
                property) has="$(grep -rl 'proptest!' "$dir" 2>/dev/null | head -n 1)" ;;
                fuzz) has="$(grep -l "${crate//-/_}" "$REPO_ROOT"/fuzz/targets/*.rs 2>/dev/null | head -n 1)" ;;
            esac
            case "$cell" in
                yes) said=yes ;;
                "no -- "?*) said=no ;;
                *)
                    fail "docs/test-kinds.md: $crate's $kind is \"$cell\", and is yes or no -- with why"
                    continue
                    ;;
            esac
            if [ "$said" = yes ] && [ -z "$has" ]; then
                fail "docs/test-kinds.md says $crate has $kind tests, and the tree has none (M0.17)"
            elif [ "$said" = no ] && [ -n "$has" ]; then
                fail "docs/test-kinds.md says $crate has no $kind tests, and ${has#"$REPO_ROOT"/} is one"
            fi
        done < <(printf '%s\n' "${row% |}" | awk -F ' \\| ' '{ for (i = 2; i <= 5; i++) print $i }')
        if [ "$index" -ne 4 ]; then
            fail "docs/test-kinds.md: $crate's row has $index kinds of 4"
        fi
    done
    while IFS= read -r crate; do
        [ -d "$REPO_ROOT/crates/$crate" ] || fail "docs/test-kinds.md has a row for $crate, which is no crate"
    done < <(grep -oE '^\| atomos-[a-z-]+' "$table" | sed 's/^| //')
}

# §5: the table of crates and the workspace's members are one list. Every
# member -- by its package's name, read from its manifest -- has its row,
# with its responsibility; every row names a member, once; and every crate
# under crates/ is a member. How many there are is written nowhere by hand:
# the members are the count (M0.111). A row has one shape, CRATE_ROW, which
# check_manifests reads the same table by; a line of the table in another
# shape is a finding, never a row passed over.
CRATE_ROW='\| `(atomos-[a-z0-9]+(?:-[a-z0-9]+)*)` \| (.*) \|'
check_crate_table() {
    ask_breakers check_crate_table || return
    have_python "§5's table of crates" || return
    local found manifests=()
    mapfile -t manifests < <(crate_manifests)
    if ! found="$(python3 -I - "$REPO_ROOT" "$CRATE_ROW" "${manifests[@]}" <<'PYTHON'
import collections, pathlib, re, sys, tomllib

root, row_shape = pathlib.Path(sys.argv[1]), sys.argv[2]
crates = [pathlib.Path(manifest).parent for manifest in sys.argv[3:]]
text = (root / "CONTRIBUTING.md").read_text(encoding="utf-8")
start = text.find("\n## §5 ")
if start < 0:
    print("CONTRIBUTING.md has no §5, whose table lists every crate")
    sys.exit(0)
end = text.find("\n## ", start + 1)
section = text[start:] if end < 0 else text[start:end]
rows = collections.Counter()
for line in section.splitlines():
    if not line.startswith("| `"):
        continue
    row = re.fullmatch(row_shape, line)
    if row:
        rows[row.group(1)] += 1
    else:
        print(f"a line of the table of §5 is no row of the form | `atomos-<name>` | <responsibility> |: {line}")

workspace = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
members = {}
for pattern in workspace.get("members", []):
    for directory in sorted(root.glob(pattern)) or [root / pattern]:
        manifest = directory / "Cargo.toml"
        place = directory.relative_to(root).as_posix()
        if not manifest.is_file():
            print(f"the workspace names the member {place}, which holds no Cargo.toml")
            continue
        package = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["name"]
        members[package] = place

for crate in sorted(crates):
    place = crate.relative_to(root).as_posix()
    if place not in members.values():
        print(f"{place} holds a crate that is no member of the workspace")
for package, place in sorted(members.items()):
    if package not in rows:
        print(f"{package}, a member of the workspace ({place}), has no row in the table of §5")
for name, count in sorted(rows.items()):
    if name not in members:
        print(f"the table of §5 has a row for {name}, which is no member of the workspace")
    if count > 1:
        print(f"the table of §5 has {count} rows for {name}")
print(f"read {len(members)}")
PYTHON
)"; then
        fail "§5's table of crates could not be read against the workspace; python's error is above"
        return
    fi
    local line said="" findings=0
    while IFS= read -r line; do
        if [[ "$line" == "read "* ]]; then
            said="${line#read }"
            continue
        fi
        findings=$((findings + 1))
        fail "$line"
    done <<<"$found"
    if [ "$findings" -gt 0 ]; then
        action "a crate is added or removed in one change: its member in Cargo.toml and its row in §5's table, saying its responsibility"
    elif [ -z "$said" ]; then
        fail "§5's table of crates: the reading said nothing of what it read"
    else
        note "$said member(s) of the workspace, each with its one row in §5's table, and no row besides"
    fi
}

# The check's breakers: a workspace of two crates, each with its row, then
# broken one way each.
crate_table_breakers_workspace() {
    printf '[workspace]\nmembers = ["crates/atomos-alpha", "crates/atomos-beta"]\n' >"$1/Cargo.toml"
    local crate
    for crate in atomos-alpha atomos-beta; do
        mkdir -p "$1/crates/$crate"
        printf '[package]\nname = "%s"\n' "$crate" >"$1/crates/$crate/Cargo.toml"
    done
    crate_table_breakers_contributing "$1" '| `atomos-alpha` | One |' '| `atomos-beta` | Two |'
}
crate_table_breakers_contributing() {
    local tree="$1"
    shift
    {
        printf '# Contributing\n\n## §5 Workspace\n\n| Crate | Responsibility |\n| --- | --- |\n'
        printf '%s\n' "$@"
        printf '\n## §6 Next\n'
    } >"$tree/CONTRIBUTING.md"
}
breaker_crate_table_unlisted() {
    crate_table_breakers_workspace "$1"
    crate_table_breakers_contributing "$1" '| `atomos-alpha` | One |'
    check_crate_table
}
breaker_crate_table_stale() {
    crate_table_breakers_workspace "$1"
    crate_table_breakers_contributing "$1" '| `atomos-alpha` | One |' '| `atomos-beta` | Two |' '| `atomos-gamma` | Three |'
    check_crate_table
}
breaker_crate_table_twice() {
    crate_table_breakers_workspace "$1"
    crate_table_breakers_contributing "$1" '| `atomos-alpha` | One |' '| `atomos-beta` | Two |' '| `atomos-alpha` | One again |'
    check_crate_table
}
breaker_crate_table_outside() {
    crate_table_breakers_workspace "$1"
    mkdir -p "$1/crates/atomos-gamma"
    printf '[package]\nname = "atomos-gamma"\n' >"$1/crates/atomos-gamma/Cargo.toml"
    check_crate_table
}
breaker_crate_table_renamed() {
    crate_table_breakers_workspace "$1"
    printf '[package]\nname = "atomos-beta-renamed"\n' >"$1/crates/atomos-beta/Cargo.toml"
    check_crate_table
}
breaker_crate_table_shape() {
    crate_table_breakers_workspace "$1"
    crate_table_breakers_contributing "$1" '| `atomos-alpha` | One |' '| `atomos-beta` | Two'
    check_crate_table
}
breaker_crate_table_hollow() {
    crate_table_breakers_workspace "$1"
    rm "$1/crates/atomos-beta/Cargo.toml"
    check_crate_table
}
breaker_crate_table_moved() {
    crate_table_breakers_workspace "$1"
    printf '# Contributing\n\n| `atomos-alpha` | One |\n| `atomos-beta` | Two |\n' >"$1/CONTRIBUTING.md"
    check_crate_table
}

# The core (§7) names files; a name that is no file holds nothing to 100 %
# and no mutant to account, and says nothing of where the code went. A name
# given twice counts one file twice in the figure the coverage stage reports.
check_core_paths() {
    local path twice
    for path in "${CORE_PATHS[@]}"; do
        if [ ! -f "$REPO_ROOT/$path" ]; then
            fail "core path $path does not exist (§7)"
            action "name the file the code moved to, or take the entry out with the reason in the commit"
        fi
    done
    twice="$(printf '%s\n' "${CORE_PATHS[@]}" | sort | uniq -d)"
    if [ -n "$twice" ]; then
        fail "core path(s) named twice: $twice"
    fi
}

# ---------------------------------------------------------------------------
# Stage: unsafe — §3, and the reason the check is not optional
# ---------------------------------------------------------------------------

# The granted exceptions (§3, §15.1): atomos-syscall's module of system
# calls, `raw` -- a directory, every file under it, the one
# `allow(unsafe_code)` on its `mod.rs` (the owner's decision A-2 of
# 2026-12-18, decision 0125) -- atomos-graphics' module of foreign calls
# into Mesa (the owner's graphics exception of 2026-12-18, decision 0113),
# atomos-textdomain's module of foreign calls into the C library's gettext
# (the owner's of 2026-12-20, decision 0120), and atomos-multiprecision's
# module of foreign calls into GMP, MPFR and MPC (the owner's of 2026-12-20,
# decision 0131), and atomos-giac's one foreign call into Giac (the owner's
# of 2026-12-20, Q-601, decision 0204). Adding a path here is a visible
# diff. atomos-syscall's exception covers the crate beneath it too,
# atomos-syscall-process, whose raw module is part of atomos-syscall's
# moved there with its SAFETY comments unchanged (decision 0200): the same
# calls and the same unsafe, in one more place -- no exception of its own.
UNSAFE_ALLOWLIST=("crates/atomos-syscall/src/raw/" "crates/atomos-graphics/src/raw.rs" "crates/atomos-textdomain/src/raw.rs")
UNSAFE_ALLOWLIST+=("crates/atomos-multiprecision/src/raw.rs" "crates/atomos-syscall-process/src/raw/")
UNSAFE_ALLOWLIST+=("crates/atomos-giac/src/raw.rs")
# A crate that holds such a module cannot carry forbid and still hold it:
# forbid is deliberately not liftable from inside the crate. Its root carries
# deny, and this stage supplies the strength the attribute would have. See
# Q-004.
UNSAFE_DENY_ROOTS=("crates/atomos-syscall/src/lib.rs" "crates/atomos-graphics/src/lib.rs" "crates/atomos-textdomain/src/lib.rs")
UNSAFE_DENY_ROOTS+=("crates/atomos-multiprecision/src/lib.rs" "crates/atomos-syscall-process/src/lib.rs")
UNSAFE_DENY_ROOTS+=("crates/atomos-giac/src/lib.rs")

is_unsafe_deny_root() {
    local candidate="$1"
    for entry in "${UNSAFE_DENY_ROOTS[@]}"; do [ "$entry" = "$candidate" ] && return 0; done
    return 1
}

# Where `unsafe` may be written: an allowlisted file, or any file under an
# allowlisted directory (an entry ending in a slash).
is_unsafe_allowlisted() {
    local candidate="$1"
    for entry in "${UNSAFE_ALLOWLIST[@]}"; do
        case "$entry" in
            */) [ "${candidate#"$entry"}" != "$candidate" ] && return 0 ;;
            *) [ "$entry" = "$candidate" ] && return 0 ;;
        esac
    done
    return 1
}

# Where the lint may be lifted: an allowlisted file, or the `mod.rs` of an
# allowlisted directory, whose inner attribute covers the files under it.
is_unsafe_allow_site() {
    local candidate="$1"
    for entry in "${UNSAFE_ALLOWLIST[@]}"; do
        case "$entry" in
            */) [ "${entry}mod.rs" = "$candidate" ] && return 0 ;;
            *) [ "$entry" = "$candidate" ] && return 0 ;;
        esac
    done
    return 1
}

stage_unsafe() {
    while IFS= read -r root; do
        local relpath; relpath="$(rel "$root")"
        if is_unsafe_deny_root "$relpath"; then
            grep -qE '^[[:space:]]*#!\[deny\(unsafe_code\)\]' "$root" && continue
            fail "$relpath must carry #![deny(unsafe_code)] (§3, Q-004)"
            continue
        fi
        grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "$root" && continue
        fail "$relpath must carry #![forbid(unsafe_code)] (§3)"
        action "add it at the crate root; only atomos-syscall (and atomos-syscall-process beneath it), atomos-graphics, atomos-textdomain, atomos-multiprecision and atomos-giac are exempt, and they use deny"
    done < <(crate_roots)

    # deny is softenable by a further #[allow]; forbid is not. That difference
    # is why the allow itself is counted: exactly one, on the hard-coded path.
    local allow_total=0
    while IFS= read -r file; do
        local relpath count
        relpath="$(rel "$file")"
        # Any spelling that lifts it: allow or expect, alone or among other
        # lints, with a reason or without, or under a cfg_attr.
        count="$(grep -cE '#!?\[[[:space:]]*(cfg_attr\([^]]*)?(allow|expect)\([^]]*\bunsafe_code\b' "$file" || true)"
        [ "$count" -eq 0 ] && continue
        allow_total=$((allow_total + count))
        if ! is_unsafe_allow_site "$relpath"; then
            fail "$relpath lifts the unsafe lint (§3 permits that only in the five exceptions' allowlisted modules, on atomos-syscall's and atomos-syscall-process's raw/mod.rs, atomos-graphics' raw.rs, atomos-textdomain's raw.rs, atomos-multiprecision's raw.rs and atomos-giac's raw.rs)"
            action "a system call belongs in atomos-syscall's raw module (or atomos-syscall-process's, beneath it), a call into Mesa in atomos-graphics' raw module, a call into the C library's gettext in atomos-textdomain's, one into GMP, MPFR or MPC in atomos-multiprecision's, the call into Giac in atomos-giac's, not here"
        elif [ "$count" -ne 1 ]; then
            fail "$relpath carries $count allow(unsafe_code) attributes (§3 permits exactly one)"
        fi
    done < <(rust_sources)

    local unsafe_uses=0
    while IFS= read -r file; do
        local relpath; relpath="$(rel "$file")"
        while IFS=: read -r line _; do
            [ -z "$line" ] && continue
            unsafe_uses=$((unsafe_uses + 1))
            if ! is_unsafe_allowlisted "$relpath"; then
                fail "$relpath:$line uses unsafe outside the five exceptions' allowlisted modules (§3, §15)"
                continue
            fi
            # Walk up through the comment block directly above, not just the
            # one line. A justification worth reading is often three lines
            # long, and requiring it on the line immediately before would be a
            # rule that pushes towards the terse ones.
            local above="" cursor=$((line - 1))
            while [ "$cursor" -ge 1 ]; do
                local text; text="$(sed -n "${cursor}p" "$file")"
                grep -qE '^[[:space:]]*//' <<<"$text" || break
                above="$text$above"
                cursor=$((cursor - 1))
            done
            grep -qE '//[[:space:]]*SAFETY:' <<<"$above" && continue
            fail "$relpath:$line unsafe without a preceding // SAFETY: comment (§3)"
            action "state the precondition, why it holds, and what happens if it is violated"
        done < <(
            # Strip comments before matching: prose about unsafe code is not
            # unsafe code, and the SAFETY convention guarantees comments
            # mentioning the word sit next to every real use.
            #
            # A hyphen on either side is not the keyword either. Rust has no
            # hyphenated identifiers, and dpkg has an option called
            # `force-unsafe-io` that this project writes into a configuration
            # file it ships -- which the earlier pattern read as unsafe code in
            # a module (§3 is about the keyword, not about the letters). A
            # quote beside the word is not it either: in Rust a quote touches
            # a string's letters, never a keyword -- and the CI's stage of
            # this name is written "unsafe" in the driver.
            sed 's#//.*##' "$file" | grep -nE '(^|[^[:alnum:]_"-])unsafe([^[:alnum:]_"-]|$)' || true
        )
    done < <(rust_sources)

    # The allow is required only once something actually needs lifting: deny
    # with no allow and no use is a correct state too.
    if [ "$unsafe_uses" -gt 0 ] && [ "$allow_total" -eq 0 ]; then
        fail "unsafe is used but nothing lifts the lint (§3)"
        action "the allowlisted module needs its justified #[allow(unsafe_code)]"
    fi
    if [ "$unsafe_uses" -eq 0 ] && [ "$allow_total" -gt 0 ]; then
        fail "the unsafe lint is lifted but no unsafe code uses it (§3)"
        action "remove the allow; an exception that is not exercised is one nobody notices being used later"
    fi
    if [ "$unsafe_uses" -eq 0 ]; then
        note "no unsafe anywhere; every crate root forbids or denies it"
    else
        note "$unsafe_uses unsafe use(s), each in one of the five exceptions' allowlisted modules under a SAFETY comment"
    fi
    check_gtk_macros
}

check_gtk_macros() {
    # The desktop's rulebook R6.5 (desktop-quality US-16): gtk-rs's macros
    # expand to unsafe blocks that #![forbid(unsafe_code)] lets through, as
    # another crate's; only those ci/gtk-macros.tsv allows are written.
    have_python "the gtk-rs macros" || return
    local sources=() found status=0 line
    mapfile -t sources < <(tracked_files 'crates/*.rs' 'fuzz/targets/*.rs')
    found="$(python3 -I "$REPO_ROOT/ci/gtk-macros.py" "$REPO_ROOT" "${sources[@]}")" || status=$?
    if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
        fail "the gtk-rs macros: ci/gtk-macros.py could not read what it checks (exit $status); its error is above"
        return
    fi
    local where why
    while IFS=$'\t' read -r line where why; do
        case "$line" in
            FAIL) fail "$where $why (rules R6.5)" ;;
            NOTE) note "$where" ;;
        esac
    done <<<"$found"
}

# ---------------------------------------------------------------------------
# Stage: format, lint — §10
# ---------------------------------------------------------------------------

check_derive_order() {
    # §5d rule 24 (finding S21): a derive lists std's traits in std's
    # documented order, then serde's, then any other crate's by name, then the
    # error derive. rustfmt leaves a derive list as it is written and has no
    # option, stable or not, that orders one, so ci/source-order.py holds it;
    # `derives --fix` mends what it finds.
    have_python "derive order" || return 0
    local said line wrong=0
    if ! said="$(cd "$REPO_ROOT" && rust_sources | python3 -I ci/source-order.py derives)"; then
        fail "derive order: ci/source-order.py failed; its error is above"
        return
    fi
    while IFS= read -r line; do
        case "$line" in
            FAIL$'\t'*) fail "${line#FAIL$'\t'}"; wrong=1 ;;
            NOTE$'\t'*) note "${line#NOTE$'\t'}" ;;
        esac
    done <<<"$said"
    if [ "$wrong" -eq 1 ]; then
        action "git ls-files '*.rs' | python3 -I ci/source-order.py derives --fix, then cargo fmt"
    fi
}

check_import_groups() {
    # §5d rule 25 (finding S22): a scope's imports are one run of four groups
    # -- std; external and workspace crates; crate, super and the file's own
    # modules; re-exports -- a blank line between two groups and none inside
    # one. rustfmt's `group_imports = "StdExternalCrate"` would hold the first
    # three, but it is unstable and §2 builds with stable rustfmt alone, so
    # ci/source-order.py holds them; rustfmt still sorts within a group.
    have_python "import groups" || return 0
    local said line wrong=0
    if ! said="$(cd "$REPO_ROOT" && rust_sources | python3 -I ci/source-order.py imports)"; then
        fail "import groups: ci/source-order.py failed; its error is above"
        return
    fi
    while IFS= read -r line; do
        case "$line" in
            FAIL$'\t'*) fail "${line#FAIL$'\t'}"; wrong=1 ;;
            NOTE$'\t'*) note "${line#NOTE$'\t'}" ;;
        esac
    done <<<"$said"
    if [ "$wrong" -eq 1 ]; then
        action "git ls-files '*.rs' | python3 -I ci/source-order.py imports --fix, then cargo fmt"
    fi
}

stage_format() {
    cargo_step "cargo fmt" cargo cargo fmt --all -- --check
}

# The project's own rules of order, read from the sources: nothing compiled.
stage_lint() {
    check_derive_order
    check_import_groups
}

stage_clippy() {
    # --all-features, because a test behind a feature is a test that is not
    # compiled and therefore not linted. The acceptance tests live behind one.
    cargo_step "cargo clippy" cargo \
        cargo clippy --workspace --all-targets --all-features \
        -- -D warnings -D clippy::pedantic
}

# ---------------------------------------------------------------------------
# Stage: deps — §4 and the no-C list from §3
# ---------------------------------------------------------------------------

check_dependency_docs() {
    # §4: every direct dependency has a paragraph in docs/decisions/.
    #
    # Development dependencies count. `indoc` has had an entry since the first
    # one was written, and a test dependency is a choice in exactly the same
    # way -- it is simply a choice about a different environment, which is what
    # its entry has to say.
    #
    # fuzz/ is included although it is not a workspace member: it is ours, and
    # §4 is about what we decided to depend on, not about what gets linked.
    local documented=0
    while IFS= read -r manifest; do
        local crate; crate="$(grep -m1 -E '^[[:space:]]*name[[:space:]]*=' "$manifest" | sed -E 's/.*"(.*)".*/\1/')"
        while IFS= read -r dep; do
            [ -z "$dep" ] && continue
            case "$dep" in atomos-*) continue ;; esac
            if grep -rqE "(^|[^a-z0-9_-])${dep}([^a-z0-9_-]|$)" "$REPO_ROOT/docs/decisions" 2>/dev/null; then
                documented=$((documented + 1))
                continue
            fi
            fail "$crate depends on \"$dep\" with no entry in docs/decisions/ (§4)"
            action "write what it does, why this one, and what the alternative was"
        done < <(awk '/^\[/ { in_deps = ($0 ~ /^\[(build-|dev-)?dependencies\]/); next }
                      in_deps && /^[[:space:]]*[a-zA-Z]/ { print $1 }' "$manifest" | sort -u)
    done < <(crate_manifests; [ -f "$REPO_ROOT/fuzz/Cargo.toml" ] && printf '%s\n' "$REPO_ROOT/fuzz/Cargo.toml")
    note "$documented direct dependency declaration(s), each with a decision entry"
}

# Decision 0039: every C library is Debian's, linked as a shared object. A
# `-sys` crate compiles a copy of its own when asked to -- a feature named
# `vendored`, `bundled` or `static` -- and `zstd-sys` does so unless asked
# for `pkg-config`. Read from what cargo resolved, so a feature turned on by
# a crate in between counts as much as one in our manifests. The other way
# a copy arrives -- `pkg-config` finding nothing, and the crate falling back
# -- leaves a library out of a program's DT_NEEDED, which each shipped
# program's tests/linked.rs asks.
check_linked_from_debian() {
    have_python "the C libraries' features" || return
    local found
    if ! found="$(cd "$REPO_ROOT" && cargo metadata --format-version 1 --locked 2>/dev/null | python3 -c '
import json, sys
metadata = json.load(sys.stdin)
names = {package["id"]: package["name"] for package in metadata["packages"]}
for node in metadata["resolve"]["nodes"]:
    name, features = names[node["id"]], node.get("features", [])
    if not name.endswith("-sys"):
        continue
    for feature in features:
        if any(word in feature for word in ("vendored", "bundled", "static")):
            print(f"{name} has its feature {feature!r} on, which compiles a copy of its own")
    if name == "zstd-sys" and "pkg-config" not in features:
        print("zstd-sys is not asked for pkg-config, and compiles its bundled copy")
')"; then
        fail "cargo metadata could not say which features are on (decision 0039)"
        return
    fi
    if [ -n "$found" ]; then
        while IFS= read -r line; do
            fail "$line (decision 0039)"
            action "link Debian's library: its -dev package, found by pkg-config"
        done <<<"$found"
        return
    fi
    if grep -q '^name = "ring"$' "$REPO_ROOT/Cargo.lock"; then
        # Not a -sys crate, and C of its own all the same: under rustls, until
        # HTTPS is OpenSSL's (Q-237).
        note "no -sys crate compiles a copy of its library; ring still compiles its own C, under rustls until Q-237"
        return
    fi
    note "no -sys crate compiles a copy of its library; every C library is Debian's"
}

# CONTRIBUTING §5d rules 1 and 2: every dependency is versioned once, in the
# root manifest's [workspace.dependencies], and a member writes
# `{ workspace = true }`; a member manifest has its sections in one order,
# inherits `publish`, and its `description` is its sentence in §5's table,
# word for word. Each finding is printed as `<rule> <text>`; the last line is
# the number of manifests read. Key order within a section is not read here.
check_manifests() {
    have_python "the member manifests' shape" || return
    local manifests=() found
    mapfile -t manifests < <(crate_manifests)
    if ! found="$(python3 -I -c '
import re, sys, tomllib

row_shape, contributing, root, manifests = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
order = ["package", "package.metadata.deb", "[bin]", "[test]", "dependencies",
         "dev-dependencies", "build-dependencies", "features", "lints"]
tables = ("dependencies", "dev-dependencies", "build-dependencies")

text = open(contributing, encoding="utf-8").read()
start = text.index("\n## §5 ")
section = text[start:text.index("\n## ", start + 1)]
sentences = {}
for line in section.splitlines():
    row = re.fullmatch(row_shape, line)
    if row:
        sentences[row.group(1)] = row.group(2)

for path in manifests:
    where = path.removeprefix(root + "/")
    source = open(path, encoding="utf-8").read()
    manifest = tomllib.loads(source)
    package = manifest.get("package", {})
    name = package.get("name", where)
    said = package.get("description")
    # A member without its row is a finding of check_crate_table, in this stage.
    if name in sentences and said != sentences[name]:
        print(f"2 {where}: the description \"{said}\" is not the sentence of the table of §5, \"{sentences[name]}\"")
    if package.get("publish") != {"workspace": True}:
        print(f"2 {where}: publish is not inherited from [workspace.package]")
    for table in tables:
        names = list(manifest.get(table, {}))
        for before, after in zip(names, names[1:]):
            if after < before:
                print(f"2 {where}: [{table}] lists {after} after {before}, out of order")
        for dep, value in manifest.get(table, {}).items():
            if not isinstance(value, dict) or value.get("workspace") is not True:
                print(f"1 {where}: [{table}] {dep} is written {value!r}, not {{ workspace = true }}")
            elif {"version", "path", "git"} & value.keys():
                print(f"1 {where}: [{table}] {dep} inherits from the workspace and names its own source as well")
    rank = -1
    for header in re.findall(r"^\[(\[?[^\]]+\]?)\]\s*$", source, re.MULTILINE):
        if header not in order:
            print(f"2 {where}: [{header}] is not one of the sections §5d rule 2 names")
        elif header == "package.metadata.deb" and name != "atomos-cli":
            print(f"2 {where}: [{header}] is the Debian package, and that is atomos-cli alone")
        elif order.index(header) < rank:
            print(f"2 {where}: [{header}] comes after [{order[rank]}]")
        else:
            rank = order.index(header)
print(len(manifests))
' "$CRATE_ROW" "$REPO_ROOT/CONTRIBUTING.md" "$REPO_ROOT" "${manifests[@]}")"; then
        fail "the member manifests could not be read (§5d rules 1 and 2)"
        return
    fi
    local count="${found##*$'\n'}" findings=0 line
    while IFS= read -r line; do
        [ "$line" = "$count" ] && continue
        findings=$((findings + 1))
        fail "${line#* } (§5d rule ${line%% *})"
        case "${line%% *}" in
            1) action "name it once, with its version, in the root Cargo.toml's [workspace.dependencies], and write { workspace = true } here with only the features this crate needs" ;;
            *) action "give the manifest the shape of §5d rule 2: [package] (publish.workspace = true, description as in §5), [package.metadata.deb] for atomos-cli alone, [[bin]], [[test]], [dependencies], [dev-dependencies], [build-dependencies], [features], [lints], each table of dependencies in order of their names; where the table of §5 and the description disagree, make both say the more precise sentence" ;;
        esac
    done <<<"$found"
    if [ "$findings" -eq 0 ]; then
        note "$count member manifest(s): every dependency from the workspace, in order of its name, the sections in order, the description as in §5"
    fi
}

# Stage: secrets — no key, password or token in the repository, and a vault
# only sealed (decision 0059). ci/secrets.py says what counts, and asks itself
# its fixed cases and its breakers first; ci/secrets-allowed.tsv names each
# finding of a test fixture that holds one on purpose. Stages 1 and 2 read
# what changed since the tree parted from develop (as affected does), the
# release tier every file -- and every tier every version each commit since
# that base wrote: a key a block added and took out again is in the history
# develop takes, which is mirrored in public (D2).
stage_secrets() {
    have_python "the secrets scan" || return
    local paths said line scanned=0 base
    base="$(affected_base)"
    if ! git -C "$REPO_ROOT" rev-parse --verify --quiet "$base^{commit}" >/dev/null; then
        fail "secrets: $base names no commit, so the history since it cannot be read"
        action "name a base that exists in ATOMOS_AFFECTED_BASE"
        return
    fi
    if [ "$TIER" = commit ] || [ "$TIER" = feature ]; then
        if ! paths="$(git -C "$REPO_ROOT" diff --name-only --diff-filter=d "$base" --)"; then
            fail "secrets: git cannot compare the tree with $base"
            action "name a base that exists in ATOMOS_AFFECTED_BASE"
            return
        fi
        paths+=$'\n'"$(git -C "$REPO_ROOT" ls-files --others --exclude-standard)"
    else
        paths="$(git -C "$REPO_ROOT" ls-files --cached --others --exclude-standard)"
    fi
    if ! said="$(python3 -I "$REPO_ROOT/ci/secrets.py" "$REPO_ROOT" --history "$base" <<<"$paths")"; then
        while IFS= read -r line; do
            [[ "$line" == FAIL$'\t'* ]] && fail "secrets: ${line#FAIL$'\t'}"
        done <<<"$said"
        fail "secrets: ci/secrets.py failed"
        action "its FIXED cases and breakers say what it must answer; mend the rule, not the case"
        return
    fi
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        if [[ "$line" == "scanned "* ]]; then
            scanned="${line#scanned }"
            continue
        fi
        fail "$line"
        action "take it out of the repository and out of its history; a test's own key goes into ci/secrets-allowed.tsv by its finding, with why it is there"
    done <<<"$said"
    note "$scanned file(s) and version(s) since $(git -C "$REPO_ROOT" rev-parse --short "$base") read, no key, password or token in them, every vault sealed"
}

# §11 and decision 0070: a crate let in by a licence exception goes no
# further than where it was granted. cargo-deny's exception is a crate's, not
# its dependent's, so the fence is `[bans] deny` with `wrappers`: every
# excepted crate denied, but where atomos-manual-build or another excepted crate
# reaches it. This holds the two lists to each other, and breaks a copy of
# them twice -- an exception left unfenced, a shipped crate let in as a
# wrapper -- to show that it would see each.
check_licence_fence() {
    have_python "the licence fence" || return
    local said
    if ! said="$(python3 -I - "$REPO_ROOT/deny.toml" <<'PYEOF'
import copy, sys, tomllib

with open(sys.argv[1], "rb") as file:
    config = tomllib.load(file)

# The atomos Desktop's grant (decision 0103) is held by what Cargo resolved,
# in check_licence_boundary, not by a fence: a GPL crate's dependents are
# GPL crates, wherever they are.
DESKTOP_GRANT = {"GPL-3.0-or-later", "LGPL-3.0-or-later", "LGPL-3.0-only", "CC-BY-SA-3.0"}

def faults(config):
    excepted = {entry["crate"] for entry in config.get("licenses", {}).get("exceptions", [])
                if not set(entry.get("allow", [])) <= DESKTOP_GRANT}
    fenced = {entry["crate"]: entry.get("wrappers") for entry in config.get("bans", {}).get("deny", [])}
    for crate in sorted(excepted):
        if crate not in fenced or not fenced[crate]:
            yield f"deny.toml: {crate} is excepted from the licence policy and not fenced in: [bans] deny names it with no wrappers"
            continue
        for wrapper in fenced[crate]:
            if wrapper != "atomos-manual-build" and wrapper not in excepted:
                yield f"deny.toml: {crate} may be reached through {wrapper}, which is neither atomos-manual-build nor excepted itself"

for fault in faults(config):
    print(f"FAIL\t{fault}")
excepted = [entry for entry in config.get("licenses", {}).get("exceptions", [])
            if not set(entry.get("allow", [])) <= DESKTOP_GRANT]
if excepted:
    first = excepted[0]["crate"]
    unfenced = copy.deepcopy(config)
    unfenced["bans"]["deny"] = [e for e in unfenced["bans"]["deny"] if e["crate"] != first]
    widened = copy.deepcopy(config)
    for entry in widened["bans"]["deny"]:
        if entry["crate"] == first:
            entry["wrappers"] = entry.get("wrappers", []) + ["atomos-cli"]
    for name, broken in (("an exception unfenced", unfenced), ("a shipped crate as a wrapper", widened)):
        if not any(True for _ in faults(broken)):
            print(f"FAIL\tthe licence fence's breaker: {name} went unseen")
print(f"NOTE\t{len(excepted)} crate(s) excepted from the licence policy, each fenced in to atomos-manual-build")
PYEOF
)"; then
        fail "the licence fence: deny.toml could not be read"
        return
    fi
    local line wrong=0
    while IFS= read -r line; do
        case "$line" in
            FAIL$'\t'*) fail "${line#FAIL$'\t'}"; wrong=1 ;;
            NOTE$'\t'*) note "${line#NOTE$'\t'}" ;;
        esac
    done <<<"$said"
    [ "$wrong" -eq 0 ] || action "name the crate in [bans] deny, its wrappers atomos-manual-build or crates of the same exception (decision 0070)"
}

# §11 and decision 0103: the atomos Desktop's crates that port GNOME are
# GPL-3.0-or-later, and nothing of atomos's Apache-2.0 links them.
# ci/licence-boundary.py holds it on what Cargo resolved for both workspaces
# with every feature on -- each member's licence, each copyleft package
# granted by deny.toml and no further, every edge of every kind into one,
# and a GPL crate's attribution -- and asks itself its FIXED cases first.
check_licence_boundary() {
    have_python "the licence boundary" || return
    local scratch said line wrong=0 status=0
    scratch="$(mktemp -d)"
    if ! (cd "$REPO_ROOT" && cargo metadata --format-version 1 --locked --offline --all-features >"$scratch/metadata.json" 2>"$scratch/error") \
        || ! (cd "$REPO_ROOT/fuzz" && cargo metadata --format-version 1 --locked --offline --all-features >"$scratch/fuzz.json" 2>>"$scratch/error"); then
        fail "the licence boundary: cargo metadata could not say what is resolved: $(head -c 400 "$scratch/error")"
        rm -r -- "$scratch"
        return
    fi
    said="$(python3 -I "$REPO_ROOT/ci/licence-boundary.py" "$REPO_ROOT" "$scratch/metadata.json" "$scratch/fuzz.json")" || status=$?
    rm -r -- "$scratch"
    # 1 is a finding, said in FAIL lines; anything else -- a traceback, a
    # usage error -- is a script that could not read what it holds.
    if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
        fail "the licence boundary: ci/licence-boundary.py could not read what it checks (exit $status); its error is above"
        return
    fi
    while IFS= read -r line; do
        case "$line" in
            FAIL$'\t'*) fail "${line#FAIL$'\t'}"; wrong=1 ;;
            NOTE$'\t'*) note "${line#NOTE$'\t'}" ;;
        esac
    done <<<"$said"
    if [ "$status" -eq 1 ] && [ "$wrong" -eq 0 ]; then
        fail "the licence boundary: ci/licence-boundary.py failed and said no finding"
    fi
    [ "$wrong" -eq 0 ] || action "license what ports GNOME GPL-3.0-or-later, grant its copyleft dependencies in deny.toml, and depend on it from GPL crates alone (decision 0103)"
    local crate manifest listed
    for crate in "${GPL_CRATES[@]}"; do
        grep -qx 'license = "GPL-3.0-or-later"' "$REPO_ROOT/crates/$crate/Cargo.toml" 2>/dev/null && continue
        fail "crates/$crate/Cargo.toml does not say license = \"GPL-3.0-or-later\", and ci/legacy.sh's GPL_CRATES names it (decision 0103)"
    done
    # The other way: a member licensed GPL that GPL_CRATES does not name would
    # escape the header check, which reads the list.
    for manifest in "$REPO_ROOT"/crates/*/Cargo.toml; do
        grep -qx 'license = "GPL-3.0-or-later"' "$manifest" || continue
        crate="$(basename "$(dirname "$manifest")")" listed=0
        for entry in "${GPL_CRATES[@]}"; do [ "$entry" = "$crate" ] && listed=1; done
        [ "$listed" -eq 1 ] && continue
        fail "crates/$crate is licensed GPL-3.0-or-later, and ci/legacy.sh's GPL_CRATES does not name it (decision 0103)"
        action "add it to GPL_CRATES, so that its files are held to the GPL header"
    done
    [ -f "$REPO_ROOT/LICENSES/GPL-3.0-or-later.txt" ] || fail "LICENSES/GPL-3.0-or-later.txt is missing, and ${#GPL_CRATES[@]} crate(s) are licensed under it (§11)"
}

# No tracing in either graph has its `log` feature: every event macro would
# compile a fallback to `log` for a program with no tracing subscriber -- a
# branch no test under a dispatcher runs, in every program of a workspace
# build: 41 lines of atomos-engine's were counted uncovered the day
# calloop's manifest unified it in (decisions 0112 and 0149). No atomos
# program installs a `log` logger, so nothing is lost.
check_tracing_without_log() {
    ask_breakers check_tracing_without_log || return
    local project features
    for project in . fuzz; do
        if [ ! -f "$REPO_ROOT/$project/Cargo.lock" ]; then
            fail "$project/Cargo.lock is missing: what tracing's features are cannot be said (decision 0149)"
            continue
        fi
        if ! grep -qx 'name = "tracing"' "$REPO_ROOT/$project/Cargo.lock"; then
            note "tracing is not in $project/Cargo.lock"
            continue
        fi
        if ! features="$(cd "$REPO_ROOT/$project" \
            && cargo tree --locked --offline -e features -i tracing --all-features --target all 2>&1)"; then
            fail "cargo tree could not say the features of tracing in $project/Cargo.lock (decision 0149): $(grep -m 1 '^error' <<<"$features")"
            continue
        fi
        if grep -q 'tracing feature "log"' <<<"$features"; then
            fail "tracing has its log feature in $project/Cargo.lock (decision 0149)"
            action "cargo tree -e features -i tracing names what asks for it; turn it off there, or adopt the crate that cannot (decision 0149)"
        else
            note "tracing has no log feature in $project/Cargo.lock, on every target, with every feature"
        fi
    done
}

# Rule 4 of §5d (decision 0149): another's code is a dependency as published
# or adopted under crates/ -- there is no fork. ci/published-or-adopted.py
# parses both manifests and every configuration Cargo reads for a crate put
# in place of a registry's, in any spelling TOML allows, and refuses a
# package of either graph built from a path that is no member of the
# workspace; cargo deny refuses an unknown registry or git source, but not
# a path.
check_published_or_adopted() {
    ask_breakers check_published_or_adopted || return
    have_python "the sources of the crates" || return
    local project scratch said status=0 kind text graphs=()
    scratch="$(mktemp -d)"
    # A graph Cargo cannot say is a finding of its own; the manifests and
    # configurations are read all the same.
    for project in . fuzz; do
        if (cd "$REPO_ROOT/$project" && cargo metadata --format-version 1 --locked --offline --all-features \
            >"$scratch/${project/./workspace}.json" 2>"$scratch/error"); then
            graphs+=("$scratch/${project/./workspace}.json")
        else
            fail "cargo metadata could not say where $project/Cargo.lock's packages come from (decision 0149): $(grep -m 1 '^error' "$scratch/error")"
            graphs+=(-)
        fi
    done
    said="$(python3 -I "$PIPELINE_ROOT/ci/published-or-adopted.py" "$REPO_ROOT" "${graphs[@]}")" || status=$?
    rm -r -- "$scratch"
    # 1 is a finding, said in FAIL lines; anything else -- a traceback -- is a
    # script that could not read what it holds.
    if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
        fail "ci/published-or-adopted.py could not read the sources of the crates (exit $status; decision 0149); its error is above"
        return
    fi
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            FAIL)
                fail "$text"
                action "depend on the crate as published, or adopt it under crates/ as a member (CONTRIBUTING §5d rule 4)" ;;
            NOTE) note "$text" ;;
        esac
    done <<<"$said"
    if [ "$status" -eq 1 ] && ! grep -q '^FAIL' <<<"$said"; then
        fail "ci/published-or-adopted.py ended in failure and said no finding (decision 0149)"
    fi
}

# The source breakers' workspace: a member, atomos-a, whose dependencies are
# <dependencies>, a crate beside it under crates/, atomos-b, one of
# another's elsewhere in the tree, vendored/x, a stand-in for tracing by
# path, and the fuzz targets' own workspace. <manifest> is added to the
# workspace's manifest, <excluded> to what it excludes, and <configuration>
# is .cargo/config.toml's; both locks are written offline, last.
sources_breakers_workspace() {
    local root="$1" dependencies="$2" manifest="${3:-}" excluded="${4:-}" configuration="${5:-}"
    mkdir -p "$root/crates/atomos-a/src" "$root/crates/atomos-b/src" "$root/crates/tracing/src" \
        "$root/vendored/x/src" "$root/fuzz/src"
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$root/"
    printf '[workspace]\nresolver = "3"\nmembers = ["crates/atomos-a"]\nexclude = ["fuzz"%s]\n%s\n' \
        "$excluded" "$manifest" >"$root/Cargo.toml"
    if [ -n "$configuration" ]; then
        mkdir -p "$root/.cargo"
        printf '%s\n' "$configuration" >"$root/.cargo/config.toml"
    fi
    printf '[package]\nname = "tracing"\nversion = "0.1.44"\nedition = "2024"\n\n[features]\nlog = []\n' \
        >"$root/crates/tracing/Cargo.toml"
    : >"$root/crates/tracing/src/lib.rs"
    printf '[package]\nname = "atomos-a"\nversion = "0.0.0"\nedition = "2024"\n\n[dependencies]\n%s\n' \
        "$dependencies" >"$root/crates/atomos-a/Cargo.toml"
    printf '[package]\nname = "atomos-b"\nversion = "0.0.0"\nedition = "2024"\n\n[features]\nlog = []\n' \
        >"$root/crates/atomos-b/Cargo.toml"
    printf '[package]\nname = "x"\nversion = "1.0.0"\nedition = "2024"\n' >"$root/vendored/x/Cargo.toml"
    printf '[package]\nname = "atomos-fuzz"\nversion = "0.0.0"\nedition = "2024"\n\n[workspace]\n' >"$root/fuzz/Cargo.toml"
    : >"$root/crates/atomos-a/src/lib.rs"
    : >"$root/crates/atomos-b/src/lib.rs"
    : >"$root/vendored/x/src/lib.rs"
    : >"$root/fuzz/src/lib.rs"
    (cd "$root" && cargo generate-lockfile --offline --quiet)
    (cd "$root/fuzz" && cargo generate-lockfile --offline --quiet)
    return 0
}
# A patch table, in a spelling a search for its header misses.
breaker_sources_quoted_patch() {
    sources_breakers_workspace "$1" '' '["patch"."crates-io"]
x = { path = "vendored/x" }'
    check_published_or_adopted
}
# A patch where Cargo reads its configuration, not its manifest.
breaker_sources_configured_patch() {
    sources_breakers_workspace "$1" '' '' '' '[patch.crates-io]
x = { path = "vendored/x" }'
    check_published_or_adopted
}
# Another's crate taken by its path from elsewhere in the tree: Cargo makes
# it a member, beneath no place a member may be.
breaker_sources_outside() {
    sources_breakers_workspace "$1" 'x = { path = "../../vendored/x" }'
    check_published_or_adopted
}
# A copy kept beneath fuzz/ and taken by its path there: Cargo makes it a
# member of the fuzz targets' workspace, which is not the fuzz targets' own
# package.
breaker_sources_fuzz_member() {
    sources_breakers_workspace "$1" ''
    mkdir -p "$1/fuzz/vendored/calloop/src"
    : >"$1/fuzz/vendored/calloop/src/lib.rs"
    printf '[package]\nname = "calloop"\nversion = "0.14.5"\nedition = "2024"\n' >"$1/fuzz/vendored/calloop/Cargo.toml"
    printf '\n[dependencies]\ncalloop = { path = "vendored/calloop" }\n' >>"$1/fuzz/Cargo.toml"
    (cd "$1/fuzz" && cargo generate-lockfile --offline --quiet)
    check_published_or_adopted
}
# A crate under crates/ that the workspace excludes: no member, so no rule
# of a member reads it.
breaker_sources_no_member() {
    sources_breakers_workspace "$1" 'atomos-b = { path = "../atomos-b" }' '' ', "crates/atomos-b"'
    check_published_or_adopted
}
# No lock to read: tracing's features cannot be said, and nothing said is no
# pass.
breaker_tracing_no_lock() {
    sources_breakers_workspace "$1" ''
    rm -- "$1/fuzz/Cargo.lock"
    check_tracing_without_log
}
# tracing's log feature, asked by a member: a stand-in named tracing, by
# path, so that Cargo resolves it offline.
breaker_tracing_with_log() {
    sources_breakers_workspace "$1" 'tracing = { path = "../tracing", features = ["log"] }'
    check_tracing_without_log
}

# Adopted code (decision 0125): another project's code taken into a crate of
# atomos's own, held to the whole standard and compatible with nothing
# upstream -- but watched, so that a fix upstream makes is never missed.
# ci/adopted.py holds the list to itself offline, asks crates.io for every
# release after the version followed and fails on one that changes a file the
# code follows, until it is read and the version followed moved on; cargo
# audit says every advisory against the version followed. crates.io out of
# reach fails the stage: a watch that passes on an outage watches nothing.
check_adopted() {
    have_python "the adopted code" || return
    local mode said kind text status
    for mode in check watch; do
        status=0
        # Bounded whole: the watch asks crates.io once for the index and once
        # for each release after the one followed.
        said="$(timeout 600 python3 -I "$REPO_ROOT/ci/adopted.py" "$mode" "$REPO_ROOT")" || status=$?
        if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
            fail "ci/adopted.py $mode could not read the adopted code or ask crates.io within 600 s (exit $status; decision 0125); its error is above"
            continue
        fi
        while IFS=$'\t' read -r kind text; do
            case "$kind" in
                FAIL)
                    fail "$text (decision 0125)"
                    action "read what upstream changed in each file named, take over what matters into the adopting crate, then write the release's version and checksum into ci/adopted.tsv and run python3 -I ci/adopted.py record . <crate>-<version>.crate" ;;
                NOTE) note "$text" ;;
            esac
        done <<<"$said"
        if [ "$status" -eq 1 ] && ! grep -q '^FAIL' <<<"$said"; then
            fail "ci/adopted.py $mode ended in failure and said no finding (decision 0125)"
        fi
    done
    local lock home index name
    lock="$(mktemp)"
    if python3 -I "$REPO_ROOT/ci/adopted.py" lock "$REPO_ROOT" >"$lock"; then
        # The yanked check reads crates.io's index entries of these crates,
        # which no fetch of the workspace's brings: those the advisory
        # snapshot's refresh keeps (ci/advisory-snapshot.py, atomos-index),
        # linked into a cargo home of this run's own, where cargo audit takes
        # its lock -- read-only, the same for every user of the machine.
        home="$(mktemp -d)"
        index="${ADVISORY_DB%/*}/atomos-index/registry"
        if [ -n "$ADVISORY_DB" ] && [ -d "$index" ]; then
            ln -s "$index" "$home/registry"
            while read -r name; do
                compgen -G "$index/index/*/.cache/*/*/$name" >/dev/null \
                    || compgen -G "$index/index/*/.cache/*/$name" >/dev/null \
                    || note "the advisory snapshot keeps no index entry of $name: its yanked versions are not judged; the refresh of the snapshot's owner keeps it once given this checkout (ci/advisory-snapshot.py refresh ., as that user; a gate host does so before a gate)"
            done < <(sed -n 's/^name = "\(.*\)"$/\1/p' "$lock")
        elif [ -n "$ADVISORY_DB" ]; then
            note "the advisory snapshot keeps no index entries: the yanked versions adopted code may follow are not judged; ci/advisory-snapshot.py refresh ., run by the snapshot's owner, keeps them"
        fi
        CARGO_HOME="$home" audited "cargo audit (the versions adopted code follows)" --file "$lock" \
            --deny warnings || true
        rm -rf "$home"
    else
        fail "ci/adopted.py could not write the versions adopted code follows (decision 0125)"
    fi
    rm -f "$lock"
}

# §5d rule 1: fuzz/ resolves its own graph into its own lock, and a crate
# both graphs hold is fuzzed at the version the workspace builds, or the
# targets hold a parser to a dependency no image links. A version of the fuzz
# lock's fails where the workspace's lock resolves the same crate at another
# version Cargo counts as compatible with it -- the same major, or the same
# minor below 1.0, or the same patch below 0.1; a version of its own that the
# workspace has no compatible one of is the fuzz harness's own dependency.
check_fuzz_lock() {
    ask_breakers check_fuzz_lock || return
    have_python "the fuzz targets' lock" || return
    [ -f "$REPO_ROOT/fuzz/Cargo.toml" ] || { missing fuzz/Cargo.toml "the fuzz lock's check"; return; }
    if [ ! -f "$REPO_ROOT/fuzz/Cargo.lock" ]; then
        fail "fuzz/Cargo.lock is missing, and fuzz/Cargo.toml resolves through it (§5d rule 1)"
        action "cargo generate-lockfile --manifest-path fuzz/Cargo.toml, then commit it"
        return
    fi
    local found
    if ! found="$(python3 -I -c '
import re, sys, tomllib

def versions(path):
    resolved = {}
    for package in tomllib.load(open(path, "rb")).get("package", []):
        resolved.setdefault(package["name"], set()).add(package["version"])
    return resolved

def compatible(version):
    major, minor, patch = (int(part) for part in re.match(r"(\d+)\.(\d+)\.(\d+)", version).groups())
    return (major,) if major else (0, minor) if minor else (0, 0, patch)

workspace, fuzz = versions(sys.argv[1]), versions(sys.argv[2])
for name in sorted(fuzz.keys() & workspace.keys()):
    for version in sorted(fuzz[name] - workspace[name]):
        wanted = [other for other in workspace[name] if compatible(other) == compatible(version)]
        if wanted:
            print(name, version, *sorted(wanted))
' "$REPO_ROOT/Cargo.lock" "$REPO_ROOT/fuzz/Cargo.lock")"; then
        fail "the fuzz targets' lock: the two locks could not be read"
        return
    fi
    if [ -z "$found" ]; then
        note "fuzz/Cargo.lock resolves every crate it shares with the workspace's lock at the workspace's version, wherever Cargo counts the two compatible"
        return
    fi
    local name version wanted
    while read -r name version wanted; do
        fail "fuzz/Cargo.lock resolves $name $version, and the workspace's lock $wanted (§5d rule 1)"
        action "cargo update --manifest-path fuzz/Cargo.toml -p $name@$version --precise $wanted"
    done <<<"$found"
}

# Decision 0156: clap without its colour in every program a release ships,
# so that atomos-output's NO_COLOR and TERM=dumb are the one colour policy
# and `--help` is plain text. A test build may unify it back -- libtest-mimic
# asks for clap's defaults, and a test's output is no terminal -- so the
# graph held is the shipped programs' alone, as a release builds them. The
# list is read by the pipeline's own reader from the tree's manifests, and
# the features by Cargo's resolver, so that a renamed dependency or one
# reached through another crate is seen as Cargo sees it.
check_one_colour_policy() {
    ask_breakers check_one_colour_policy || return
    local shipped package packages=() features
    # shellcheck source=ci/release-flags.sh
    . "$PIPELINE_ROOT/ci/release-flags.sh"
    if ! shipped="$(release_programs "$REPO_ROOT" 2>&1)"; then
        fail "one colour policy: the programs a release ships could not be read (ci/release-flags.sh): $(tail -n 1 <<<"$shipped")"
        return
    fi
    while read -r package _; do
        packages+=(-p "$package")
    done <<<"$shipped"
    if ! features="$(cd "$REPO_ROOT" && cargo tree --locked --offline "${packages[@]}" \
        -e normal,build,features -i clap_builder --target x86_64-unknown-linux-gnu 2>&1)"; then
        fail "cargo tree could not say clap's features in the programs a release ships (decision 0156): $(grep -m 1 '^error' <<<"$features")"
        note "$(tail -n 5 <<<"$features")"
        return
    fi
    if grep -q 'clap_builder feature "color"' <<<"$features"; then
        fail "clap has its color feature in a program a release ships (decision 0156)"
        action "cargo tree -e features -i clap_builder names what asks for it; atomos-output alone decides whether a terminal is coloured"
    else
        note "clap has no color feature in the programs a release ships: atomos-output's is the one colour policy"
    fi
}

# The colour policy's breakers' workspace: the program a release ships,
# `atomos` of atomos-cli, and stand-ins for clap and clap_builder by path --
# clap's `color` on by default and handed to clap_builder's, as the real
# crates have it -- so that Cargo resolves the features offline with
# nothing fetched, by the toolchain the project pins. <dependencies> are
# atomos-cli's; a library member, atomos-grammar, takes <grammar's> where
# they are given. The lock is written where <locked> is 1.
colour_breakers_workspace() {
    local root="$1" dependencies="$2" grammar="${3:-}" locked="${4:-1}" crate
    mkdir -p "$root/stand-ins/clap/src" "$root/stand-ins/clap_builder/src" "$root/crates/atomos-cli/src"
    cp "$PIPELINE_ROOT/rust-toolchain.toml" "$root/"
    printf '[workspace]\nresolver = "3"\nmembers = ["crates/*", "stand-ins/*"]\n' >"$root/Cargo.toml"
    printf '[package]\nname = "clap_builder"\nversion = "4.6.7"\nedition = "2024"\n\n[features]\ncolor = []\n' \
        >"$root/stand-ins/clap_builder/Cargo.toml"
    printf '[package]\nname = "clap"\nversion = "4.6.7"\nedition = "2024"\n\n[dependencies]\nclap_builder = { path = "../clap_builder" }\n\n[features]\ndefault = ["color"]\ncolor = ["clap_builder/color"]\n' \
        >"$root/stand-ins/clap/Cargo.toml"
    printf '[package]\nname = "atomos-cli"\nversion = "0.0.0"\nedition = "2024"\n\n[[bin]]\nname = "atomos"\npath = "src/main.rs"\n\n[package.metadata.deb]\nassets = [["target/release/atomos", "usr/bin/", "755"]]\n\n[dependencies]\n%s\n' \
        "$dependencies" >"$root/crates/atomos-cli/Cargo.toml"
    printf 'fn main() {}\n' >"$root/crates/atomos-cli/src/main.rs"
    if [ -n "$grammar" ]; then
        mkdir -p "$root/crates/atomos-grammar/src"
        printf '[package]\nname = "atomos-grammar"\nversion = "0.0.0"\nedition = "2024"\n\n[dependencies]\n%s\n' \
            "$grammar" >"$root/crates/atomos-grammar/Cargo.toml"
    fi
    for crate in "$root"/stand-ins/*/src "$root"/crates/atomos-grammar/src; do
        [ -d "$crate" ] && : >"$crate/lib.rs"
    done
    [ "$locked" = 1 ] && (cd "$root" && cargo generate-lockfile --offline --quiet)
    return 0
}
# clap as it comes, its default features and with them `color`.
breaker_colour_by_default() {
    colour_breakers_workspace "$1" 'clap = { path = "../../stand-ins/clap" }'
    check_one_colour_policy
}
# The feature asked by name, under another name for the crate.
breaker_colour_renamed() {
    colour_breakers_workspace "$1" \
        'arguments = { package = "clap", path = "../../stand-ins/clap", default-features = false, features = ["color"] }'
    check_one_colour_policy
}
# The program's own clap without it, and a library it links asking for it:
# Cargo unifies the two, and the program is built with the colour.
breaker_colour_through_a_member() {
    colour_breakers_workspace "$1" \
        'clap = { path = "../../stand-ins/clap", default-features = false }
atomos-grammar = { path = "../atomos-grammar" }' \
        'clap = { path = "../../stand-ins/clap", default-features = false, features = ["color"] }'
    check_one_colour_policy
}
# A workspace whose lock was never written: Cargo cannot say, and nothing
# said is no pass.
breaker_colour_unlocked() {
    colour_breakers_workspace "$1" 'clap = { path = "../../stand-ins/clap", default-features = false }' "" 0
    check_one_colour_policy
}
# No manifest says what a release ships.
breaker_colour_nothing_shipped() {
    check_one_colour_policy
}

# The local advisory snapshot every audit of a run reads (Q-625, the
# owner's CI question 3; CONTRIBUTING section 10, "The advisory snapshot, a
# portable job"): stages 1 and 2 judge against the copy this machine keeps,
# refreshed by a timer at least daily, and never fetch -- a commit is not
# failed by the network or by an advisory published since the last refresh;
# the release tier refreshes first. ADVISORY_DB is the copy, where it is
# current; none, and the run's audits do not run, the snapshot's finding
# said once.
ADVISORY_DB=""
advisory_snapshot() {
    ADVISORY_DB=""
    have_python "the advisory snapshot" || return 1
    if [ "$TIER" = "release" ] && ! python3 -I "$REPO_ROOT/ci/advisory-snapshot.py" refresh "$REPO_ROOT"; then
        fail "the advisory snapshot could not be refreshed before the release tier"
        return 1
    fi
    local said
    if ! said="$(python3 -I "$REPO_ROOT/ci/advisory-snapshot.py" check)"; then
        fail "the advisory snapshot is not current: the advisories are not judged"
        action "ci/advisory-snapshot.py refresh ., and ci/advisory-snapshot.py install for its timer"
        return 1
    fi
    ADVISORY_DB="$said"
}

# `cargo audit` of what its arguments name, against the snapshot alone.
audited() {
    local what="$1"; shift
    if [ -z "$ADVISORY_DB" ]; then
        note "$what: not run, the advisory snapshot is not current"
        return 1
    fi
    cargo_step "$what" cargo-audit cargo audit --no-fetch --db "$ADVISORY_DB" "$@"
}

stage_deps() {
    advisory_snapshot || true
    check_crate_table
    check_manifests
    check_fuzz_lock
    # What cargo resolves, held to the file the cache epochs read, byte for
    # byte (decision 0159's amendment of 2026-12-22): the check is the
    # driver's, in Rust (decision 0200), with its breakers as its tests.
    cargo_step "resolved features" cargo \
        cargo xtask features check --workspace "$REPO_ROOT" || true
    check_tracing_without_log
    check_published_or_adopted
    check_one_colour_policy
    check_adopted
    check_dependency_docs
    check_linked_from_debian
    check_licence_fence
    check_licence_boundary
    # The advisories are judged only against a current snapshot; without
    # one, the rest of what cargo deny holds is checked all the same.
    local deny_checks=(advisories bans licenses sources) fuzz_deny_checks=(licenses advisories)
    if [ -z "$ADVISORY_DB" ]; then deny_checks=(bans licenses sources) fuzz_deny_checks=(licenses); fi
    cargo_step "cargo deny"  cargo-deny  cargo deny --offline check "${deny_checks[@]}" || true
    audited "cargo audit" || true
    # cargo-machete rather than cargo-udeps: the latter needs nightly, which §2
    # forbids. --with-metadata resolves crates whose package name differs from
    # the name they are imported under, which is this tool's one sharp edge.
    # Our own crates and the fuzz targets, by name.
    cargo_step "cargo machete" cargo-machete \
        cargo machete --with-metadata "$REPO_ROOT/crates" "$REPO_ROOT/fuzz" || true

    # fuzz/ resolves its own dependency graph, so the workspace run does not
    # see it. Nothing there is linked into an image, which is what §11's
    # copyleft reasoning is about -- but "we never looked" is a worse answer
    # than a check that costs a tenth of a second.
    if [ -f "$REPO_ROOT/fuzz/Cargo.toml" ]; then
        cargo_step "cargo deny (fuzz)" cargo-deny \
            cargo deny --offline --manifest-path "$REPO_ROOT/fuzz/Cargo.toml" \
            --config "$REPO_ROOT/deny.toml" check "${fuzz_deny_checks[@]}" || true
    fi
}

# ---------------------------------------------------------------------------
# Stage: docs — §8
# ---------------------------------------------------------------------------

# §8: a dead link breaks the build -- internal links, anchors and referenced
# file paths alike.
#
# Markdown fails silently. A link to a page that has been renamed still renders
# as a link, still looks right in review, and gives a dead end to the one
# person who follows it. Anchors are worse: the page loads, so nothing looks
# broken at all, and the reader simply lands somewhere else.
#
# A link is found by its `](`, not by its `[`: the text of a link wraps
# over lines as any text does, and a link whose `[` is on the line before
# is a link all the same, and was missed while its `[` had to be on its line.
#
# External links are deliberately not fetched. A check that reaches the network
# turns somebody else's outage into our failed build, and the thing it would
# catch -- a site reorganising -- is not something this repository can fix.
check_links() {
    ask_breakers check_links || return
    have_python "internal links" || return
    # The pages handed over NUL-separated on standard input, never as words
    # xargs splits at a blank, and the checker's own answer read: a page it
    # could not decode once ended it, its exit unread, and the pages after
    # it unchecked (D7).
    local report status=0
    report="$(tracked_files '*.md' | tr '\n' '\0' | python3 -I -c '
import os, re, sys, unicodedata

LINK = re.compile(r"\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)")
# A reference, full or collapsed -- [text][label], [label][] -- and a
# reference definition, [label]: target, as CommonMark writes them.
REFERENCE = re.compile(r"\[([^\]]+)\]\[([^\]]*)\]")
DEFINITION = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*<?([^\s>]+)>?")
CODE = re.compile(r"`+[^`]*`+")
FENCE = re.compile(r"^\s*```")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")


def slug(text):
    # GitHub`s heading anchors: inline code and emphasis markers dropped,
    # lowercased, punctuation removed, spaces to hyphens.
    text = re.sub(r"`([^`]*)`", r"\1", text)
    text = re.sub(r"[*_]{1,2}([^*_]*)[*_]{1,2}", r"\1", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = unicodedata.normalize("NFKD", text).lower()
    text = re.sub(r"[^\w\s-]", "", text)
    # One hyphen per space, not one per run. A heading with an em dash in it
    # loses the dash and keeps both spaces around it, so GitHub anchors it with
    # two hyphens -- and a checker that collapsed them would accept a link that
    # does not work and refuse one that does.
    return re.sub(r"\s", "-", text.strip())


def label(text):
    """A reference label as CommonMark matches one: case and runs of white
    space aside."""
    return " ".join(text.split()).casefold()


def lines_of(path):
    """The lines of the page at `path` outside its code fences, with their
    numbers, or None where it is not UTF-8."""
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except UnicodeDecodeError:
        return None
    kept, in_fence = [], False
    for number, line in enumerate(lines, 1):
        if FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence:
            kept.append((number, line))
    return kept


def anchors_of(path):
    return {slug(match.group(2)) for _, line in lines_of(path) or []
            for match in [HEADING.match(line)] if match}


def resolves(path, number, target, said):
    if target.startswith(("http://", "https://", "mailto:")):
        return
    file_part, _, anchor = target.partition("#")
    resolved = path
    if file_part:
        resolved = os.path.normpath(os.path.join(os.path.dirname(path), file_part))
        if not os.path.exists(resolved):
            said.append(f"{path}:{number}|{target}|no such file")
            return
    if anchor and os.path.isfile(resolved) and anchor not in anchors_of(resolved):
        said.append(f"{path}:{number}|{target}|no such heading")


said = []
for path in sys.stdin.read().split("\0"):
    if not path:
        continue
    lines = lines_of(path)
    if lines is None:
        said.append(f"{path}:1|-|{os.path.basename(path)} is not UTF-8, so no link of it can be read")
        continue
    # A definition cannot interrupt a paragraph: one stands after a blank
    # line, a heading, another definition or at the top -- a list item`s
    # lazy line that opens with brackets is the item`s text.
    defined, definitions, previous = {}, set(), ""
    for number, line in lines:
        match = DEFINITION.match(line)
        if match and (not previous.strip() or HEADING.match(previous) or DEFINITION.match(previous)):
            defined[label(match.group(1))] = (number, match.group(2))
            definitions.add(number)
        previous = line
    for number, line in lines:
        if number in definitions:
            continue
        for target in LINK.findall(line):
            resolves(path, number, target, said)
        for text, name in REFERENCE.findall(CODE.sub("", line)):
            if label(name or text) not in defined:
                said.append(f"{path}:{number}|[{name or text}]|uses the reference [{name or text}], which no line defines")
    for number, target in defined.values():
        resolves(path, number, target, said)
print("\n".join(said))
')" || status=$?
    if [ "$status" -ne 0 ]; then
        fail "the internal links could not be checked: the checker ended with $status; its error is above (§8)"
        return
    fi

    local checked
    checked="$(tracked_files '*.md' | wc -l)"
    if [ -z "$report" ]; then
        note "every internal link in $checked documents resolves, anchors and references included"
        return
    fi
    while IFS='|' read -r where target why; do
        [ -z "$where" ] && continue
        if [ "$target" = - ]; then
            fail "$(rel "${where%:*}"): $why (§8)"
        elif [[ "$why" == "uses the reference"* ]]; then
            fail "$(rel "${where%:*}"):${where##*:} $why (§8)"
        else
            fail "$(rel "${where%:*}"):${where##*:} links to \"$target\": $why (§8)"
        fi
        action "fix the link or write the page; a dead link is a dead end for the next reader"
    done <<<"$report"
}

# The link checker's breakers (D7): a reference definition to no file, a
# reference no line defines, a page in Latin-1 before others, and a page
# whose name has a blank.
breaker_links_reference() {
    printf 'See [the page][page].\n\n[page]: missing.md\n' >"$1/a.md"
    check_links
}
breaker_links_undefined() {
    printf 'See [the page][nowhere].\n' >"$1/a.md"
    check_links
}
breaker_links_encoding() {
    printf 'caf\xe9\n' >"$1/latin.md"
    printf '[gone](gone.md)\n' >"$1/z.md"
    check_links
}
breaker_links_spaced_name() {
    printf '[gone](gone.md)\n' >"$1/a page.md"
    check_links
}

# §12e: the modules whose page says how what they run is cut to atomos. Every
# module that confines a daemon it enables is one, found by its call to
# systemd::harden; these are the rest -- Debian itself, as atomos cuts it.
CUT_TO_ATOMOS=(firewall hardening journal kiosk)

# The pages written before the rule, each reported as skipped until it has the
# section. The list only shrinks: a page that has it and is still here fails.
NOT_YET_CUT=()

# How long a check lasts before the page is due again: half a year.
RECHECK_DAYS=183

check_cut_to_atomos() {
    local -A scope=()
    local id file
    for id in "${CUT_TO_ATOMOS[@]}"; do scope["$id"]=1; done
    while IFS= read -r file; do
        id="$(sed -nE 's/^pub const ID: &str = "([^"]+)".*/\1/p' "$file" | head -1)"
        [ -n "$id" ] && scope["$id"]=1
    done < <(tracked_files 'crates/atomos-modules/src/*.rs' | xargs -r grep -l 'systemd::harden(')
    local today cut=0
    today="$(date +%s)"
    while IFS= read -r id; do
        local page="docs/modules/$id.md"
        # A module without a page is the page check's to say.
        [ -f "$REPO_ROOT/$page" ] || continue
        local listed=0 entry
        for entry in "${NOT_YET_CUT[@]}"; do [ "$entry" = "$id" ] && listed=1; done
        local section
        section="$(sed -n '/^## Cut to atomos$/,/^## /p' "$REPO_ROOT/$page")"
        if [ -z "$section" ]; then
            if [ "$listed" -eq 1 ]; then
                skip "$page is not cut to atomos yet (§12e)"
            else
                fail "$page has no \"## Cut to atomos\" section (§12e)"
                action "the sources, what was decided for security, stability and speed, the measurement, and **Checked:** with the date"
            fi
            continue
        fi
        if [ "$listed" -eq 1 ]; then
            fail "$page is cut to atomos, and still in NOT_YET_CUT (§12e)"
            action "take it off the list in ci/legacy.sh: the list only shrinks"
        fi
        if ! grep -qE '\(https?://' <<<"$section"; then
            fail "$page says how it is cut to atomos and names no source (§12e)"
            action "link what was read: the program's documentation, Debian's, the CIS benchmark, the BSI"
        fi
        if ! grep -qE '\(\.\./measurements/[0-9]{4}-' <<<"$section"; then
            fail "$page says how it is cut to atomos and links no measurement (§12e)"
            action "measure what the decisions cost and buy, in docs/measurements/, and link it"
        fi
        local checked
        checked="$(grep -oE '\*\*Checked:\*\* [0-9]{4}-[0-9]{2}-[0-9]{2}' <<<"$section" | tail -1)"
        checked="${checked##* }"
        if [ -z "$checked" ] || ! date -d "$checked" >/dev/null 2>&1; then
            fail "$page says how it is cut to atomos and not when it was checked (§12e)"
            action "a line **Checked:** with the date, YYYY-MM-DD"
            continue
        fi
        local age=$(( (today - $(date -d "$checked" +%s)) / 86400 ))
        if [ "$age" -gt "$RECHECK_DAYS" ]; then
            skip "$page was last checked against its sources on $checked, $age days ago, and is due again (§12e)"
            continue
        fi
        cut=$((cut + 1))
    done < <(printf '%s\n' "${!scope[@]}" | sort)
    note "$cut module page(s) cut to atomos, each checked within $RECHECK_DAYS days"
}

# Decision 0042, CONTRIBUTING §6a: every warning is an entry of the catalogue
# with a page of its own; every page an entry's; every entry raised by code
# outside the catalogue -- an entry nothing raises is a page about nothing --
# and no warning logged where it happens, which the overview at the end would
# not have. The catalogue's own tests hold the identifiers' form.
check_warnings_catalogue() {
    local catalogue="$REPO_ROOT/crates/atomos-config/src/warnings.rs"
    local pages="$REPO_ROOT/docs/warnings"
    if [ ! -f "$catalogue" ]; then
        fail "crates/atomos-config/src/warnings.rs is gone, and with it the warnings catalogue (§6a)"
        return
    fi
    local entries=0 name id
    while read -r name id; do
        entries=$((entries + 1))
        if [ ! -f "$pages/$id.md" ]; then
            fail "warning \"$id\" has no page at docs/warnings/$id.md (§6a)"
            action "what it says, why it warns, and what to do"
        elif ! grep -q "]($id.md)" "$pages/README.md" 2>/dev/null; then
            fail "docs/warnings/README.md does not list \"$id\" (§6a)"
        fi
        # Its constant named in some program's source besides where it is
        # declared: a test that names it raises nothing.
        if [ "$(find "$REPO_ROOT"/crates/*/src -name '*.rs' -exec cat {} + 2>/dev/null \
                | grep -cE "\b$name\b")" -lt 2 ]; then
            fail "warning \"$id\" is in the catalogue and nothing raises it (§6a)"
            action "raise it where it is noticed, or take the entry and its page out"
        fi
    done < <(sed -nE 's/^[[:space:]]*([A-Z_]+) = "([a-z0-9-]+)",.*/\1 \2/p' "$catalogue")
    local page
    for page in "$pages"/*.md; do
        id="$(basename "$page" .md)"
        [ "$id" = README ] && continue
        grep -qE "= \"$id\"," "$catalogue" || {
            fail "docs/warnings/$id.md is a page about no warning in the catalogue (§6a)"
            action "take the page out, or put its entry back"
        }
    done
    local logged
    logged="$(grep -rnE '(tracing::)?\bwarn!\(' --include='*.rs' "$REPO_ROOT/crates"/*/src 2>/dev/null \
                | grep -v '#\[cfg(test)\]' | grep -v '/atomos-output/src/lib.rs:' || true)"
    if [ -n "$logged" ]; then
        while IFS= read -r line; do
            fail "$(rel "${line%%:*}") logs a warning, which the catalogue raises instead (decision 0042): ${line#*:}"
        done <<<"$logged"
        action "return a Warning of the catalogue to the command, which says it at the end"
    fi
    note "$entries warning(s) in the catalogue, each with its page and raised by code"
}

# A standard of atomos's -- the API Standard (Q-355), the database standards
# (Q-581, decision 0230) -- is a table of rules that its checks will read by
# their ids. Until they are built, its form is held here: every rule row is an
# id used once, a level of BCP 14 (or `withdrawn`), the rule, its source and
# its checks, each one of the standard's kinds; every conflict row's id is used
# once on its page; and every rule a page names is a row of the standard, so
# that no reference points at nothing. A standard of several pages is read as
# one: each page holds the rules of its own prefix, and may name the others'; a
# page given without a prefix holds none and only names them.
#
# read_standard_rules <what> <checks, comma-separated> <page>[:<prefix>]...
read_standard_rules() {
    local what="$1" checks="$2"
    shift 2
    local pair
    for pair in "$@"; do
        [ -f "$REPO_ROOT/${pair%%:*}" ] || { missing "${pair%%:*}" "$what's check"; return; }
    done
    have_python "$what's rules" || return
    local said
    if ! said="$(python3 -I - "$REPO_ROOT" "$checks" "$@" <<'PYEOF'
import collections, re, sys

root, checks, pairs = sys.argv[1], set(sys.argv[2].split(",")), sys.argv[3:]
LEVELS = {"MUST", "MUST NOT", "SHOULD", "SHOULD NOT", "MAY", "withdrawn"}
pages = [(pair.split(":", 1) + [None])[:2] for pair in pairs]
prefixes = {prefix for _, prefix in pages if prefix}
mention = re.compile(r"\b(?:%s)-\d+\b" % "|".join(sorted(prefixes)))
rules, named = collections.defaultdict(list), collections.defaultdict(set)
for name, prefix in pages:
    conflicts, in_fence = collections.defaultdict(list), False
    lines = open(f"{root}/{name}", encoding="utf-8").read().splitlines()
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
        if cells and re.fullmatch(r"C-\d{2,}", cells[0]):
            conflicts[cells[0]].append(number)
        if not prefix or not cells or not cells[0].startswith(prefix + "-"):
            for found in mention.findall(line):
                named[found].add(name)
            continue
        rule = cells[0]
        if not re.fullmatch(prefix + r"-\d{3,}", rule):
            print(f"FAIL\t{name}:{number}: \"{rule}\" is not a rule id, {prefix}- and three digits or more")
            continue
        rules[rule].append(f"{name}:{number}")
        if len(cells) != 5:
            print(f"FAIL\t{name}:{number}: {rule} has {len(cells)} cells, not five: id, level, rule, source, check")
            continue
        _, level, text, source, check = cells
        for found in set(mention.findall(text + " " + source)) - {rule}:
            named[found].add(name)
        if level not in LEVELS:
            print(f"FAIL\t{name}:{number}: {rule}'s level \"{level}\" is none of {', '.join(sorted(LEVELS))}")
        if not text or not source:
            print(f"FAIL\t{name}:{number}: {rule} has no {'rule' if not text else 'source'}")
        kinds = [kind.strip() for kind in check.split(",")]
        if level == "withdrawn":
            if check != "--":
                print(f"FAIL\t{name}:{number}: {rule} is withdrawn and still names a check, \"{check}\"")
        elif not kinds or any(kind not in checks for kind in kinds) or len(set(kinds)) != len(kinds):
            print(f"FAIL\t{name}:{number}: {rule}'s check \"{check}\" is not a list of {', '.join(sorted(checks))}, each once")
    for key, where in sorted(conflicts.items()):
        if len(where) > 1:
            print(f"FAIL\t{name}: {key} is the id of {len(where)} rows, lines {', '.join(map(str, where))}")
    if prefix:
        print(f"NOTE\t{name}: {sum(1 for rule in rules if rule.startswith(prefix + '-'))} rule(s) and {len(conflicts)} conflict(s) read")
for key, where in sorted(rules.items()):
    if len(where) > 1:
        print(f"FAIL\t{key} is the id of {len(where)} rows: {', '.join(where)}")
for missing in sorted(set(named) - set(rules)):
    print(f"FAIL\t{', '.join(sorted(named[missing]))}: {missing} is named but is no rule of the standard")
PYEOF
)"; then
        fail "$what: $* could not be read"
        return
    fi
    local line wrong=0
    while IFS= read -r line; do
        case "$line" in
            FAIL$'\t'*) fail "${line#FAIL$'\t'}"; wrong=1 ;;
            NOTE$'\t'*) note "${line#NOTE$'\t'}" ;;
        esac
    done <<<"$said"
    [ "$wrong" -eq 0 ] || action "give each rule of $what the next free id, a BCP 14 level, its source and its checks ($checks), as its \"How to read this standard\" says"
}

check_api_standard() {
    ask_breakers check_api_standard || return
    read_standard_rules "the API standard" lint,diff,fuzz,system,review \
        docs/api/standard.md:API
}

# The database standards (Q-581, decision 0230): the design standard's DDS-
# rules and the access standard's DAS- rules, which name each other's, and the
# design review, which names both.
check_database_standards() {
    ask_breakers check_database_standards || return
    read_standard_rules "the database standards" lint,catalogue,plan,test,system,review \
        docs/database/design.md:DDS docs/database/access.md:DAS docs/database/review.md
}

stage_docs() {
    check_warnings_catalogue
    check_api_standard
    check_database_standards

    # §8: every module has a page of its own, docs/modules/<id>.md, with the
    # nine sections the index names, and the index links to it. Every YAML block
    # in those pages goes through the check step in the test suite
    # (crates/atomos-config/tests/documented.rs), so an example cannot go stale.
    local module_src="$REPO_ROOT/crates/atomos-modules/src"
    local index="$REPO_ROOT/docs/modules/README.md"
    local sections=(Summary Parameters Prerequisites "Declared ports" Hardening Tests Pitfalls Example "See also")

    if [ -d "$module_src" ] && [ -f "$index" ]; then
        local paged=0
        while IFS= read -r module; do
            [ -z "$module" ] && continue
            local id; id="$(sed -nE 's/^pub const ID: &str = "([^"]+)".*/\1/p' "$module" | head -1)"
            [ -z "$id" ] && continue
            local page="$REPO_ROOT/docs/modules/$id.md"
            if [ ! -f "$page" ]; then
                fail "module \"$id\" has no page at docs/modules/$id.md (§8)"
                action "what it does, its fields, what it needs, its ports, its hardening, its tests, its pitfalls, an example"
                continue
            fi
            paged=$((paged + 1))
            grep -q "($id.md)" "$index" || {
                fail "docs/modules/README.md does not link to $id.md (§8)"
                action "link the module's name in its row to its page"
            }
            local section
            for section in "${sections[@]}"; do
                grep -qx "## $section" "$page" && continue
                fail "docs/modules/$id.md has no \"## $section\" section (§8)"
                action "the nine sections are listed in docs/modules/README.md"
            done
        done < <(tracked_files 'crates/atomos-modules/src/*.rs' | sort)
        note "$paged module(s), each with a page of its own"
    fi

    check_cut_to_atomos
    check_links
    check_manual_style
}

# §8a: the manual's prose, held to its style by Vale -- the Google developer
# documentation style as manual/.vale.ini adapts it, the British rule and the
# terminology manual/terminology.yaml generates. Every warning is a finding:
# a page the style lets through with a warning is one a reader stumbles on.
# The Vale this runs is the one ci/install-vale.sh pins (decision 0073); any
# other could read the same rules differently, so another version fails.
check_manual_style() {
    ask_breakers check_manual_style || return
    manual_style_of "src" "every page of the manual reads in its style"
}

# The breakers of the checks that read a place the tree may move (D8): each
# over a tree without it, where it once passed in silence.
breaker_fuzz_lock_moved() {
    check_fuzz_lock
}
breaker_api_standard_moved() {
    check_api_standard
}
breaker_database_standards_moved() {
    check_database_standards
}
# The database standards are read as one: a rule one page names and no page
# holds, and an id two pages give each a row.
lay_database_standards() {
    mkdir -p "$1/docs/database"
    printf '| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n| DDS-001 | MUST | A rule. | A source | review |\n' \
        >"$1/docs/database/design.md"
    printf '| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n| DAS-001 | MUST | A rule, beside DDS-001. | A source | test |\n' \
        >"$1/docs/database/access.md"
    printf 'Holds DDS-001 and DAS-001.\n' >"$1/docs/database/review.md"
}
breaker_database_standards_unnamed() {
    lay_database_standards "$1"
    printf 'And DDS-999.\n' >>"$1/docs/database/access.md"
    check_database_standards
}
breaker_database_standards_twice() {
    lay_database_standards "$1"
    printf '| DAS-001 | MUST | The same id again. | A source | test |\n' >>"$1/docs/database/access.md"
    check_database_standards
}
breaker_manual_style_moved() {
    check_manual_style
}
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
# configuration is -- every warning a finding, as check_manual_style says;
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

    RUSTDOCFLAGS=-Dwarnings cargo_step "cargo doc" cargo cargo doc --workspace --no-deps
}

# §8a: the manual's diagrams drawn by Graphviz (decision 0087); then the
# manual built twice, the second time from a copy of its sources
# elsewhere, and the same to the byte and the mode; every page in its shape,
# every link in it followed, every command and option of the grammar with its
# page and its manual page; the pages the build generates read by Vale; then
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
# open, the corrected colours as the browser computes them in each of the
# five themes, and every label of a diagram on what it is drawn on.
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
        fail "the manual's width and colours: Chromium is not installed (§8a, Q-503)"
        action "apt install chromium, as ci/host-setup.sh does"
    elif nice -n 19 timeout 900 python3 -I "$REPO_ROOT/ci/manual-layout.py" "$built"; then
        note "the manual's width, arrows, colours and diagrams held in a browser"
    else
        fail "the manual's width, colours or diagrams do not hold in a browser (§8a, Q-503)"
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
# The programs asked are the ones a release ships, ci/release-flags.sh's one
# list, but those that take no --version -- each named here with why, and
# held to be on the list.
check_version_identity() {
    local pattern="$REPO_ROOT/ci/release-identity.ere"
    # Shipped, and asked nothing: PID 1's arguments are the kernel's, and it
    # never exits; it says the same line as the first it writes to the
    # journal (atomos-init's identity()).
    local -A unasked=([atomos-init]="PID 1, whose arguments are the kernel's")
    local shipped package program programs=() packages=()
    # shellcheck source=ci/release-flags.sh
    . "$REPO_ROOT/ci/release-flags.sh"
    if ! shipped="$(release_programs "$REPO_ROOT")"; then
        fail "version identity: the programs a release ships could not be read (ci/release-flags.sh)"
        return
    fi
    for program in "${!unasked[@]}"; do
        if ! grep -qx "[^ ]* $program" <<<"$shipped"; then
            fail "version identity: $program is left unasked (${unasked[$program]}), and no release ships it"
            action "take it out of check_version_identity's unasked programs"
            return
        fi
    done
    while read -r package program; do
        [ -n "${unasked[$program]:-}" ] && continue
        programs+=("$program")
        packages+=(-p "$package")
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
        said="$("$REPO_ROOT/target/debug/$program" --version)"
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
    # unit out, run/stdout: the statement's two variables, and no file.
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
    if [ "$watched" != "cargo:rerun-if-env-changed=ATOMOS_COMMIT cargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE" ]; then
        fail "the build script of atomos-version depends on more than the revision stated (decision 0068)"
        note "  $watched"
        action "it reads ATOMOS_COMMIT and ATOMOS_COMMIT_DATE, and watches no file: an edit to one would build every program anew"
    else
        note "the build script of atomos-version depends on ATOMOS_COMMIT and ATOMOS_COMMIT_DATE alone"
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
    r"error\[choice-not-written\] .*\n\s*--> (?P<path>.+?), (?:after line (?P<after>\d+)|at its start)\n"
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
    total="$(awk '/^test result:/ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
    if [ "$status" -ne 0 ]; then
        cat -- "$log" >&2
        fail "$(past_deadline "$log" || printf '%s failed' "$what")"
        return 1
    fi
    while IFS= read -r reason; do
        skip "$what: $reason"
    done < <(sed -n 's/^skipped: //p' "$log")
    if [ "$total" -eq 0 ] && [ "$nothing_fails" -eq 1 ]; then
        fail "$what: $nothing"
        return 1
    fi
    if [ "$total" -eq 0 ]; then
        skip "$what: $nothing"
        return 0
    fi
    note "$what passed ($total tests $(cat -- "$TEST_STEPS/$step.said"))"
    return 0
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
# its runner (ci/test-programs.py record) -- and the programs of every step
# run together are run by ci/test-programs.py, as many at a time as
# test_programs_jobs says, the slowest first by the times the machine kept
# (machine_program_times), as many at once as the cores each kept busy leave
# room for. Each program runs to a deadline of its own from its own start,
# the rule above over its own runs in this tree (PROGRAM_TIMES) -- its
# step's where it has none -- and the steps
# together to the sum of theirs; a step's time is its programs' together,
# what they took one after another, as cargo ran them, so that the times
# kept before still measure it.
STEP_TIMES="$TIMES/steps.tsv"
# The tree's own, under the machine's key, the last name of the driver's
# history of the machine (decision 0200), as the machine's is beside it.
PROGRAM_TIMES="$REPO_ROOT/target/test-times/${TIMES##*/}/programs.tsv"
STEP_FLOOR=300
STEP_UNMEASURED=1800
TEST_PROGRAMS="$PIPELINE_ROOT/ci/test-programs.py"
TEST_STEPS=""
HOST_TRIPLE=""
TEST_STEP_ASIDE=""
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
}

test_steps_end() {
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
# (ci/test-programs.py's key_of), so a tree's first gate -- a new
# worktree's, QA's clean tree, a build VM's after an eviction emptied its
# /srv/work -- runs its programs side by side as a tree's second does, where
# each one not measured would have needed the whole machine to itself
# (measurement 0133). A program's deadline, a verdict, is its own tree's
# (PROGRAM_TIMES), which no other tree's runs move.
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
# built and recorded: run with ci/test-programs.py as cargo's runner
# (cargo_with_runner), which notes how cargo starts each program and starts
# none. What cargo said begins the step's log; a build that failed is the
# step's status, and a step whose command starts no cargo fails. A step
# whose command, up to the arguments its programs are handed, is one
# recorded before among the steps run together starts the same programs, as
# cargo would, and is recorded from that step with its own arguments
# (test_step_again): the groups of a crate that name their tests, which run
# the same targets with the same features and environment, are so asked of
# cargo once, its general group, which runs every target, once more.
test_step_record() {
    local nothing_fails="$1" what="$2" nothing="$3"; shift 3
    local step="${#TEST_STEP_NAMES[@]}" started=() handed=() word prefix why=""
    TEST_STEP_NAMES+=("$what")
    TEST_STEP_NOTHING_FAILS+=("$nothing_fails")
    TEST_STEP_NOTHINGS+=("$nothing")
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
    prefix="$(printf '%q ' "${started[@]}")"
    if [ ${#handed[@]} -gt 1 ]; then
        printf '%s\0' "${handed[@]:1}" >"$TEST_STEPS/$step.handed"
    else
        : >"$TEST_STEPS/$step.handed"
    fi
    test_step_again "$step" "${TEST_STEP_PREFIXES[$prefix]:-}" && return
    : >"$TEST_STEPS/$step.recorded"
    [ -n "$HOST_TRIPLE" ] || HOST_TRIPLE="$(cd "$REPO_ROOT" && rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
    if [ -z "$HOST_TRIPLE" ]; then
        why="rustc -vV names no host"
    elif ! cargo_with_runner "target.$HOST_TRIPLE.runner = [$(toml_strings python3 -I "$TEST_PROGRAMS" record \
        "$TEST_STEPS/$step.recorded")]" "${started[@]}" >"$TEST_STEPS/$step.command"; then
        why="its command starts no cargo, which would run its tests itself"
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
# cargo's command line right after the word `cargo`, where it goes before a
# runner of the environment or of a configuration file. Fails, saying
# nothing, where no word is `cargo`: such a command would run its tests
# itself, past ci/test-programs.py, unbounded and one after another.
cargo_with_runner() {
    local runner="$1" word words=()
    shift
    for word in "$@"; do
        words+=("$word")
        if [ -n "$runner" ] && [ "$word" = cargo ]; then
            words+=(--config "$runner")
            runner=""
        fi
    done
    [ -z "$runner" ] || return 1
    printf '%s\0' "${words[@]}"
}

# Whether the step `step` is recorded from the step `earlier`, the one
# recorded before it whose command is this step's up to the arguments its
# programs are handed: the programs `earlier` noted, as cargo would start
# them handed this step's arguments (ci/test-programs.py again), which
# refuses where one was not handed exactly `earlier`'s. Never from a step
# that has run, nor from one whose record failed: a step waiting to run is
# then recorded by a command of a step waiting too, which test_steps_clash
# may build again.
test_step_again() {
    local step="$1" earlier="$2"
    [ -n "$earlier" ] && [ "$(cat -- "$TEST_STEPS/$earlier.status")" -eq 0 ] \
        && [ ! -f "$TEST_STEPS/$earlier.done" ] \
        && python3 -I "$TEST_PROGRAMS" again "$TEST_STEPS/$earlier.recorded" "$TEST_STEPS/$earlier.handed" \
            "$TEST_STEPS/$step.recorded" "$TEST_STEPS/$step.handed" >"$TEST_STEPS/$step.log" 2>&1 \
        || return 1
    printf 'the programs of %s, recorded with this step'"'"'s arguments\n' "${TEST_STEP_NAMES[earlier]}" \
        >>"$TEST_STEPS/$step.log"
    cp -- "$TEST_STEPS/$earlier.source" "$TEST_STEPS/$step.source"
}

# The step `step` recorded by its command, as test_step_record wrote it,
# what cargo said in `log`: its status the build's, or 1 where cargo ran
# doc tests (doc_tests_run) or a program the runner did not note
# (programs_unrecorded), each said in the log.
test_step_recorded() {
    local step="$1" log="$2" status refused
    local -a command=()
    mapfile -d '' -t command <"$TEST_STEPS/$step.command"
    : >"$TEST_STEPS/$step.recorded"
    "${command[@]}" >"$log" 2>&1
    status=$?
    if [ "$status" -eq 0 ]; then
        for refused in "$(doc_tests_run "$log")" "$(programs_unrecorded "$log" "$TEST_STEPS/$step.recorded")"; do
            [ -n "$refused" ] || continue
            printf '%s\n' "$refused" >>"$log"
            status=1
        done
    fi
    printf '%s\n' "$status" >"$TEST_STEPS/$step.status"
    return "$status"
}

# Why a step is refused whose cargo ran doc tests, by what it said in `log`:
# rustdoc runs them whatever the runner does, so they ran past
# ci/test-programs.py, unbounded, and would not be run again. Nothing where
# it ran none; no step runs them today.
doc_tests_run() {
    if grep -q '^ *Doc-tests ' "$1"; then
        printf 'doc tests are run by rustdoc, not by ci/test-programs.py: a step does not run them'
    fi
}

# Why a step is refused whose cargo, by what it said in `log`, ran more or
# fewer programs than ci/test-programs.py noted in `recorded`: one it ran
# past the runner -- another runner's, given where it goes before ours --
# ran unbounded here, and would not be run again. Nothing where the two
# agree.
programs_unrecorded() {
    local started noted
    started="$(grep -c '^ *Running ' "$1")"
    noted="$(wc -l <"$2")"
    if [ "$started" -ne "$noted" ]; then
        printf 'cargo ran %s program(s), and ci/test-programs.py recorded %s: another runner took them' \
            "$started" "$noted"
    fi
}

# How a test step is recorded and run (test_step_record, test_steps_run,
# decision 0144), held to planted steps before any step relies on it -- a
# planted cargo, which starts its programs through the runner it is given as
# cargo does, and a planted test program: a step is refused where cargo ran a
# program the runner did not note, where it ran doc tests, and where its
# command starts no cargo; a group whose command is another's but for its
# programs' arguments is recorded from it, not asked of cargo again; a step
# whose binary another step's build replaced runs first, built again as it
# was recorded; a count of programs at once that is no count fails its
# steps, saying so; and the programs' times of two trees are kept in one
# history, the machine's.
check_test_steps() {
    ask_breakers check_test_steps || return
    have_python "the test steps" || return
    local root said
    root="$(mktemp -d)" || { fail "the test steps: mktemp failed"; return; }
    said="$(planted_test_steps "$root" 2>&1)"
    rm -rf -- "$root"
    said_by_planted_cases "the test steps" "check_test_steps's planted steps" 0 "$said" \
        "test_step_record and test_steps_run hold every step to the programs cargo starts; mend them, not the case"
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
    printf '#!/bin/sh\nprintf "test planted::hangs ... "\necho $$ >"%s/hanging.pid"\nexec sleep 60\n' "$root" \
        >"$root/hanging"
    printf 'raise SystemExit(1)\n' >"$root/crashing.py"
    chmod +x "$root/bin/cargo" "$root/program" "$root/other" "$root/failing" "$root/hanging"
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

    # Refused: cargo ran a program past the runner; doc tests; no cargo.
    if planted_case refused; then
        local -a refusals=("cargo ran 2 program(s), and ci/test-programs.py recorded 1"
            "doc tests are run by rustdoc" "could not be recorded: its command starts no cargo")
        test_steps_begin
        test_step_record 0 "uncounted" - cargo test unrecorded "$root/program" "$root/program"
        test_step_record 0 "with doc tests" - cargo test doc "$root/program"
        test_step_record 0 "without cargo" - env PLANTED=1 true
        for step in "${!refusals[@]}"; do
            if [ "$(cat -- "$TEST_STEPS/$step.status")" -eq 0 ] \
                || ! grep -qF -- "${refusals[step]}" "$TEST_STEPS/$step.log"; then
                printf 'FAIL\tthe step "%s" was not refused, saying: %s\n' "${TEST_STEP_NAMES[step]}" "${refusals[step]}"
                wrong=1
            fi
        done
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
        fi
        test_steps_end
        test_steps_begin
        test_step_record 0 "unreported" - cargo test plain "$root/program"
        TEST_PROGRAMS="$root/crashing.py" test_steps_run
        if [ "$(cat -- "$TEST_STEPS/0.status")" -eq 0 ] || ! grep -q 'said nothing of this step' "$TEST_STEPS/0.log"; then
            printf 'FAIL\ta step the runner said nothing of passed: %s\n' "$(tr '\n' ' ' <"$TEST_STEPS/0.log")"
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

    [ "$wrong" -eq 1 ] \
        || printf 'NOTE\tthe planted steps were refused, taken again, run apart and kept as they must be\n'
}

# Whether check_test_steps runs its planted case $1: every case, but where
# TEST_STEPS_CASES names those a breaker's guard is held by -- each breaker
# runs its own case alone, so that a broken guard costs no other case's
# waits, twelve times over.
TEST_STEPS_CASES=""
planted_case() {
    [ -z "$TEST_STEPS_CASES" ] || [[ " $TEST_STEPS_CASES " == *" $1 "* ]]
}

# The planted cargo of check_test_steps:
#   cargo --config <runner> test <how> <program>... [-- <argument>...]
# says `Running` before each program and starts it through the runner, as
# cargo does, and notes each call. <how>: plain; unrecorded, the runner
# given the first program alone; doc, doc tests after; relink=<file>, which
# its build first links anew -- a file of another inode -- and its programs
# start as CARGO_BIN_EXE_planted.
planted_cargo() {
    cat <<'CARGO'
#!/usr/bin/env bash
set -u
runner=()
if [ "${1:-}" = --config ]; then
    words="${2#*= [}"
    words="${words%]}"
    eval "runner=(${words//\", \"/\" \"})"
    shift 2
fi
shift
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
count=0
for program in "${programs[@]}"; do
    printf '     Running %s\n' "$program"
    count=$((count + 1))
    [ "$how" = unrecorded ] && [ "$count" -gt 1 ] && continue
    "${runner[@]}" "$program" "$@" || exit 101
done
[ "$how" != doc ] || printf '   Doc-tests planted\n'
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
breaker_test_steps_interrupt_unpassed() {
    TEST_STEPS_CASES=interrupt
    interrupts_end_group() { :; }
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
# recorded (ci/test-programs.py stale), a number a line.
test_steps_stale() {
    local step paths=()
    for step in "$@"; do paths+=("$TEST_STEPS/$step.recorded"); done
    [ $# -gt 0 ] || return 0
    python3 -I "$TEST_PROGRAMS" stale "${paths[@]}" | sed -n "s|^$TEST_STEPS/\([0-9]*\)\.recorded\$|\1|p"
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
# (ci/test-programs.py refuses to start one).
test_steps_clash() {
    local step="$1" waiting=() stale=() sources=() earlier source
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

# Every step recorded and built, run together by ci/test-programs.py: each
# step's status 0, 101 where a test failed, 124 where a program of it ran
# past its deadline, or the steps together past the sum of theirs, in which
# case its log's last line says so (past_deadline); a step whose build failed
# keeps the build's. Each step's time is kept.
test_steps_run() {
    local listed="$TEST_STEPS/steps" commit step=0 deadline name backstop=0 status=0
    commit="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || printf -- -)"
    : >"$listed"
    local -a running=()
    local -A waiting=()
    for step in $(test_steps_waiting "${#TEST_STEP_NAMES[@]}"); do
        [ "$step" = "$TEST_STEP_ASIDE" ] || waiting[$step]=1
    done
    step=0
    while IFS=$'\t' read -r deadline name; do
        if [ -n "${waiting[$step]:-}" ]; then
            printf '%s\t%s\t%s\n' "$step" "$deadline" "$TEST_STEPS/$step.recorded" >>"$listed"
            running+=("$step")
            backstop=$((backstop + deadline))
        fi
        step=$((step + 1))
    done < <(deadlines_of "$STEP_TIMES" "$STEP_FLOOR" "$STEP_UNMEASURED" "ok hung" "${TEST_STEP_NAMES[@]}")
    local jobs
    if [ -s "$listed" ] && ! jobs="$(test_programs_jobs)"; then
        for step in "${running[@]}"; do
            printf '%s\n' "$jobs" >>"$TEST_STEPS/$step.log"
            printf '1\n' >"$TEST_STEPS/$step.status"
        done
        return
    fi
    if [ -s "$listed" ]; then
        # timeout leads a process group of its own, which it ends whole at the
        # backstop, and which an interrupt reaches through
        # interrupts_end_group; ci/test-programs.py ends the groups of the
        # programs it started, each of its own, when it is ended.
        timeout -k 60 "$backstop" python3 -I "$TEST_PROGRAMS" run "$jobs" "$STEP_FLOOR" \
            "$STEP_UNMEASURED" "$(machine_program_times)" "$PROGRAM_TIMES" "$TIER" "$commit" "$TEST_STEPS" \
            <"$listed" &
        local scheduler=$!
        interrupts_end_group "$scheduler"
        wait "$scheduler"; status=$?
        trap - INT TERM HUP
    fi
    local outcome took slowest programs late result
    for step in "${running[@]}"; do
        if ! read -r outcome took slowest programs deadline late 2>/dev/null <"$TEST_STEPS/$step.done"; then
            printf '\nci/test-programs.py ended with status %s and said nothing of this step\n' "$status" \
                >>"$TEST_STEPS/$step.log"
            step_status_of unreported >"$TEST_STEPS/$step.status"
            continue
        fi
        cat -- "$TEST_STEPS/$step.ran" >>"$TEST_STEPS/$step.log"
        step_status_of "$outcome" >"$TEST_STEPS/$step.status"
        result=failed
        case "$outcome" in
            ok) result=ok ;;
            hung | ended)
                result=hung
                [ "$late" = - ] && late="$TEST_STEPS/$step.ran"
                # On a line of its own: a test's line may still wait for its
                # result.
                if [ "$outcome" = hung ]; then
                    printf '\nDEADLINE: %s ran past its deadline of %s s, %s\n' "${TEST_STEP_NAMES[step]}" \
                        "$deadline" "$(still_running "$late")" >>"$TEST_STEPS/$step.log"
                else
                    printf '\nDEADLINE: %s was ended with the steps run beside it, past their bound of %s s together, %s\n' \
                        "${TEST_STEP_NAMES[step]}" "$backstop" "$(still_running "$late")" >>"$TEST_STEPS/$step.log"
                fi ;;
        esac
        keep_time "$STEP_TIMES" "$took" "$result" "${TEST_STEP_NAMES[step]}"
        printf 'in %s program(s), %s s together, the slowest %s s\n' "$programs" "$took" "$slowest" \
            >"$TEST_STEPS/$step.said"
    done
}

# The status of a step that came out as $1 (ci/test-programs.py's `.done`):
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
# status is the step's (test_steps_run).
bounded_test_run() {
    local what="$1" log="$2" status; shift 2
    test_steps_begin || return 1
    test_step_record 0 "$what" "" "$@"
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
# runs one test at a time, the test whose line has no result; where it runs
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
            if (last ~ /^test .* \.\.\. ?$/) { split(last, word, " "); print "still running " word[2] }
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
# The oracle groups of the mechanism stage (oracle_tests), in ORACLE_GROUPS:
# each a crate, the programs its tests need, and -- after a second colon --
# the filter that names its tests, where it names some. What the contract
# stage holds every oracle test to (check_test_gates) as well.
oracle_groups() {
    ORACLE_GROUPS=(
        "atomos-image:unsquashfs mksquashfs mdir mtype minfo"
        # GNU gettext's compiler, whose MO file atomos-gettext's is held to
        # byte for byte (decision 0105); and GLib's schema compiler, whose
        # output the committed fixture the kit's settings are opened from
        # is held to (decision 0104).
        "atomos-gettext:msgfmt"
        # The desktop entries a release gathers, each app's translations
        # merged in by atomos-gettext, held to msgfmt --desktop byte for byte.
        "atomos-manual-build:msgfmt"
        # The three implementations of D-Bus the machine speaks with besides
        # atomos's own -- systemd's sd-bus, GLib's GDBus and libdbus -- each
        # calling an object atomos-dbus serves and signalling it, through
        # atomos's own broker and against atomos-dbus's own server side
        # (decision 0150).
        "atomos-dbus:busctl gdbus dbus-send"
        # The same three clients talking to atomos's own broker through a
        # relay that records both ways: each held to what it printed, and
        # its transcript to the broker's answer byte for byte (decision
        # 0228); and Debian's dbus-daemon, the reference, held to the broker
        # conversation for conversation (the differential tests).
        "atomos-bus:busctl gdbus dbus-send dbus-daemon"
        # systemd's own Varlink tool, which validates the forecast service's
        # interface and calls the running program, and systemd's verifier,
        # which reads its units (decision 0206).
        "atomos-forecasts:varlinkctl:systemd_s_varlinkctl_"
        "atomos-forecasts:systemd-analyze:systemd_verifies_the_socket_the_service_and_the_timer"
        "atomos-desktop-kit:/usr/bin/glib-compile-schemas"
        # Debian's GNOME Calculator, whose --solve the Calculator's engine is
        # held to on the expressions both releases answer alike (decision
        # 0106).
        "atomos-calculator-model:/usr/bin/gnome-calculator"
        # The Calculator's settings schema, compiled by GLib's compiler, held
        # to the committed fixture its window tests open settings from: a
        # test of a harness = false target, which runs whole in the crate's
        # general group and takes no filter.
        "atomos-calculator:/usr/bin/glib-compile-schemas"
        # The tz database's own reader, which every zone of the table of
        # places the Clocks and the Weather read is held to as jiff reads it
        # (decision 0107); and libgweather's database, which the table is
        # made from (decisions 0108 and 0206), a file and no program.
        "atomos-places:/usr/bin/zdump"
        "atomos-places:file=/usr/share/libgweather-4/Locations.xml:the_table_is_libgweather_s"
        # glibc's locale sources, whose LC_MEASUREMENT the Weather's units
        # table is held to (decision 0206), files and no program.
        "atomos-weather-model:file=/usr/share/i18n/locales/en_US:every_locale_measures_as_glibc_s_tables_say"
        # The Weather's settings schema and its bundle of icons, compiled by
        # GLib's compilers and held to the committed files its window tests
        # read (decisions 0104 and 0109).
        "atomos-weather:/usr/bin/glib-compile-schemas /usr/bin/glib-compile-resources /usr/bin/xmllint"
        # The Clocks' settings schema and their bundle of icons and sounds,
        # each compiled by GLib's compiler -- the bundle's SVG icons stripped
        # by xmllint, as its list asks -- and held to the committed file the
        # window tests read (decisions 0104 and 0109).
        "atomos-clocks:/usr/bin/glib-compile-schemas /usr/bin/glib-compile-resources /usr/bin/xmllint"
        # The Sound Recorder's, likewise.
        "atomos-sound-recorder:/usr/bin/glib-compile-schemas"
        # The Archive Manager's schema alike.
        "atomos-archive-manager:/usr/bin/glib-compile-schemas"
        # The Settings' schema and their bundle of panel icons, as the
        # Clocks'.
        "atomos-system-settings:/usr/bin/glib-compile-schemas /usr/bin/glib-compile-resources /usr/bin/xmllint"
        # GNU tar and Info-ZIP's unzip, which read what the Archive
        # Manager's engine writes, and GNU tar's archives, which it reads
        # (decision 0114): File Roller itself lists and extracts nothing
        # from its command line. Debian's, pinned, never the machine's
        # (decision 0077), gzip and xz with tar, which runs them.
        "atomos-archive-manager-model:pinned /usr/bin/tar /usr/bin/gzip /usr/bin/xz /usr/bin/unzip unshare"
        # The Text Editor's settings schema, compiled by GLib's compiler, held
        # to the committed fixture its window tests open settings from.
        "atomos-text-editor:/usr/bin/glib-compile-schemas"
        # The System Monitor's settings schema alike.
        "atomos-system-monitor:/usr/bin/glib-compile-schemas"
        # The Console's settings schema and its bundle of status icons,
        # likewise (decision 0109).
        "atomos-console:/usr/bin/glib-compile-schemas /usr/bin/glib-compile-resources /usr/bin/xmllint"
        # The Console's host service's unit, held under its exposure
        # ceiling by systemd's own score of it.
        "atomos-console-host:systemd-analyze:systemd_analyze_scores"
        # The Camera's settings schema alike.
        "atomos-camera:/usr/bin/glib-compile-schemas"
        # The Document Scanner's settings schema alike.
        "atomos-document-scanner:/usr/bin/glib-compile-schemas"
        # Debian's GLib and Pango, called through python3's ctypes: every
        # character placed in a word as Pango does it, and random texts and
        # paths answered by them as by the Text Editor's model (its counts,
        # its paths).
        "atomos-text-editor-model:python3:every_character"
        "atomos-text-editor-model:python3:as_the_port"
        # The one folding, held to CPython's compatibility caseless match
        # over every character its Unicode version assigns (decision 0205).
        "atomos-matching:python3"
        # PostgreSQL 17 as Debian packages it, which the pooler's replay, its
        # reading back, its catalogue query and its fence's probe are held
        # to (decision 0158); started in namespaces of the test's own.
        "atomos-pooler:pinned /usr/lib/postgresql/17/bin/initdb /usr/lib/postgresql/17/bin/postgres unshare"
        # By full path, as the test calls it: /usr/sbin is not on every PATH,
        # and a check skipped for that reason is one nobody notices losing.
        "atomos-modules:/usr/sbin/nft unshare"
        # And what a packet meets in a ruleset: a client's question and echo
        # through it, between two namespaces of the test's own.
        "atomos-modules:/usr/sbin/nft /usr/sbin/ip unshare nsenter python3 ping:a_client_of_a_served_network_is_answered"
        "atomos-modules:apt-cache network:every_package_a_category_names"
        # And an index apt could not fetch whole, failed as unfetched with
        # apt's reason: a mirror that refuses, no network asked.
        "atomos-modules:apt-get network:an_index_apt_could_not_fetch_whole"
        # By its full path: modprobe lives in /usr/sbin, which a user's PATH
        # need not carry, and the test calls it the same way.
        "atomos-modules:/usr/sbin/modprobe:modprobe_reads_the_blocklist"
        # And every modprobe.d file atomos writes, line by line as written:
        # kmod drops a backslash, which garbled the ARC's (stage 3).
        "atomos-modules:/usr/sbin/modprobe:modprobe_reads_every_file"
        # The .modinfo reader the kernel step proves its module tree with,
        # against kmod's own over every module of the machine's kernel.
        "atomos-modules:/usr/sbin/modinfo:every_module_of_the_running_kernel_is_read_as_modinfo_reads_it"
        # fontconfig's own postinst over the log atomos links to /dev/null:
        # nothing kept, and a failing fc-cache still fails the install.
        "atomos-modules:unshare file=/var/lib/dpkg/info/fontconfig.postinst:fontconfig_s_log_to_nowhere"
        # systemd in test mode loads units as any user and starts nothing; it
        # is how a unit's words are asked of the program that reads them.
        "atomos-modules:/usr/lib/systemd/systemd systemd-analyze:systemd_reads"
        # And the owners of the places the services keep state in, as
        # systemd-tmpfiles reads the rule at every start (decision 0094).
        "atomos-modules:systemd-tmpfiles:systemd_tmpfiles_reads"
        # A mount unit's name is its path as systemd escapes it, and systemd
        # refuses one whose Where= says otherwise (Q-061).
        "atomos-modules:systemd-escape systemd-analyze:systemd_verifies"
        # And systemd's own measure of what a daemon of Debian's may do once
        # atomos's drop-in is laid over it, held under its ceiling (Q-091).
        "atomos-modules:systemd-analyze:systemd_analyze_scores"
        # The programs that read the other files a build writes, each asked
        # about its own (§7). sshd also wants a host key to start from, which
        # ssh-keygen makes for the occasion.
        # The resolver's and the DHCP server's, each in a mount namespace that
        # puts the files where they are read (M5.4).
        "atomos-modules:pinned /usr/sbin/unbound-checkconf unshare:unbound_reads"
        # And what each breaker of a claim tells the resolver, laid beside
        # it: a fragment Unbound refuses stops the resolver (stage 3 at
        # 28ae9d3e).
        "atomos-modules:pinned /usr/sbin/unbound-checkconf unshare:every_breaker_of_the_resolver"
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip unshare:kea_reads"
        # And running: a client handed an address by Kea and its name
        # answered by Unbound through the program between them, every one
        # started as the router starts it (round 15, M5.4) -- in the address
        # families its unit allows, a seccomp filter bwrap loads.
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/unbound /usr/sbin/unbound-control /usr/sbin/ip busybox dig bwrap nsenter unshare:a_client_s_lease_is_named"
        # And a router pair's two Kea servers, started as their units start
        # them with the certificates the keyring issues, on networks of the
        # test's own (decision 0128): the standby serving once the primary is
        # killed, the primary alone where the channel is cut, a pair started
        # apart and meeting again, a stranger's certificate, a client without
        # one and every command but the failover's refused, a member given no
        # certificate, and the failover under each member's own ruleset.
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip /usr/sbin/nft busybox nsenter unshare:two_keas_of_a_pair"
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip /usr/sbin/nft busybox nsenter unshare:a_pair_whose_channel_is_cut"
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip /usr/sbin/nft busybox nsenter unshare:a_pair_started_apart"
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip busybox openssl nsenter unshare:a_pair_s_kea_refuses"
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip busybox nsenter unshare:a_member_given_no_certificate"
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip /usr/sbin/nft busybox openssl nsenter unshare:the_failover_lives_within"
        # And what that program tells the resolver of a file of leases
        # anybody wrote, Unbound's control program stood in for (M5.4).
        "atomos-modules:pinned awk sort comm tail unshare:the_names_of_leases_written_by_anybody"
        # And when it tells them: at its start, at a reload of Unbound's and
        # once more a while after, and never while nothing changes (decision
        # 0076 as amended, measurement 0166).
        "atomos-modules:pinned awk sort comm tail unshare:the_names_are_told_again_at_a_reload"
        # And the breakers of a lease's name: a name moved out of its
        # subdomain in Kea's subnet and the program's file both, and Kea
        # started again, is the name the resolver gives; mended, it is gone
        # (stage 3 at 4ddb22d9).
        "atomos-modules:pinned /usr/sbin/kea-dhcp4 /usr/sbin/unbound /usr/sbin/unbound-control /usr/sbin/ip busybox dig bwrap nsenter unshare:a_breaker_of_a_lease_s_name"
        # The resolvers asked over TLS as the router asks them, refused
        # where TLS 1.3, the certificate or the groups are not what the
        # build says (M5.4).
        "atomos-modules:pinned /usr/sbin/unbound openssl dig /usr/sbin/ip unshare:unbound_asks_over_tls"
        # And a machine's own name asked of it as its claim asks, on the
        # machine, past its hosts file, broken and mended (round 15).
        "atomos-modules:pinned /usr/sbin/unbound /usr/sbin/unbound-control /usr/sbin/nft nsenter unshare:a_machine_s_own_name_is_answered"
        # A name a threat feed lists refused with the answer its zone gives,
        # an address it lists refused in an answer, an allowance let through
        # for the clients it names alone, and a zone read again when the
        # fetcher changed it (decision 0089).
        "atomos-modules:pinned /usr/sbin/unbound /usr/sbin/unbound-control /usr/sbin/unbound-checkconf /usr/sbin/ip dig unshare:unbound_refuses_what_a_feed_lists"
        # The instance's root, put in the bundle by Debian's own program in a
        # namespace of its own, and asked as its claim asks (round 15).
        "atomos-modules:/usr/sbin/update-ca-certificates openssl unshare:update_ca_certificates_puts"
        # And the project's tests a machine asks of another -- a port, a
        # server's certificate and page, names -- each broken and mended.
        "atomos-modules:pinned /usr/sbin/unbound /usr/sbin/nft openssl getent ip unshare:a_machine_asks_another_of_its_project"
        # And a link between sites, its claims asked of two tunnels as its
        # ends set them up, the internet between them, broken and mended.
        "atomos-modules:wg ip ping /usr/sbin/nft nsenter unshare:a_link_s_claims_hold"
        # What a machine's vault holds, asked as its claims ask it of a vault
        # this build's own code wrote, broken and mended (round 15).
        "atomos-cli:grep sed cut tr:the_claims_of_what_a_machine_s_vault_holds"
        "atomos-modules:/usr/sbin/chronyd:chronyd_reads"
        # And chrony as the machine and as the world's clock, in a namespace
        # of their own, the machine's claims about its clock asked of it.
        "atomos-modules:/usr/sbin/chronyd chronyc ip unshare:chrony_keeps_time_only"
        # The C library reading the zone the timezone module links, compiling
        # and reading the locale the locale module names -- locale-gen stands
        # for the locale sources, which come with it -- and the console's
        # keymap as Debian compiles it from the keyboard module's file.
        "atomos-modules:date:the_c_library_reads_the_zone"
        "atomos-modules:localedef locale /usr/sbin/locale-gen:the_c_library_compiles_and_reads_the_locale"
        "atomos-modules:ckbcomp loadkeys:the_console_compiles_the_keymap"
        # shadow's own checkers inside the image's accounts; journald started
        # with the drop-ins it is given; Debian's package database asked who
        # carries the keyring's libraries.
        "atomos-modules:/usr/sbin/pwck /usr/sbin/grpck unshare:shadow_s_own_checkers"
        "atomos-modules:/usr/lib/systemd/systemd-journald unshare:journald_reads_the_drop_ins"
        # The journal sealed by journald with the key journalctl makes and
        # the keyring escrows, verified by atomos and by journalctl with the
        # key an administrator opens, and refused by both once a sealed file
        # is changed (Q-439).
        "atomos-keyring:journalctl /usr/lib/systemd/systemd-journald unshare:journalctl_"
        # atomos's own verifier of a sealed journal held to journalctl's
        # over every file journald seals and every change to one (decision
        # 0095).
        "atomos-vault:journalctl /usr/lib/systemd/systemd-journald unshare timeout:journalctl_agrees_"
        # The project's SSH host certificates and revocation list as atomos
        # writes them, read by ssh-keygen, and a host taken by its
        # certificate -- re-keyed too -- and a foreign or revoked key refused,
        # by Debian's sshd and ssh (decision 0268).
        "atomos-vault:/usr/sbin/sshd ssh ssh-keygen:openssh_"
        "atomos-modules:dpkg:debian_says_the_keyring_s_libraries"
        "atomos-modules:/usr/sbin/sshd ssh-keygen:sshd_reads"
        # And sshd signing through the host key agent, started as its unit
        # starts it: a client shown the key the agent holds, and nothing once
        # the agent holds none or is gone.
        "atomos-modules:/usr/sbin/sshd ssh-agent ssh-add ssh-keygen ssh-keyscan kill:sshd_signs_through_the_agent"
        # NetworkManager's own reading of the settings a build writes for it,
        # Debian's pinned program, never the machine's: on Azure the VM
        # agent's package conflicts with network-manager (2026-12-18).
        "atomos-modules:pinned /usr/sbin/NetworkManager unshare:networkmanager_reads"
        # Where a kiosk's page may go, asked of Chromium itself under the
        # policy a build writes, in a namespace of its own (Q-153, Q-194).
        "atomos-modules:chromium unshare:chromium_goes_where"
        # The profiles a machine's networks become, read back by NetworkManager's
        # own tool, which needs neither root nor a daemon (Q-052) -- pinned,
        # as the program it stands for.
        "atomos-settings:pinned /usr/bin/nmcli unshare:nmcli_reads_every_profile_as_written"
        # tzselect ships with tzdata, so its presence is how this knows the
        # tables the oracle compares against are on the machine.
        "atomos-config:tzselect:the_tzdata_tables"
        # update-passwd ships with base-passwd, so its presence is how this
        # knows base-passwd's own lists are on the machine (Q-090).
        "atomos-config:/usr/sbin/update-passwd:base_passwds_lists"
        # And which Debian the machine is, which dpkg's presence says it is one.
        "atomos-config:dpkg:the_packages_accounts_are_of_the_release"
        # A backup's timer, every interval it may be made at, read by systemd
        # as the claim expects it shown back (Q-331).
        "atomos-config:systemd-analyze:systemd_analyze_calendar"
        # That no snakeoil pair is there, asked as the claim asks it, of a
        # tree of the test's own (the cryptography standard of 2026-12-13).
        "atomos-config:find:the_no_snakeoil_claim_fails"
        # That every word that hardens the kernel is the last of its name on
        # the line, asked as the claim asks it, of a line of the test's own
        # (decision 0102).
        "atomos-config:tr:the_command_line_claim_fails"
        # The package tooling an image carries, asked as the claim asks it, of
        # a tree of the test's own, and broken and mended as its breaker does.
        "atomos-config:grep sed:the_tooling_claim_holds"
        # Whether the version a machine booted is marked good or clean, asked
        # as the claim asks it, of a stand-in systemd-bless-boot and an ESP of
        # the test's own.
        "atomos-config:bash timeout sh head wc sed ls tr:the_blessed_claim_"
        # The claim that the TPM's counter is the day of the version that runs
        # (decision 0078), as the claim asks it, of a stand-in counter and a
        # stand-in systemd and journal.
        "atomos-config:timeout bash sh date od tr cat grep tail:the_floor_claim_"
        # And where nothing can set the machine's clock: the half as it was
        # read at boot, stood in for, whatever the raise said.
        "atomos-config:timeout bash sh date od tr cat grep tail:a_minimum_nothing_could_raise_"
        # And the record's breaker, the TPM's tools stood in for.
        "atomos-config:sh od tr cp touch rm:the_record_s_breaker_"
        # The claim that boot-complete.target is ordered after every check it
        # requires, as the claim asks it, of a stand-in systemctl.
        "atomos-config:bash:the_ordering_claim_"
        # The claim that every check of the boot's assessment starts the
        # fallback where it fails for good, as the claim asks it, of a
        # stand-in systemctl.
        "atomos-config:bash:the_fall_back_claim_"
        "atomos-config:bash tail tr sed grep:the_unpinned_claim_"
        # The provider of a domain the prober stands for (Q-135): its zone server
        # held to BIND's nsupdate and dig, and both its servers to the clients
        # of atomos-dyndns, dyndns2's over socat's TLS.
        "atomos-testd:openssl nsupdate dig socat:the_provider_"
        # A page an operator's test asks for (Q-186), asked with the prober's
        # own arguments of curl, of busybox's server.
        "atomos-testd:busybox curl:the_page_is_asked"
        # And a certificate one asks for, with the prober's own arguments of
        # OpenSSL's client, of OpenSSL's server.
        "atomos-testd:openssl:the_certificate_is_asked"
        # And what answers at all, and whether it speaks TLS: the prober's own
        # arguments of nmap and OpenSSL's client, of busybox's and OpenSSL's
        # servers.
        "atomos-testd:nmap openssl busybox:the_ports_are_asked"
        # And a server that closes or resets the hello, which is neither.
        "atomos-testd:openssl:a_server_that_closes_or_resets_the_hello"
        # A server a test starts, on a port a foreign listener took first:
        # found ended there and started again on another, the port returned
        # its own (§5d rule 36).
        "atomos-testkit:openssl:a_server_whose_port_a_foreign_listener_took"
        # The world the prober serves, signed for the run (Q-151): BIND's own
        # check of the zone, BIND's validating lookup of what the prober
        # answers from it, and Unbound -- the validator every machine runs --
        # forwarding to it.
        "atomos-engine:dnssec-verify:dnssec_verify_finds"
        "atomos-testd:delv:delv_validates"
        "atomos-testd:pinned /usr/sbin/unbound dig unshare:unbound_validates"
        # And over TLS (RFC 7858): the daemon at Quad9's addresses with the
        # run's certificate, the module's Unbound told what a test image is
        # told, and `dns:reaches` asked, broken and mended as the claim says.
        "atomos-testd:pinned /usr/sbin/unbound /usr/sbin/unbound-control dig /usr/sbin/ip /usr/bin/ss /usr/sbin/nft unshare:the_world_s_resolvers_over_tls"
        # The DHCP server a breaker stands for, asked by busybox's client in
        # a network namespace of its own, alone and beside a way out.
        "atomos-testd:unshare nsenter ip busybox:a_client_without_an_address_is_answered"
        # And the prober's DHCP starvation in each of its manners, against a
        # server of the daemon's own that nothing stands in front of, its
        # offers and acknowledgements counted (decision 0086).
        "atomos-testd:unshare nsenter ip busybox:a_flood_of_made_up_clients_is_sent"
        # The DHCPv4 client against Kea as an atomos router runs it, from a
        # network namespace of Kea's own: leased, renewed, confirmed by
        # INIT-REBOOT, refused, released, and leased on the project's own
        # network (decision 0137).
        "atomos-dhcp:pinned /usr/sbin/kea-dhcp4 /usr/sbin/ip nsenter unshare:kea_leases_to_the_client"
        # And busybox's client's discovery, read by the codec.
        "atomos-dhcp:pinned busybox /usr/sbin/ip unshare:busybox_s_discovery_is_read_by_the_codec"
        # The XDP program as Debian's clang-19 compiles it, read by aya's
        # reader as the loader reads it: its maps, its program, the same
        # bytes twice, and the digest the build pins (decision 0086).
        "atomos-ingress:/usr/bin/clang-19"
        # The Btrfs a test stands in for a file system mounted by its label,
        # held to the filesystem mkfs.btrfs makes, but for what the
        # configuration decides (Q-118, M3.24).
        "atomos-image:/usr/sbin/mkfs.btrfs btrfs unshare:mkfs_btrfs_makes_the_filesystem_the_writer_makes"
        "atomos-image:partx:partx_reads_back_the_partitions"
        # The slots added to a table another system's sfdisk wrote, and
        # sfdisk's own reading of every partition afterwards (decision 0061):
        # a group of its own, so that a machine without sfdisk skips it by
        # name rather than failing in the crate's general group (stage 3,
        # 2026-12-17, on a host without util-linux's fdisk package).
        "atomos-image:/usr/sbin/sfdisk:a_table_sfdisk_wrote"
        # A slot's hash tree and parity, held to veritysetup's (decision
        # 0061): written, opened over a flipped bit, and repaired.
        "atomos-image:/usr/sbin/veritysetup:veritysetup_"
        "atomos-image:qemu-img:qemu_img"
        "atomos-image:qemu-img partx mtype:the_whole_disk_reads_back"
        # What a program needs to start, held to readelf (decision 0039).
        "atomos-image:readelf:readelf_and_the_reader_agree"
        # The firmware's boot entry atomos writes beside another system, read
        # by efibootmgr's own reader (decision 0061).
        "atomos-image:efibootdump:efibootdump_reads_atomos_s_entry"
        # Another system's ESP, mkfs.fat's, written in place by atomos-init's
        # FAT32 code: fsck.fat finds it whole and mtools reads every file
        # back (decision 0061).
        "atomos-init:/usr/sbin/mkfs.fat /usr/sbin/fsck.fat mtype mdir:an_esp_mkfs_fat_made_"
        # atomos's own tar and ZIP (decision 0135): what its writers write,
        # extracted and listed by GNU tar and libarchive's bsdtar, tested and
        # extracted by Info-ZIP's unzip and 7-Zip; and what Info-ZIP's zip
        # writes today read back. Debian's, pinned (decision 0077); what
        # they wrote once is the crate's fixtures, read by its plain tests.
        "atomos-archive:pinned /usr/bin/tar /usr/bin/bsdtar /usr/bin/unzip /usr/bin/zip /usr/bin/7z unshare"
        "atomos-engine:ssh-keygen"
        # The manual pages clap_mangen writes, read by mandoc's lint and by
        # groff, the two readers of man(7) on a Debian machine (decision 0071).
        "atomos-cli:mandoc groff:mandoc_and_groff_read"
        # The list of the crates each program a release ships is built
        # from, which the release step writes beside it for every image's
        # bill of materials (roadmap M4.102): cargo's answer, held to the
        # lock and to cargo's metadata.
        "atomos-cli:cargo bash python3:release_crates_writes_"
        # Every test machine's TPM manufactured as the TCG PC Client
        # profile's (decision 0063), as tpm2-tools read it: its PCR banks,
        # its endorsement keys and their certificates.
        "atomos-cli:/usr/bin/swtpm /usr/bin/swtpm_setup tpm2_getcap tpm2_nvreadpublic tpm2_nvread:every_machine_s_tpm_is_manufactured_as_a_pc_s"
        # The signed PCR policy (decision 0065): held byte for byte to
        # systemd-measure's on Debian's own stub, and to a software TPM opening
        # what systemd-creds sealed to it, and refusing it after sysinit,
        # under another PCR 12 or another PCR 7.
        "atomos-engine:/usr/lib/systemd/systemd-measure file=/usr/lib/systemd/boot/efi/linuxx64.efi.stub:systemd_measure_signs_an_image_s_policy"
        "atomos-engine:/usr/bin/swtpm systemd-creds /usr/lib/systemd/systemd-measure tpm2_pcrextend tpm2_pcrread unshare file=/usr/lib/systemd/boot/efi/linuxx64.efi.stub:a_tpm_opens_what_is_sealed_to_the_policy_key"
        # The minimum version a machine's TPM holds (decision 0078): the
        # units' commands against a software TPM -- the counter defined,
        # raised to a target, never lowered by its index defined again, and
        # an index of another kind at its handle refused, and the counter
        # and its anchor kept through a TPM2_Clear; a TPM out of reach
        # or with another system's owner authorization named, no day
        # counted; and a counter another counter ran ahead of, ahead.
        "atomos-update:/usr/bin/swtpm tpm2_nvreadpublic tpm2_nvdefine tpm2_nvread tpm2_nvincrement tpm2_nvundefine tpm2_nvwrite tpm2_clear sh grep od tr:the_tpm_s_counter_"
        "atomos-update:/usr/bin/swtpm tpm2_nvreadpublic tpm2_nvdefine tpm2_nvread tpm2_nvincrement tpm2_changeauth sh grep:a_tpm_that_does_not_answer_"
        "atomos-update:/usr/bin/swtpm tpm2_nvreadpublic tpm2_nvdefine tpm2_nvread tpm2_nvincrement tpm2_nvundefine sh grep:a_counter_another_counter_"
        # And the record beside it of the last version proven (decision
        # 0094): written under PCR 7's policy alone and refused once PCR 7
        # moved, one written under another state replaced, one taken away
        # or another program's never written.
        "atomos-update:/usr/bin/swtpm tpm2_nvreadpublic tpm2_nvdefine tpm2_nvread tpm2_nvincrement tpm2_nvundefine tpm2_nvwrite tpm2_createpolicy tpm2_flushcontext tpm2_pcrextend sh grep:the_record_of_the_last_version_proven_"
        # The velocity brake's unit (decision 0097): the boot and the TPM's
        # clock left as the writer reads them, and the ledger's anchor read
        # where begun, begun when asked -- the record of the count it was
        # begun at reset before and written after -- and raised once that
        # record is read; the count and the record kept by an emulator
        # killed without TPM2_Shutdown, its clock read as no reset.
        "atomos-update:/usr/bin/swtpm tpm2_readclock sh mv:the_brake_s_unit_leaves_"
        "atomos-update:/usr/bin/swtpm tpm2_nvreadpublic tpm2_nvdefine tpm2_nvread tpm2_nvincrement tpm2_nvundefine tpm2_nvwrite sh grep od tr:the_ledger_s_anchor_"
        "atomos-update:/usr/bin/swtpm tpm2_nvreadpublic tpm2_nvdefine tpm2_nvread tpm2_nvincrement tpm2_nvundefine tpm2_nvwrite tpm2_readclock sh grep od tr:the_anchor_s_count_"
        # Oracles no group named until the contract stage asked
        # (check_test_gates, the review of 2026-12-16, finding 4).
        "atomos-cli:/usr/sbin/fsck.fat mtype mdir:fsck_fat_finds_the_installed_esp_clean"
        "atomos-cli:git ssh-keygen:git_signs_with_the_"
        # The settings `atomos ssh trust` writes, read by OpenSSH's own
        # client: the project's machines taken by their certificates alone,
        # every other host as the person's settings say (decision 0268).
        "atomos-cli:ssh:openssh_reads_the_settings_trust_writes"
        "atomos-config:sh cat grep sed tail head awk mktemp mv:the_command_holds_the_place_"
        "atomos-config:bash cat tail tr:the_entry_started_is_the_version_named"
        "atomos-config:bash cat tail tr:a_firmware_variable_is_read_whole"
        "atomos-config:bash sh grep:the_units_claim_reads_a_quoted_name"
        "atomos-config:bash:the_stick_claim_holds_where_nothing_listens_for_a_push"
        "atomos-config:bash cat tr sed:the_sockets_the_receiver_hands_on_to_are_its_account_s_alone"
        # And what the receiver's sandbox is asked in it -- no capability, no
        # network, no socket but a Unix one, of /run its sockets alone --
        # held in a namespace of the test's own and failed outside it; /run
        # a directory of the test's own, bound over the machine's.
        "atomos-config:bash grep find sort tr unshare mount:the_receiver_s_sandbox_claims_hold_in_such_a_sandbox"
        # And a writer's start, as a claim makes it: chrony asked first, the
        # start bounded, and the claim's drop-in taken away whatever came of
        # it -- under a directory of the test's own, systemctl and chronyc
        # stood in for.
        "atomos-config:bash timeout sleep mkdir printf rm:a_writer_s_start_is_waited_for"
        # And what the writer's sandbox is asked where nothing can set the
        # clock: the clock's unit's answer there, and no clock set in it.
        "atomos-config:bash:the_writer_sees_no_clock_set_where_the_clock_s_unit_answered_none"
        "atomos-modules:sh:the_minimum_is_raised_marked_good"
        "atomos-config:bash sed:the_root_s_claims_are_bash"
        "atomos-init:unshare mount hostid:the_c_library_reads_back_the_host_id"
        "atomos-testd:unshare nsenter ip /usr/sbin/nft busybox:a_forged_handshake_is_answered"
        "atomos-vault:git ssh-keygen:ssh_keygen"
        "atomos-vault:git ssh-keygen:git_signs_with_the_key_atomos_wrote"
        # The file a generated WireGuard peer is handed (Q-158), as wg-quick
        # strips it and the kernel's interface takes it, in a namespace.
        "atomos-engine:wg wg-quick ip unshare:wireguard_takes_the_file"
        # The build sandbox's empty /sys of its own, mounted by the product's
        # code where a mount below the machine's /sys cannot be entered -- a
        # tracefs under a debugfs of mode 0700 -- and /sys/firmware is
        # masked, in two user namespaces of the test's own, the outer one
        # mapped by newuidmap and newgidmap.
        "atomos-engine:unshare newuidmap newgidmap mount:a_sys_of_its_own_mounts_where"
        # The Network Manager's interface description and socket, as
        # systemd's own Varlink client reads them.
        "atomos-network-manager:varlinkctl:systemd_s_varlinkctl_"
        # The location service's interface description and socket, as
        # systemd's own Varlink client reads them (decision 0201).
        "atomos-location:varlinkctl:systemd_s_varlinkctl_"
        # The central search's feed interface description, as systemd's
        # own Varlink tooling reads it (decision 0205).
        "atomos-search-feed:varlinkctl:systemd_s_varlinkctl_"
        # GSettings itself over GLib's dconf back end, which every key the
        # portal reads from a person's dconf database is held to (decision
        # 0227).
        "atomos-portal:/usr/bin/gsettings"
        # The archive's signature, checked here and by the two verifiers that
        # check it elsewhere: sqv, which apt runs, and gpgv (Q-083).
        "atomos-engine:sqv gpgv:every_verdict_is_the_one_sqv_and_gpgv_give"
        # And a detached signature, as Rust's manifests carry one (Q-212).
        "atomos-engine:sqv gpgv:every_verdict_on_a_detached_signature"
        # Debian's order of versions, which picks the rescue shell (Q-094).
        "atomos-engine:dpkg:dpkg_orders_versions_as_this_does"
        # Secure Boot's keys as OpenSSL makes them: a pair that is not one is
        # refused before anything is signed, and an image is signed once (Q-163).
        "atomos-engine:openssl:openssl_"
        # The internal CA's root and the intermediates the keyring issues
        # from it, held to what OpenSSL makes of them (Q-201).
        "atomos-vault:openssl:openssl_"
        # A UKI signed for Secure Boot, checked by sbverify as firmware checks
        # it, against a db key OpenSSL makes for the occasion (Q-137).
        "atomos-engine:openssl sbverify:sbverify_"
        # The update atomos-dyndns signs, and the answers it believes, held to
        # BIND's nsupdate (decision 0038).
        "atomos-dyndns:nsupdate:nsupdate_"
        # And the program itself in a network of its own, following an address
        # the kernel announces (measurement 0044).
        "atomos-dyndns:unshare ip python3:namespace_"
        # A browse of the scan service asks every card of the machine, over
        # IPv4 and IPv6, in a network of two dummy cards of its own
        # (decision 0224).
        "atomos-mdns:unshare ip timeout:every_card_is_asked_by_both_families_and_each_answers"
        # The OpenTelemetry requests atomos-node writes, decoded field by
        # field, encoded again and decoded without a schema by Debian's
        # protoc, Google's C++ runtime, over opentelemetry-proto's own files
        # pinned by hash (decision 0122).
        "atomos-node:protoc:protoc_"
        # And journald's files as the shipper reads them, each entry held to
        # what journalctl exports of it, written by a journald of the test's
        # own in a namespace: Zstandard, XZ and LZ4, compact and not.
        "atomos-node:journalctl /usr/lib/systemd/systemd-journald systemd-cat logger unshare timeout:every_entry_journald_writes_reads_as_journalctl_exports_it"
        # Every template the engine's cases record, rendered again by Jinja2
        # itself: Debian's python3-jinja2 (decision 0030).
        "atomos-jinja:python3/jinja2"
        # The JUnit report atomos test writes, read by libxml2's xmllint as
        # a CI's reader reads it (decision 0156).
        "atomos-cli:/usr/bin/xmllint:xmllint_reads_the_junit_report"
        # The Files' settings schema, compiled by GLib's compiler, held to
        # the committed fixture its window tests open settings from.
        "atomos-files:/usr/bin/glib-compile-schemas"
        # fcitx5, the desktop's input method, pinned: its Wayland front end
        # bound to atomos-wayland's input method and virtual keyboard, and
        # its keyboard engine composing dead keys and a compose sequence
        # there (decision 0222).
        "atomos-wayland:pinned /usr/bin/fcitx5 unshare timeout"
    )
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
    oracle_groups
    local group
    for group in "${ORACLE_GROUPS[@]}"; do
        [ $# -eq 0 ] || in_list "${group%%:*}" "$@" || continue
        oracle_group_resolved "$group" || continue
        test_step_record "$ORACLE_NAMED" "$ORACLE_LABEL" "$ORACLE_NONE" \
            "${ORACLE_RUN_ENVIRONMENT[@]}" cargo test "${ORACLE_CARGO[@]}" -- "${ORACLE_ARGUMENTS[@]}"
    done
}

# One group of ORACLE_GROUPS, $1, resolved for a run, as oracle_tests runs
# it and the flakes stage runs it again: what it is called in ORACLE_LABEL,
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
    local crate="$1"
    git -C "$REPO_ROOT" ls-files -z "crates/$crate/*.rs" \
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
# The change is everything since the last point that was tested: on a branch
# ahead of develop, since the two parted, so that a batch of commits run once
# is tested as a whole; on develop itself, the tree's against HEAD where it has
# changes and otherwise the last commit's. ATOMOS_AFFECTED_BASE names another.
affected_base() {
    if [ -n "${ATOMOS_AFFECTED_BASE:-}" ]; then
        printf '%s' "$ATOMOS_AFFECTED_BASE"
        return
    fi
    local parted
    if parted="$(git -C "$REPO_ROOT" merge-base HEAD develop 2>/dev/null)" \
        && [ "$parted" != "$(git -C "$REPO_ROOT" rev-parse HEAD)" ]; then
        printf '%s' "$parted"
    elif [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
        printf 'HEAD'
    else
        printf 'HEAD~1'
    fi
}

# The crates a change since the base $2 is, as ci/affected.py decides, in
# AFFECTED_CRATES -- `*` alone for every crate, none where no crate's test
# reads what changed -- for the stage $1, whose base the variable $3 names.
# Fails, saying why, where git or the helper could not answer.
affected_crates() {
    local what="$1" base="$2" named="$3" changed
    AFFECTED_CRATES=()
    if ! changed="$(git -C "$REPO_ROOT" diff --name-only "$base" --)"; then
        fail "$what: git cannot compare the tree with $base"
        action "name a base that exists in $named"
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
    local crate targets=(--bins --tests)
    AFFECTED_SELECTION=(--workspace)
    while IFS= read -r crate; do
        in_list "$crate" "$@" || AFFECTED_SELECTION+=(--exclude "$crate")
    done < <(workspace_crates)
    for crate in "$@"; do
        if [ -f "$REPO_ROOT/crates/$crate/src/lib.rs" ]; then
            targets=(--lib --bins --tests)
            break
        fi
    done
    AFFECTED_SELECTION+=("${targets[@]}")
}

stage_affected() {
    if ! have_workspace; then skip "affected tests: no workspace yet"; return 0; fi
    local base crates=()
    base="$(affected_base)"
    affected_crates "affected tests" "$base" ATOMOS_AFFECTED_BASE || return 1
    crates=("${AFFECTED_CRATES[@]}")
    if [ ${#crates[@]} -eq 0 ]; then
        note "affected tests: nothing changed since $base that a crate's test reads"
        return 0
    fi
    if [ "${crates[*]}" = "*" ]; then
        note "affected tests: a change since $base outside crates/ that tests read: every crate"
        # The oracle groups, a few seconds of a core most of them, run
        # beside the L1-L2 step's programs.
        test_steps_begin || return 1
        test_step_record 0 "L1-L2 tests" "no crate has a test yet" cargo test --workspace --lib --bins --tests
        oracle_tests
        test_steps_finish
        return 0
    fi
    note "affected tests since $base: ${crates[*]}"
    affected_selection "${crates[@]}"
    # Named for its crates, in order: its deadline is measured on the runs
    # of the same tests, never of another set as many.
    test_steps_begin || return 1
    test_step_record 0 "L1-L2 tests of $(printf '%s\n' "${crates[@]}" | sort | paste -sd' ')" \
        "none of them has a test yet" \
        cargo test "${AFFECTED_SELECTION[@]}"
    oracle_tests "${crates[@]}"
    test_steps_finish
}

# The flakes stage (§10, roadmap M0.100, measurement 0154): the L1-L2 tests
# of the crates changed since the last release -- since the tree parted
# from FLAKES_BASE, `main`, which every release moves -- and of those
# depending on them, and their oracle tests, run FLAKES_ROUNDS times, every
# binary of a round beside others, each round under another row of
# ci/flakes.py's conditions: the thread count, the zone, the umask, a
# network of the binary's own with few ports. A test that fails in any
# round fails the stage, named with the rounds, the conditions and the
# processors' pressure it failed under, its log kept under target/flakes/.
# A gate runs each test once, under one set of conditions; a test that
# passes only now and then costs the block whose gate it fails in, which
# changed nothing it reads -- three gate rounds of about 45 minutes each in
# one night of 2026-12-20/21. The oracle groups that reach the internet are
# left out, named: what fails there is the internet's as often as the
# test's, and the stage varies nothing of it.
FLAKES_BASE="${ATOMOS_FLAKES_BASE:-main}"
FLAKES_ROUNDS="${ATOMOS_FLAKES_ROUNDS:-42}"
# The rows a round may take, by number (ci/flakes.py's CONDITIONS): all of
# them unless named -- one alone runs a failure's conditions again.
FLAKES_ROWS="${ATOMOS_FLAKES_ROWS:-}"
stage_flakes() {
    if ! have_workspace; then skip "flakes: no workspace yet"; return 0; fi
    # Since the two parted, as the mutation stage compares: what is on
    # main alone is no change of this tree's.
    local base
    if ! base="$(git -C "$REPO_ROOT" merge-base "$FLAKES_BASE" HEAD)"; then
        fail "flakes: git finds no commit $FLAKES_BASE and HEAD share"
        action "name a base that exists in ATOMOS_FLAKES_BASE"
        return 1
    fi
    affected_crates "flakes" "$base" ATOMOS_FLAKES_BASE || return 1
    local crates=("${AFFECTED_CRATES[@]}")
    if [ ${#crates[@]} -eq 0 ]; then
        note "flakes: nothing changed since $FLAKES_BASE that a crate's test reads"
        return 0
    fi
    if [ "${crates[*]}" = "*" ]; then
        AFFECTED_SELECTION=(--workspace --lib --bins --tests)
        note "flakes: a change since $FLAKES_BASE outside crates/ that tests read: every crate"
    else
        affected_selection "${crates[@]}"
        note "flakes: the crates changed since $FLAKES_BASE and their dependents: ${crates[*]}"
    fi
    # The logs of the last runs are kept, four of them, and this one.
    local out stamp kept
    while IFS= read -r kept; do
        rm -rf -- "$kept"
    done < <(find "$REPO_ROOT/target/flakes" -mindepth 1 -maxdepth 1 -type d -name '20*Z' 2>/dev/null \
        | sort | head -n -4)
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    out="$REPO_ROOT/target/flakes/$stamp"
    mkdir -p "$out" || { fail "flakes: $out could not be made"; return 1; }
    # The plan: the L1-L2 tests, then each oracle group of the scope, a line
    # a set, as ci/flakes.py reads it.
    local plan="$out/plan.tsv"
    if ! cargo test "${AFFECTED_SELECTION[@]}" --no-run --message-format=json \
            >"$out/tests.json" 2>>"$out/build.log"; then
        cat "$out/build.log" >&2
        fail "flakes: the tests could not be built"
        return 1
    fi
    printf 'tests\t%s\t-\t\t-\n' "$out/tests.json" >"$plan"
    local group number=0 words
    oracle_groups
    for group in "${ORACLE_GROUPS[@]}"; do
        [ "${crates[*]}" = "*" ] || in_list "${group%%:*}" "${crates[@]}" || continue
        oracle_group_resolved "$group" || continue
        if [ "$ORACLE_NETWORK" -eq 1 ]; then
            note "flakes: $ORACLE_LABEL left out: they reach the internet"
            continue
        fi
        number=$((number + 1))
        if ! "${ORACLE_RUN_ENVIRONMENT[@]}" cargo test "${ORACLE_CARGO[@]}" --no-run --message-format=json \
                >"$out/oracles-$number.json" 2>>"$out/build.log"; then
            cat "$out/build.log" >&2
            fail "flakes: $ORACLE_LABEL could not be built"
            return 1
        fi
        # The environment's assignments, `env` itself left out.
        words="${ORACLE_RUN_ENVIRONMENT[*]:1}"
        # A group that names its tests says so: its targets of harness =
        # false run in the crate's general group alone, as oracle_tests runs
        # them.
        printf 'oracles-%d\t%s\t%s\t%s\t%s\n' "$number" "$out/oracles-$number.json" "${words:--}" \
            "${ORACLE_ARGUMENTS[*]}" "$([ "$ORACLE_NAMED" -eq 0 ] && printf -- - || printf named)" >>"$plan"
        note "flakes: oracles-$number is $ORACLE_LABEL"
    done
    # A quarter of the processors' binaries at once, as the hunt ran them:
    # each with its own threads, the machine loaded by the others. The
    # orders are drawn from the commit and the run's moment, which the logs'
    # directory is named by: a run of the same commit again draws others.
    local jobs=$(( $(nproc) / 4 ))
    [ "$jobs" -ge 1 ] || jobs=1
    if ! flakes_rounds --plan "$plan" --rounds "$FLAKES_ROUNDS" ${FLAKES_ROWS:+--rows "$FLAKES_ROWS"} --jobs "$jobs" \
            --deadline "$STEP_UNMEASURED" --floor "$STEP_FLOOR" \
            --seed "${ATOMOS_COMMIT:-unstated}/$stamp" --out "$out"; then
        action "each test named passes only under some conditions or in some order: run it under the round's conditions (ci/flakes.py --rows), find what it depends on, and mend that -- never a retry or a longer wait. One marked under overload met a bound of the wall clock on a machine the stage overcommitted: a bound of what the program does is counted on its own time (§5d rule 35), never lengthened by a guess"
        return 1
    fi
}

# ci/flakes.py run with the arguments given, what it says read: each FAIL
# line a failure, every other line a note. Its status on a last line of its
# own: a helper that ended in an error and named no test must not read as
# rounds that found nothing. The flakes stage runs its rounds so, and the
# contract stage its breakers (`--breakers`), so that every block's gate
# proves the stage can fail.
flakes_rounds() {
    ask_breakers flakes_rounds || return 1
    local line found=0 status=""
    while IFS= read -r line; do
        if [[ "$line" == FAIL$'\t'* ]]; then
            fail "flakes: ${line#FAIL$'\t'}"
            found=1
        elif [[ "$line" == "status "* ]]; then
            status="${line#status }"
        else
            note "$line"
        fi
    done < <(python3 -I "$REPO_ROOT/ci/flakes.py" "$@"; echo "status $?")
    if [ "$status" != 0 ] && [ "$found" -eq 0 ]; then
        fail "flakes: ci/flakes.py ended with status ${status:-none} and named no test; its error is above"
        return 1
    fi
    [ "$found" -eq 0 ]
}

# The breakers of the reading: a helper that fails and names nothing, and
# one that names a failure.
breaker_flakes_silent() {
    mkdir -p "$1/ci"
    printf 'raise SystemExit(3)\n' >"$1/ci/flakes.py"
    flakes_rounds --breakers
}
breaker_flakes_named() {
    mkdir -p "$1/ci"
    printf 'print("FAIL\\tthe breaker a test")\nraise SystemExit(1)\n' >"$1/ci/flakes.py"
    flakes_rounds --breakers
}

# The workspace crates' names, from their manifests.
workspace_crates() {
    local manifest
    while IFS= read -r manifest; do
        awk -F '"' '/^name = / { print $2; exit }' "$manifest"
    done < <(crate_manifests)
}

# What the release tier asks for (Q-326) and is not built yet, each named as a
# skip: a release tier says what it did not check rather than passing on less.
# main moves on a run whose only skips are these (Q-322); the list only
# shrinks, and a skip added to it needs the owner's consent.
stage_outstanding() {
    skip "the update from the last release, with its fallback: not built yet (M9)"
    skip "reproducibility: a second build from the first's lock list, in a fresh sandbox with no cache and its surroundings changed, the same byte for byte (Q-328): not built yet (M2)"
    skip "the TLS audit beyond the claims a serving machine answers: not built yet"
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
    test_steps_finish

    # Talking to a real registry. The protocol is pure and tested without one;
    # what these add is the part only a registry can answer -- the challenge it
    # sends, the token it issues, and whether the blob it serves hashes to its
    # own name. A machine that cannot reach it gets a named skip rather than a
    # failure about something it cannot fix.
    if ! timeout 10 bash -c 'exec 3<>/dev/tcp/registry-1.docker.io/443' 2>/dev/null; then
        skip "registry tests: registry-1.docker.io is not reachable from here"
        return
    fi
    registry_tests
}

# The tests that talk to a real registry, with one failure treated as what it
# is rather than as ours.
#
# A registry rate-limits anonymous callers, and a verification run that checks
# nine commits in a row will meet that limit. Reporting it as a failure blames
# the commit for somebody else's quota; reporting it as a skip says what
# happened and what to do about it. Every other failure is still a failure.
registry_tests() {
    # The conversation with a registry; a package installed for real; a name
    # the archive does not have, refused against its real indexes; and a
    # plain package whose dependency's script makes a key, built whole, with
    # the key taken out and the unit that makes the machine's own written;
    # and a plain package whose script enables a service, built whole, with
    # the service left disabled and the build saying so (Q-398).
    local suite
    # One whole build from a configuration to an image is no suite of these
    # since its root is laid from the test archive (Q-400): atomos-engine's
    # build test runs offline, with the other tests.
    for suite in "atomos-oci registry" "atomos-modules apt" "atomos-modules names" "atomos-modules machine_unique" "atomos-modules package_units"; do
        network_test_suite ${suite}
    done
}

# One network test target, with a rate-limited registry treated as what it is
# rather than as ours.
#
# A registry rate-limits anonymous callers, and a verification run that checks
# nine commits in a row will meet that limit. Reporting it as a failure blames
# the commit for somebody else's quota; reporting it as a skip says what
# happened and what to do about it. Every other failure is still a failure.
network_test_suite() {
    local crate="$1" target="$2"
    local log; log="$(mktemp)"
    if bounded_test_run "$crate/$target over the network" "$log" \
        cargo test -p "$crate" --features network --test "$target"; then
        local total reason
        total="$(awk '/^test result:/ { for (i = 1; i <= NF; i++) if ($i == "passed;") sum += $(i - 1) } END { print sum + 0 }' "$log")"
        # A suite that could not run here says why on a `skipped:` line, and
        # one that ran nothing is not one that passed: both are skips by name,
        # as every other stage reports them.
        while IFS= read -r reason; do
            skip "$crate/$target: $reason"
        done < <(sed -n 's/^skipped: //p' "$log")
        rm -f "$log"
        if [ "$total" -eq 0 ]; then
            skip "$crate/$target over the network: nothing ran"
            return
        fi
        note "$crate/$target over the network passed ($total tests)"
        return
    fi

    if ! past_deadline "$log" >/dev/null \
        && grep -qiE 'answered 429|toomanyrequests|rate.?limit' "$log"; then
        skip "$crate/$target: the registry is rate-limiting anonymous callers right now"
        rm -f "$log"
        return
    fi
    cat "$log" >&2
    fail "$(past_deadline "$log" || printf '%s/%s over the network failed' "$crate" "$target")"
    rm -f "$log"
}

# The core, which §7 holds to 100 % coverage and to every mutant caught: planner, cache-key derivation, composer expansion,
# configuration validation, unit rendering, UKI section layout -- the places
# where a silent mistake is expensive. Expectation derivation joins them,
# because section 23 makes it the thing that decides whether anything is
# checked at all. Every path named is there: one that is not fails the
# contract stage (check_core_paths), so a file moved or removed cannot leave
# the core smaller without anybody seeing it.
# What is short of 100 % line coverage, and why (§7): the gaps measured when
# the rule came in, which only shrink, and what only a running machine
# reaches -- excepted, or measured in the machines of the tests it names,
# which the release tier boots for it (M0.101).
COVERAGE_GAPS="$REPO_ROOT/ci/coverage-gaps.tsv"
COVERAGE_EXCEPTIONS="$REPO_ROOT/ci/coverage-exceptions.tsv"
COVERAGE_MACHINES="$REPO_ROOT/ci/coverage-machines.tsv"

CORE_PATHS=(
    "crates/atomos-engine/src/plan.rs"
    "crates/atomos-engine/src/order.rs"
    "crates/atomos-engine/src/keys.rs"
    "crates/atomos-engine/src/run.rs"
    "crates/atomos-engine/src/layer.rs"
    "crates/atomos-engine/src/store.rs"
    "crates/atomos-engine/src/variables.rs"
    "crates/atomos-engine/src/sandbox/tree.rs"
    "crates/atomos-cache/src/lib.rs"
    "crates/atomos-modules/src/systemfile.rs"
    "crates/atomos-modules/src/apt.rs"
    "crates/atomos-modules/src/packages.rs"
    "crates/atomos-modules/src/drivers.rs"
    "crates/atomos-modules/src/unbound.rs"
    "crates/atomos-modules/src/kea.rs"
    "crates/atomos-modules/src/networks.rs"
    "crates/atomos-modules/src/firewall.rs"
    "crates/atomos-modules/src/time.rs"
    "crates/atomos-modules/src/account.rs"
    "crates/atomos-modules/src/users.rs"
    "crates/atomos-modules/src/hostname.rs"
    "crates/atomos-modules/src/systemd/mod.rs"
    "crates/atomos-modules/src/systemd/mounts.rs"
    "crates/atomos-modules/src/systemd/sayable.rs"
    "crates/atomos-modules/src/hardening.rs"
    "crates/atomos-image/src/fat.rs"
    "crates/atomos-image/src/gpt.rs"
    "crates/atomos-image/src/qcow2.rs"
    "crates/atomos-image/src/disk.rs"
    "crates/atomos-template/src/lib.rs"
    "crates/atomos-template/src/yaml.rs"
    "crates/atomos-settings/src/lib.rs"
    "crates/atomos-settings/src/check.rs"
    "crates/atomos-settings/src/text.rs"
    "crates/atomos-oci/src/reference.rs"
    "crates/atomos-oci/src/manifest.rs"
    "crates/atomos-oci/src/digest.rs"
    "crates/atomos-oci/src/challenge.rs"
    "crates/atomos-oci/src/layer.rs"
    "crates/atomos-config/src/schema/mod.rs"
    "crates/atomos-config/src/schema/packages.rs"
    "crates/atomos-config/src/schema/system.rs"
    "crates/atomos-config/src/schema/users.rs"
    "crates/atomos-config/src/schema/networks.rs"
    "crates/atomos-config/src/schema/ssh.rs"
    "crates/atomos-config/src/schema/storage.rs"
    "crates/atomos-config/src/schema/delivery.rs"
    "crates/atomos-config/src/schema/firewall.rs"
    "crates/atomos-config/src/schema/files.rs"
    "crates/atomos-config/src/coherence/mod.rs"
    "crates/atomos-config/src/coherence/networks.rs"
    "crates/atomos-config/src/coherence/firewall.rs"
    "crates/atomos-config/src/schema/vault_ref.rs"
    "crates/atomos-config/src/schema/variables.rs"
    "crates/atomos-config/src/schema/dns.rs"
    "crates/atomos-config/src/schema/time.rs"
    "crates/atomos-config/src/schema/hardware.rs"
    "crates/atomos-config/src/expectations/dns.rs"
    "crates/atomos-config/src/expectations/hardware.rs"
    "crates/atomos-config/src/expectations/base.rs"
    "crates/atomos-config/src/advisories.rs"
    "crates/atomos-config/src/decisions.rs"
    "crates/atomos-config/src/country.rs"
    "crates/atomos-config/src/inputs.rs"
    "crates/atomos-config/src/expectations/mod.rs"
    "crates/atomos-config/src/expectations/packages.rs"
    "crates/atomos-config/src/expectations/system.rs"
    "crates/atomos-config/src/expectations/users.rs"
    "crates/atomos-config/src/expectations/networks.rs"
    "crates/atomos-config/src/expectations/ssh.rs"
    "crates/atomos-config/src/expectations/storage.rs"
    "crates/atomos-config/src/expectations/delivery.rs"
    "crates/atomos-config/src/expectations/hardening.rs"
    "crates/atomos-config/src/expectations/firewall.rs"
    "crates/atomos-config/src/expectations/files.rs"
    "crates/atomos-image/src/initramfs.rs"
    "crates/atomos-image/src/squashfs/mod.rs"
    "crates/atomos-image/src/squashfs/metadata.rs"
    "crates/atomos-image/src/squashfs/inode.rs"
    "crates/atomos-image/src/squashfs/directory.rs"
    "crates/atomos-image/src/squashfs/tables.rs"
    "crates/atomos-image/src/squashfs/write.rs"
    "crates/atomos-modulekit/src/step.rs"
    "crates/atomos-modulekit/src/sources.rs"
    "crates/atomos-modulekit/src/registry.rs"
    "crates/atomos-modulekit/src/rootfs.rs"
    "crates/atomos-image/src/uki.rs"
    # Readers of what comes from outside (M0.17): what anyone on a link
    # sends a machine before it has an address -- DHCP's messages and their
    # options, the search domains' compressed names, the IPv4 and UDP around
    # them, ARP's packets -- and the policy and the client that act on them
    # (decision 0137).
    "crates/atomos-dhcp/src/message.rs"
    "crates/atomos-dhcp/src/option.rs"
    "crates/atomos-dhcp/src/name.rs"
    "crates/atomos-dhcp/src/search.rs"
    "crates/atomos-dhcp/src/datagram.rs"
    "crates/atomos-dhcp/src/arp.rs"
    "crates/atomos-dhcp/src/lease.rs"
    "crates/atomos-dhcp/src/client.rs"
    # Readers of what comes from outside (M0.17): the frames on a PPPoE
    # line and the PPP packets in them, from the provider's access
    # concentrator or anybody on the segment; and the client's automaton
    # and its method policy (M21.9, A-7), which decide what is answered.
    "crates/atomos-pppoe/src/ethernet.rs"
    "crates/atomos-pppoe/src/header.rs"
    "crates/atomos-pppoe/src/discovery.rs"
    "crates/atomos-pppoe/src/session.rs"
    "crates/atomos-pppoe/src/ppp/mod.rs"
    "crates/atomos-pppoe/src/ppp/control.rs"
    "crates/atomos-pppoe/src/ppp/options.rs"
    "crates/atomos-pppoe/src/ppp/pap.rs"
    "crates/atomos-pppoe/src/ppp/chap.rs"
    "crates/atomos-pppoe/src/negotiation.rs"
    "crates/atomos-network-pppoe/src/authentication.rs"
    # A reader of what comes from outside (M0.17): DNS's wire format, which
    # every crate that speaks DNS reads with (decision 0271) -- a resolver's,
    # a zone's primary's and a responder's on the link.
    "crates/atomos-dns/src/lib.rs"
    "crates/atomos-dns/src/name.rs"
    "crates/atomos-dns/src/message.rs"
    "crates/atomos-dns/src/tsig.rs"
    # Readers of what comes from outside (M0.17): a disk image in any of the
    # formats the hypervisors write, and what the firmware and the kernel
    # leave on a booted machine for the early init to read.
    "crates/atomos-image/src/read.rs"
    "crates/atomos-init/src/esp/mod.rs"
    # A reader of what comes from outside (M0.17): the archive's package
    # indexes, after the release file that names them is verified.
    "crates/atomos-engine/src/index.rs"
    # A reader of what comes from outside (M0.17): a Debian package from the
    # archive, for what each file it installs says of its owners (M15.6).
    "crates/atomos-engine/src/deb.rs"
    # A reader of what comes from outside (M0.17): a registry's answers, the
    # whole conversation, held against a registry the tests stand up.
    "crates/atomos-oci/src/client/mod.rs"
)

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
        action "the whole run in $(rel "$kept"): run the test named alone; one that hangs only under instrumentation is timing on something"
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
# to the deadline of the step $1 names (bounded_test_run).
#
# The run's directory is made anew, and the report reads it alone
# (coverage_report): a link to each program cargo's messages name, under
# debug/, and the profiles the tests write. cargo-llvm-cov's report would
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
        export LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
        cargo test --workspace --tests --no-run --message-format=json-render-diagnostics \
            >"$run/messages.json" || exit
        coverage_programs "$run/messages.json" >"$run/programs" || exit
        count=0
        while IFS= read -r program; do
            count=$((count + 1))
            mkdir -- "$run/debug/$count" && ln -s -- "$program" "$run/debug/$count/" || exit
        done <"$run/programs"
        bounded_test_run "$step" "$run/tests.log" cargo test --workspace --tests -- "$@"
        status=$?
        cat -- "$run/tests.log"
        exit "$status"
    )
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
    if ! coverage_measure "the coverage breaker's tests" "$fixture" "$build" "$run" >"$said" 2>&1; then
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
    if ! coverage_measure "the coverage breaker's tests" "$fixture" "$build" "$run" >"$said" 2>&1 \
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
    nearest="$(coverage_build_directory "$REPO_ROOT")/tmp/s"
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

# The arguments cargo builds the programs a release ships with, and the
# tools a release is made with, the way they ship (ci/release-flags.sh):
# into RELEASE_ARGUMENTS -- the release's `--config` pairs and a `-p` for
# each program -- RELEASE_CONFIG, the pairs alone, which release_desktop
# builds the desktop's programs of other profiles with, and RELEASE_SHIPPED,
# release_programs' lines. With
# `unmapped`, all but the pair of the target's flags, which remaps the
# source paths: a build for measuring names its lines where the checkout
# is. Where they cannot be made, `who` -- the stage that asks -- says why.
release_arguments() {
    local who="$1" unmapped="${2:-}" configured line pending="" program profile
    RELEASE_ARGUMENTS=()
    RELEASE_CONFIG=()
    # shellcheck source=ci/release-flags.sh
    . "$REPO_ROOT/ci/release-flags.sh"
    if ! configured="$(release_build_config "$REPO_ROOT")"; then
        fail "$who: the release's build arguments could not be made; ci/revision.py says why above"
        return 1
    fi
    while IFS= read -r line; do
        if [ "$line" = --config ]; then
            pending="$line"
        elif [ -n "$pending" ]; then
            [ -n "$unmapped" ] && [[ "$line" == target.* ]] || RELEASE_CONFIG+=("$pending" "$line")
            pending=""
        else
            RELEASE_CONFIG+=("$line")
        fi
    done <<<"$configured"
    RELEASE_ARGUMENTS=("${RELEASE_CONFIG[@]}")
    if ! RELEASE_SHIPPED="$(release_programs "$REPO_ROOT")" || [ -z "$RELEASE_SHIPPED" ]; then
        fail "$who: the programs a release ships could not be read from crates/atomos-cli/Cargo.toml"
        action "every asset of [package.metadata.deb] under target/release/ names a program of the workspace"
        return 1
    fi
    while read -r program _; do RELEASE_ARGUMENTS+=(-p "$program"); done <<<"$RELEASE_SHIPPED"
    # And the tools a release is made with, which the release step asks
    # cargo for again as it asks for the programs; and the atomos Desktop's
    # programs of the release profile, which release_desktop gathers into
    # the tree beside them -- it builds those of another profile itself.
    while read -r program; do RELEASE_ARGUMENTS+=(-p "$program"); done < <(release_tools)
    while read -r program _ profile; do
        if [ "$profile" = release ]; then RELEASE_ARGUMENTS+=(-p "$program"); fi
    done < <(release_desktop_programs)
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
# (ci/coverage.py): the host's says which lines are measured, and the
# machines' only adds what they ran.
#
# The programs are the release's, built as it builds them -- its profile,
# its statement of the revision -- with the measurement's flags, and
# without the release's remapping of source paths, which would name every
# line where no checkout is. Under the build directory's release/, beside
# the atomos Manual, they are what the tests take a program from
# (atomos_testkit::measured::programs, ATOMOS_MEASUREMENT/programs), and
# what the report reads each program's lines from. The tests' own programs
# are built for measuring too: what runs around a machine -- the harness,
# `atomos` building its image -- counts on the host as every test does.
#
# In each machine every program counts into a share of its own: a file on
# the host made an ext4 file system without a journal, given to the machine
# as persistent memory and mounted there to be written directly
# (atomos_testkit::measured, atomos_engine::measured). Read back with
# debugfs, each record named for its share: the counters are exact however
# the machine ends, a test's SIGKILL included.
coverage_machines() {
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

    release_arguments "the machines' coverage" unmapped || return 1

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
        cargo build --quiet "${RELEASE_ARGUMENTS[@]}" --release \
            --message-format=json-render-diagnostics >"$machines/programs.json" || exit
        # The desktop's programs of another profile -- the compositor, which
        # unwinds -- measured as well, with the arguments release_desktop
        # builds them with below, which finds them built.
        while read -r profile packages; do
            # shellcheck disable=SC2086 # the packages' arguments, a word each
            cargo build --quiet --locked "${RELEASE_CONFIG[@]}" --profile "$profile" $packages \
                --message-format=json-render-diagnostics >>"$machines/programs.json" || exit
        done < <(release_desktop_profiles)
        for target in "${order[@]}"; do
            asked="${target%%/*}/qemu"
            grep -q '^network = ' "$REPO_ROOT/crates/${target%%/*}/Cargo.toml" && asked+=",${target%%/*}/network"
            cargo test --quiet -p "${target%%/*}" --test "${target#*/}" --features "$asked" --no-run \
                --message-format=json-render-diagnostics >>"$machines/programs.json" || exit
        done
    ) >"$said" 2>&1; then
        cat -- "$said" >&2
        fail "the machines' coverage: the programs and the tests could not be built for measuring"
        return 1
    fi
    # Each program built for measuring writes its counters where the run's
    # are: the manual's builder and the tests asked for their names too.
    local -x LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
    if ! release_manual "$REPO_ROOT" "$build" >>"$said" 2>&1; then
        cat -- "$said" >&2
        fail "the machines' coverage: the atomos Manual could not be built beside the programs"
        return 1
    fi
    if ! release_desktop "$build" "${RELEASE_CONFIG[@]}" >>"$said" 2>&1; then
        cat -- "$said" >&2
        fail "the machines' coverage: the atomos Desktop could not be gathered beside the programs"
        return 1
    fi
    if ! release_crates "$REPO_ROOT" "$build" >>"$said" 2>&1; then
        cat -- "$said" >&2
        fail "the machines' coverage: the lists of the programs' crates could not be written beside them"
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
    acceptance_room
    started="$(date +%s)"
    for target in "${order[@]}"; do
        # By its crate as well as its name: every crate's acceptance
        # target is named qemu.
        binary="$(grep -F '"kind":["test"]' "$machines/programs.json" | grep -F "\"name\":\"${target#*/}\"" \
            | grep -F "/crates/${target%%/*}#" | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -1)"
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
            run_acceptance "$REPO_ROOT/crates/${target%%/*}" "$binary" "$results" \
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
    coverage_shares_read "$machines/shares" "$run" || failed=$((failed + 1))
    [ "$failed" -eq 0 ] || return 1
    note "the machines' coverage: ${#order[@]} test target(s) booted for ci/coverage-machines.tsv in $took s, their counters read back"
}

# Every record of LLVM's on the shares under $1 -- a machine's each, as
# atomos_testkit::measured makes them -- copied into the run's directory $2,
# named for its share, and the shares removed. debugfs reads a file system
# no kernel here mounts: as the machine left it, with no journal to replay.
# By its path, where machine_host_ready found it: /usr/sbin is on no
# user's PATH.
coverage_shares_read() {
    local shares="$1" run="$2" share name record commands
    for share in "$shares"/*.ext4; do
        [ -e "$share" ] || continue
        name="$(basename "$share" .ext4)"
        commands="$share.read"
        if ! /usr/sbin/debugfs -R 'ls -p /' "$share" 2>/dev/null \
            | awk -F/ -v into="$run/machine-$name-" '$6 ~ /\.profraw$/ { print "dump /" $6 " " into $6 }' >"$commands"; then
            fail "the machines' coverage: the share $(rel "$share") could not be listed"
            return 1
        fi
        if [ -s "$commands" ] && ! /usr/sbin/debugfs -f "$commands" "$share" >/dev/null 2>&1; then
            fail "the machines' coverage: the counters on $(rel "$share") could not be read"
            return 1
        fi
        while read -r _ _ record; do
            [ -s "$record" ] || {
                fail "the machines' coverage: $(rel "$record") was not read off its share"
                return 1
            }
        done <"$commands"
        rm -f -- "$commands" "$share"
    done
}

stage_coverage() {
    if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
        # A missing tool is a stage that did not run, not a stage that failed.
        # --strict turns it into a failure, which is where a release build
        # wants it.
        skip "coverage: cargo-llvm-cov is not installed"
        return
    fi
    have_python "coverage" || return

    # The property tests, by name. Coverage is measured without them: a line
    # only one of them reaches is covered in one run and not in the next, and
    # a gate that passes by chance is no gate. Every line is run by fixed
    # tests; the property tests run in the mechanism stage, and above.
    check_property_names || return
    local -a without_properties=()
    local name
    while IFS= read -r name; do
        [ -n "$name" ] && without_properties+=(--skip "$name")
    done < <(property_tests)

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
    coverage_breaker || return
    check_sockets_out_of_reach || return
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
    # (coverage_build_directory).
    local build
    build="$(coverage_build_directory "$REPO_ROOT")"
    local run="$build/measured"
    if ! coverage_measure "coverage's tests" "$REPO_ROOT" "$build" "$run" "${without_properties[@]}" >"$measured" 2>&1; then
        coverage_run_failed "$measured" "coverage run failed"
        rm -f "$measured" "$lcov"
        return
    fi
    # In the release tier, and there alone (decision 0059: stage 2 boots no
    # machine), the machines of the tests ci/coverage-machines.tsv names are
    # measured into the same run: their programs and their counters beside
    # the host's, one report of both.
    local ran=host reports
    if ! coverage_report "$REPO_ROOT" "$run" "$lcov" "$build" >>"$measured" 2>&1; then
        coverage_run_failed "$measured" "coverage run failed"
        rm -f "$measured" "$lcov"
        return
    fi
    reports="$lcov"
    if [ "$TIER" = release ]; then
        local machines_lcov="$lcov.machines"
        coverage_machines "$build" "$build/machines" || { rm -f "$measured" "$lcov"; return; }
        if ! coverage_report "$REPO_ROOT" "$build/machines" "$machines_lcov" "$build" >>"$measured" 2>&1; then
            coverage_run_failed "$measured" "the machines' coverage could not be reported"
            rm -f "$measured" "$lcov" "$machines_lcov"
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
            rm -f "$lcov"
            return
        fi
    done <"$run/programs"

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
    said="$(python3 -I "$REPO_ROOT/ci/coverage.py" "$reports" "$REPO_ROOT" "$COVERAGE_GAPS" \
        "$COVERAGE_EXCEPTIONS" "$COVERAGE_MACHINES" "$ran" "${ATOMOS_COVERAGE_GAPS:-}" "${CORE_PATHS[@]}")"
    rm -f "$lcov" "$lcov.machines"
    local kind text
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            FAIL)
                fail "$text (§7)"
                action "cover the lines -- a list is lowered, never raised; ATOMOS_COVERAGE_GAPS=write writes what was measured" ;;
            NOTE) note "$text" ;;
        esac
    done <<<"$said"
}

# ---------------------------------------------------------------------------
# Stage: fuzz — §7, §10. afl.rs for coverage-guided work, proptest inside the
# test run. cargo-fuzz is not used: libFuzzer needs sanitizer flags that were
# never stabilised, and §2 is not bent for it. See Q-003.
# ---------------------------------------------------------------------------

# How long each target is fuzzed, all of them at once, one core each, when the
# stage is named: as long as the machine given to long fuzzing names
# (ATOMOS_FUZZ_SECONDS). The stage is in no tier (decision 0059).
FUZZ_SECONDS="${ATOMOS_FUZZ_SECONDS:-120}"

stage_fuzz() {
    local fuzz_dir="$REPO_ROOT/fuzz"
    if [ ! -d "$fuzz_dir" ]; then skip "fuzz: no targets yet"; return; fi

    # That every target builds, has a committed corpus and passes every
    # input of it is the replay stage's, in stages 2 and 3 (the driver's
    # crate::replay); this stage fuzzes.
    local targets=()
    while IFS= read -r target; do
        targets+=("$(basename "$target" .rs)")
    done < <(find "$fuzz_dir/targets" -maxdepth 1 -name '*.rs' 2>/dev/null | sort)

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
    if ! cargo_step "fuzz targets build (instrumented)" cargo \
         cargo afl build --manifest-path "$fuzz_dir/Cargo.toml" \
                         --target-dir "$fuzz_dir/target-afl"; then
        return
    fi

    # Every seed must survive, within a budget of the processor, in the
    # program AFL runs (ci/fuzz-seeds.py). A corpus entry that already
    # crashes the target would make the smoke run below fail for a reason
    # that has nothing to do with this commit, and this check says which
    # file it was; one that is slow costs every campaign its time. Counted
    # in the processor's time, which the code controls, not the clock's,
    # which the machine's load decides; and AFL's timeout of each target
    # derived from it, the stage's own load and the waits for a processor
    # the runs had.
    mkdir -p "$fuzz_dir/out"
    local table="$fuzz_dir/out/seeds.tsv" kind value
    local -A afl_timeout=() failing=()
    rm -f "$table"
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
    # All of them at once rather than one after another: each is a few minutes
    # of one core, they do not depend on each other, and a merge run that waits
    # that long per target is the test suite slowing down every time a parser
    # is added (§13: both paths, the tests included).
    #
    # AFL_SKIP_CPUFREQ because throughput is not what a short run measures,
    # and the alternative is refusing to run on any machine whose governor is
    # on demand -- which is every laptop.
    #
    # No dry run (AFL_NO_STARTUP_CALIBRATION): AFL's dry run judges each
    # seed by the clock -- past -t it is put aside, past AFL's own timeout
    # without one it ends the whole run -- and the seeds were judged above,
    # by the processor, in the same program. A seed of 4 ms of the
    # processor ended its target's run past 1.25 s of a loaded machine's
    # clock (2026-12-21), the one seed of 1.9 ms of another target was put
    # aside past a -t of 40 ms while all the runs started at once
    # (2026-12-22): the machine's load decided, never the code. AFL's -t is
    # each target's own, from the measurement above: how long it lets one
    # execution run before it counts a hang. A target with a seed that
    # fails is not fuzzed: that is a finding above already. The fork server
    # is given a minute to start (AFL_FORKSRV_INIT_TMOUT), not ten times
    # -t, which a loaded machine's clock would end; the run's two and a
    # half minutes past its campaign cover that and the stop.
    local seconds="$FUZZ_SECONDS"
    local running=()
    for name in "${targets[@]}"; do
        [ -n "${afl_timeout[$name]:-}" ] || continue
        [ -z "${failing[$name]:-}" ] || continue
        local out="$fuzz_dir/out/$name"
        rm -rf "$out"
        # Two and a half minutes past the campaign for AFL to start and to
        # stop.
        ( AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_NO_STARTUP_CALIBRATION=1 AFL_FORKSRV_INIT_TMOUT=60000 \
              timeout $((seconds + 150)) cargo afl fuzz -i "$fuzz_dir/corpus/$name" -o "$out" \
              -t "${afl_timeout[$name]}" -V "$seconds" "$fuzz_dir/target-afl/debug/$name" >"$out.log" 2>&1
          echo $? >"$out.status" ) &
        running+=("$!")
    done
    wait "${running[@]}"

    # Each run judged: how AFL ended, and what it saved as a crash. AFL
    # reports a finding by saving it, not by failing: a stage that only
    # looked at the exit status would pass while crashes sat on disk.
    fuzz_seeds judge --table "$table" --out "$fuzz_dir/out" --root "$REPO_ROOT" --seconds "$seconds" \
        "${targets[@]}"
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

# L3 and L4: the setting is effective, and the whole stack does what it should.
# A machine is booted, which is why this is the release tier.
stage_effect() {
    if ! have_workspace; then skip "L3-L4 tests: no workspace yet"; return; fi
    # The acceptance tests are the test targets named qemu*, and nothing else.
    # Running the whole workspace here instead would report "acceptance
    # tests passed" on the strength of unit tests that the `unit` stage has
    # already run -- a green line for work that did not happen, which is the
    # one thing §10 is about.
    # A target is a file directly in a crate's tests/: by git's glob magic,
    # whose `*` stays within one directory. A plain pathspec's `*` crosses
    # them, and took the modules qemu.rs keeps in tests/qemu/ for targets of
    # a crate named "tests", which never built (from 758cedc9 on).
    local targets=() target
    while IFS= read -r target; do
        targets+=("$target")
    done < <(tracked_files ':(glob)crates/*/tests/qemu*.rs' | sort)

    if [ ${#targets[@]} -eq 0 ]; then
        skip "L3-L4 tests: none are written yet"
        return
    fi
    machine_host_ready "L3-L4 tests" || return
    # The programs a release ships, built here rather than from inside a
    # test: a cargo build nested in a cargo test waits on the outer run's
    # lock on the target directory, which made the acceptance tests pass most
    # of the time. Every one, from the one list (ci/release-flags.sh's
    # release_programs): what the test images carry -- atomos-init,
    # atomos-testd, the keyring, the pools' and the updates' programs and the
    # rest -- and atomos itself, which a guest runs to write an image onto a
    # disk as root, where a loop device is its own (§5d rule 33). The tests
    # hand each to every command they run, so that the `atomos` cargo builds
    # for them never looks beside itself in target/debug, where nothing this
    # stage built is (2026-12-17): the stage is whole on a checkout of its
    # own. Built as a release ships them, with ci/release-flags.sh's flags:
    # the release step takes these very bytes.
    release_arguments "L3-L4 tests" || return
    if ! cargo_step "the programs a release ships, the way they ship: $(cut -d' ' -f2 <<<"$RELEASE_SHIPPED" | paste -sd' ')" cargo \
         cargo build --quiet "${RELEASE_ARGUMENTS[@]}" --release; then
        return
    fi
    # The atomos Manual's HTML beside them, where `atomos` takes it from for
    # an image with a desktop session, as a release lays it (M14.22).
    if ! release_manual "$REPO_ROOT" "$REPO_ROOT/target"; then
        fail "L3-L4 tests: the atomos Manual could not be built beside the programs (above)"
        action "ci/release-flags.sh's release_manual says what failed: Graphviz, or a page of manual/"
        return
    fi
    # And the atomos Desktop beside them, which `atomos` lays into an image
    # with a desktop session, as a release lays it (M12.1): its programs of
    # another profile built with the same flags, the compositor unwinding.
    if ! release_desktop "$REPO_ROOT/target" "${RELEASE_CONFIG[@]}"; then
        fail "L3-L4 tests: the atomos Desktop could not be built and gathered beside the programs (above)"
        action "ci/release-flags.sh's release_desktop says what failed: cargo's build, a program not built, a catalogue, or GLib's schema compiler"
        return
    fi
    # And the list of the crates each program is built from beside them,
    # which `atomos` names beneath each program in an image's bill of
    # materials, as a release writes it (M4.102).
    if ! release_crates "$REPO_ROOT" "$REPO_ROOT/target"; then
        fail "L3-L4 tests: the lists of the programs' crates could not be written beside them (above)"
        action "ci/release-flags.sh's release_crates says what failed: cargo tree, or a crate the lock pins no SHA-256 of"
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

    for target in "${targets[@]}"; do
        local crate name
        # tracked_files yields absolute paths, so the crate is the directory
        # two levels above the test file rather than a fixed field number.
        crate="$(basename "$(dirname "$(dirname "$target")")")"
        name="$(basename "$target" .rs)"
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
        acceptance_tests "$crate" "$name" || true
    done
}

# How many acceptance tests run at once, and in how much memory (Q-188, round
# 15's 3.3, Q-288): three threads of the machine's each, one at least -- five
# at a time on sixteen, seven per cent more work for six minutes less
# (measurement 0076); and the memory free as a target's tests start, less
# four gigabytes kept for the rest of the machine, shared out by the most
# each test held at once before -- ten gigabytes for one never measured, a
# little above the heaviest (measurement 0075). ATOMOS_ACCEPTANCE_JOBS says
# how many, and then the memory is not counted. ATOMOS_ACCEPTANCE_RESERVE
# says how many megabytes are kept instead of four gigabytes (round 16): a
# gate beside another checkout keeps room for a test run there and its
# compiles, which start after the gate counted what was free.
acceptance_room() {
    if [ -n "${ATOMOS_ACCEPTANCE_JOBS:-}" ]; then
        ACCEPTANCE_JOBS="$ATOMOS_ACCEPTANCE_JOBS"
        ACCEPTANCE_MEMORY=""
        return
    fi
    local free threads reserve="${ATOMOS_ACCEPTANCE_RESERVE:-4096}"
    case "$reserve" in
        '' | *[!0-9]*)
            printf 'ATOMOS_ACCEPTANCE_RESERVE is megabytes, a number: %s\n' "$reserve" >&2
            exit 3
            ;;
    esac
    free="$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null)"
    threads="$(nproc 2>/dev/null || printf 4)"
    ACCEPTANCE_JOBS=$(( threads / 3 < 1 ? 1 : threads / 3 ))
    ACCEPTANCE_MEMORY=$(( ${free:-13312} - reserve ))
}
UNMEASURED_NEED=10240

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

# One acceptance test, as the effect stage runs it: in its crate's directory,
# with its deadline -- an ignored one, a measurement, run with the
# `--ignored` handed as $7, and what it prints kept, which is its record --
# what it said in <results>/<test>.log, and how it came out
# in <results>/<test>.done -- its status, its seconds, and the most memory it
# held at once, in mebibytes: what its programs hold and what their machines'
# memory is, never the page cache, which the kernel gives back. In a run laid
# in control groups, $5 the run's scope (atomos_ci::control_groups): the test
# moves into its group under tests/ before it starts anything, so that its
# machines are born there, is told its group under builds/, where
# atomos-testkit moves every program it runs to its end, and is measured in
# both, as the kernel counts them; `-` where $5 is empty and it runs in none.
# shellcheck disable=SC2016 # expanded by the shell that runs it
ONE_ACCEPTANCE_TEST='cd "$1" || exit 2
began="$(date +%s.%N)"
if [ -n "$5" ]; then
    builds="$("$ATOMOS_CI_DRIVER" control-groups enter "$5" "$3" $$)" || exit 2
    export ATOMOS_ACCEPTANCE_BUILDS="$builds"
    own="/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)"
    printf 0 >"$4/$3.peak"
    while kill -0 $$ 2>/dev/null && sleep 2; do
        now="$(awk "\$1 == \"anon\" || \$1 == \"shmem\" { s += \$2 } END { print int(s / 1048576) }" "$own/memory.stat" "$builds/memory.stat" 2>/dev/null)"
        [ "${now:-0}" -gt "$(cat "$4/$3.peak")" ] && printf %s "$now" >"$4/$3.peak"
    done &
    sampler=$!
fi
timeout -k 60 "$6" "$2" --exact "$3" ${7:+"$7" --nocapture} --test-threads=1 >"$4/$3.log" 2>&1
status=$?
peak=-
if [ -n "${sampler:-}" ]; then
    kill "$sampler" 2>/dev/null
    wait "$sampler" 2>/dev/null
    peak="$(cat "$4/$3.peak")"
fi
echo "$status $(awk -v a="$(date +%s.%N)" -v b="$began" "BEGIN { print a - b }") $peak" \
    >"$4/$3.done"'

# What each test needs, in mebibytes, a line each -- the need, a tab, the
# test: the most it held in its last five measured runs in this tier, from
# the memory kept in `file` as keep_time keeps a time, or UNMEASURED_NEED.
needs_of() {
    local file="$1"
    shift
    [ -f "$file" ] || file=/dev/null
    printf '%s\n' "$@" | awk -F '\t' -v tier="$KEPT" -v unmeasured="$UNMEASURED_NEED" '
        FILENAME == ARGV[1] {
            if ($2 == tier && $4 ~ /^[0-9]+$/) { n[$6]++; held[$6, n[$6]] = $4 }
            next
        }
        {
            most = 0
            for (i = (n[$0] > 5 ? n[$0] - 4 : 1); i <= n[$0]; i++)
                if (held[$0, i] + 0 > most) most = held[$0, i] + 0
            print (n[$0] ? most : unmeasured) "\t" $0
        }' "$file" -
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
    if said="$(systemd-run --user --scope -q -p MemoryMax=64M -- \
        sh -c 'cat "/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max"' 2>/dev/null)"; then
        if [ "$said" = 67108864 ]; then echo bounded; else echo unbounded; fi
    elif env -u DBUS_SESSION_BUS_ADDRESS systemd-run --user --scope -q true 2>/dev/null; then
        echo blocked
    else
        echo none
    fi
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
# Against the user's other units -- another checkout's gate on the machine
# -- it weighs $2 of them (`CPUWeight=`, a unit's default 100 each, 10000
# at most): its delegation turns the processor controller on among them,
# which until then shared the processors thread by thread, and a run of
# twenty tests weighed as one unit got 3 to 11 of 64 processors beside two
# gates, its builds past their deadlines (atomos-build5, 2026-12-22).
# Asked over the user's own bus, at its socket in $XDG_RUNTIME_DIR, not at
# the address the job's environment names, which is closed for the
# programs the tests start (atomos_ci::task::NO_BUS): the scope is the
# CI's own, and busctl speaks only to a bus, never to the manager's
# private socket, which systemd-run and systemctl reach without one.
delegated_scope() {
    local unit="$1.scope" self="$BASHPID" listed="" until=$((SECONDS + 10))
    local weight=$(( $2 * 100 > 10000 ? 10000 : $2 * 100 ))
    if ! busctl --address="unix:path=$XDG_RUNTIME_DIR/bus" --quiet call \
        org.freedesktop.systemd1 /org/freedesktop/systemd1 \
        org.freedesktop.systemd1.Manager StartTransientUnit 'ssa(sv)a(sa(sv))' "$unit" fail \
        4 PIDs au 1 "$self" Delegate b true CollectMode s inactive-or-failed \
        CPUWeight t "$weight" 0; then
        printf 'the user'"'"'s service manager made no scope %s for the acceptance tests\n' "$unit" >&2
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
# `results`, each to its deadline by the times kept in `history`:
# ACCEPTANCE_JOBS at a time at most, and only as many as the
# memory holds by what each needs -- the next that fits, where the next in
# order does not; one at least. MOST_AT_ONCE is the most that ran together.
# With `--ignored` first, the tests are ignored ones, a measurement's, and
# run as such.
#
# Where the user has a service manager, the run is one scope of it,
# delegated, and its tree laid there by the driver (`cargo xtask
# control-groups`, atomos_ci::control_groups): every test, with the machines
# it boots, in a group of its own under tests/, and the programs it runs to
# their end -- its image builds -- in one under builds/, at a tenth of the
# weight and three quarters of the machine at most, so that a machine that
# boots, and is timed, gets the processors it asks for, and the host room to
# serve it, whatever the builds beside it do (QA's effect runs of
# 2026-12-22: the desktop at 41.8 s and 39.9 s past its 30 s beside twenty
# builds, 8.1 s alone). What a test left running when it ends -- a machine its test,
# killed at its deadline, could not stop -- is killed with its groups, and
# the scope is stopped once the run ends, with whatever is left in it.
# Where there is no service manager, the tests run in the stage's own
# group, unmeasured; where there is one, but its scopes bound nothing in
# the job's environment (user_scope_bound), the stage fails rather than
# run them unmeasured.
run_acceptance() {
    local ignored=""
    if [ "$1" = --ignored ]; then
        ignored="$1"
        shift
    fi
    local dir="$1" binary="$2" results="$3" memory="$4" history="$5"
    shift 5
    local tests=("$@")
    local -A need=() deadline=()
    local held name
    while IFS=$'\t' read -r held name; do
        need[$name]="$held"
    done < <(needs_of "$memory" "${tests[@]}")
    # An acceptance test's: a quarter of an hour at the least; where it
    # never passed, an hour (no limit holds the tier as a whole, F14), in
    # the release tier a night's eight -- the pairwise variants, every one
    # booted, take hours.
    local unmeasured=3600
    [ "$TIER" = release ] && unmeasured=28800
    while IFS=$'\t' read -r held name; do
        deadline[$name]="$held"
    done < <(deadlines_of "$history" 900 "$unmeasured" "ok high moved" "${tests[@]}")
    MOST_AT_ONCE=0
    local bound
    bound="$(user_scope_bound)"
    case "$bound" in
        bounded) ;;
        none)
            acceptance_admitted "" "$dir" "$binary" "$results" "$ignored" "${tests[@]}"
            return ;;
        *)
            fail "acceptance: a scope of the person's own is $bound in the job's environment, where both buses are closed"
            action "systemd-run --user --scope reaches the service manager by its own socket; see user_scope_bound"
            return ;;
    esac
    ACCEPTANCE_RUNS=$((${ACCEPTANCE_RUNS:-0} + 1))
    local unit="atomos-acceptance-$BASHPID-$ACCEPTANCE_RUNS" most="$results/most-at-once" ended=0
    (
        # However the run ends -- the stage's group signalled, its bound
        # reached -- its scope is stopped with all that is still in it: the
        # builds run in process groups of their own, which a signal to the
        # stage's group does not reach.
        # shellcheck disable=SC2064 # the unit of this run, fixed as it starts
        trap "systemctl --user stop --no-block '$unit.scope' 2>/dev/null" EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        # The machine's processors, which the builds are held to three
        # quarters of, counted before the scope, which is then the shell's
        # and the driver's alone.
        processors="$(nproc)" || exit "$UNLAID"
        delegated_scope "$unit" "$ACCEPTANCE_JOBS" || exit "$UNLAID"
        # Named outside the command's substitution, whose own shell
        # $BASHPID would be there.
        runner="$BASHPID"
        laid_in="$("$ATOMOS_CI_DRIVER" control-groups lay "$runner" "$processors")" \
            || exit "$UNLAID"
        acceptance_admitted "$laid_in" "$dir" "$binary" "$results" "$ignored" "${tests[@]}"
        printf '%s\n' "$MOST_AT_ONCE" >"$most"
    ) || ended=$?
    systemctl --user stop "$unit.scope" 2>/dev/null
    if [ "$ended" -eq "$UNLAID" ]; then
        fail "the acceptance tests' scope could not be laid out (above), and none of them ran"
        return
    fi
    if ! read -r MOST_AT_ONCE 2>/dev/null <"$most"; then
        fail "how many acceptance tests ran at once could not be written down in $(rel "$most")"
        MOST_AT_ONCE=0
    fi
    rm -f -- "$most"
}

# What run_acceptance's run ends with where its scope or its tree could not
# be laid, and no test ran.
UNLAID=70

# The loop of run_acceptance, its `need` and `deadline` its caller's: each
# test started as it is admitted -- in the run's control groups, laid in
# the scope `laid` and the test's groups killed when it ends, or with
# `laid` empty in none -- and waited for. MOST_AT_ONCE is the most that ran together.
acceptance_admitted() {
    local laid="$1" dir="$2" binary="$3" results="$4" ignored="$5"
    shift 5
    local -A test_of=()
    local pending=("$@") used=0 going=0 i pick test ended
    while [ ${#pending[@]} -gt 0 ] || [ "$going" -gt 0 ]; do
        while [ "$going" -lt "$ACCEPTANCE_JOBS" ] && [ ${#pending[@]} -gt 0 ]; do
            pick=-1
            for i in "${!pending[@]}"; do
                if [ -z "$ACCEPTANCE_MEMORY" ] || [ "$going" -eq 0 ] \
                    || [ $(( used + need[${pending[i]}] )) -le "$ACCEPTANCE_MEMORY" ]; then
                    pick="$i"
                    break
                fi
            done
            [ "$pick" -lt 0 ] && break
            test="${pending[pick]}"
            unset 'pending[pick]'
            pending=("${pending[@]}")
            (
                ATOMOS_TIER="$TIER" bash -c "$ONE_ACCEPTANCE_TEST" \
                    _ "$dir" "$binary" "$test" "$results" "$laid" "${deadline[$test]}" "$ignored"
                if [ -n "$laid" ]; then
                    "$ATOMOS_CI_DRIVER" control-groups end "$laid" "$test"
                fi
            ) &
            test_of[$!]="$test"
            used=$(( used + need[$test] ))
            going=$((going + 1))
            [ "$going" -gt "$MOST_AT_ONCE" ] && MOST_AT_ONCE="$going"
        done
        ended=""
        wait -n -p ended
        if [ -z "$ended" ] || [ -z "${test_of[$ended]:-}" ]; then
            break
        fi
        used=$(( used - need[${test_of[$ended]}] ))
        going=$((going - 1))
        unset 'test_of[$ended]'
    done
}

# The tests of the test program $1 a stage runs, one name a line: every
# test it lists but those it ignores -- an ignored test run by its name
# without --ignored is not run, and its program exits 0, so a test the
# listing carries in was taken for passed (§5d rule 33) -- or, with
# `--ignored` as $2, the ignored ones alone, which the measurements stage
# runs with --ignored. Which they are is the driver's (`cargo xtask
# gating`), the one reading of a program's listing; one that cannot be
# read or made fails, never a run of no tests.
tests_to_run() {
    local ignored listed=1 gated=1
    ignored="$(mktemp)" || return 1
    if "$1" --list --ignored --format terse >"$ignored" 2>/dev/null; then
        "$1" --list --format terse 2>/dev/null | "$ATOMOS_CI_DRIVER" gating ${2:+"$2"} "$ignored"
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
    local crate="$1" name="$2"
    local what="L3-L4: $crate/$name"
    # The crate declares a `qemu` feature guarding its acceptance tests, so
    # the mechanism stage does not try to boot anything; and a crate whose
    # acceptance tests fetch what they boot from Debian's archive declares a
    # `network` feature too, which they are built with here (atomos-testkit,
    # trixie's own kernel, busybox and stub).
    local built binary features="$crate/qemu"
    grep -q '^network = ' "$REPO_ROOT/crates/$crate/Cargo.toml" && features+=",$crate/network"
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
    # Named alone, the stage leaves the ageing tests out; the release tier
    # boots them with every other.
    if [ "$TIER" != release ]; then
        mapfile -t tests < <(grep -Fxv -f <(printf '%s\n' "${AGEING_TESTS[@]}") \
            <<<"$(printf '%s\n' "${tests[@]}")" || true)
    fi
    if [ ${#tests[@]} -eq 0 ]; then
        note "$what: none of its tests is the $TIER tier's"
        return 0
    fi
    # The slowest first, by the median of the last five times each passed in
    # this tier: started last, a test of five minutes ends five minutes after
    # everything else. Never by a run that failed -- a test that stopped in
    # seconds is not a quick one, and started last it is the whole tail. One
    # not timed yet goes first of all, as it may be the slowest.
    local history="$TIMES/acceptance-$crate-$name.tsv"
    if [ -f "$history" ]; then
        mapfile -t tests < <(printf '%s\n' "${tests[@]}" \
            | awk -F '\t' -v tier="$KEPT" '
                NR == FNR {
                    if ($2 == tier && ($5 == "ok" || $5 == "high" || $5 == "moved")) {
                        n[$6]++; took[$6, n[$6]] = $4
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
    # Sized as the tests start, from what the machine has free then (Q-288).
    acceptance_room
    started="$(date +%s.%N)"
    local beside="$results/beside" sampler
    sample_beside "$$" "$beside" &
    sampler=$!
    # Each told the tier, for what a test leaves out outside the release
    # tier: in the release tier nothing is left out (Q-189).
    run_acceptance "$REPO_ROOT/crates/$crate" "$binary" "$results" "$memory" "$history" \
        "${tests[@]}"
    kill "$sampler" 2>/dev/null
    wait "$sampler" 2>/dev/null
    local wall shared
    wall="$(awk -v a="$(date +%s.%N)" -v b="$started" 'BEGIN { print a - b }')"
    shared="$(awk '$1 > 0 { n++ } END { if (n) printf "%d of %d", n, NR }' "$beside" 2>/dev/null)"

    local test status seconds peak failed=0 sum=0 times=() grew=() asked=()
    local -A held=()
    for test in "${tests[@]}"; do
        if [ ! -f "$results/$test.done" ]; then
            fail "$what: $test did not finish"
            failed=$((failed + 1))
            continue
        fi
        read -r status seconds peak <"$results/$test.done"
        # A test whose end could not be written down -- a full disk -- is no
        # test that passed.
        if ! [[ "$status" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9.]+$ ]]; then
            fail "$what: $test did not say how it came out"
            failed=$((failed + 1))
            continue
        fi
        # What it held at the most, kept for the next run to make room by.
        if [[ "$peak" =~ ^[0-9]+$ ]]; then
            keep_time "$memory" "$peak" "$([ "$status" -eq 0 ] && echo ok || echo failed)" "$test"
            held[$test]="$(awk -v m="$peak" 'BEGIN { printf "%5.1f GiB", m / 1024 }')"
        fi
        sum="$(awk -v a="$sum" -v b="$seconds" 'BEGIN { print a + b }')"
        asked+=("$test $seconds $([ "$status" -eq 0 ] && echo ok || echo failed)")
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
    # Each time held to the test's own on this machine (Q-269, Q-286):
    # judged by the driver's judge (`cargo xtask judge`, decision 0200)
    # before the run is kept, which says how it is kept. A test far slower
    # than its level fails; one above it, or one whose level moved, is said.
    local verdicts=""
    if [ ${#asked[@]} -gt 0 ]; then
        # A judge that could not judge is a failure, not a run with no
        # verdict: its times would be kept unjudged.
        if ! verdicts="$(printf '%s\n' "${asked[@]}" \
            | "$ATOMOS_CI_DRIVER" judge "$history" "$KEPT")"; then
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
            slow)
                fail "$what: $test took $seconds s, $words"
                failed=$((failed + 1))
                ;;
            high | moved) grew+=("$test took $seconds s, $words") ;;
        esac
        # In awk, which writes a point whatever the locale: the shell's printf
        # reads 12.3 as no number at all under a German one.
        times+=("$(awk -v s="$seconds" -v h="${held[$test]:-        -}" -v t="$test" \
            'BEGIN { printf "%8.1f s %s  %s", s, h, t }')${words:+  ($words)}")
    done
    rm -rf "$results"
    note "$what: ${#tests[@]} tests in $(awk -v s="$wall" 'BEGIN { printf "%.0f", s }') s, \
up to $MOST_AT_ONCE at a time of $ACCEPTANCE_JOBS${ACCEPTANCE_MEMORY:+ in \
$(awk -v m="$ACCEPTANCE_MEMORY" 'BEGIN { printf "%.1f", m / 1024 }') GiB} \
($(awk -v s="$sum" 'BEGIN { printf "%.0f", s }') s one after another); each, slowest first, \
with the most it held:"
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

# ---------------------------------------------------------------------------
# Stage: measurements — what asks the world outside the host, kept, never gating
# ---------------------------------------------------------------------------

# The measurements that ask services outside the host (§5d rule 33): the
# ignored tests of atomos-cli's acceptance target built with its
# `real-world` feature, which no other stage builds them with -- DoT to the
# real Quad9 among them (measurement 0176). Each is run as an acceptance test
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
    if ! have_workspace; then skip "the measurements: no workspace yet"; return; fi
    machine_host_ready "the measurements" || return
    release_arguments "the measurements" || return
    if ! cargo_step "the programs a release ships, the way they ship: $(cut -d' ' -f2 <<<"$RELEASE_SHIPPED" | paste -sd' ')" cargo \
         cargo build --quiet "${RELEASE_ARGUMENTS[@]}" --release; then
        return
    fi
    local crate=atomos-cli name=qemu built binary
    local what="the measurements of $crate/$name"
    built="$(mktemp)"
    if ! cargo test -p "$crate" --test "$name" --features "$crate/real-world" --no-run \
         --message-format=json >"$built" 2>/dev/null; then
        rm -f "$built"
        fail "$what did not build"
        action "cargo test -p $crate --test $name --features $crate/real-world --no-run says why"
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
    if ! listing="$(tests_to_run "$binary" --ignored)"; then
        fail "$what: its measurements could not be listed"
        action "$binary --list --format terse, and with --ignored, say why"
        return 1
    fi
    [ -n "$listing" ] && mapfile -t tests <<<"$listing"
    if [ ${#tests[@]} -eq 0 ]; then
        note "$what: none is written"
        return 0
    fi
    local results history="$TIMES/measurements-$crate-$name.tsv"
    mkdir -p "$REPO_ROOT/target/acceptance-results"
    results="$(mktemp -d -p "$REPO_ROOT/target/acceptance-results")"
    acceptance_room
    run_acceptance --ignored "$REPO_ROOT/crates/$crate" "$binary" "$results" \
        "$TIMES/memory-measurements-$crate-$name.tsv" "$history" "${tests[@]}"
    local test status seconds failed=0
    for test in "${tests[@]}"; do
        if ! read -r status seconds _ 2>/dev/null <"$results/$test.done" \
            || ! [[ "$status" =~ ^[0-9]+$ && "$seconds" =~ ^[0-9.]+$ ]]; then
            fail "$what: $test did not say how it came out"
            failed=$((failed + 1))
            continue
        fi
        # Run, and not passed over: an ignored test asked for by its name
        # without --ignored is not run, and its program exits 0, its
        # summary counting it ignored.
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
    systemd-run --user --scope -q --unit="$scope" \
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

# ---------------------------------------------------------------------------
# The build directories. Cargo never removes what it built: a change to the
# dependencies, a feature or a flag gives a unit a new hash and leaves the old
# one beside it, and with a test binary at a hundred megabytes and more the
# directory held 252 GB after eleven days (the owner, 2026-10-17: it must not
# grow like that again; measurement 0035). So a whole run starts by sweeping
# them, a unit -- build/<package>/<hash>/, cargo 1.100's layout -- at a time,
# so that cargo builds again what it finds missing rather than trusting half
# of it. ci/build-sweep.py holds the rules (measurement 0096): what cargo
# itself read is what is used, each fingerprint armed by the sweep so that
# the next read is noted; a workspace member's unit whose last use was more
# than an hour ago, and whose slot was compiled anew after it, is superseded;
# anything unused for SWEEP_DAYS goes; an incremental state goes with its
# unit; and all of it with cargo's own lock on the profile directory held,
# so that no build of it runs meanwhile. Programs run after cargo let go of
# that lock -- the tests this pipeline runs, coverage's report, the QEMU
# tests -- so every run holds target/.atomos-run-lock shared from its start
# to its end (the driver holds it, crates/atomos-ci/src/task.rs), and a sweep, which takes it
# exclusively, sweeps nothing while a run of the worktree goes, a cargo
# command works in it or a program of its build directories runs. Stable
# cargo has no collector for build directories (`cargo clean gc` reaches the
# global caches alone).
# ---------------------------------------------------------------------------

SWEEP_DAYS=3

# Past this, after the sweep, what has not been read for two days goes too:
# the directory's bound when the last days' builds made more than usual.
SWEEP_LIMIT_GB=100

# What a measurement or a manual run left under target/manual is a run's own
# scratch, never read by a build: gone once nobody has touched it for a week.
MANUAL_DAYS=7

sweep_build_directories() {
    local entry kind text
    if [ -d "$REPO_ROOT/target/manual" ]; then
        while IFS= read -r -d '' entry; do
            if [ -z "$(find "$entry" -mtime -"$MANUAL_DAYS" -print -quit)" ]; then
                chmod -R u+rwx -- "$entry" 2>/dev/null || true
                rm -rf -- "$entry"
            fi
        done < <(find "$REPO_ROOT/target/manual" -mindepth 1 -maxdepth 1 -print0)
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        note "the build directories are not swept: python3 is not installed"
        return 0
    fi
    # A sweep whose own planted directory sweeps wrongly sweeps nothing: the
    # run goes on, and the contract stage fails on the same cases. The sweep
    # bounds itself (ci/build-sweep.py's BOUND, 600 s); this is the bound
    # past that.
    local said status=0
    said="$(timeout 900 python3 -I "$REPO_ROOT/ci/build-sweep.py" sweep "$REPO_ROOT" "$SWEEP_DAYS" \
        "$SWEEP_LIMIT_GB" "$REPO_ROOT/target" "$REPO_ROOT/fuzz/target" "$REPO_ROOT/fuzz/target-afl")" \
        || status=$?
    while IFS=$'\t' read -r kind text; do
        case "$kind" in
            NOTE) note "$text" ;;
            FAIL) printf '  %sFAIL%s  %s\n' "$RED" "$OFF" "$text (nothing swept)" >&2 ;;
        esac
    done <<<"$said"
    if [ "$status" -ne 0 ] && ! grep -q '^FAIL' <<<"$said"; then
        note "the build directories are not swept: ci/build-sweep.py failed; its error is above"
    fi
}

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
    printf '\n%s== %s%s\n' "$BOLD" "$stage" "$OFF"
    "stage_$stage" "$@"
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

if [ "${1:-}" = --sweep ]; then
    sweep_build_directories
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

# §5d rule 34: a property test runs its tier's case count, which proptest
# reads from PROPTEST_CASES. Every tier runs proptest's own 256 until the cost
# of more in the release tier is measured; ATOMOS_PROPTEST_CASES overrides it
# for a run by hand.
PROPTEST_CASES="${ATOMOS_PROPTEST_CASES:-256}"
export PROPTEST_CASES

stage="$1"; shift
status=0
run_stage "$stage" "$@" || status=1
if [ "${#SKIPPED_STAGES[@]}" -gt 0 ]; then
    printf '%s\n' "${SKIPPED_STAGES[@]}" >"$ATOMOS_CI_SKIPS"
fi
[ "$status" -ne 0 ] && exit 1
[ "${#SKIPPED_STAGES[@]}" -gt 0 ] && exit 2
exit 0
