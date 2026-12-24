// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask` end to end: the driver's program run on repositories of
//! the tests' own, whose pipeline is a shell script of the test's that does
//! what each test asks of it -- passes, skips, fails, or sleeps until it is
//! ended -- and whose list of the host's tools names what the test needs
//! (decision 0200). Each run's exit code is the one CONTRIBUTING.md §10
//! promises, its times are kept where the run is told, under the tier that
//! ran, and a signal to the driver ends every job's process group.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-xtask --test ci` writes the golden
//! plan under `tests/golden/plan/` again.

mod common;
mod deps_fixture;

use std::fmt::Write as _;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// `SIGTERM`'s number, as signal(7) gives it on Linux.
const SIGTERM: u32 = 15;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The pipeline of the tests' repositories: each stage says what it was
/// handed, then does what the test asked of it in `ci/told`
/// ([`Fixture::told`]).
const LEGACY: &str = r#"#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
if [ -z "$ATOMOS_CI_DRIVER" ]; then echo "legacy: run through cargo xtask ci" >&2; exit 3; fi
# What the test asks of its stages, in a file of the repository's: a job
# is handed none of the caller's ATOMOS_* variables but the run's inputs.
told="$(dirname "${BASH_SOURCE[0]}")/told"
if [ -f "$told" ]; then . "$told"; fi
stage=$1; shift
echo "== $stage$([ $# -gt 0 ] && printf ' %s' "$@") tier=$ATOMOS_CI_TIER kept=$ATOMOS_CI_KEPT strict=$ATOMOS_CI_STRICT revision=${ATOMOS_FIXTURE_REVISION:-none}"
printf 'a line not ended yet'; sleep 0.1; echo ', and ended'
case " $FIXTURE_SLEEP " in *" $stage "*)
    [ -n "$FIXTURE_DEAF" ] && trap '' TERM
    sleep 600 &
    # The mask the job's program runs with, read once it is sleep: the
    # forked shell before its exec holds bash's own for a moment.
    for _ in $(seq 1000); do [ "$(cat "/proc/$!/comm")" = sleep ] && break; sleep 0.01; done
    grep '^SigBlk:' "/proc/$!/status" > "$FIXTURE_PIDS.blocked"
    # Told through the named pipe the test made, which waits for its read.
    echo "$$ $!" > "$FIXTURE_PIDS"
    wait; wait; exit 0 ;;
esac
case " $FIXTURE_LEAK " in *" $stage "*)
    # A daemon: a session of its own, which the job's group does not hold
    # -- once setsid made it, which the job waits for: sleep runs then.
    setsid sleep 600 </dev/null >/dev/null 2>&1 &
    for _ in $(seq 1000); do [ "$(cat "/proc/$!/comm")" = sleep ] && break; sleep 0.01; done
    echo "$!" > "$FIXTURE_PIDS" ;;
esac
case " $FIXTURE_BUS " in *" $stage "*)
    # Both buses asked as libdbus asks them: a connection to the socket
    # each variable names.
    python3 -c 'import os, socket
for name, variable in (("system", "DBUS_SYSTEM_BUS_ADDRESS"), ("session", "DBUS_SESSION_BUS_ADDRESS")):
    address = os.environ.get(variable, "")
    bus = socket.socket(socket.AF_UNIX)
    try:
        bus.connect(address.removeprefix("unix:path="))
        print(name + " bus: reached at " + address)
    except OSError as error:
        print(name + " bus: refused at " + address + ": " + error.strerror)'
    # And the journal's stream, which a program of atomos's under test would
    # upgrade to journald's socket.
    echo "journal stream: [${JOURNAL_STREAM-unset}]" ;;
esac
case " $FIXTURE_KEEPS " in *" $stage "*)
    # Times of its own kept as ci/legacy.sh keeps an acceptance test's,
    # its directory made at the mask the job runs with where it is not yet.
    mkdir -p "$ATOMOS_CI_HISTORY" && printf '1\tcommit\ta\t1.0\tok\t%s\n' "$stage" >> "$ATOMOS_CI_HISTORY/acceptance-commit.tsv" ;;
esac
if [ "$stage" = clippy ] && [ -n "$FIXTURE_FAIL_AFTER" ]; then
    # Failed once the file named is there, within a minute: 3000 looks of
    # 20 ms, and 3 where it never came.
    for _ in $(seq 3000); do
        [ -e "$FIXTURE_FAIL_AFTER" ] && { echo "  FAIL  clippy: as the test asked"; exit 1; }
        sleep 0.02
    done
    exit 3
fi
case " $FIXTURE_RUN " in *" $stage "*)
    # What a job keeps in its run's directory, as a window test keeps the
    # pictures of a failed comparison there.
    mkdir -p "$ATOMOS_CI_RUN/atomos-pictures" && echo "$stage" > "$ATOMOS_CI_RUN/atomos-pictures/$stage" ;;
esac
case " $FIXTURE_JUDGES " in *" $stage "*)
    # A test held to its golden, blessing as the most lenient of the
    # workspace's readers of ATOMOS_BLESS did: on any value, the empty one
    # too; and the coverage stage's writer of its list.
    golden="$(dirname "${BASH_SOURCE[0]}")/golden.txt"
    if [ -n "${ATOMOS_BLESS+set}" ] || [ "${ATOMOS_COVERAGE_GAPS:-}" = write ]; then
        echo made > "$golden"; echo "wrote $golden"; exit 0
    fi
    [ "$(cat "$golden")" = made ] || { echo "  FAIL  $stage: the golden differs"; exit 1; } ;;
esac
case " $FIXTURE_LISTS " in *" $stage "*)
    echo "the job's own: $(env | sed -n 's/^\(ATOMOS_[A-Z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')" ;;
esac
case " $FIXTURE_FAIL " in *" $stage "*) echo "  FAIL  $stage: as the test asked"; exit 1 ;; esac
case " $FIXTURE_SKIP " in *" $stage "*) echo "no tool for $stage" >> "$ATOMOS_CI_SKIPS"; exit 2 ;; esac
exit 0
"#;

/// The decisions' index at its least: its Shape, and no record.
const DECISIONS: &str = "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | \
                         superseded in part | superseded | absorbed | withdrawn\n\n## Index\n\n\
                         | Document | Decision |\n| --- | --- |\n";

/// What the test asks of its stand-ins written in Python, read from
/// `ci/told` beside them ([`Fixture::told`]): the driver hands no program
/// of the caller's `ATOMOS_*` variables but the run's inputs.
const TOLD: &str = r#"import os, sys, time
told = {}
path = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "told")
if os.path.exists(path):
    for line in open(path):
        name, _, value = line.rstrip("\n").partition("=")
        told[name] = value.strip("'")
"#;

/// The revision a run builds, stated as two variables.
const REVISION: &str = r#"if told.get("FIXTURE_NO_REVISION"):
    print("no commit to state", file=sys.stderr)
    sys.exit(1)
print("ATOMOS_FIXTURE_REVISION=0123abc")
print("ATOMOS_FIXTURE_DIRTY=0")
"#;

/// A list of the host's tools every machine has: `/dev/null`, declared as
/// every list of `ci/` is (CONTRIBUTING §10, C-LISTS-1).
const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
                     device\t/dev/null\t-\tall\tthe tests' one need\n";

/// The processor's level for Rust and for C, as §5's rule asks it of
/// `.cargo/config.toml`.
const PROCESSOR: &str = "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
                         [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n";

/// The stable release the fixture's toolchain snapshot says is current, and
/// the pin of a repository the contract stage passes.
const PINNED: &str = "1.99.0";

/// What makes a fixture's repository one stage 1 passes, beside its own
/// files: each file and its text.
const CONFORMANT: &[(&str, &str)] = &[
    (
        "crates/atomos-xtask/src/main.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The tasks.\n\n#![forbid(unsafe_code)]\n\nfn main() {}\n",
    ),
    (
        "rust-toolchain.toml",
        include_str!("../../../rust-toolchain.toml"),
    ),
    // The record the toolchain's file cites (decision 0069), and its
    // index's row: the records' rule resolves every citation (\u{a7}8 records).
    (
        "docs/decisions/README.md",
        concat!(
            "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | superseded \
             in part | superseded | absorbed | withdrawn\n\n## Index\n\n",
            "| Document | Decision |\n| --- | --- |\n",
            "| [0069](0069-a-debian-package-for-debian-13.md) | A Debian package for Debian 13 |\n",
            // The deps fixture's record (the resolved features' header
            // cites it), kept where this index is written again.
            "| [0159](0159-the-dependency-model-s-engine.md) | One engine for every graph atomos \
             reads |\n",
        ),
    ),
    (
        "docs/decisions/0069-a-debian-package-for-debian-13.md",
        "# 0069 -- A Debian package for Debian 13\n\n**Date:** 2026-12-13 \u{b7} **Status:** \
         accepted\n\n## Context\n",
    ),
    (".cargo/config.toml", PROCESSOR),
    (
        "ci/gtk-macros.tsv",
        "# The gtk-rs macros atomos code may use.\n# kind: data\n# columns:\tname\twhy\n",
    ),
    (
        "ci/macros.tsv",
        "# The files that define macros.\n# kind: data\n# columns:\tpath\tmacros\twhy\n",
    ),
    (
        "ci/long-files.tsv",
        "# The Rust sources longer than 3,000 lines.\n# kind: exceptions\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/temporary-code.tsv",
        "# The code that stands for a time.\n# kind: exceptions\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/own-binaries.tsv",
        "# The sources that name the test build's directory.\n# kind: data\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/foreign-words.tsv",
        "# The words another API fixes.\n# kind: data\n# columns:\twords\twhy\n",
    ),
    (
        "ci/parser-names.tsv",
        "# The parsers named otherwise.\n# kind: data\n# columns:\tpath\twhy\n",
    ),
    (
        "ci/cross-block-modules.tsv",
        "# The modules of no one block.\n# kind: data\n# columns:\tpath\twhy\n\
         crates/atomos-config/src/expectations/unit_files.rs\tthe unit files a breaker lays\n",
    ),
    (
        "crates/atomos-config/src/schema/users.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The users' block.\n",
    ),
    (
        "crates/atomos-config/src/coherence/users.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The users' block's coherence.\n",
    ),
    // The programs that write the journal on their standard error
    // (\u{a7}5d rule 27), the unit module's baseline and its page, and the
    // unit writers it excepts (\u{a7}12).
    (
        "crates/atomos-dyndns/src/say.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Saying.\n",
    ),
    (
        "crates/atomos-keyring/src/say.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Saying.\n",
    ),
    (
        "crates/atomos-login/src/say.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Saying.\n",
    ),
    (
        "crates/atomos-modules/src/systemd/mod.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The units.\n\nconst BASELINE: &[(&str, &str)] = &[(\"NoNewPrivileges\", \"yes\")];\n",
    ),
    (
        "docs/modules/systemd-unit.md",
        "Every unit gets these:\n\n| Directive | Value | Why |\n| --- | --- | --- |\n\
         | `NoNewPrivileges` | `yes` | |\n",
    ),
    (
        "crates/atomos-config/src/expectations/unit_files.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The expectations.\n\nconst UNIT: &str = \"[Unit]\\nDescription=a unit\\n\";\n",
    ),
    (
        "crates/atomos-engine/src/deliver.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The delivery.\n\nconst UNIT: &str = \"[Unit]\\nDescription=a unit\\n\";\n",
    ),
    // The owner table of no rows, and the entries it generates (\u{a7}7a rule 17).
    (
        "ci/owners.tsv",
        "# The one owner table.\n# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n",
    ),
    // The SHA-256s a build computes itself, none (\u{a7}13 digests).
    (
        "ci/digests.tsv",
        "# The digests computed outside the framing.\n# kind: data\n# columns:\tpath\tof\twhy\n",
    ),
    (
        "clippy.toml",
        concat!(
            "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never \
             these lines\n",
            "disallowed-methods = []\n\ndisallowed-types = []\n\ndisallowed-macros = []\n",
            "# END ci/owners.tsv\n",
        ),
    ),
    (
        "deny.toml",
        concat!(
            "[bans]\n",
            "# BEGIN ci/owners.tsv: written by `cargo xtask ci --fix` -- change the table, never \
             these lines\n",
            "deny = [\n]\n",
            "# END ci/owners.tsv\n",
        ),
    ),
    (
        "crates/atomos-wayland-protocols/src/generated/mod.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Generated.\n",
    ),
    (
        "ci/accuracy.tsv",
        "# The crates held to the accuracy statement.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
    ),
    (
        "ci/secrets-allowed.tsv",
        "# The findings made on purpose.\n# kind: data\n# columns:\tpath\tdigest\twhy\n",
    ),
    ("manual/.vale.ini", "MinAlertLevel = warning\n"),
    ("manual/src/index.md", "# The manual\n"),
    // The documents the docs rules read, each in its form.
    (
        "crates/atomos-config/src/warnings.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The warnings.\n\nentries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n\nfn f() {\n    A;\n}\n",
    ),
    ("docs/warnings/README.md", "- [a](a.md)\n"),
    ("docs/warnings/a.md", "# a\n"),
    (
        "docs/api/standard.md",
        concat!(
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n",
            "| API-001 | MUST | A rule. | RFC 9110 | review |\n",
        ),
    ),
    (
        "docs/database/design.md",
        concat!(
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n",
            "| DDS-001 | MUST | A rule. | A source | review |\n",
        ),
    ),
    (
        "docs/database/access.md",
        concat!(
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n",
            "| DAS-001 | MUST | A rule. | A source | test |\n",
        ),
    ),
    ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
    (
        "crates/atomos-modules/src/lib.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The modules.\n\n#![forbid(unsafe_code)]\n\npub mod ssh;\n",
    ),
    (
        "crates/atomos-modules/src/ssh.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The module.\n\n/// Its id.\npub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
    ),
    (
        "crates/atomos-modules/tests/contract.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The contract.\n",
    ),
    // The manual's one directory, which the kit's Help and a desktop
    // session both name.
    (
        "crates/atomos-desktop-kit/src/help.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! Help.\n\n\
         /// The manual's directory.\npub const DIRECTORY: &str = \"/usr/share/doc/atomos/html\";\n",
    ),
    (
        "crates/atomos-config/src/schema/desktop.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The desktop.\n\n\
         /// Where the manual is laid.\npub const MANUAL: &str = \"/usr/share/doc/atomos/html\";\n",
    ),
    (
        "docs/modules/README.md",
        "| [ssh](ssh.md#summary) | the shell |\n\nThe units' baseline: [systemd-unit](systemd-unit.md).\n",
    ),
    // The brain's entry, every page above linked from it (C-DOCS-1).
    (
        "docs/README.md",
        "# The brain\n\n[The questions](QUESTIONS.md), [the roadmap](planning/roadmap.md), \
         [the decisions](decisions/README.md), [the measurements](measurements/README.md), \
         [the modules](modules/README.md), [the warnings](warnings/README.md), \
         [a warning](warnings/a.md), [the API standard](api/standard.md), \
         [the database's design](database/design.md), [its access](database/access.md), \
         [its review](database/review.md), [the test kinds](test-kinds.md), \
         [the specification](specification/README.md), \
         [its sources](specification/sources.md)\n",
    ),
    // The specification's book at its least (CONTRIBUTING §7a): an area, the
    // deps fixture's crates levelled, and an inventory of one source.
    (
        "docs/specification/README.md",
        "# The specification\n\n\
         | Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n\
         | FIXTURE | the fixture | `REQ-FIXTURE-<n>` | -- | `atomos-alpha` |\n\n\
         | Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/atomos-alpha/ | minor | CONTRIBUTING §5 | the library |\n\
         | crates/atomos-cli/ | minor | CONTRIBUTING §5 | the program |\n\
         | crates/atomos-epoch/ | minor | CONTRIBUTING §5 | the epochs |\n\
         | crates/atomos-secret/ | minor | CONTRIBUTING §5 | the secrets |\n\
         | crates/atomos-xtask/ | minor | CONTRIBUTING §5 | the tasks |\n",
    ),
    (
        "docs/specification/sources.md",
        "# Sources\n\n| Source | Newest amendment | Status | Yields |\n| --- | --- | --- | --- |\n\
         | CONTRIBUTING §5 | - | in force | none: the fixture's crates, no requirement |\n",
    ),
    (
        "docs/modules/ssh.md",
        "# ssh\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n## Declared ports\n\n\
         ## Hardening\n\n## Tests\n\n## Pitfalls\n\n## Example\n\n## See also\n",
    ),
    // The lists and the table the lint rules hold the tree to, and the
    // module's golden cases; the crate a secret passes through is the deps
    // fixture's member, its manifest the one the workspace's lock holds.
    (
        "ci/core-paths.tsv",
        "# The core.\n# kind: data\n# columns:\tpath\twhy\ncrates/atomos-modules/src/ssh.rs\tthe module\n",
    ),
    (
        "ci/oracles.tsv",
        "# The oracle groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
    ),
    (
        "crates/atomos-modules/tests/golden.rs",
        "// SPDX-License-Identifier: Apache-2.0\n\n#[test]\nfn each_module_writes_its_cases() {\n    \
         let _ = \"ssh\";\n}\n",
    ),
    ("crates/atomos-modules/tests/golden/ssh/a.txt", "x\n"),
    (
        "docs/test-kinds.md",
        concat!(
            "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n",
            "| atomos-alpha | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-cli | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-config | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-desktop-kit | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-dyndns | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-engine | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-epoch | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-keyring | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-login | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-modules | no -- a fixture | yes | no -- a fixture | no -- a fixture |\n",
            "| atomos-secret | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-terminal-text | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-wayland-protocols | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
            "| atomos-xtask | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
        ),
    ),
];

/// A repository of a test's own, its history and its build directory
/// beside it, in a directory removed when the test ends.
struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    /// A repository whose list of tools is `tools`, its files staged: with
    /// the workspace and fuzz targets' project the deps fixture writes, which
    /// the contract stage's job of the test targets asks cargo for, and the
    /// character database and width table the lint stage's rule of \u{a7}6b
    /// reads.
    fn new(tools: &str) -> Self {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let fixture = Self { directory };
        for (path, text) in [
            ("ci/legacy.sh", LEGACY),
            ("ci/revision.py", &format!("{TOLD}{REVISION}")),
            ("ci/tools.tsv", tools),
            (
                "ci/stage-one.tsv",
                "# stage 1's bound\n# kind: data\n# columns:\tbound\tstep\twhy\n\
                 900\tM0.213\tthe fixture's\n",
            ),
            ("crates/atomos-xtask/src/main.rs", "fn main() {}\n"),
            // The records the rules read (§8), each at its least.
            ("CONTRIBUTING.md", "# Contributing\n"),
            ("docs/QUESTIONS.md", "| Q-1 | a question |\n"),
            ("ci/oracles/packages.lock", "# The oracles' lock list.\n"),
            ("docs/planning/roadmap.md", "# Roadmap\n"),
            ("docs/decisions/README.md", DECISIONS),
            ("docs/measurements/README.md", "# Measurements\n"),
            (
                "ci/bench-accepted.tsv",
                "# No slowdown accepted.\n# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n",
            ),
            // What the repository's rules ask of every tree besides: the
            // registry of generated files, naming the two locks the deps
            // fixture writes, and the documentation's two entries, every
            // page of the brain linked from its own.
            (
                "ci/generated.tsv",
                "# kind: data\n\
                 # columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                 Cargo.lock\tcargo update\tCargo.toml\theld: cargo --locked\tthe lock\n\
                 fuzz/Cargo.lock\tcargo update --manifest-path fuzz/Cargo.toml\t\
                 fuzz/Cargo.toml\theld: cargo --locked\tthe fuzz targets' lock\n",
            ),
            (
                "docs/README.md",
                "# The brain\n\n[The questions](QUESTIONS.md), [the roadmap](planning/roadmap.md), \
                 [the decisions](decisions/README.md), [the measurements](measurements/README.md), \
                 [the modules](modules/README.md), [the test kinds](test-kinds.md)\n",
            ),
            ("manual/src/SUMMARY.md", "# Summary\n"),
            // The table of test kinds, which the deps fixture adds its
            // crates' rows to (\u{a7}7 test kinds).
            (
                "docs/test-kinds.md",
                "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n",
            ),
        ] {
            fixture.write(path, text);
        }
        // A character database of no line, and the width table it makes.
        let database = atomos_conformance::character_database::FILES.map(|file| {
            let header = if file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            };
            fixture.write(
                &format!(
                    "{}{file}",
                    atomos_conformance::character_database::DIRECTORY
                ),
                &header,
            );
            header
        });
        let table = atomos_conformance::character_database::generated(
            database.each_ref().map(String::as_str),
        )
        .expect("a table");
        fixture.write(atomos_conformance::character_database::TABLE, &table);
        // A repository first: the deps fixture writes its resolved features
        // with the driver, which asks Git for the repository's root.
        fixture.git(&["init", "-q"]);
        deps_fixture::workspace(&fixture.root());
        fixture.git(&["add", "."]);
        // A current toolchain snapshot of the fixture's own, which says the
        // stable release is the one `audited` pins.
        let said = Run::new("date")
            .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
            .output()
            .expect("date ran");
        let snapshot = fixture.rustup().join("atomos-toolchain-snapshot");
        std::fs::create_dir_all(&snapshot).expect("made");
        std::fs::write(snapshot.join(atomos_ci::snapshot::STAMP), &said.stdout).expect("stamped");
        std::fs::write(
            snapshot.join(atomos_ci::snapshot::STABLE),
            format!("{PINNED}\n"),
        )
        .expect("written");
        fixture
    }

    /// The fixture's own `RUSTUP_HOME`, which holds its toolchain snapshot
    /// alone: a run of the driver here never reads the machine's.
    fn rustup(&self) -> PathBuf {
        self.directory.path().join("rustup")
    }

    /// The environment that points the driver at the fixture's toolchain
    /// snapshot. The snapshot's place is `RUSTUP_HOME`'s, so the fixture's
    /// home is named; and a home with no toolchain leaves rustup's proxy
    /// nothing to run, so the compiler Cargo asks of the target is named
    /// too -- the one beside the cargo that runs the tests.
    fn toolchain(&self) -> [(&'static str, PathBuf); 2] {
        self.installed();
        let rustc = std::env::var_os("CARGO").map_or_else(
            || PathBuf::from("rustc"),
            |cargo| PathBuf::from(cargo).with_file_name("rustc"),
        );
        [("RUSTUP_HOME", self.rustup()), ("RUSTC", rustc)]
    }

    /// The machine's installed toolchains, each linked into the fixture's
    /// home under its name: a proxy of rustup's that a run of the driver
    /// starts -- `cargo fmt`, cargo under the checkout's pin -- finds its
    /// toolchain installed, and never asks the network for one, which a
    /// test has none of (§7).
    fn installed(&self) {
        let machine = std::env::var_os("RUSTUP_HOME").map_or_else(
            || PathBuf::from(std::env::var_os("HOME").expect("a home")).join(".rustup"),
            PathBuf::from,
        );
        let linked = self.rustup().join("toolchains");
        std::fs::create_dir_all(&linked).expect("made");
        for entry in
            std::fs::read_dir(machine.join("toolchains")).expect("the machine's toolchains")
        {
            let entry = entry.expect("an entry");
            let link = linked.join(entry.file_name());
            if !link.exists() {
                std::os::unix::fs::symlink(entry.path(), link).expect("linked");
            }
        }
    }

    /// The repository.
    fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
    }

    /// Where its times are kept.
    fn history(&self) -> PathBuf {
        self.directory.path().join("history")
    }

    /// `text` written to `path` in the repository.
    fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// Git asked in the repository.
    fn git(&self, arguments: &[&str]) {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(self.root())
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    }

    /// The repository made one every job of stage 1 passes: its workspace's
    /// program in form, the lists the rules read, the documents the docs
    /// rules read, the manual's style configuration, committed in form; and
    /// a Vale of the test's own that finds nothing, first on the `PATH`
    /// returned.
    fn conformant(&self) -> String {
        for (path, text) in CONFORMANT {
            self.write(path, text);
        }
        let bin = self.directory.path().join("bin");
        std::fs::create_dir_all(&bin).expect("made");
        atomos_testkit::executable::write(bin.join("vale"), "#!/bin/sh\nexit 0\n", 0o755);
        // Two commits: the secrets scan reads the history since the last
        // but one, which a lone root commit has not.
        for message in ["chore: the start", "feat: the fixture"] {
            self.git(&["add", "."]);
            self.git(&[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "--no-verify",
                "-m",
                message,
            ]);
        }
        format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }

    /// The repository made one the contract stage's jobs of the driver's
    /// own beside the stage's script pass: the tree stage 1 passes and a
    /// workspace Cargo resolves joined to it, the cryptography audit's
    /// tables, and the pin the fixture's toolchain snapshot says is
    /// current, staged.
    fn audited(&self) {
        // The tree stage 1 passes, which the workspace's crates join: its
        // table of test kinds and its records' index gain their rows.
        for (path, text) in CONFORMANT {
            self.write(path, text);
        }
        deps_fixture::audited(&self.root());
        self.write(
            "rust-toolchain.toml",
            &format!("[toolchain]\nchannel = \"{PINNED}\"\n"),
        );
        self.git(&["add", "."]);
    }

    /// The repository made one every job of stage 1 passes
    /// ([`Self::conformant`]), the deps stage's workspace and tools beside
    /// it: the `PATH` and the `CARGO_HOME` a run is to be given.
    fn passing(&self) -> [String; 2] {
        // The deps stage's jobs judge the workspace the fixture was made
        // with ([`Fixture::new`]): one each passes.
        let conformant = self.conformant();
        let cargo_home = self.directory.path().join("cargo-home");
        let tools = deps_fixture::tools(&self.directory.path().join("tools"), &cargo_home);
        [
            format!("{}:{conformant}", tools.display()),
            cargo_home.display().to_string(),
        ]
    }

    /// What the test asks of its stand-ins -- the pipeline's stages and
    /// its sweep, the holder and the revision's statement: each variable
    /// `FIXTURE_<name>` set as `told` says, in `ci/told`, which each reads.
    fn told(&self, told: &[(&str, &str)]) {
        let mut written = String::new();
        for (name, value) in told {
            assert!(!value.contains('\''), "{value}");
            let _ = writeln!(written, "FIXTURE_{name}='{value}'");
        }
        self.write("ci/told", &written);
    }

    /// The driver run in the repository with `arguments` and `environment`.
    fn xtask(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
        let mut run = self.command(arguments).current_dir(self.root());
        for (name, value) in environment {
            run = run.env(name, value);
        }
        Said::from(run.output().expect("the driver ran"))
    }

    /// The driver's command, told where to keep what it keeps, and handed
    /// none of the test's own variables of the project's -- a driver started
    /// by a gate's job finds the gate's, which its plan would say, and the
    /// base of the test's own run, a commit of the gate's tree, is not in
    /// the fixture's repository -- nor the testkit's mark of the buses it
    /// gave ([`atomos_testkit::bus::GIVEN`]): the driver closes its jobs'
    /// buses itself. A test names a variable of its own over it.
    fn command(&self, arguments: &[&str]) -> Run {
        let [(home, rustup), (compiler, rustc)] = self.toolchain();
        std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.as_encoded_bytes().starts_with(b"ATOMOS_"))
            .fold(
                Run::new(PROGRAM).env_remove(atomos_testkit::bus::GIVEN),
                Run::env_remove,
            )
            .args(arguments)
            .env(home, rustup)
            .env(compiler, rustc)
            .env("ATOMOS_CI_HISTORY", self.history())
            .env("CARGO_TARGET_DIR", self.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .timeout(Timeout::Start)
    }

    /// The rows kept in the history's `stages.tsv`: tier, result, name --
    /// each of seven fields, its processor time a number of seconds.
    fn kept(&self) -> Vec<(String, String, String)> {
        std::fs::read_to_string(self.history().join("stages.tsv"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                assert_eq!(fields.len(), 7, "{line}");
                assert!(fields[6].parse::<f64>().is_ok(), "{line}");
                (
                    fields[1].to_owned(),
                    fields[4].to_owned(),
                    fields[5].to_owned(),
                )
            })
            .collect()
    }
}

/// A row of the history: tier, result, name.
fn row(tier: &str, result: &str, name: &str) -> (String, String, String) {
    (tier.to_owned(), result.to_owned(), name.to_owned())
}

#[test]
fn a_job_reaches_no_bus_and_no_journal_of_the_machine_or_the_person() {
    let fixture = Fixture::new(TOOLS);
    // The machine's system bus and the person's session bus, each stood in
    // for by a socket that listens, and named to the driver as a desktop's
    // shell names the real ones.
    let machine = atomos_testkit::shallow::directory("buses").expect("a directory");
    let listening = |name: &str| {
        let socket = machine.path().join(name);
        let listening = UnixListener::bind(&socket).expect("bound");
        listening.set_nonblocking(true).expect("set");
        (listening, format!("unix:path={}", socket.display()))
    };
    let (system, system_address) = listening("system");
    let (session, session_address) = listening("session");
    fixture.told(&[("BUS", "clippy")]);
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", &system_address),
            ("DBUS_SESSION_BUS_ADDRESS", &session_address),
            // A stream the shell's standard error would be, were it the
            // journal's.
            ("JOURNAL_STREAM", "8:1234"),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    for bus in ["system", "session"] {
        assert!(
            all.contains(&format!(
                "{bus} bus: refused at {}: Not a directory",
                atomos_ci::task::NO_BUS
            )),
            "{all}"
        );
    }
    // Nothing came to either bus.
    for (bus, listening) in [("system", system), ("session", session)] {
        assert_eq!(
            listening.accept().map(|_| ()).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "{bus}"
        );
    }
    // No stream is the journal's for what the job runs (decision 0256).
    assert!(
        all.contains(&format!(
            "journal stream: [{}]",
            atomos_ci::task::NO_JOURNAL_STREAM
        )),
        "{all}"
    );
}

#[test]
fn stages_that_pass_end_in_nought_and_are_kept_under_the_tier_that_runs_them() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert!(all.contains("every job ran and passed"), "{all}");
    // Nothing the driver started is left to the reaper.
    assert!(!said.errors.contains("process(es)"), "{said:?}");
    assert!(
        all.contains("== clippy tier=commit kept=feature strict=0 revision=0123abc"),
        "the stage is handed the run's tier and revision: {all}"
    );
    assert!(all.contains("a line not ended yet, and ended"), "{all}");
    assert_eq!(
        fixture.kept(),
        [
            row("feature", "ok", "clippy"),
            row("feature", "ok", "contract")
        ]
    );
    // Each run leaves its plan, its events and each job's log.
    let runs: Vec<PathBuf> = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs' directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(runs.len(), 1);
    for file in [
        "plan.txt",
        "events.jsonl",
        "clippy-legacy.log",
        "contract-legacy.log",
        "contract-cryptography.log",
        "contract-toolchain.log",
        "contract-suites.log",
    ] {
        assert!(runs[0].join(file).is_file(), "{file}");
    }
    // Five jobs, each started and ended: clippy's, and the contract stage's
    // four -- the shell script's checks, the cryptography audit, the
    // toolchain's currency and the test targets' suites.
    let events = std::fs::read_to_string(runs[0].join("events.jsonl")).expect("read");
    assert_eq!(events.lines().count(), 10, "{events}");
    assert!(events.contains(r#""outcome":"passed""#), "{events}");
    // Each job's end says what it spent of the processor.
    for ended in events
        .lines()
        .filter(|line| line.contains(r#""event":"ended""#))
    {
        assert!(ended.contains(r#""processor":"#), "{ended}");
    }
}

/// A job is given its run's directory, `target/ci/<run>/`, as
/// `ATOMOS_CI_RUN`: what it keeps there -- a window test's pictures of a
/// failed comparison, `atomos-pictures/` (CONTRIBUTING §5d rule 32) -- is
/// kept with the run's plan and logs, which a gate brings home.
#[test]
fn a_job_keeps_what_it_leaves_in_its_run_s_directory() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("RUN", "clippy")]);
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let runs: Vec<PathBuf> = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs' directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert!(runs[0].join("plan.txt").is_file(), "{runs:?}");
    assert_eq!(
        std::fs::read_to_string(runs[0].join("atomos-pictures/clippy")).ok(),
        Some("clippy\n".to_owned())
    );
}

#[test]
fn on_a_fresh_home_the_times_are_kept_in_the_ci_s_own_state_directory_and_never_in_atomos_s() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new(TOOLS);
    let home = fixture.directory.path().join("home");
    std::fs::create_dir(&home).expect("a fresh home");
    fixture.told(&[("KEEPS", "clippy")]);
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env_remove("ATOMOS_CI_HISTORY")
            .env_remove("XDG_STATE_HOME")
            .env("HOME", &home)
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    // The state directory holds the CI's directory alone: atomos's own,
    // `atomos`, is left for atomos to make at 0700 (decision 0101), which
    // it refuses where it finds it of any other mode.
    let state = home.join(".local/state");
    let names: Vec<_> = std::fs::read_dir(&state)
        .expect("the state directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(names, ["atomos-ci"]);
    let machines: Vec<PathBuf> = std::fs::read_dir(state.join("atomos-ci"))
        .expect("the CI's directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(machines.len(), 1, "one machine: {machines:?}");
    let kept = std::fs::read_to_string(machines[0].join("stages.tsv")).expect("the stages' times");
    let row: Vec<&str> = kept.trim_end().split('\t').collect();
    assert_eq!((row[4], row[5]), ("ok", "clippy"), "{kept}");
    assert!(row[6].parse::<f64>().is_ok(), "its processor time: {kept}");
    // The stage's own times went where the driver made the directory before
    // it ran: every directory at 0700, none at the jobs' mask.
    let its_own = std::fs::read_to_string(machines[0].join("acceptance-commit.tsv"))
        .expect("the stage's own times");
    assert_eq!(its_own, "1\tcommit\ta\t1.0\tok\tclippy\n");
    for made in [
        &home.join(".local"),
        &state,
        &state.join("atomos-ci"),
        &machines[0],
    ] {
        let mode = std::fs::symlink_metadata(made)
            .expect("there")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o700, "{}", made.display());
    }
}

#[test]
fn a_run_s_times_name_the_commit_it_ran_on() {
    let fixture = Fixture::new(TOOLS);
    fixture.git(&[
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "-m",
        "a fixture",
    ]);
    assert_eq!(fixture.xtask(&["ci", "clippy"], &[]).code, Some(0));
    let stages = std::fs::read_to_string(fixture.history().join("stages.tsv")).expect("kept");
    let commit = stages.split('\t').nth(2).expect("a commit");
    assert!(
        commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit()),
        "{stages}"
    );
}

#[test]
fn a_stage_of_stage_2_named_alone_is_kept_under_stage_2() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let said = fixture.xtask(&["ci", "contract"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains("== contract tier=commit kept=feature"),
        "{said:?}"
    );
    assert_eq!(fixture.kept(), [row("feature", "ok", "contract")]);
}

#[test]
fn a_whole_tier_sweeps_first_runs_the_driver_s_own_jobs_and_keeps_its_own_time() {
    let fixture = Fixture::new(TOOLS);
    let [path, cargo_home] = fixture.passing();
    // A build directory for the sweep to say.
    std::fs::create_dir_all(fixture.root().join("target")).expect("made");
    let said = fixture.xtask(
        &["ci"],
        &[("PATH", path.as_str()), ("CARGO_HOME", cargo_home.as_str())],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("target: 0.0 GB, after removing 0.0 GB"),
        "{all}"
    );
    for job in [
        "commit/messages",
        "format/rustfmt",
        "lint/rules",
        "unsafe/rules",
        "deps/rules",
        "deps/graph",
        "deps/shipped",
        "deps/deny",
        "deps/deny-fuzz",
        "deps/audit",
        "deps/machete",
        "deps/features",
        "deps/binding",
        "secrets/scan",
        "docs/rules",
        "docs/style",
    ] {
        assert!(all.contains(job), "{job}: {all}");
    }
    assert!(all.contains("0 finding(s)"), "{all}");
    assert!(
        all.contains("every page of the manual reads in its style"),
        "{all}"
    );
    assert!(
        all.contains(
            "file(s) of the index, and stage 1's bound against the change's base's: 0 finding(s)"
        ),
        "{all}"
    );
    assert!(
        all.contains("stage 1's bound 900 s, at most the change's base's 900 s"),
        "{all}"
    );
    let kept = fixture.kept();
    assert_eq!(kept.len(), 8, "{kept:?}");
    assert!(
        kept.iter()
            .all(|(tier, result, _)| tier == "commit" && result == "ok")
    );
    assert_eq!(kept.last(), Some(&row("commit", "ok", "the commit tier")));
    // Its processor time against stage 1's bound, the clock's beside it
    // (decision 0279 section 4, the coordinator's 12.2 of 2026-12-22).
    assert!(
        all.contains("the commit tier spent ")
            && all.contains(" s of the processor, its bound 900 s, in "),
        "{all}"
    );
    // Each job's row of the summary says what it spent of the processor.
    assert!(
        all.lines()
            .any(|line| line.contains("lint/rules") && line.contains(" of the processor")),
        "{all}"
    );
}

/// Verifies: stage 1's bound fails a whole run of the commit tier above it
/// and is read before any job (the coordinator's decision 12.2 and ruling
/// of 2026-12-23: a gate, never only said). Technique: boundary
/// value (a bound of nought, which any run is above) and a partition by the
/// bound's file (in the index, not). Oracle: the ruling's "the gate fails
/// above a bound".
#[test]
fn a_whole_commit_tier_above_its_bound_fails_and_one_without_a_bound_never_starts() {
    let fixture = Fixture::new(TOOLS);
    let [path, cargo_home] = fixture.passing();
    let environment = [("PATH", path.as_str()), ("CARGO_HOME", cargo_home.as_str())];
    fixture.write(
        "ci/stage-one.tsv",
        "# kind: data\n# columns:\tbound\tstep\twhy\n0\tM0.213\tone any run is above\n",
    );
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["ci"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("its bound 0 s, in ") && all.contains(": above its bound"),
        "{all}"
    );
    assert!(all.contains("the run's time fails it"), "{all}");
    assert_eq!(
        fixture.kept().last(),
        Some(&row("commit", "slow", "the commit tier"))
    );
    // No bound in the index: refused before any job runs.
    fixture.git(&["rm", "-q", "--cached", "ci/stage-one.tsv"]);
    let said = fixture.xtask(&["ci"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("stage 1's bound, ci/stage-one.tsv, is not in the index"),
        "{all}"
    );
    assert!(!all.contains("format/rustfmt"), "{all}");
}

/// The fuzz workspace of a repository the replay is run in: one target,
/// which waits on the input `wait` -- and says that it does, where
/// `FIXTURE_WAITING` names a file -- and passes every other.
const FUZZ: [(&str, &str); 4] = [
    (
        "fuzz/Cargo.toml",
        "[package]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         publish = false\n\n[workspace]\n\n[[bin]]\nname = \"waits\"\npath = \"targets/waits.rs\"\n",
    ),
    (
        "fuzz/Cargo.lock",
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual \
         editing.\nversion = 4\n\n[[package]]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\n",
    ),
    (
        "fuzz/targets/waits.rs",
        "fn main() {\n    use std::io::Read as _;\n    \
         use std::os::unix::process::CommandExt as _;\n    let mut data = Vec::new();\n    \
         std::io::stdin().read_to_end(&mut data).ok();\n    if data == b\"wait\" {\n        \
         let error = std::process::Command::new(\"bash\")\n            \
         .args([\"-c\", \"trap '' TERM; echo $$ > \\\"$FIXTURE_WAITING\\\"; exec sleep 600\"])\n            \
         .exec();\n        panic!(\"{error}\");\n    }\n}\n",
    ),
    ("fuzz/corpus/waits/seed", "a seed"),
];

/// Verifies: REQ-CI-12. Technique: state transition of a run. Oracle:
/// decision 0200 -- the replay is a job of the driver's own, which a run
/// plans, runs and ends as it does every job: it passes in a run, as a
/// program of the driver's own whose processor time is kept, and another
/// job's failure ends it, and what it runs, rather than waiting it out.
#[test]
fn the_replay_is_a_program_of_the_driver_s_own_that_another_job_s_failure_ends() {
    let fixture = Fixture::new(TOOLS);
    for (path, text) in FUZZ {
        fixture.write(path, text);
    }
    fixture.git(&["add", "."]);
    let waiting = fixture.directory.path().join("waiting");
    let waiting_said = waiting.display().to_string();
    // The fixture's build, never instrumented by a coverage run the test
    // may be part of.
    let environment = [
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("RUSTFLAGS", ""),
        ("CARGO_ENCODED_RUSTFLAGS", ""),
        ("FIXTURE_WAITING", waiting_said.as_str()),
    ];
    let said = fixture.xtask(&["ci", "replay"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("1 fuzz target(s) built, 1 input(s) of their corpora replayed"),
        "{said:?}"
    );
    assert_eq!(fixture.kept(), [row("feature", "ok", "replay")]);
    // An input it waits on, and a stage that fails once it waits.
    fixture.write("fuzz/corpus/waits/forever", "wait");
    fixture.git(&["add", "."]);
    fixture.told(&[("FAIL_AFTER", waiting_said.as_str())]);
    let said = fixture.xtask(&["ci", "clippy", "replay"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("the pipeline failed at clippy/legacy"),
        "{all}"
    );
    assert!(waiting.exists(), "the target waited: {all}");
    let replay = all
        .lines()
        .find(|line| line.contains("replay/corpus"))
        .expect("the replay in the summary");
    assert!(replay.contains("cancelled"), "{all}");
}

/// Verifies: REQ-CI-12. Technique: state transition of the driver's own
/// program asked to end, with no run and no reaper around it; error
/// guessing (a target deaf to `SIGTERM`). Oracle: decision 0200 -- the
/// replay ends what it runs, its group of its own, and itself with 128 and
/// the signal's number -- and `crate::process::RELAYED`: the deaf target
/// is ended well within the run's grace to the replay, never left behind.
#[test]
fn a_replay_asked_to_end_ends_its_deaf_target_at_once_and_ends_with_the_signal() {
    let fixture = Fixture::new(TOOLS);
    for (path, text) in FUZZ {
        fixture.write(path, text);
    }
    fixture.write("fuzz/corpus/waits/forever", "wait");
    fixture.git(&["add", "."]);
    let waiting = fixture.directory.path().join("waiting");
    let said = fixture.directory.path().join("said");
    // The fixture's build, never instrumented by a coverage run the test
    // may be part of.
    // The job as a run starts it, told the run it is a job of.
    let run = fixture.directory.path().join("run");
    atomos_testkit::told::pipe(&waiting);
    let replay = signalled(
        &fixture,
        &["job", "replay/corpus"],
        &[
            ("ATOMOS_CI_TIER", "feature".as_ref()),
            ("ATOMOS_CI_STRICT", "0".as_ref()),
            ("ATOMOS_CI_RUN", run.as_os_str()),
            ("RUSTC_WRAPPER", "".as_ref()),
            ("RUSTC_WORKSPACE_WRAPPER", "".as_ref()),
            ("RUSTFLAGS", "".as_ref()),
            ("CARGO_ENCODED_RUSTFLAGS", "".as_ref()),
            ("FIXTURE_WAITING", waiting.as_os_str()),
        ],
        &said,
    );
    let target = atomos_testkit::told::told("the target waits", &waiting, Timeout::Start);
    let target = target.trim();
    let asked = Instant::now();
    send("-TERM", &replay.id().to_string());
    let status = status_of(replay);
    let took = asked.elapsed();
    let all = std::fs::read_to_string(&said).unwrap_or_default();
    assert_eq!(status.code(), Some(128 + 15), "{status:?}: {all}");
    // Ended by the replay, a grace shorter than its own, and reaped.
    assert!(
        took < atomos_ci::process::GRACE,
        "{took:?}: the deaf target was given the whole grace"
    );
    assert!(
        !std::path::Path::new(&format!("/proc/{target}")).exists(),
        "the target {target} outlived the replay: {all}"
    );
}

#[test]
fn the_repository_s_rules_fail_a_staged_file_that_breaks_them_and_an_index_with_none() {
    let fixture = Fixture::new(TOOLS);
    // Every rule reads its places, so that a finding is said, not that a
    // rule read nothing.
    fixture.conformant();
    fixture.write(
        "crates/atomos-xtask/src/lib.rs",
        "pub fn f() -> &'static str {\n    \"StartTransientUnit\"\n}\n",
    );
    // A module, where the modules' rules read.
    fixture.write(
        "crates/atomos-modules/src/ssh.rs",
        "pub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
    );
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains(
            "crates/atomos-xtask/src/lib.rs:2:5: names the service manager's StartTransientUnit"
        ),
        "{all}"
    );
    // The summary names what failed, as the rules said it (decision 0154).
    assert!(
        all.lines().any(|line| {
            line.starts_with("error: the pipeline failed at lint/rules: it ended with status 1: ")
                && line.contains(" finding(s) of the repository's rules")
        }),
        "{all}"
    );
    // Nothing under a rule's places: no pass, though the others read the
    // files left.
    fixture.git(&["rm", "-q", "--cached", "-r", "crates", "fuzz"]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "the rule (C-PROCESS-2, \u{a7}3 starters) read no file: none of crates/, fuzz/ is in \
             the index"
        ),
        "{said:?}"
    );
}

/// Verifies: REQ-OUT-4. Technique: scenario, fault injection (the
/// Unicode Character Database's files fetched as published, one of them
/// not, and no directory named). Oracle: reference (each file's SHA-256 as
/// published computed apart), and specification (the exit codes of §10).
#[test]
fn the_unicode_task_takes_in_the_files_published_and_refuses_another() {
    let fixture = Fixture::new(TOOLS);
    let published = [
        (
            "DerivedGeneralCategory.txt",
            "e7ad384f5372545c476607113ccfdfb571138c3afcf12cfe2b776d657127b355",
        ),
        (
            "EastAsianWidth.txt",
            "6f23975a40fff969436716226adb44cab06cf0d58b2f6843b98c5a717a3bf9a7",
        ),
        (
            "emoji-data.txt",
            "97a8e90c76e4f5524ea3169718cea2773d25704a346785454650a87a1c087d2b",
        ),
        (
            "HangulSyllableType.txt",
            "8cf21479e5697bf1728aef490837d6f4186ce60d2fe4e06dd2a18271211374f0",
        ),
        (
            "DerivedCoreProperties.txt",
            "118bc71874a665d9223ce7d5e5d4c0f87615bfcc274e562fe9e51c06fd315ee6",
        ),
    ];
    let directory = atomos_conformance::character_database::DIRECTORY;
    let fetched = fixture.directory.path().join("fetched");
    std::fs::create_dir_all(&fetched).expect("made");
    let mut record = String::new();
    for (file, digest) in published {
        let _ = writeln!(
            record,
            "{file}\thttps://www.unicode.org/Public/18.0.0/ucd/{file}\t{digest}\tstale"
        );
        std::fs::copy(
            fixture.root().join(directory).join(file),
            fetched.join(file),
        )
        .expect("fetched");
    }
    fixture.write(&format!("{directory}sources.tsv"), &record);
    let fetched_path = fetched.to_str().expect("a UTF-8 path");
    let said = fixture.xtask(&["unicode", fetched_path], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("written {directory}sources.tsv")),
        "{said:?}"
    );
    let held = std::fs::read_to_string(fixture.root().join(directory).join("sources.tsv"))
        .expect("the record");
    assert!(
        !held.contains("stale"),
        "every held digest recorded: {held}"
    );
    std::fs::write(
        fetched.join("EastAsianWidth.txt"),
        "# EastAsianWidth-17.0.0.txt\n",
    )
    .expect("written");
    let said = fixture.xtask(&["unicode", fetched_path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("EastAsianWidth.txt is not the file Unicode published"),
        "{said:?}"
    );
    let said = fixture.xtask(&["unicode"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all()
            .contains("usage: cargo xtask unicode <directory>"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-28. Technique: state-transition, fault-injection. Oracle:
/// specification.
/// §5d rules 24 and 25: `ci --fix` puts the working tree's Rust in order and
/// then runs rustfmt over it; what it cannot mend, a rustfmt that fails or is
/// not there, and a file it cannot read each end in one (§10's exit codes).
#[test]
fn the_fix_puts_the_order_right_runs_rustfmt_and_says_what_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    let path = fixture.conformant();
    let main = "crates/atomos-xtask/src/main.rs";
    fixture.write(
        main,
        "#![forbid(unsafe_code)]\n\n#[derive(Clone, Debug)]\nstruct A;\n\nfn main() {}\n",
    );
    let environment = [("PATH", path.as_str())];
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains(&format!("fixed {main}")), "{said:?}");
    assert!(
        said.all()
            .contains("1 file(s) put in order, then cargo fmt"),
        "{said:?}"
    );
    let fixed = std::fs::read_to_string(fixture.root().join(main)).expect("read");
    assert!(fixed.contains("#[derive(Debug, Clone)]"), "{fixed}");
    // A file no rule can read, which rustfmt does not reach: said, and one.
    let broken = "crates/atomos-xtask/src/broken.rs";
    fixture.write(broken, "fn (\n");
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains(&format!("{broken}:0:0: ")), "{said:?}");
    assert!(said.all().contains("move it by hand"), "{said:?}");
    // One rustfmt reaches, and refuses.
    fixture.write(main, "fn main( {\n");
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("cargo fmt failed: "), "{said:?}");
    std::fs::remove_file(fixture.root().join(broken)).expect("removed");
    fixture.write(main, "fn main() {}\n");
    // A machine whose PATH has Git and no cargo.
    let only_git = fixture.directory.path().join("only-git");
    std::fs::create_dir_all(&only_git).expect("made");
    let git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("git"))
        .find(|candidate| candidate.is_file())
        .expect("git on the PATH");
    std::os::unix::fs::symlink(git, only_git.join("git")).expect("linked");
    let said = fixture.xtask(
        &["ci", "--fix"],
        &[("PATH", &only_git.display().to_string())],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("cargo"), "{said:?}");
    // A Rust file that is no text the fix can read.
    std::fs::write(
        fixture.root().join("crates/atomos-xtask/src/latin1.rs"),
        b"// caf\xe9\n",
    )
    .expect("written");
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("latin1.rs"), "{said:?}");
}

#[test]
fn a_skip_ends_in_two_and_in_one_where_the_run_is_strict() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    fixture.told(&[("SKIP", "contract")]);
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(2), "{said:?}");
    let all = said.all();
    assert!(all.contains("1 check(s) did not run"), "{all}");
    assert!(all.contains("contract: no tool for contract"), "{all}");
    assert!(all.contains("rerun with --strict"), "{all}");
    let said = fixture.xtask(&["ci", "--strict", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("strict=1"), "{said:?}");
    assert!(
        said.all()
            .contains("the run is strict, and 1 check(s) did not run"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-601. Technique: partition (each writer mode, the empty
/// value at its boundary). Oracle: specification (CONTRIBUTING §5d rule 32:
/// a golden is blessed by a person's command, never by a gate).
/// A stage that would write what it judges under a caller's writer mode
/// still fails on a planted difference, and the golden stays as planted.
#[test]
fn a_writer_mode_of_the_caller_s_reaches_no_job_and_a_planted_difference_still_fails() {
    for (name, value) in [
        ("ATOMOS_BLESS", "1"),
        ("ATOMOS_BLESS", ""),
        ("ATOMOS_COVERAGE_GAPS", "write"),
    ] {
        let fixture = Fixture::new(TOOLS);
        fixture.write("ci/golden.txt", "kept\n");
        fixture.told(&[("JUDGES", "clippy")]);
        let said = fixture.xtask(&["ci", "clippy"], &[(name, value)]);
        assert_eq!(said.code, Some(1), "{name}={value:?}: {said:?}");
        let all = said.all();
        assert!(all.contains("FAIL  clippy: the golden differs"), "{all}");
        assert!(
            all.contains(&format!("{name}  handed to no job: ")),
            "{all}"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.root().join("ci/golden.txt")).expect("read"),
            "kept\n",
            "{name}={value:?}"
        );
    }
}

/// Verifies: REQ-CI-601. Technique: partition (an input, a writer mode,
/// another variable of the project's own). Oracle: specification (the
/// driver's list of inputs, `atomos_ci::inputs::INPUTS`).
/// A job's variables of the project's own are exactly the caller's inputs
/// and what the driver hands every job itself; the plan says each of the
/// caller's.
#[test]
fn a_job_is_handed_the_caller_s_inputs_and_the_driver_s_own_and_nothing_else() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("LISTS", "clippy")]);
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("ATOMOS_PROPTEST_CASES", "16"),
            ("ATOMOS_CACHE_SIZE", "80GB"),
            ("ATOMOS_BLESS", "1"),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    // The advisories' copy is the driver's own too, handed where the
    // machine holds a current one (`atomos_ci::snapshot`, whose own tests
    // hold it): left out here, as a machine has it or not.
    let own: Vec<&str> = all
        .lines()
        .find_map(|line| line.strip_prefix("the job's own: "))
        .unwrap_or_else(|| panic!("the job's own variables said: {all}"))
        .split_whitespace()
        .filter(|name| *name != "ATOMOS_CI_ADVISORY_DB")
        .collect();
    assert_eq!(
        own,
        [
            "ATOMOS_CI_DRIVER",
            "ATOMOS_CI_HISTORY",
            "ATOMOS_CI_JOB_CORES",
            "ATOMOS_CI_KEPT",
            "ATOMOS_CI_RECORDS",
            "ATOMOS_CI_RUN",
            "ATOMOS_CI_SKIPS",
            "ATOMOS_CI_STRICT",
            "ATOMOS_CI_TIER",
            "ATOMOS_FIXTURE_DIRTY",
            "ATOMOS_FIXTURE_REVISION",
            "ATOMOS_PROPTEST_CASES"
        ],
        "{all}"
    );
    for line in [
        "ATOMOS_PROPTEST_CASES=16  how many cases each property test tries in a stage of \
         ci/legacy.sh (default: 256)",
        "set for a machine given more time, or less, for the property tests",
        "ATOMOS_BLESS  handed to no job: a test it reaches would write its golden and pass",
        "ATOMOS_CACHE_SIZE  handed to no job: no input of a run's",
    ] {
        assert!(all.contains(line), "{line}: {all}");
    }
}

/// Verifies: REQ-CI-601. Technique: state transition (the list of gaps
/// written by the one command that writes it, refused with anything a gate
/// runs). Oracle: specification (the brief's "a person's explicit command
/// outside the gate").
#[test]
fn the_list_of_gaps_is_written_by_the_coverage_stage_named_alone_and_by_no_gate() {
    let fixture = Fixture::new(TOOLS);
    fixture.write("ci/golden.txt", "kept\n");
    fixture.told(&[("JUDGES", "coverage")]);
    let plan = fixture.xtask(&["ci", "--plan", "coverage", "--write-gaps"], &[]);
    assert_eq!(plan.code, Some(0), "{plan:?}");
    assert!(
        plan.output
            .contains("ATOMOS_COVERAGE_GAPS=write bash ci/legacy.sh coverage"),
        "{plan:?}"
    );
    let said = fixture.xtask(&["ci", "coverage", "--write-gaps"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.root().join("ci/golden.txt")).expect("read"),
        "made\n"
    );
    for refused in [
        &["ci", "--write-gaps", "--tier", "feature"][..],
        &["ci", "--write-gaps", "--tier", "feature", "coverage"],
        &["ci", "--write-gaps", "coverage", "deps"],
        &["ci", "--write-gaps"],
        &["ci", "commit", "message", "--write-gaps"],
    ] {
        let said = fixture.xtask(refused, &[]);
        assert_eq!(said.code, Some(3), "{refused:?}: {said:?}");
        assert!(
            said.errors.contains(
                "--write-gaps writes the list of gaps from the coverage stage named alone"
            ),
            "{said:?}"
        );
    }
}

#[test]
fn a_failure_ends_in_one_and_names_how_to_run_it_again_alone() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    fixture.told(&[("FAIL", "clippy")]);
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(all.contains("FAIL  clippy: as the test asked"), "{all}");
    assert!(
        all.contains("the pipeline failed at clippy/legacy: it ended with status 1"),
        "{all}"
    );
    assert!(
        all.contains("rerun it alone with: cargo xtask ci clippy"),
        "{all}"
    );
    assert!(fixture.kept().contains(&row("feature", "failed", "clippy")));
}

/// Verifies: REQ-CI-23. Technique: partition. Oracle: specification.
/// §9: the commit-msg hook judges the message it is handed, in form and out of
/// it, and the run states no revision, which a commit not yet made has none of
/// (decision 0068).
#[test]
fn the_commit_hook_s_message_is_the_commit_stage_s_and_no_revision_is_stated() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("NO_REVISION", "1")]);
    fixture.write("message", "feat(ci): a message in form\n\nWhy it is.\n");
    let said = fixture.xtask(&["ci", "commit", "message"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("message", "Added a thing\n");
    let said = fixture.xtask(&["ci", "commit", "message"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("message: subject is not a Conventional Commit (\u{a7}9)"),
        "{said:?}"
    );
    assert!(
        said.all()
            .contains("the pipeline failed at commit/messages"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-26. Technique: partition. Oracle: specification.
/// The invalid class, a base that names no commit, given to the run reaches
/// each of the driver's jobs that judge a block -- the commit messages, the
/// secrets scan -- which compares with it and fails, rather than with a
/// base of its own.
#[test]
fn the_base_a_run_is_given_reaches_the_jobs_that_judge_a_block() {
    let fixture = Fixture::new(TOOLS);
    // Two commits, the history both jobs read.
    fixture.conformant();
    let nowhere = [(atomos_ci::repository::BASE, "nowhere")];
    let said = fixture.xtask(&["ci", "commit"], &nowhere);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("the commits of nowhere..HEAD could not be listed"),
        "{said:?}"
    );
    let said = fixture.xtask(&["ci", "secrets"], &nowhere);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("secrets: nowhere names no commit"),
        "{said:?}"
    );
}

#[test]
fn a_misused_command_line_ends_in_three() {
    let fixture = Fixture::new(TOOLS);
    for arguments in [
        &["ci", "lnt"][..],
        &["ci", "--fast"],
        &["ci", "format", "secrts"],
        &["ci", "--tier"],
        &[],
        &["deploy"],
        &["judge"],
        &["conservation", "run", "lcov"],
        &["shares", "shares"],
        &["setup", "--now"],
        &["job"],
        &["job", "lint/legacy"],
        &["job", "lint"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains("usage: cargo xtask <task>"),
            "{said:?}"
        );
    }
    let said = fixture.xtask(&["help"], &[]);
    assert_eq!(said.code, Some(0));
    assert!(
        said.output.contains("exit: 0 all ran and passed"),
        "{said:?}"
    );
}

#[test]
fn the_list_says_each_stage_and_its_tiers() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["ci", "--list"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .starts_with("stages, in execution order, and the tiers that run them:\n")
    );
    assert!(
        said.output.contains("  contract     feature release\n"),
        "{}",
        said.output
    );
    assert!(
        said.output
            .contains("  fuzz         none: the router's VM runs it, by its name\n")
    );
}

#[test]
fn the_plan_is_said_and_nothing_started() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(
        &["ci", "--plan", "--strict", "--tier", "feature"],
        &[("ATOMOS_CI_CORES", "8")],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    // The memory is the machine's that runs the test: said, and left out
    // of the golden file. The planner's own tests hold the sizes on 8 and
    // 64 cores (crates/atomos-ci/tests/plan.rs).
    let mut lines: Vec<String> = said.output.lines().map(str::to_owned).collect();
    assert!(
        lines[1].starts_with("on 8 cores and ") && lines[1].ends_with(" kept for the machine"),
        "{}",
        lines[1]
    );
    lines[1] = "on 8 cores and the machine's memory".to_owned();
    let said = lines.join("\n") + "\n";
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/plan/feature-strict.txt");
    if atomos_testkit::golden::Mode::asked().blesses() {
        std::fs::write(&path, &said).expect("the golden file written");
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        kept == said,
        "{} is not what --plan says; write it with ATOMOS_BLESS=1:\n{said}",
        path.display()
    );
    assert!(
        !fixture.directory.path().join("target/ci").exists(),
        "nothing ran"
    );
    assert_eq!(fixture.kept(), []);
}

#[test]
fn a_machine_that_lacks_a_tool_starts_no_job_and_names_it() {
    let fixture = Fixture::new(&format!(
        "{TOOLS}cargo\tatomos-no-such-tool\t1.0.0\tcontract\tnothing\n"
    ));
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("this machine lacks 1 thing(s) the run needs, so it starts no job"),
        "{all}"
    );
    assert!(
        all.contains("cargo atomos-no-such-tool 1.0.0: not found along PATH"),
        "{all}"
    );
    assert!(all.contains("cargo xtask setup"), "{all}");
    assert!(!all.contains("== "), "no stage ran: {all}");
    // A stage that needs nothing of it runs.
    assert_eq!(fixture.xtask(&["ci", "clippy"], &[]).code, Some(0));
    // The setup says the same, and with --check installs nothing.
    let said = fixture.xtask(&["setup", "--check"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("atomos-no-such-tool"), "{said:?}");
    let ready = Fixture::new(TOOLS);
    for arguments in [&["setup", "--check"][..], &["setup"]] {
        let said = ready.xtask(arguments, &[]);
        assert_eq!(said.code, Some(0), "{said:?}");
        assert!(
            said.all()
                .contains("this machine has everything of ci/tools.tsv a setup can give"),
            "{said:?}"
        );
    }
}

/// A case of a run that cannot start: what the stand-ins are told, what
/// the driver's environment says, and why the run ends before any job.
type Unstarted<'a> = (&'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)], &'a str);

#[test]
fn what_the_run_cannot_stand_on_ends_it_before_any_job() {
    let fixture = Fixture::new(TOOLS);
    let cases: [Unstarted<'_>; 4] = [
        (
            &[("NO_REVISION", "1")],
            &[],
            "could not be stated (decision 0068): no commit to state",
        ),
        (
            &[],
            &[("ATOMOS_CI_CORES", "none")],
            "ATOMOS_CI_CORES=none is no number of cores",
        ),
        (
            &[],
            &[("ATOMOS_CI_CORES", "0")],
            "ATOMOS_CI_CORES=0 is no number of cores",
        ),
        (
            &[],
            &[("ATOMOS_CI_HISTORY", "/dev/null/history")],
            "the history /dev/null/history could not be written",
        ),
    ];
    for (told, environment, why) in cases {
        fixture.told(told);
        let said = fixture.xtask(&["ci", "clippy"], environment);
        assert_eq!(said.code, Some(1), "{environment:?}: {said:?}");
        assert!(said.errors.contains(why), "{environment:?}: {said:?}");
        assert!(!said.all().contains("== "), "no stage ran: {said:?}");
    }
    let said = fixture.xtask(&["ci", "--plan"], &[("ATOMOS_CI_CORES", "x")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    // No history named, and no home to keep it in.
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env_remove("ATOMOS_CI_HISTORY")
            .env_remove("XDG_STATE_HOME")
            .env_remove("HOME")
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // A build directory that is a file: no run's directory in it.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env("CARGO_TARGET_DIR", &file)
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("Not a directory"), "{said:?}");
    // A run lock that is no file: the build directories cannot be held
    // against a sweep (REQ-CI-36).
    let lock = fixture.root().join("target/.atomos-run-lock");
    std::fs::remove_file(&lock).expect("a run made it");
    std::fs::create_dir(&lock).expect("made");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(
            "the build directories could not be held for the run: target/.atomos-run-lock could not be opened and locked: "
        ),
        "{said:?}"
    );
    std::fs::remove_dir(&lock).expect("removed");
    // A list of tools out of its form.
    fixture.write("ci/tools.tsv", "package\tgit\n");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("ci/tools.tsv, line 1"), "{said:?}");
}

#[test]
fn outside_a_repository_nothing_is_planned() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for arguments in [
        &["ci", "clippy"][..],
        &["ci", "--plan"],
        &["ci", "--fix"],
        &["setup", "--check"],
        &["job", "lint/rules"],
        &["job", "replay/corpus"],
        &["job", "mechanism/password-lists"],
    ] {
        let said = Said::from(
            Run::new(PROGRAM)
                .args(arguments)
                .current_dir(directory.path())
                .env("ATOMOS_CI_HISTORY", directory.path().join("history"))
                // A job of the driver's own told the run it is a job of.
                .env("ATOMOS_CI_TIER", "commit")
                .env("ATOMOS_CI_STRICT", "0")
                .env("ATOMOS_CI_RUN", directory.path().join("run"))
                .timeout(Timeout::Start)
                .output()
                .expect("ran"),
        );
        assert_eq!(said.code, Some(1), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains("Git could not be asked") || said.errors.contains("failed"),
            "{said:?}"
        );
    }
}

#[test]
fn the_judge_says_a_run_s_verdicts_and_replays_a_history() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("times.tsv");
    let rows = (0..6).fold(String::new(), |mut rows, when| {
        let _ = writeln!(rows, "{when}\trelease\tc{when}\t100.0\tok\tt");
        rows
    }) + "6\trelease\tc6\t400.0\tok\tt\n";
    std::fs::write(&history, rows).expect("written");
    let path = history.display().to_string();
    let said = fixture.xtask(&["judge", "--replay", &path, "release"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.output.contains("slow\tc6\tt\t400 s"), "{said:?}");
    assert!(
        said.output.ends_with("1 of 7 runs would have failed\n"),
        "{said:?}"
    );
    let judged = |input: &[u8]| {
        Said::from(
            fixture
                .command(&["judge", &path, "release"])
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    let said = judged(b"t 101 ok\n");
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output.starts_with("t\tok\tok\tits level 100.0 s of 7"),
        "{said:?}"
    );
    let said = judged(b"t 101\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    let said = judged(b"t \xff ok\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the results could not be read"),
        "{said:?}"
    );
    // A history that cannot be read.
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["judge", "--replay", &directory, "release"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

/// A judge's history of six runs of the tests `t` and `missing`, 100 s
/// each, its history of phases -- `t`'s build 50 s, start 40 s and the rest
/// 10 s -- and the run's records: `t`'s, as the test harness writes one --
/// the test's own track, a span a phase, the test whole, and a program's
/// track, which is no phase of the test's -- `unread`'s, which is no
/// timeline, and `directory`'s, a directory in its timeline's place. The history's, the phases' and the records' paths.
fn judged_run(fixture: &Fixture) -> (String, PathBuf, String) {
    let history = fixture.directory.path().join("acceptance.tsv");
    let phases = fixture.directory.path().join("phases.tsv");
    let mut times = String::new();
    let mut kept = String::new();
    for when in 0..6 {
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tt");
        let _ = writeln!(times, "{when}\trelease\tc{when}\t100.0\tok\tmissing");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t50.0\tok\tt/build");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t40.0\tok\tt/start");
        let _ = writeln!(kept, "{when}\trelease\tc{when}\t10.0\tok\tt/other");
    }
    std::fs::write(&history, &times).expect("written");
    std::fs::write(&phases, &kept).expect("written");
    let records = fixture.directory.path().join("records");
    std::fs::create_dir_all(records.join("t")).expect("made");
    std::fs::write(
        records.join("t/timeline.json"),
        "[\n{\"args\":{\"name\":\"t\"},\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":1,\"tid\":1},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"build\",\"dur\":300000000,\"name\":\"1 atomos build\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":0},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"start\",\"dur\":45000000,\"name\":\"start 1 of the machine\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":300000000},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"Build gw01\"},\"cat\":\"step\",\"dur\":290000000,\"name\":\"Build OpenZFS\",\"ph\":\"X\",\"pid\":2,\"tid\":1,\"ts\":0},\n\
         {\"args\":{\"outcome\":\"ran\",\"route\":\"t\"},\"cat\":\"route\",\"dur\":345000000,\"name\":\"t\",\"ph\":\"X\",\"pid\":1,\"tid\":1,\"ts\":0}",
    )
    .expect("written");
    std::fs::create_dir_all(records.join("unread")).expect("made");
    std::fs::write(records.join("unread/timeline.json"), "[\n{").expect("written");
    std::fs::create_dir_all(records.join("directory/timeline.json")).expect("made");
    (
        history.display().to_string(),
        phases,
        records.display().to_string(),
    )
}

/// What the judge said, asked with `arguments` and the results `input`,
/// the commit `commit` stated or none.
fn judged_by(fixture: &Fixture, arguments: &[&str], input: &[u8], commit: Option<&str>) -> Said {
    let run = fixture.command(arguments).current_dir(fixture.root());
    let run = match commit {
        Some(commit) => run.env("ATOMOS_COMMIT", commit),
        None => run.env_remove("ATOMOS_COMMIT"),
    };
    Said::from(run.stdin(input).output().expect("ran"))
}

// Requirement: roadmap M0.268 -- a test the judge calls slow is said with
// the phase of it that grew, by the test's record in the run's evidence,
// and each test's phases are kept for the runs after it.
// Technique: example of a phase made slower (the build, its level 50 s,
// taking 300 s), partition of records (one there, one missing) and of the
// commit (stated, none). Oracle: the judge's rule -- the phase most
// seconds above its own level named, with both -- and the history's form
// of a row.
#[test]
fn the_judge_names_the_phase_that_grew_and_keeps_every_test_s_phases() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let asked = ["judge", &path, "release", &records, &phases_file];
    let commit = Some("0123456789abcdef0123456789abcdef01234567");
    // The test took 5 s more than its record holds: its phases add up to
    // its time with the rest kept as its own phase.
    let said = judged_by(&fixture, &asked, b"t 350 ok\nmissing 400 ok\n", commit);
    assert_eq!(said.code, Some(0), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert!(
        lines[0].starts_with("t\tslow\tslow\t")
            && lines[0].ends_with(
                "; the phase that grew the most: build, 300.0 s against its level 50.0 s"
            ),
        "{said:?}"
    );
    assert!(
        lines[1].ends_with("; it kept no record"),
        "a test that kept no record: {said:?}"
    );
    let rows = std::fs::read_to_string(&phases).expect("kept");
    let added: Vec<&str> = rows.lines().skip(18).collect();
    assert_eq!(
        added
            .iter()
            .map(|row| row.split_once('\t').map_or(*row, |(_, rest)| rest))
            .collect::<Vec<_>>(),
        [
            "release\t0123456789\t300.0\tslow\tt/build",
            "release\t0123456789\t45.0\tslow\tt/start",
            "release\t0123456789\t5.0\tslow\tt/unrecorded"
        ]
    );
    // Without a commit stated, kept as the stage keeps a time without one.
    let said = judged_by(&fixture, &asked, b"t 345 ok\n", None);
    assert_eq!(said.code, Some(0), "{said:?}");
    let rows = std::fs::read_to_string(&phases).expect("kept");
    assert!(
        rows.lines()
            .last()
            .is_some_and(|row| row.ends_with("\trelease\t-\t45.0\tslow\tt/start")),
        "{rows}"
    );
}

// Requirement: roadmap M0.268, §6a -- nothing silent: a record that cannot
// be read is said beside its test, which is judged by its time alone; a
// judge that cannot read the history of phases, or keep the phases, fails
// and says which. Technique: fault injection and partition of command
// lines. Oracle: the driver's exit codes (1 a failure, 3 a misused command
// line).
#[test]
fn a_record_that_cannot_be_read_is_said_and_unkept_phases_fail_the_judge() {
    let fixture = Fixture::new(TOOLS);
    let (path, phases, records) = judged_run(&fixture);
    let phases_file = phases.display().to_string();
    let asked = ["judge", &path, "release", &records, &phases_file];
    let said = judged_by(&fixture, &asked, b"unread 100 ok\n", None);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("unread: its record ")
            && said
                .errors
                .contains("unread/timeline.json could not be read"),
        "{said:?}"
    );
    assert!(said.output.starts_with("unread\tnew\tok\t"), "{said:?}");
    // A record that is no file: said as well, by what the system said.
    let said = judged_by(&fixture, &asked, b"directory 100 ok\n", None);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("directory: its record ")
            && said
                .errors
                .contains("directory/timeline.json could not be read"),
        "{said:?}"
    );
    // A line that is no test and its seconds: the judge's to refuse.
    let said = judged_by(&fixture, &asked, b"t\n", None);
    assert_eq!(said.code, Some(1), "{said:?}");
    // Records without the history of their phases is no command line.
    let said = judged_by(
        &fixture,
        &["judge", &path, "release", &records],
        b"t 100 ok\n",
        None,
    );
    assert_eq!(said.code, Some(3), "{said:?}");
    // A history of phases that cannot be read: a directory.
    let said = judged_by(
        &fixture,
        &["judge", &path, "release", &records, &records],
        b"t 100 ok\n",
        None,
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // One that cannot be written.
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o444)).expect("set");
        let said = judged_by(&fixture, &asked, b"t 345 ok\n", None);
        std::fs::set_permissions(&phases, std::fs::Permissions::from_mode(0o644)).expect("set");
        assert_eq!(said.code, Some(1), "{said:?}");
        assert!(said.errors.contains("phases.tsv"), "{said:?}");
    }
}

// Requirement: decision 0144's point 4 held by one rule (decision 0200):
// the shell script's test steps and acceptance tests ask the driver for
// their deadlines, a line a name, as `deadlines_of` printed them.
// Technique: partition (measured, never measured, a misused command line,
// a history and names that cannot be read). Oracle: the decision's text
// and the script's form of the answer.
#[test]
fn the_script_s_deadlines_are_drawn_by_the_driver_s_one_rule() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("steps.tsv");
    std::fs::write(
        &history,
        b"1\tfeature\tc1\t200.0\tok\tt\n2\tfeature\tc2\t900.0\tfailed\tt\n\
          3\tfeature\tc3\t100.0\tok\t\xff\n4\tfeature\tc4\t400.0\tok\t\xfe\n",
    )
    .expect("written");
    let path = history.display().to_string();
    let answered = |arguments: &[&str], names: &[u8]| {
        fixture
            .command(&[&["deadlines"], arguments].concat())
            .current_dir(fixture.root())
            .stdin(names)
            .output()
            .expect("ran")
    };
    let asked = |arguments: &[&str], names: &[u8]| Said::from(answered(arguments, names));
    let said = asked(
        &[&path, "feature", "300", "1800", "ok hung"],
        b"t\nnever measured\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "600\tt\n1800\tnever measured\n");
    for misused in [
        &[path.as_str(), "feature", "300"][..],
        &[path.as_str(), "feature", "five minutes", "1800", "ok"][..],
    ] {
        let said = asked(misused, b"t\n");
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.output.is_empty(), "{said:?}");
    }
    let directory = fixture.directory.path().display().to_string();
    let said = asked(&[&directory, "feature", "300", "1800", "ok"], b"t\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A name that is no UTF-8 is matched and answered by its bytes, as
    // awk matched and printed it: two such names stay two, each drawn
    // from its own runs and said as it was asked.
    let raw = answered(
        &[&path, "feature", "300", "1800", "ok"],
        b"\xff\n\xfe\n\xfd\n",
    );
    assert_eq!(raw.status.code(), Some(0), "{raw:?}");
    assert_eq!(raw.stdout, b"300\t\xff\n1200\t\xfe\n1800\t\xfd\n");
    // Names that cannot be read: a directory for standard input.
    let unread = atomos_testkit::run::command(PROGRAM)
        .args(["deadlines", &path, "feature", "300", "1800", "ok"])
        .current_dir(fixture.root())
        .stdin(std::fs::File::open(fixture.directory.path()).expect("opened"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        atomos_testkit::run::ended(&unread, Timeout::Answer).expect("waited"),
        "it never ended"
    );
    let said = Said::from(unread.wait_with_output().expect("reaped"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the names could not be read"),
        "{said:?}"
    );
}

// Requirement: measurement 0194's replay a command (roadmap): a
// machine's stage history replayed against the deadlines the driver holds
// its jobs to, failing where one would have ended a run that passed.
// Technique: partition (bounds that hold, a passing run they would have
// ended, no history named, one that cannot be read). Oracle: the rule
// worked by hand, and the exit codes the task documents.
#[test]
fn a_stage_history_is_replayed_against_the_jobs_deadlines() {
    let fixture = Fixture::new(TOOLS);
    let healthy = fixture.directory.path().join("healthy.tsv");
    let slowed = fixture.directory.path().join("slowed.tsv");
    let fast = "1\tcommit\tc1\t10.0\tok\tlint\n".repeat(5);
    std::fs::write(&healthy, &fast).expect("written");
    std::fs::write(&slowed, format!("{fast}2\tcommit\tc2\t400.0\tok\tlint\n")).expect("written");
    let (healthy, slowed) = (healthy.display().to_string(), slowed.display().to_string());
    let said = fixture.xtask(&["deadlines", "--replay", &healthy], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        format!(
            "{healthy}\n5 stage runs replayed, 0 past their deadline, 0 of them passed\n\
             room\tlint\t30.00\n"
        )
    );
    let said = fixture.xtask(&["deadlines", "--replay", &healthy, &slowed], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("ended\tcommit\tlint\t400.0 s\t300 s\tok\n"),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("would have ended 1 run(s) that passed"),
        "{said:?}"
    );
    let said = fixture.xtask(&["deadlines", "--replay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["deadlines", "--replay", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

#[test]
fn the_control_groups_of_a_run_are_the_driver_s_task() {
    // A test's groups in a run's tree, ended: its processes killed, the
    // groups empty. The tree is a stand-in's, the kernel's own unreached.
    let fixture = Fixture::new(TOOLS);
    let scope = fixture.directory.path().join("atomos-acceptance-7-1.scope");
    for group in ["tests/a_test", "builds/a_test"] {
        std::fs::create_dir_all(scope.join(group)).expect("made");
        std::fs::write(scope.join(group).join("cgroup.events"), "populated 0\n").expect("written");
    }
    let place = scope.display().to_string();
    let said = fixture.xtask(&["control-groups", "end", &place, "a_test"], &[]);
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let killed = std::fs::read_to_string(scope.join("tests/a_test/cgroup.kill")).expect("written");
    assert_eq!(killed, "1");
    let said = fixture.xtask(&["control-groups", "end", &place, "another_test"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be written"), "{said:?}");
    let said = fixture.xtask(&["control-groups", "lay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors.contains("control-groups takes lay <shell>"),
        "{said:?}"
    );
}

#[test]
fn the_conservation_task_says_what_it_set_apart_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // A run with no program and no profile: nothing to evaluate, and no
    // tool started.
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(run.join("debug")).expect("made");
    let out = fixture.directory.path().join("lcov.info.apart");
    let (run, out) = (run.display().to_string(), out.display().to_string());
    let said = fixture.xtask(&["conservation", &run, &out, "/nonexistent/tools"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        "0 profile(s) evaluated alone: 0 of a process that ended inside a call, a region below zero, set apart\n"
    );
    assert_eq!(std::fs::read_to_string(&out).expect("written"), "");
    let missing = format!("{run}-none");
    let said = fixture.xtask(&["conservation", &missing, &out, "/nonexistent/tools"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("could not be read, made or moved"),
        "{said:?}"
    );
}

#[test]
fn the_shares_task_says_how_many_records_it_read_or_why_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    // No share: no record, and debugfs never started.
    let shares = fixture.directory.path().join("shares");
    let run = fixture.directory.path().join("measured");
    std::fs::create_dir_all(&shares).expect("made");
    let (listed, run) = (shares.display().to_string(), run.display().to_string());
    let said = fixture.xtask(&["shares", &listed, &run], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "0 record(s) read off the machines' shares\n");
    // Shares that are a file, not a directory.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let file = file.display().to_string();
    let said = fixture.xtask(&["shares", &file, &run], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("could not be read, written or removed"),
        "{said:?}"
    );
}

#[test]
fn the_manual_s_tasks_are_handed_to_their_own_program() {
    let fixture = Fixture::new(TOOLS);
    // Outside the workspace cargo finds no such package: its status is the
    // task's.
    let said = fixture.xtask(&["manual", "check"], &[]);
    assert_eq!(said.code, Some(101), "{said:?}");
    for task in ["oracles", "wayland"] {
        let said = fixture.xtask(&[task], &[("CARGO", "/nonexistent/cargo")]);
        assert_eq!(said.code, Some(1), "{task}: {said:?}");
        assert!(
            said.errors.contains("/nonexistent/cargo"),
            "{task}: {said:?}"
        );
    }
}

/// Until the process `pid` has ended -- a zombie, reaped, or gone before
/// it was asked -- within [`Timeout::Start`], as its pidfd says it
/// (`atomos_testkit::processes::ended_within`).
fn gone(what: &str, pid: &str) {
    let pid: u32 = pid
        .parse()
        .unwrap_or_else(|_| panic!("{what}: no process ID: {pid}"));
    assert_eq!(
        atomos_testkit::processes::ended_within(pid, Timeout::Start.duration()),
        Ok(true),
        "{what}, not within Timeout::Start"
    );
}

/// Whether `holds` holds within [`Timeout::Start`], looked at every 20 ms:
/// `what` said where it does not.
fn until(what: &str, holds: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Start.duration();
    while !holds() {
        assert!(
            Instant::now() < deadline,
            "{what}, not within Timeout::Start"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a state looked at every 20 ms -- the driver's own jobs' logs written, the lock held, the run's history made; the event it should wait on instead: each one's own -- the logs' IN_CLOSE_WRITE in the run's directory, the lock taken by the test itself, the history's IN_CREATE"
        )]
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// How a test ends the reaper [`sleeping`] starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reaper {
    /// Through a signal it hands on, or its driver's end: measured.
    Ends,
    /// Killed outright while it loops in `reaping`, so it is not measured.
    ///
    /// LLVM derives a region's count from other counters, which is exact
    /// only for a process that leaves each function it entered. A reaper
    /// killed in its loop never leaves `reaping`. Summed with the other
    /// runs, its profile takes one from the orphan arm, which the orphan
    /// test of atomos-ci reaches once, and adds one to the driver's end,
    /// which it never reached (measurement 0210, section 5). So its
    /// profile, and that of the driver, which inherits the variable, goes
    /// into the fixture's own directory and is deleted with it. That can
    /// only lose coverage, never claim it. The coverage stage's merge in
    /// 00-coveragemerge, which no killed process can skew, removes this.
    KilledOutright,
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`, what it says written to
/// `said`, its reaper to be ended as `reaper` says: the reaper started,
/// once the stage runs, and the stage's process and its child.
fn sleeping(
    fixture: &Fixture,
    deaf: bool,
    reaper: Reaper,
    said: &std::path::Path,
) -> (std::process::Child, [String; 2]) {
    fixture.audited();
    let pids = fixture.directory.path().join("pids");
    let history = fixture.history();
    let mut environment: Vec<(&str, &std::ffi::OsStr)> = vec![
        ("ATOMOS_CI_HISTORY", history.as_os_str()),
        ("ATOMOS_CI_CORES", "4".as_ref()),
    ];
    let pids_said = pids.display().to_string();
    let deafness = if deaf { "1" } else { "" };
    fixture.told(&[
        ("SLEEP", "contract"),
        ("PIDS", &pids_said),
        ("DEAF", deafness),
    ]);
    let unmeasured = fixture.directory.path().join("unmeasured-%p-%m%c.profraw");
    if reaper == Reaper::KilledOutright && std::env::var_os("LLVM_PROFILE_FILE").is_some() {
        environment.push(("LLVM_PROFILE_FILE", unmeasured.as_os_str()));
    }
    atomos_testkit::told::pipe(&pids);
    let driver = signalled(fixture, &["ci", "clippy", "contract"], &environment, said);
    let read = atomos_testkit::told::told("the stage sleeps", &pids, Timeout::Start);
    // The stage's jobs of the driver's own beside it ended, each log
    // written whole as its job ends: a stage is kept only once each of its
    // jobs ended, and one asked to end is not.
    let runs = fixture.directory.path().join("target/ci");
    until("the driver's own jobs ended", || {
        std::fs::read_dir(&runs)
            .into_iter()
            .flatten()
            .flatten()
            .any(|run| {
                [
                    "contract-cryptography.log",
                    "contract-toolchain.log",
                    "contract-suites.log",
                ]
                .iter()
                .all(|log| std::fs::metadata(run.path().join(log)).is_ok_and(|log| log.len() > 0))
            })
    });
    let [stage, child]: [String; 2] = read
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .try_into()
        .expect("two process IDs");
    // The job's program has no signal blocked that the driver noted: a
    // blocked signal is passed on to every child, and `SIGTERM` would
    // never reach the job.
    let blocked = std::fs::read_to_string(format!("{}.blocked", pids.display())).expect("read");
    let mask =
        u64::from_str_radix(blocked.trim_start_matches("SigBlk:").trim(), 16).expect("a mask");
    assert_eq!(mask & (1 << (SIGTERM - 1)), 0, "{blocked}");
    (driver, [stage, child])
}

/// The driver started on `fixture` with `arguments` and `environment`, its
/// build directory the fixture's, what it says written to `said` -- a
/// program to be sent a signal, in a group of its own, as a shell's job
/// has: what a test sends that group reaches nothing of the test's. Waited
/// for by [`status_of`].
fn signalled(
    fixture: &Fixture,
    arguments: &[&str],
    environment: &[(&str, &std::ffi::OsStr)],
    said: &std::path::Path,
) -> std::process::Child {
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .args(arguments)
        .current_dir(fixture.root())
        .env_remove(atomos_ci::repository::BASE)
        .envs(fixture.toolchain())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(said).expect("made"))
        .stderr(std::fs::File::create(said.with_extension("errors")).expect("made"));
    for (name, value) in environment {
        command.env(name, value);
    }
    command.spawn().expect("the driver started")
}

/// `signal` sent to the process `pid`.
fn send(signal: &str, pid: &str) {
    let killed = atomos_testkit::run::command("kill")
        .args([signal, pid])
        .status()
        .expect("kill ran");
    assert!(killed.success(), "kill {signal} {pid}");
}

/// The reaper's status, its end waited for on its own time and it killed
/// where it overran (§5d rule 35): driven while it runs, so no Run.
fn status_of(mut reaper: std::process::Child) -> std::process::ExitStatus {
    let ended = atomos_testkit::run::ended(&reaper, Timeout::Answer).expect("waited for");
    assert!(ended, "the reaper did not end within Timeout::Answer");
    reaper.wait().expect("its status")
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`; ended by `SIGTERM` to the process
/// a person started once the stage runs. Its status, and the stage's
/// process and its child.
fn ended_while_running(fixture: &Fixture, deaf: bool) -> (std::process::ExitStatus, [String; 2]) {
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(fixture, deaf, Reaper::Ends, &said);
    send("-TERM", &reaper.id().to_string());
    (status_of(reaper), pids)
}

/// The children of the process `pid`, as the kernel lists them.
fn children(pid: u32) -> Vec<String> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_driver_killed_outright_leaves_no_job_behind() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, pids) = sleeping(&fixture, deaf, Reaper::Ends, &said);
        // The reaper's one child is the driver.
        let driver = children(reaper.id());
        assert_eq!(driver.len(), 1, "{driver:?}");
        send("-KILL", &driver[0]);
        let status = status_of(reaper);
        assert_eq!(status.code(), Some(128 + 9), "deaf: {deaf}");
        for pid in &pids {
            gone("the stage's group is gone", pid);
        }
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        // The stage's shell at least.
        assert!(
            errors.contains("the driver was ended by signal 9; ")
                && errors.contains(" process(es) it left were ended")
                && !errors.contains("; 0 process(es)"),
            "deaf: {deaf}: {errors}"
        );
    }
}

#[test]
fn a_reaper_killed_outright_ends_the_run_through_its_driver() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(&fixture, false, Reaper::KilledOutright, &said);
    let driver = children(reaper.id());
    assert_eq!(driver.len(), 1, "{driver:?}");
    send("-KILL", &reaper.id().to_string());
    assert_eq!(status_of(reaper).code(), None, "killed");
    // The driver heard its reaper's end as SIGTERM, and ended its jobs
    // and itself.
    for pid in pids.iter().chain(&driver) {
        gone("the run is gone", pid);
    }
}

#[test]
fn what_a_passing_run_left_is_ended_and_said() {
    let fixture = Fixture::new(TOOLS);
    let pids = fixture.directory.path().join("pids");
    let pids_said = pids.display().to_string();
    fixture.told(&[("LEAK", "clippy"), ("PIDS", &pids_said)]);
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors
            .contains("1 process(es) the driver left were ended: sleep ("),
        "{said:?}"
    );
    let daemon = std::fs::read_to_string(&pids).expect("read");
    assert!(
        said.errors
            .contains(&format!("sleep ({}: sleep 600)", daemon.trim())),
        "named by its ID: {said:?}"
    );
    gone("the daemon is gone", daemon.trim());
}

#[test]
fn a_kill_to_the_reaper_s_group_ends_the_run_through_its_driver() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, pids) = sleeping(&fixture, deaf, Reaper::KilledOutright, &said);
        let driver = children(reaper.id());
        assert_eq!(driver.len(), 1, "{driver:?}");
        // As `timeout -k` or a shell's `kill -9 -<group>` ends a run: the
        // reaper's whole group at once.
        let group = format!("-{}", reaper.id());
        let killed = atomos_testkit::run::command("kill")
            .args(["-KILL", "--", &group])
            .status()
            .expect("kill ran");
        assert!(killed.success(), "kill -KILL -- {group}");
        assert_eq!(status_of(reaper).code(), None, "killed");
        // The driver leads a group of its own, which the signal did not
        // reach: it heard its reaper's end, and ended its jobs and itself.
        for pid in pids.iter().chain(&driver) {
            gone("the run is gone", pid);
        }
    }
}

#[test]
fn a_job_ended_by_a_signal_the_driver_did_not_send_fails_the_run() {
    for signal in ["-KILL", "-TERM"] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, [stage, _]) = sleeping(&fixture, false, Reaper::Ends, &said);
        send(signal, &stage);
        assert_eq!(status_of(reaper).code(), Some(1), "{signal}");
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        let number = if signal == "-KILL" { 9 } else { 15 };
        assert!(
            errors.contains(&format!(
                "the pipeline failed at contract/legacy: it was ended by signal {number}, which the driver did not send"
            )),
            "{signal}: {errors}"
        );
        assert!(
            fixture
                .kept()
                .contains(&row("feature", "failed", "contract")),
            "{signal}: {:?}",
            fixture.kept()
        );
    }
}

/// Verifies: REQ-CI-36. Technique: state-transition. Oracle: specification.
/// A signal while the sweep waits for a build's lock, or while the run waits
/// for a sweep's hold of the run lock, ends the run at once.
#[test]
fn a_signal_in_the_sweep_or_the_hold_ends_the_run_at_once() {
    for (stages, held) in [
        (&[][..], "target/debug/.cargo-lock"),
        (&["clippy"][..], "target/.atomos-run-lock"),
    ] {
        let fixture = Fixture::new(TOOLS);
        // A build holds the profile directory, a sweep the run lock: each
        // by flock(1), until the test ends it.
        let lock = fixture.root().join(held);
        std::fs::create_dir_all(lock.parent().expect("a directory")).expect("made");
        std::fs::write(&lock, "").expect("written");
        let mut holder = atomos_testkit::run::command("flock")
            .arg("--exclusive")
            .arg(&lock)
            .args(["sleep", "600"])
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("the holder started");
        until("the lock is held", || {
            std::fs::read_to_string("/proc/locks").is_ok_and(|locks| {
                let inode =
                    std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).expect("there"));
                locks
                    .lines()
                    .any(|line| line.contains(&format!(":{inode} ")))
            })
        });
        let mut command = atomos_testkit::run::command(PROGRAM);
        command
            .arg("ci")
            .args(stages)
            .current_dir(fixture.root())
            .env("ATOMOS_CI_HISTORY", fixture.history())
            .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut reaper = command.spawn().expect("the driver started");
        // The history is made before the sweep and the hold, which then
        // wait on the lock held.
        until("the run has begun", || fixture.history().is_dir());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the sweep or the hold given 300 ms to try the lock the test's holder holds; the event it should wait on instead: the driver's open of the lock for each try, IN_OPEN on the lock file, which atomos-syscall's watch flags do not name yet"
        )]
        std::thread::sleep(Duration::from_millis(300));
        let asked = Instant::now();
        send("-TERM", &reaper.id().to_string());
        let errors = reaper.stderr.take().expect("its errors");
        let status = status_of(reaper);
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(status.code(), Some(128 + 15), "{held}");
        // At once: within the grace a program of the driver's own is given,
        // not after the minute a sweep waits for a build, nor the twelve a
        // run waits for a sweep.
        assert!(
            asked.elapsed() < atomos_ci::process::GRACE,
            "{held}: {:?}",
            asked.elapsed()
        );
        let mut said = String::new();
        std::io::Read::read_to_string(&mut { errors }, &mut said).expect("read");
        assert!(said.contains("signal 15"), "{held}: {said}");
    }
}

#[test]
fn a_signal_to_the_driver_ends_every_job_s_group_and_its_status_says_it() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let began = Instant::now();
        let (status, pids) = ended_while_running(&fixture, deaf);
        assert_eq!(status.code(), Some(128 + 15), "deaf: {deaf}");
        for pid in &pids {
            gone("the stage's group is gone", pid);
        }
        assert!(
            began.elapsed() < Timeout::Start.duration(),
            "{:?}",
            began.elapsed()
        );
        // A stage that was ended is no time to keep; one that had passed
        // before the signal is.
        let kept = fixture.kept();
        assert!(
            kept.is_empty() || kept == [row("feature", "ok", "clippy")],
            "deaf: {deaf}: {kept:?}"
        );
    }
}

#[test]
fn a_driver_not_beneath_the_reaper_it_is_told_of_does_not_run() {
    let fixture = Fixture::new(TOOLS);
    // The init process is no driver's reaper.
    let said = fixture.xtask(&["ci", "clippy"], &[("ATOMOS_CI_REAPER", "1")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the run's reaper 1 ended before its driver started; it is not run"),
        "{said:?}"
    );
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

#[test]
fn a_reaper_that_cannot_find_its_own_program_says_so() {
    let fixture = Fixture::new(TOOLS);
    // In a mount namespace of the test's own, /proc covered: the reaper
    // cannot read which program it is, and so which to start as the driver.
    let said: Said = Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs none /proc && exec \"$0\" ci clippy",
            PROGRAM,
        ])
        .current_dir(fixture.root())
        .env("ATOMOS_CI_HISTORY", fixture.history())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .timeout(Timeout::Start)
        .output()
        .expect("ran")
        .into();
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the driver's own program could not be found: "),
        "{said:?}"
    );
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

#[test]
fn a_run_whose_directory_cannot_be_made_starts_no_job() {
    let fixture = Fixture::new(TOOLS);
    let target = fixture.directory.path().join("target");
    std::fs::create_dir_all(&target).expect("made");
    // The runs' directory a link to nothing: no run in it to prune, and
    // none to be made in it.
    std::os::unix::fs::symlink(fixture.directory.path().join("nowhere"), target.join("ci"))
        .expect("linked");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be made"), "{said:?}");
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

/// A test program as libtest lists one with two tests it ignores, each
/// written in its whole listing as any other is: a measurement that asks
/// the world outside the host, in the module `real_world`, and a person's
/// wait, measured by hand. A file beside it,
/// named for it and a fault, makes it fail as that fault says:
/// `.ignored-fails` its `--ignored` listing, `.whole-fails` its whole
/// listing after its first line, `.garbled` the whole listing written as
/// no libtest writes one.
const LISTING_PROGRAM: &str = r#"#!/bin/sh
case "$*" in
    "--list --ignored --format terse")
        [ -e "$0.ignored-fails" ] && exit 101
        echo "real_world::asks_the_real_quad9: test"
        echo "the_desktop_s_time_to_serve: test" ;;
    "--list --format terse")
        [ -e "$0.whole-fails" ] && { echo "routed::serves_its_network: test"; exit 101; }
        [ -e "$0.garbled" ] && { echo "running 3 tests"; exit 0; }
        printf 'routed::serves_its_network: test\nreal_world::asks_the_real_quad9: test\n'
        printf 'sealed::keeps_its_key: test\nthe_desktop_s_time_to_serve: test\n'
        printf 'a_benchmark: bench\n' ;;
    *) echo "unexpected: $*" >&2; exit 64 ;;
esac
"#;

/// `tests_to_run` of the repository's own `ci/legacy.sh`, run with this
/// driver on the program at `program` and `asked` after it: its status and
/// what it said.
fn tests_to_run(program: &std::path::Path, asked: &[&str]) -> Said {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let start = script
        .find("\ntests_to_run() {\n")
        .expect("ci/legacy.sh defines tests_to_run");
    let end = start + script[start..].find("\n}\n").expect("tests_to_run ends");
    let function = &script[start..end + 3];
    Run::new("bash")
        .args(["-c", &format!("{function}tests_to_run \"$@\""), "_"])
        .args([program])
        .args(asked)
        .env("ATOMOS_CI_DRIVER", PROGRAM)
        .timeout(Timeout::Start)
        .output()
        .expect("bash ran")
        .into()
}

/// §5d rule 33, end to end: the tests a stage runs of a test program by
/// their names are those it lists less those it ignores -- an ignored test
/// run by its name without `--ignored` is not run and its program exits
/// 0, which the effect stage took for a pass while it listed with `--list`
/// alone -- and the measurements stage's are the ignored alone, of the
/// module `real_world` where it names it: a person's wait measured by hand
/// on a quiet machine (rule 45) is none of them; a listing that fails
/// fails, rather than run no test.
#[test]
fn a_stage_runs_no_ignored_test_by_its_name_and_the_measurements_stage_the_ignored_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(&program, LISTING_PROGRAM, 0o755);

    let said = tests_to_run(&program, &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output, "routed::serves_its_network\nsealed::keeps_its_key\n",
        "{said:?}"
    );

    let said = tests_to_run(&program, &["--ignored"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output, "real_world::asks_the_real_quad9\nthe_desktop_s_time_to_serve\n",
        "{said:?}"
    );

    // The measurements stage's: the ignored of the module `real_world`,
    // and a module that holds none refused rather than a run of none.
    let said = tests_to_run(&program, &["--ignored", "--module", "real_world"]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "real_world::asks_the_real_quad9\n", "{said:?}");
    let said = tests_to_run(&program, &["--ignored", "--module", "renamed"]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(said.output, "", "{said:?}");

    // Whichever listing fails, or whatever the driver cannot read, the
    // function fails, and its caller runs nothing.
    for fault in ["ignored-fails", "whole-fails", "garbled"] {
        let marker = directory.path().join(format!("qemu-0123.{fault}"));
        std::fs::write(&marker, "").expect("written");
        for asked in [
            &[][..],
            &["--ignored"],
            &["--ignored", "--module", "real_world"],
        ] {
            let said = tests_to_run(&program, asked);
            assert_eq!(said.code, Some(1), "{fault} {asked:?}: {said:?}");
        }
        std::fs::remove_file(&marker).expect("removed");
    }
}

/// The driver's `gating` read as it is misused, and a listing it cannot
/// read refused: no list of tests from what is no program's listing.
#[test]
fn the_driver_s_gating_refuses_what_is_no_listing() {
    let fixture = Fixture::new(TOOLS);
    for arguments in [
        &["gating"][..],
        &["gating", "--ignored"],
        &["gating", "-x", "y", "z"],
        &["gating", "--ignored", "--module"],
        &["gating", "--ignored", "--module", "real_world"],
        &["gating", "--module", "real_world", "ignored"],
        &["gating", "--ignored", "--module", "--x", "ignored"],
        &["gating", "--ignored", "--module", "real_world", "--x"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors
                .contains("gating [--ignored [--module <module>]] <ignored>"),
            "{said:?}"
        );
    }
    let said = fixture.xtask(&["gating", "/nonexistent/atomos-ignored"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the ignored tests could not be read"),
        "{said:?}"
    );
    let ignored = fixture.directory.path().join("ignored");
    std::fs::write(&ignored, "running 2 tests\n").expect("written");
    let path = ignored.display().to_string();
    let said = fixture.xtask(&["gating", &path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("not a line of a test program's terse listing"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    let gated = |arguments: &[&str], input: &[u8]| {
        Said::from(
            fixture
                .command(arguments)
                .current_dir(fixture.root())
                .stdin(input)
                .output()
                .expect("ran"),
        )
    };
    let said = gated(&["gating", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "a\n"),
        "{said:?}"
    );
    let said = gated(&["gating", "--ignored", &path], b"a: test\nb: test\n");
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "b\n"),
        "{said:?}"
    );
    // The ignored of a module alone; a module that holds none refused,
    // naming it.
    std::fs::write(&ignored, "m::b: test\nc: test\n").expect("written");
    let said = gated(
        &["gating", "--ignored", "--module", "m", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!(
        (said.code, said.output.as_str()),
        (Some(0), "m::b\n"),
        "{said:?}"
    );
    let said = gated(
        &["gating", "--ignored", "--module", "gone", &path],
        b"a: test\nm::b: test\nc: test\n",
    );
    assert_eq!((said.code, said.output.as_str()), (Some(1), ""), "{said:?}");
    assert!(
        said.errors
            .contains("no test of the module gone is among those asked for"),
        "{said:?}"
    );
    std::fs::write(&ignored, "b: test\n").expect("written");
    // A program whose every test is ignored has none a stage runs by name.
    let said = gated(&["gating", &path], b"b: test\n");
    assert_eq!((said.code, said.output.as_str()), (Some(0), ""), "{said:?}");
    let said = gated(&["gating", &path], b"a: test\n\xff: test\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the program's tests could not be read"),
        "{said:?}"
    );
}

/// The one acceptance test `ONE_ACCEPTANCE_TEST` of the repository's own
/// `ci/legacy.sh` runs, in no run's control groups, on a program that writes down what it was
/// asked: with `--ignored` handed as its seventh argument, the program is
/// asked for the ignored test it names and keeps what it prints, and
/// without it the test alone -- the measurements stage's runs, and the
/// effect stage's.
#[test]
fn a_measurement_is_run_with_ignored_and_an_acceptance_test_without() {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let start = script
        .find("\nONE_ACCEPTANCE_TEST='")
        .expect("ci/legacy.sh defines ONE_ACCEPTANCE_TEST")
        + "\nONE_ACCEPTANCE_TEST='".len();
    let one = &script[start..start + script[start..].find('\'').expect("its end")];
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let program = directory.path().join("qemu-0123");
    atomos_testkit::executable::write(
        &program,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >\"$0.asked\"\necho 'test result: ok. 1 passed; 0 failed; 0 ignored;'\n",
        0o755,
    );
    let asked = |ignored: &[&str]| {
        let said: Said = Run::new("bash")
            .args(["-c", one, "_"])
            .args([directory.path()])
            .args([&program])
            .args(["real_world::asks"])
            .args([directory.path()])
            .args(["", "60"])
            .args(ignored)
            .timeout(Timeout::Start)
            .output()
            .expect("bash ran")
            .into();
        assert_eq!(said.code, Some(0), "{said:?}");
        let done = std::fs::read_to_string(directory.path().join("real_world::asks.done"))
            .expect("its end written");
        assert!(done.starts_with("0 "), "{done}");
        std::fs::read_to_string(directory.path().join("qemu-0123.asked")).expect("its arguments")
    };
    assert_eq!(
        asked(&["--ignored"]),
        "--exact\nreal_world::asks\n--ignored\n--nocapture\n--test-threads=1\n"
    );
    assert_eq!(asked(&[]), "--exact\nreal_world::asks\n--test-threads=1\n");
    assert_eq!(
        asked(&[""]),
        "--exact\nreal_world::asks\n--test-threads=1\n"
    );
}

/// `cargo xtask continuous` end to end (decision 0059, archreview r6): a
/// campaign recorded in a results directory, the results imported into a
/// checkout by its targets built with the `cargo` the environment names --
/// a find said by status 4, and nothing found the second time -- and a
/// command line out of its form refused with 3, a record that cannot be
/// written with 1.
#[test]
fn the_router_s_finds_are_imported_and_its_campaigns_recorded() {
    let fixture = Fixture::new(TOOLS);
    fixture.write("fuzz/targets/edit.rs", "");
    fixture.write("fuzz/corpus/edit/a", "seed");
    fixture.git(&["add", "."]);
    fixture.git(&[
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "-m",
        "a fixture",
    ]);
    let results = fixture.directory.path().join("results");
    std::fs::create_dir_all(results.join("crashes/edit")).expect("made");
    std::fs::write(results.join("crashes/edit/c1"), "crash one").expect("written");
    let cargo = fixture.directory.path().join("cargo");
    atomos_testkit::executable::write(
        &cargo,
        "#!/bin/sh\n\
         mkdir -p \"$7/debug\"\n\
         printf '#!/bin/sh\\ncase \"$(cat)\" in *crash*) echo \"panicked at edit.rs:1:1: boom\" >&2; exit 101 ;; esac\\n' > \"$7/debug/edit\"\n\
         chmod +x \"$7/debug/edit\"\n",
        0o755,
    );
    let results = results.to_str().expect("a path in UTF-8");
    let cargo = cargo.to_str().expect("a path in UTF-8");

    let said = fixture.xtask(
        &[
            "continuous",
            "record",
            results,
            "edit",
            "0123abcd",
            "completed",
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let record =
        std::fs::read_to_string(PathBuf::from(results).join("fuzzing.tsv")).expect("recorded");
    assert!(
        record.ends_with("Z\t0123abcd\tedit\tcompleted\n"),
        "{record}"
    );

    let said = fixture.xtask(&["continuous", "import", results], &[("CARGO", cargo)]);
    assert_eq!(said.code, Some(4), "{said:?}");
    assert!(said.errors.contains("crashes/edit/c1, at "), "{said:?}");
    let crashes =
        std::fs::read_to_string(fixture.root().join("ci/fuzz-crashes.tsv")).expect("written");
    assert!(crashes.contains("\tcrashes/edit/c1\t"), "{crashes}");
    let jobs =
        std::fs::read_to_string(fixture.root().join("ci/continuous-jobs.tsv")).expect("written");
    assert!(jobs.contains("edit: ran its campaign"), "{jobs}");
    let said = fixture.xtask(&["continuous", "import", results], &[("CARGO", cargo)]);
    assert_eq!(said.code, Some(0), "{said:?}");

    for arguments in [
        &["continuous"][..],
        &["continuous", "record", results, "edit", "HEAD", "completed"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
    let said = fixture.xtask(
        &[
            "continuous",
            "record",
            "/nonexistent/results",
            "edit",
            "0123abcd",
            "failed",
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("/nonexistent/results/fuzzing.tsv could not be written"),
        "{said:?}"
    );
}
