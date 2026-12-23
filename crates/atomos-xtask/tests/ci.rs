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
/// handed, then does what the test asked of it by its environment.
const LEGACY: &str = r#"#!/bin/bash
if [ "$1" = --sweep ]; then
    [ -n "$ATOMOS_FIXTURE_SWEEP_SLEEP" ] && : > "$ATOMOS_FIXTURE_SWEEP_SLEEP" && exec sleep 600
    echo "swept the build directories"; exit 0
fi
if [ -z "$ATOMOS_CI_DRIVER" ]; then echo "legacy: run through cargo xtask ci" >&2; exit 3; fi
stage=$1; shift
echo "== $stage$([ $# -gt 0 ] && printf ' %s' "$@") tier=$ATOMOS_CI_TIER kept=$ATOMOS_CI_KEPT strict=$ATOMOS_CI_STRICT revision=${ATOMOS_FIXTURE_REVISION:-none}"
printf 'a line not ended yet'; sleep 0.1; echo ', and ended'
case " $ATOMOS_FIXTURE_SLEEP " in *" $stage "*)
    [ -n "$ATOMOS_FIXTURE_DEAF" ] && trap '' TERM
    sleep 600 &
    # The mask the job's program runs with, read once it is sleep: the
    # forked shell before its exec holds bash's own for a moment.
    for _ in $(seq 1000); do [ "$(cat "/proc/$!/comm")" = sleep ] && break; sleep 0.01; done
    grep '^SigBlk:' "/proc/$!/status" > "$ATOMOS_FIXTURE_PIDS.blocked"
    echo "$$ $!" > "$ATOMOS_FIXTURE_PIDS.part" && mv "$ATOMOS_FIXTURE_PIDS.part" "$ATOMOS_FIXTURE_PIDS"
    wait; wait; exit 0 ;;
esac
case " $ATOMOS_FIXTURE_LEAK " in *" $stage "*)
    # A daemon: a session of its own, which the job's group does not hold
    # -- once setsid made it, which the job waits for: sleep runs then.
    setsid sleep 600 </dev/null >/dev/null 2>&1 &
    for _ in $(seq 1000); do [ "$(cat "/proc/$!/comm")" = sleep ] && break; sleep 0.01; done
    echo "$!" > "$ATOMOS_FIXTURE_PIDS" ;;
esac
case " $ATOMOS_FIXTURE_BUS " in *" $stage "*)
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
        print(name + " bus: refused at " + address + ": " + error.strerror)' ;;
esac
case " $ATOMOS_FIXTURE_KEEPS " in *" $stage "*)
    # Times of its own kept as ci/legacy.sh keeps an acceptance test's,
    # its directory made at the mask the job runs with where it is not yet.
    mkdir -p "$ATOMOS_CI_HISTORY" && printf '1\tcommit\ta\t1.0\tok\t%s\n' "$stage" >> "$ATOMOS_CI_HISTORY/acceptance-commit.tsv" ;;
esac
case " $ATOMOS_FIXTURE_FAIL " in *" $stage "*) echo "  FAIL  $stage: as the test asked"; exit 1 ;; esac
case " $ATOMOS_FIXTURE_SKIP " in *" $stage "*) echo "no tool for $stage" >> "$ATOMOS_CI_SKIPS"; exit 2 ;; esac
exit 0
"#;

/// The decisions' index at its least: its Shape, and no record.
const DECISIONS: &str = "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | \
                         superseded in part | superseded | absorbed | withdrawn\n\n## Index\n";

/// The build directories' holder: `HELD` once it holds them, and held
/// while the driver lives.
const SWEEP: &str = r#"import os, sys, time
if sys.argv[1] != "hold":
    sys.exit(3)
if os.environ.get("ATOMOS_FIXTURE_SILENT"):
    sys.exit(1)
if os.environ.get("ATOMOS_FIXTURE_UNHELD"):
    print("the lock is someone else's", flush=True)
    sys.exit(1)
if os.environ.get("ATOMOS_FIXTURE_HOLD_SLEEP"):
    open(os.environ["ATOMOS_FIXTURE_HOLD_SLEEP"], "w").close()
    time.sleep(600)
print("HELD", flush=True)
while os.path.exists("/proc/" + sys.argv[3]):
    time.sleep(0.05)
"#;

/// The revision a run builds, stated as two variables.
const REVISION: &str = r#"import os, sys
if os.environ.get("ATOMOS_FIXTURE_NO_REVISION"):
    print("no commit to state", file=sys.stderr)
    sys.exit(1)
print("ATOMOS_FIXTURE_REVISION=0123abc")
print("ATOMOS_FIXTURE_DIRTY=0")
"#;

/// A list of the host's tools every machine has: `/dev/null`, declared as
/// every list of `ci/` is (CONTRIBUTING §10, C-LISTS-1).
const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
                     device\t/dev/null\t-\tall\tthe tests' one need\n";

/// What makes a fixture's repository one stage 1 passes, beside its own
/// files: each file and its text.
const CONFORMANT: &[(&str, &str)] = &[
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/atomos-xtask\"]\nresolver = \"3\"\n",
    ),
    (
        "crates/atomos-xtask/Cargo.toml",
        "[package]\nname = \"atomos-xtask\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    ),
    (
        "crates/atomos-xtask/src/main.rs",
        "#![forbid(unsafe_code)]\n\nfn main() {}\n",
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
        ),
    ),
    (
        "docs/decisions/0069-a-debian-package-for-debian-13.md",
        "# 0069 -- A Debian package for Debian 13\n\n**Date:** 2026-12-13 \u{b7} **Status:** \
         accepted\n\n## Context\n",
    ),
    (
        "ci/gtk-macros.tsv",
        "# The gtk-rs macros atomos code may use.\n# kind: data\n# columns:\tname\twhy\n",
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
        "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n\nfn f() {\n    A;\n}\n",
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
        "#![forbid(unsafe_code)]\n\npub mod ssh;\n",
    ),
    (
        "crates/atomos-modules/src/ssh.rs",
        "//! The module.\n\npub const ID: &str = \"ssh\";\n",
    ),
    (
        "docs/modules/README.md",
        "| [ssh](ssh.md#summary) | the shell |\n",
    ),
    (
        "docs/modules/ssh.md",
        "# ssh\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n## Declared ports\n\n\
         ## Hardening\n\n## Tests\n\n## Pitfalls\n\n## Example\n\n## See also\n",
    ),
];

/// A repository of a test's own, its history and its build directory
/// beside it, in a directory removed when the test ends.
struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    /// A repository whose list of tools is `tools`, its files staged.
    fn new(tools: &str) -> Self {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let fixture = Self { directory };
        for (path, text) in [
            ("ci/legacy.sh", LEGACY),
            ("ci/build-sweep.py", SWEEP),
            ("ci/revision.py", REVISION),
            ("ci/tools.tsv", tools),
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
        ] {
            fixture.write(path, text);
        }
        fixture.git(&["init", "-q"]);
        fixture.git(&["add", "."]);
        fixture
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

    /// The repository made one every job of stage 1 passes: a workspace
    /// rustfmt reads, the lists the rules read, the documents the docs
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

    /// The driver run in the repository with `arguments` and `environment`.
    fn xtask(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
        let mut run = self.command(arguments).current_dir(self.root());
        for (name, value) in environment {
            run = run.env(name, value);
        }
        Said::from(run.output().expect("the driver ran"))
    }

    /// The driver's command, told where to keep what it keeps.
    fn command(&self, arguments: &[&str]) -> Run {
        Run::new(PROGRAM)
            .args(arguments)
            .env("ATOMOS_CI_HISTORY", self.history())
            .env("CARGO_TARGET_DIR", self.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .timeout(Timeout::Start)
    }

    /// The rows kept in the history's `stages.tsv`: tier, result, name.
    fn kept(&self) -> Vec<(String, String, String)> {
        std::fs::read_to_string(self.history().join("stages.tsv"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split('\t').collect();
                assert_eq!(fields.len(), 6, "{line}");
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
fn a_job_reaches_no_bus_of_the_machine_or_the_person() {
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
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", &system_address),
            ("DBUS_SESSION_BUS_ADDRESS", &session_address),
            ("ATOMOS_FIXTURE_BUS", "clippy"),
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
}

#[test]
fn stages_that_pass_end_in_nought_and_are_kept_under_the_tier_that_runs_them() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert!(all.contains("every job ran and passed"), "{all}");
    // The holder of the build directories is ended with the run, not left
    // to the reaper.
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
    ] {
        assert!(runs[0].join(file).is_file(), "{file}");
    }
    let events = std::fs::read_to_string(runs[0].join("events.jsonl")).expect("read");
    assert_eq!(events.lines().count(), 4, "{events}");
    assert!(events.contains(r#""outcome":"passed""#), "{events}");
}

#[test]
fn on_a_fresh_home_the_times_are_kept_in_the_ci_s_own_state_directory_and_never_in_atomos_s() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new(TOOLS);
    let home = fixture.directory.path().join("home");
    std::fs::create_dir(&home).expect("a fresh home");
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env_remove("ATOMOS_CI_HISTORY")
            .env_remove("XDG_STATE_HOME")
            .env("HOME", &home)
            .env("ATOMOS_FIXTURE_KEEPS", "clippy")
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
    assert!(kept.ends_with("\tok\tclippy\n"), "{kept}");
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
    let conformant = fixture.conformant();
    // The deps stage's jobs judge a workspace: one each passes.
    deps_fixture::workspace(&fixture.root());
    fixture.git(&["add", "."]);
    let tools = deps_fixture::tools(
        &fixture.directory.path().join("tools"),
        &fixture.directory.path().join("cargo-home"),
    );
    let path = format!("{}:{conformant}", tools.display());
    let cargo_home = fixture.directory.path().join("cargo-home");
    let said = fixture.xtask(
        &["ci"],
        &[
            ("PATH", path.as_str()),
            ("CARGO_HOME", cargo_home.to_str().expect("a UTF-8 path")),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert!(all.contains("swept the build directories"), "{all}");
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
    let kept = fixture.kept();
    assert_eq!(kept.len(), 8, "{kept:?}");
    assert!(
        kept.iter()
            .all(|(tier, result, _)| tier == "commit" && result == "ok")
    );
    assert_eq!(kept.last(), Some(&row("commit", "ok", "the commit tier")));
    // A table of the resolved features other than what Cargo resolves
    // fails the deps stage's job that holds it.
    std::fs::write(
        fixture
            .root()
            .join("crates/atomos-epoch/data/resolved-features.tsv"),
        "x\n",
    )
    .expect("written");
    fixture.git(&["add", "."]);
    let said = fixture.xtask(
        &["ci", "deps"],
        &[
            ("PATH", path.as_str()),
            ("CARGO_HOME", cargo_home.to_str().expect("a UTF-8 path")),
        ],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("the pipeline failed at deps/features"),
        "{said:?}"
    );
}

#[test]
fn the_repository_s_rules_fail_a_staged_file_that_breaks_them_and_an_index_with_none() {
    let fixture = Fixture::new(TOOLS);
    fixture.write(
        "crates/atomos-xtask/src/lib.rs",
        "use std::process::Command;\npub fn f() { Command::new(\"git\"); }\n",
    );
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("crates/atomos-xtask/src/lib.rs:1:5: names std::process::Command"),
        "{all}"
    );
    assert!(all.contains("the pipeline failed at lint/rules"), "{all}");
    // Nothing under a rule's places: no pass, though the others read the
    // files left.
    fixture.git(&["rm", "-q", "--cached", "-r", "crates"]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("the rule of \u{a7}15.15 read no file: none of crates/atomos-ci/, "),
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
    let skipping = [("ATOMOS_FIXTURE_SKIP", "contract")];
    let said = fixture.xtask(&["ci", "clippy", "contract"], &skipping);
    assert_eq!(said.code, Some(2), "{said:?}");
    let all = said.all();
    assert!(all.contains("1 check(s) did not run"), "{all}");
    assert!(all.contains("contract: no tool for contract"), "{all}");
    assert!(all.contains("rerun with --strict"), "{all}");
    let said = fixture.xtask(&["ci", "--strict", "clippy", "contract"], &skipping);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("strict=1"), "{said:?}");
    assert!(
        said.all()
            .contains("the run is strict, and 1 check(s) did not run"),
        "{said:?}"
    );
}

#[test]
fn a_failure_ends_in_one_and_names_how_to_run_it_again_alone() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(
        &["ci", "clippy", "contract"],
        &[("ATOMOS_FIXTURE_FAIL", "clippy")],
    );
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
    let unstated = [("ATOMOS_FIXTURE_NO_REVISION", "1")];
    fixture.write("message", "feat(ci): a message in form\n\nWhy it is.\n");
    let said = fixture.xtask(&["ci", "commit", "message"], &unstated);
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("message", "Added a thing\n");
    let said = fixture.xtask(&["ci", "commit", "message"], &unstated);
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
        &["setup", "--now"],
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
    if std::env::var_os("ATOMOS_BLESS").is_some() {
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

#[test]
fn what_the_run_cannot_stand_on_ends_it_before_any_job() {
    let fixture = Fixture::new(TOOLS);
    let cases: [(&[(&str, &str)], &str); 6] = [
        (
            &[("ATOMOS_FIXTURE_SILENT", "1")],
            "could not be held for the run: no answer from ci/build-sweep.py hold",
        ),
        (
            &[("ATOMOS_FIXTURE_UNHELD", "1")],
            "could not be held for the run: the lock is someone else's",
        ),
        (
            &[("ATOMOS_FIXTURE_NO_REVISION", "1")],
            "could not be stated (decision 0068): no commit to state",
        ),
        (
            &[("ATOMOS_CI_CORES", "none")],
            "ATOMOS_CI_CORES=none is no number of cores",
        ),
        (
            &[("ATOMOS_CI_CORES", "0")],
            "ATOMOS_CI_CORES=0 is no number of cores",
        ),
        (
            &[("ATOMOS_CI_HISTORY", "/dev/null/history")],
            "the history /dev/null/history could not be written",
        ),
    ];
    for (environment, why) in cases {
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
    ] {
        let said = Said::from(
            Run::new(PROGRAM)
                .args(arguments)
                .current_dir(directory.path())
                .env("ATOMOS_CI_HISTORY", directory.path().join("history"))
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

/// The process `pid`, where it still runs: none, or a zombie no longer.
fn alive(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_some_and(|(_, rest)| !rest.starts_with('Z'))
    })
}

/// Until `holds`, within [`Timeout::Start`].
fn until(what: &str, holds: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Start.duration();
    while !holds() {
        assert!(
            Instant::now() < deadline,
            "{what}, not within Timeout::Start"
        );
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
    let pids = fixture.directory.path().join("pids");
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .args(["ci", "clippy", "contract"])
        .current_dir(fixture.root())
        .env("ATOMOS_CI_HISTORY", fixture.history())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .env("ATOMOS_CI_CORES", "4")
        .env("ATOMOS_FIXTURE_SLEEP", "contract")
        .env("ATOMOS_FIXTURE_PIDS", &pids)
        // A group of the reaper's own, as a shell's job has: what a test
        // sends that group reaches nothing of the test's.
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(said).expect("made"))
        .stderr(std::fs::File::create(said.with_extension("errors")).expect("made"));
    if deaf {
        command.env("ATOMOS_FIXTURE_DEAF", "1");
    }
    if reaper == Reaper::KilledOutright && std::env::var_os("LLVM_PROFILE_FILE").is_some() {
        command.env(
            "LLVM_PROFILE_FILE",
            fixture.directory.path().join("unmeasured-%p-%m%c.profraw"),
        );
    }
    let driver = command.spawn().expect("the driver started");
    until("the stage sleeps", || pids.is_file());
    let read = std::fs::read_to_string(&pids).expect("read");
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
            until("the stage's group is gone", || !alive(pid));
        }
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        // The stage's shell at least, and the holder of the build
        // directories where it had not seen the driver end yet.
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
        until("the run is gone", || !alive(pid));
    }
}

#[test]
fn what_a_passing_run_left_is_ended_and_said() {
    let fixture = Fixture::new(TOOLS);
    let pids = fixture.directory.path().join("pids");
    let pids_said = pids.display().to_string();
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("ATOMOS_FIXTURE_LEAK", "clippy"),
            ("ATOMOS_FIXTURE_PIDS", &pids_said),
        ],
    );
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
    until("the daemon is gone", || !alive(daemon.trim()));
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
            until("the run is gone", || !alive(pid));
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

#[test]
fn a_signal_in_the_sweep_or_the_hold_ends_the_run_at_once() {
    for (stages, variable) in [
        (&[][..], "ATOMOS_FIXTURE_SWEEP_SLEEP"),
        (&["clippy"][..], "ATOMOS_FIXTURE_HOLD_SLEEP"),
    ] {
        let fixture = Fixture::new(TOOLS);
        let marker = fixture.directory.path().join("waiting");
        let mut command = atomos_testkit::run::command(PROGRAM);
        command
            .arg("ci")
            .args(stages)
            .current_dir(fixture.root())
            .env("ATOMOS_CI_HISTORY", fixture.history())
            .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .env(variable, &marker)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut reaper = command.spawn().expect("the driver started");
        until("the sweep or the hold waits", || marker.is_file());
        let asked = Instant::now();
        send("-TERM", &reaper.id().to_string());
        let errors = reaper.stderr.take().expect("its errors");
        let status = status_of(reaper);
        assert_eq!(status.code(), Some(128 + 15), "{variable}");
        // At once: within the grace the program of the driver's own is
        // given, not after the ten minutes it would have slept.
        assert!(
            asked.elapsed() < atomos_ci::process::GRACE,
            "{variable}: {:?}",
            asked.elapsed()
        );
        let mut said = String::new();
        std::io::Read::read_to_string(&mut { errors }, &mut said).expect("read");
        assert!(said.contains("signal 15"), "{variable}: {said}");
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
            until("the stage's group is gone", || !alive(pid));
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

/// cargo-mutants, as the tests' `systemd-run` stands in for it: every call
/// noted; the program it was handed is not run, and the results it would
/// write under `--output` are written as `ATOMOS_FIXTURE_MUTANTS_RUN` asks
/// -- every mutant caught (the default), one missed, a baseline that
/// failed, no mutant to test, a run cut short, or the job asked to end
/// while it runs (its driver, which started it, sent TERM). It runs in the copy its
/// shard is tested in, where the crate's program must have kept its mode;
/// the one mutant falls to the first copy's shard, the others' hold none.
const MUTANTS_RUN: &str = r#"#!/bin/bash
printf 'systemd-run %s\n' "$*" >> "$ATOMOS_FIXTURE_CALLS"
output=""
while [ $# -gt 0 ]; do [ "$1" = --output ] && output="$2"; shift; done
[ -n "$output" ] || exit 64
[ -x crates/a/tests/tool ] || { echo "the copy lost crates/a/tests/tool's mode" >&2; exit 65; }
[ "${PWD##*/}" = 0 ] || exit 0
out="$output/mutants.out"
mkdir -p "$out"
summary=Success
case "$ATOMOS_FIXTURE_MUTANTS_RUN" in
    nothing) rm -rf "$out"; exit 0 ;;
    cut) exit 1 ;;
    ended) kill -TERM "$PPID"; sleep 60; exit 1 ;;
    baseline) summary=Failure ;;
esac
printf '{"outcomes":[{"scenario":"Baseline","summary":"%s"}],"end_time":"2026-12-23T08:00:00Z"}' "$summary" > "$out/outcomes.json"
[ "$summary" = Failure ] && exit 4
printf 'crates/a/src/lib.rs:1:24: replace one -> u8 with 0\n' > "$out/caught.txt"
if [ "$ATOMOS_FIXTURE_MUTANTS_RUN" = missed ]; then
    printf 'crates/a/src/lib.rs:1:24: replace one -> u8 with 1\n' > "$out/missed.txt"
    exit 2
fi
exit 0
"#;

/// df, as the tests' own: the room `ATOMOS_FIXTURE_ROOM` says, a tebibyte
/// where it says none, or no figure at all.
const DF: &str = r#"#!/bin/bash
[ "$ATOMOS_FIXTURE_ROOM" = unsaid ] && { echo "df: no file systems processed" >&2; exit 1; }
printf '   Avail\n%s\n' "${ATOMOS_FIXTURE_ROOM:-1099511627776}"
"#;

/// Cargo, as the tests' own: `cargo mutants --list` lists
/// `ATOMOS_FIXTURE_LISTED` mutants, three where it says none; every other
/// command is the real cargo's.
const MUTANTS_CARGO: &str = r#"#!/bin/bash
if [ "$1" = mutants ] && [ "$2" = --list ]; then
    for _ in $(seq "${ATOMOS_FIXTURE_LISTED:-3}"); do
        echo "crates/a/src/lib.rs:1:24: replace one -> u8 with 0"
    done
    exit 0
fi
exec "$ATOMOS_FIXTURE_CARGO" "$@"
"#;

impl Fixture {
    /// The repository made a workspace of one crate, `a`, whose one file is
    /// the core, read by a fuzz target's crate, committed twice -- the
    /// second commit a change of the core -- with the tests' cargo-mutants,
    /// df, systemctl and cargo: the environment the driver is given, and
    /// the first commit.
    fn mutable(&self) -> (Vec<(String, String)>, String) {
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"3\"\n",
            ),
            (
                "crates/a/Cargo.toml",
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("crates/a/src/lib.rs", "pub fn one() -> u8 { 1 }\n"),
            ("crates/a/tests/tool", "#!/bin/sh\n"),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"fuzz\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [dependencies]\na = { path = \"../crates/a\" }\n\n[workspace]\n",
            ),
            ("fuzz/src/lib.rs", ""),
            (
                "ci/core-paths.tsv",
                "# path\twhy\ncrates/a/src/lib.rs\tthe test's core\n",
            ),
        ] {
            self.write(path, text);
        }
        // A program its tests start, whose mode a copy must keep.
        std::fs::set_permissions(
            self.root().join("crates/a/tests/tool"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("its mode");
        let cargo = std::env::var("CARGO").expect("cargo runs the tests");
        for directory in [self.root(), self.root().join("fuzz")] {
            let said = Run::new(&cargo)
                .args(["generate-lockfile", "--offline"])
                .current_dir(directory)
                .env("CARGO_TARGET_DIR", self.directory.path().join("target"))
                .output()
                .expect("cargo ran");
            assert!(said.status.success(), "{said:?}");
        }
        let commit = |message: &str| {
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
                "--no-verify",
                "-m",
                message,
            ]);
        };
        commit("feat: the crate");
        let said = Run::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(self.root())
            .output()
            .expect("git ran");
        let first = String::from_utf8_lossy(&said.stdout).trim().to_owned();
        self.write("crates/a/src/lib.rs", "pub fn one() -> u8 { 2 - 1 }\n");
        commit("fix: the crate's one");
        let bin = self.directory.path().join("bin");
        std::fs::create_dir_all(&bin).expect("made");
        for (name, text) in [
            ("systemd-run", MUTANTS_RUN),
            ("systemctl", "#!/bin/sh\nexit 0\n"),
            ("df", DF),
            ("cargo", MUTANTS_CARGO),
        ] {
            atomos_testkit::executable::write(bin.join(name), text, 0o755);
        }
        let environment = [
            (
                "PATH".to_owned(),
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            ),
            ("CARGO".to_owned(), bin.join("cargo").display().to_string()),
            ("ATOMOS_FIXTURE_CARGO".to_owned(), cargo),
            (
                "ATOMOS_FIXTURE_CALLS".to_owned(),
                self.directory.path().join("calls").display().to_string(),
            ),
        ];
        (environment.to_vec(), first)
    }

    /// The driver run as [`Fixture::xtask`], with `environment` and `more`.
    fn asked(
        &self,
        arguments: &[&str],
        environment: &[(String, String)],
        more: &[(&str, &str)],
    ) -> Said {
        let mut all: Vec<(&str, &str)> = environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        all.extend_from_slice(more);
        self.xtask(arguments, &all)
    }
}

/// Verifies: REQ-CI-265, REQ-CI-266. Technique: scenario tests over the
/// mutation stage's scopes and its run's endings -- the core's change in
/// the feature tier with a survivor, none changed, the whole core in the
/// release tier caught, holding no mutant, cut short, a baseline that
/// failed, no room on the disk, a disk that says none -- end to end in the
/// driver, cargo-mutants the test's. Oracle: decision 0059 as amended
/// 2026-12-23: a survivor fails the stage named by its place and change;
/// a run that tested nothing, or could not, fails; nothing to mutate
/// passes.
#[test]
fn the_mutation_stage_fails_a_survivor_of_the_core_and_nothing_else() {
    let fixture = Fixture::new(TOOLS);
    let (environment, first) = fixture.mutable();
    let ask = |arguments: &[&str], more: &[(&str, &str)]| {
        let said = fixture.asked(arguments, &environment, more);
        (said.code, format!("{}{}", said.output, said.errors))
    };

    let (code, all) = ask(
        &["ci", "--tier", "feature", "mutation"],
        &[
            ("ATOMOS_AFFECTED_BASE", &first),
            ("ATOMOS_FIXTURE_MUTANTS_RUN", "missed"),
        ],
    );
    assert_eq!(code, Some(1), "{all}");
    assert!(
        all.contains(
            "a mutant survived its crate's tests (\u{a7}7, decision 0059): \
             crates/a/src/lib.rs:1:24: replace one -> u8 with 1"
        ),
        "{all}"
    );
    let calls = std::fs::read_to_string(fixture.directory.path().join("calls")).expect("noted");
    assert!(
        calls.contains("--in-place")
            && calls.contains("--in-diff")
            && calls.contains("--shard 0/")
            && calls.contains("--sharding round-robin")
            && calls.contains("MemoryHigh=4G"),
        "{calls}"
    );
    // The copies go with the run; the results stay, gathered.
    let root = fixture.root();
    assert!(!root.join("target/mutation-copies").exists());
    let missed = std::fs::read_to_string(root.join("target/mutants/missed.txt")).expect("kept");
    assert_eq!(
        missed,
        "crates/a/src/lib.rs:1:24: replace one -> u8 with 1\n"
    );

    // A change that holds no mutant passes, saying so; one that holds more
    // than the stage's most can test fails, naming how many.
    for (listed, expected, said) in [
        ("0", Some(0), "no mutant to test"),
        ("100000", Some(1), "100000 mutants, which at"),
    ] {
        let (code, all) = ask(
            &["ci", "--tier", "feature", "mutation"],
            &[
                ("ATOMOS_AFFECTED_BASE", &first),
                ("ATOMOS_FIXTURE_LISTED", listed),
            ],
        );
        assert_eq!(code, expected, "{listed}: {all}");
        assert!(all.contains(said), "{listed}: {all}");
    }

    for (run, expected) in [("caught", Some(0)), ("nothing", Some(0)), ("cut", Some(1))] {
        let (code, all) = ask(
            &["ci", "--tier", "release", "mutation"],
            &[("ATOMOS_FIXTURE_MUTANTS_RUN", run)],
        );
        assert_eq!(code, expected, "{run}: {all}");
    }
    let (code, all) = ask(
        &["ci", "--tier", "release", "mutation"],
        &[("ATOMOS_FIXTURE_MUTANTS_RUN", "baseline")],
    );
    assert_eq!(code, Some(1), "{all}");
    assert!(all.contains("did not build or pass its tests"), "{all}");
    for (room, said) in [
        ("4096", "no copy fits"),
        ("unsaid", "df could not say the room"),
    ] {
        let (code, all) = ask(
            &["ci", "--tier", "release", "mutation"],
            &[("ATOMOS_FIXTURE_ROOM", room)],
        );
        assert_eq!(code, Some(1), "{room}: {all}");
        assert!(all.contains(said), "{room}: {all}");
    }
}

/// Verifies: REQ-CI-328. Technique: scenario test of the continuous job's
/// steps over its record -- a crate counted and its one part run and
/// recorded, everything done at its key, a share that holds no crate, a
/// crate with no mutant, a baseline that failed, no room, a run cut short,
/// a command line out of its form. Oracle: docs/ci.md, "Mutation": a part
/// run is a line of `mutation.tsv` and a directory of its lists; status 5
/// where nothing is left; 1 where the crate's baseline failed or no part
/// could run; 3 for a usage.
#[test]
fn the_continuous_job_runs_each_crate_s_parts_once_at_its_key() {
    let fixture = Fixture::new(TOOLS);
    let (environment, _) = fixture.mutable();
    let results = fixture.directory.path().join("results");
    let at = results.to_str().expect("a path in UTF-8");
    let step = |results: &str, more: &[(&str, &str)]| {
        let said = fixture.asked(&["continuous", "mutate", results], &environment, more);
        (said.code, format!("{}{}", said.output, said.errors))
    };

    let (code, all) = step(at, &[]);
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains("a part 0/1: 1 caught, 0 by running out of time, 0 unviable, 0 survived"),
        "{all}"
    );
    let record = std::fs::read_to_string(results.join("mutation.tsv")).expect("recorded");
    assert!(
        record.contains("\ta\t")
            && record.contains("\t0/1\t")
            && record.ends_with("\ttested\t1\t0\t0\t0\n"),
        "{record}"
    );
    let kept: Vec<String> = std::fs::read_dir(results.join("mutants"))
        .expect("its parts")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        kept.len() == 1 && kept[0].starts_with("a.0of1-"),
        "{kept:?}"
    );
    let (code, all) = step(at, &[]);
    assert_eq!(code, Some(5), "{all}");
    assert!(all.contains("nothing to mutate"), "{all}");
    let said = fixture.asked(&["continuous", "mutate", at, "1/2"], &environment, &[]);
    assert_eq!(said.code, Some(5), "{said:?}");

    let others = fixture.directory.path().join("others");
    let others = others.to_str().expect("a path in UTF-8");
    let (code, all) = step(others, &[("ATOMOS_FIXTURE_LISTED", "0")]);
    assert_eq!(code, Some(0), "{all}");
    assert!(all.contains("a: no mutant to test, recorded"), "{all}");

    // A crate of more mutants than a part holds: its parts one a step, the
    // first counted, the next asked of the record.
    let parts = fixture.directory.path().join("parts");
    let parts = parts.to_str().expect("a path in UTF-8");
    for said in ["a part 0/2: 1 caught", "a part 1/2: 1 caught"] {
        let (code, all) = step(parts, &[("ATOMOS_FIXTURE_LISTED", "150")]);
        assert_eq!(code, Some(0), "{all}");
        assert!(all.contains(said), "{said}: {all}");
    }
    // A part that holds no mutant after all is done, saying so.
    let none = fixture.directory.path().join("none");
    let (code, all) = step(
        none.to_str().expect("a path in UTF-8"),
        &[("ATOMOS_FIXTURE_MUTANTS_RUN", "nothing")],
    );
    assert_eq!(code, Some(0), "{all}");
    assert!(all.contains("a part 0/1: no mutant to test"), "{all}");

    for (results, more, said) in [
        (
            "failed",
            ("ATOMOS_FIXTURE_MUTANTS_RUN", "baseline"),
            "did not build or pass its tests",
        ),
        (
            "cut",
            ("ATOMOS_FIXTURE_MUTANTS_RUN", "cut"),
            "cargo-mutants exited with status 1",
        ),
        ("full", ("ATOMOS_FIXTURE_ROOM", "4096"), "no copy fits"),
    ] {
        let path = fixture.directory.path().join(results);
        let (code, all) = step(path.to_str().expect("a path in UTF-8"), &[more]);
        assert_eq!(code, Some(1), "{results}: {all}");
        assert!(all.contains(said), "{results}: {all}");
    }
    // A part cut short is recorded, and the crate passed over at its key:
    // the next step finds nothing left, rather than lose the part again.
    let cut = fixture.directory.path().join("cut");
    let record = std::fs::read_to_string(cut.join("mutation.tsv")).expect("recorded");
    assert!(record.ends_with("\tunfinished\t0\t0\t0\t0\n"), "{record}");
    let (code, all) = step(cut.to_str().expect("a path in UTF-8"), &[]);
    assert_eq!(code, Some(5), "{all}");
    // A part the job was asked to end is not recorded: the next start runs
    // it again.
    let ended = fixture.directory.path().join("ended");
    let (code, all) = step(
        ended.to_str().expect("a path in UTF-8"),
        &[("ATOMOS_FIXTURE_MUTANTS_RUN", "ended")],
    );
    assert_eq!(code, Some(1), "{all}");
    assert!(all.contains("the job was asked to end"), "{all}");
    assert!(!ended.join("mutation.tsv").exists(), "{all}");

    for arguments in [
        &["continuous", "mutate"][..],
        &["continuous", "mutate", at, "2/2"],
    ] {
        let said = fixture.asked(arguments, &environment, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
}

/// Verifies: REQ-CI-328. Technique: scenario test of a run's claim on a
/// machine the continuous job shares -- a directory of claims named, one
/// that cannot be written. Oracle: the coordinator's ruling of 2026-12-23:
/// a gate claims the machine while it runs, so that the job yields, and
/// leaves no claim behind; a claim that cannot be written never stops the
/// gate.
#[test]
fn a_run_claims_the_machine_while_it_runs_and_leaves_no_claim() {
    let fixture = Fixture::new(TOOLS);
    let (environment, _) = fixture.mutable();
    let ask = |arguments: &[&str], more: &[(&str, &str)]| {
        let said = fixture.asked(arguments, &environment, more);
        (said.code, format!("{}{}", said.output, said.errors))
    };
    // A run claims the machine while it runs, where the claims' directory
    // is named, and leaves no claim behind; one it cannot claim is said,
    // and the run goes on.
    let claims = fixture.directory.path().join("claims");
    std::fs::create_dir_all(&claims).expect("made");
    let (code, all) = ask(
        &["ci", "mutation"],
        &[
            ("ATOMOS_AFFECTED_BASE", "HEAD"),
            (
                "ATOMOS_CI_CLAIMS",
                claims.to_str().expect("a path in UTF-8"),
            ),
        ],
    );
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(
        std::fs::read_dir(&claims).expect("read").count(),
        0,
        "{all}"
    );
    let (code, all) = ask(
        &["ci", "mutation"],
        &[
            ("ATOMOS_AFFECTED_BASE", "HEAD"),
            ("ATOMOS_CI_CLAIMS", "/nonexistent/claims"),
        ],
    );
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains("the run's claim on the machine could not be written in /nonexistent/claims"),
        "{all}"
    );
}

/// Verifies: REQ-CI-328. Technique: scenario test of the job's yield --
/// claims that can be read, claims that cannot. Oracle: the coordinator's
/// ruling of 2026-12-23 (docs/ci.md, "Mutation"): the job's running units
/// frozen while a claim is held, thawed once none is; a yield that cannot
/// read the claims fails.
#[test]
fn the_continuous_job_yields_to_the_gates_claims() {
    let fixture = Fixture::new(TOOLS);
    let (environment, _) = fixture.mutable();
    // The job yields to the gates' claims: nothing of it runs here, so
    // nothing is frozen; claims that cannot be read fail the yield.
    let claims = fixture.directory.path().join("claims");
    std::fs::create_dir_all(&claims).expect("made");
    let said = fixture.asked(
        &[
            "continuous",
            "yield",
            claims.to_str().expect("a path in UTF-8"),
        ],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .contains("0 claim(s) held: thaw nothing running")
            || said
                .errors
                .contains("0 claim(s) held: thaw nothing running"),
        "{said:?}"
    );
    let said = fixture.asked(&["continuous", "yield", "/nonexistent"], &environment, &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
}
