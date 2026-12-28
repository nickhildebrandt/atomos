// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask schedule` end to end (decision 0200, Q-625, roadmap M0.83):
//! the CI's scheduled jobs, defined once, listed, run, checked and
//! installed by the driver's program in a home of the test's own, the
//! programs it starts -- cargo-deny's fetch, curl, systemctl -- the test's,
//! answering as each test asks and noting how they were asked. Technique:
//! scenario tests over the snapshot's requirements and the portable job's;
//! the oracle is the exit code, what the program said, the files a refresh
//! and an install leave, and the calls of the programs.

use std::path::PathBuf;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// cargo-deny's fetch as the tests' own: it reads the database's place
/// from the configuration it is handed and makes one copy there, two where
/// the test asks, or fails as the network does.
const FETCH: &str = r#"#!/bin/bash
printf 'cargo-deny %s\n' "$*" >> "$FIXTURE_CALLS"
config=""
while [ $# -gt 0 ]; do [ "$1" = --config ] && config="$2"; shift; done
place=$(sed -n 's/^db-path = "\(.*\)"$/\1/p' "$config")
[ -n "$FIXTURE_FETCH_FAILS" ] && { echo "error: the network is down" >&2; exit 1; }
mkdir -p "$place/advisory-db-0123/crates"
[ -n "$FIXTURE_TWO" ] && mkdir -p "$place/advisory-db-4567/crates"
exit 0
"#;

/// curl as the tests' own: the list of Rust's manifests, or what the test
/// asks.
const CURL: &str = r#"#!/bin/bash
printf 'curl %s\n' "$*" >> "$FIXTURE_CALLS"
case "$FIXTURE_CHANNEL" in
    down) echo "curl: (6) Could not resolve host" >&2; exit 6 ;;
    junk) echo "<html>moved</html>" ;;
    *) printf 'static.rust-lang.org/dist/2025-12-11/channel-rust-1.92.0.toml\nstatic.rust-lang.org/dist/2025-12-11/channel-rust-1.92.toml\nstatic.rust-lang.org/dist/2025-10-30/channel-rust-1.91.0.toml\nstatic.rust-lang.org/dist/2025-12-12/channel-rust-nightly.toml\n' ;;
esac
"#;

/// systemctl as the tests' own: every call noted, the enabling refused
/// where the test asks.
const SYSTEMCTL: &str = r#"#!/bin/bash
printf 'systemctl %s\n' "$*" >> "$FIXTURE_CALLS"
if [ "$2" = enable ] && [ -n "$FIXTURE_REFUSE" ]; then
    echo "Failed to connect to bus: No medium found" >&2; exit 1
fi
exit 0
"#;

/// The pipeline of the stage job's repository: it says the stage it was
/// handed, and fails where the test asks.
const LEGACY: &str = "#!/bin/bash\n[ -n \"$ATOMOS_CI_DRIVER\" ] || exit 3\necho \"== $1\"\n[ -z \"$FIXTURE_FAIL\" ]\n";

/// The revision a run builds, stated as two variables.
const REVISION: &str =
    "print(\"ATOMOS_FIXTURE_REVISION=0123abc\")\nprint(\"ATOMOS_FIXTURE_DIRTY=0\")\n";

/// A home of the test's own, its programs beside it, removed when the
/// test ends.
struct Home {
    directory: tempfile::TempDir,
}

/// What a run of the program came to.
#[derive(Debug)]
struct Answer {
    code: Option<i32>,
    all: String,
}

impl Home {
    /// A home with no snapshot and the tests' programs.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let home = Self { directory };
        std::fs::create_dir_all(home.path("bin")).expect("made");
        for (name, text) in [
            ("cargo-deny", FETCH),
            ("curl", CURL),
            ("systemctl", SYSTEMCTL),
        ] {
            atomos_testkit::executable::write(home.path("bin").join(name), text, 0o755);
        }
        home
    }

    /// `path` in the test's directory.
    fn path(&self, path: &str) -> PathBuf {
        self.directory.path().join(path)
    }

    /// The program run with `arguments`, its home the test's, with
    /// `environment` beside it, and every variable of `unset` taken away.
    fn run(&self, arguments: &[&str], environment: &[(&str, &str)], unset: &[&str]) -> Answer {
        let path = format!(
            "{}:{}",
            self.path("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let within = environment
            .iter()
            .find(|(name, _)| *name == "FIXTURE_IN")
            .map_or_else(
                || self.directory.path().to_owned(),
                |(_, value)| PathBuf::from(value),
            );
        let mut run = Run::new(PROGRAM)
            .args(arguments)
            .current_dir(within)
            .env("PATH", path)
            .env("HOME", self.path("home"))
            .env("FIXTURE_CALLS", self.path("calls"))
            .env_remove("CARGO_HOME")
            .env_remove("XDG_STATE_HOME")
            // rustup hands the tests its own home: a refresh here must
            // never write into the machine's toolchains.
            .env_remove("RUSTUP_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .timeout(Timeout::Start);
        for (name, value) in environment {
            run = run.env(name, value);
        }
        for name in unset {
            run = run.env_remove(name);
        }
        let said = run.output().expect("the program ran");
        Answer {
            code: said.status.code(),
            all: format!(
                "{}{}",
                String::from_utf8_lossy(&said.stdout),
                String::from_utf8_lossy(&said.stderr)
            ),
        }
    }

    /// A repository whose pipeline says each stage it is handed, and which
    /// adopts no code and pins a release, in the test's directory: its
    /// path.
    fn repository(&self) -> PathBuf {
        let repository = self.path("repository");
        for (path, text) in [
            ("ci/legacy.sh", LEGACY),
            ("ci/revision.py", REVISION),
            (
                "ci/tools.tsv",
                "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
                 device\t/dev/null\t-\tall\tthe tests' one need\n",
            ),
            (
                "crates/atomos-own/Cargo.toml",
                "[package]\nname = \"atomos-own\"\n\n[package.metadata.atomos.origin]\nkind = \"own\"\n",
            ),
            (
                "rust-toolchain.toml",
                "[toolchain]\nchannel = \"1.100.1\"\n",
            ),
        ] {
            let path = repository.join(path);
            std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        for arguments in [&["init", "-q"][..], &["add", "."]] {
            let said = Run::new("git")
                .args(arguments)
                .current_dir(&repository)
                .output()
                .expect("git ran");
            assert!(said.status.success(), "git {arguments:?}: {said:?}");
        }
        repository
    }

    /// The calls of the tests' programs, one a line.
    fn calls(&self) -> String {
        std::fs::read_to_string(self.path("calls")).unwrap_or_default()
    }
}

/// Verifies: REQ-CI-16. Technique: syntax -- every command, words the tree
/// refuses, a former spelling, and a job and `--checkout` the command does
/// not take together. Oracle: specification -- the table, §10's exit code
/// of a usage error, the help pointed to by GNU's words, a former spelling
/// refused as any unknown word (decision 0082).
#[test]
fn the_list_is_the_definition_and_a_misused_command_ends_in_three() {
    let home = Home::new();
    let said = home.run(&["schedule", "list"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    for job in [
        "| Fuzzing | `cargo xtask test fuzz`",
        "| Mutation | `cargo xtask test mutation`",
        "| Advisory snapshot | `cargo xtask schedule run advisory-snapshot`",
        "| Toolchain snapshot | `cargo xtask schedule run toolchain-snapshot`",
        "| Release build | `cargo xtask release build --environment reference --tested-by <run> --into ",
        "| Release signature | `cargo xtask __release request <commit> ",
    ] {
        assert!(said.all.contains(job), "{job}: {}", said.all);
    }
    for (arguments, help) in [
        (&["schedule", "run", "nothing"][..], "schedule run"),
        (&["schedule", "again"], "schedule"),
        (&["schedule", "verify", "--checkout"], "schedule verify"),
    ] {
        let said = home.run(arguments, &[], &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {}", said.all);
        assert!(
            said.all.contains(&format!(
                "Try 'cargo xtask {help} --help' for more information."
            )),
            "{}",
            said.all
        );
    }
    let said = home.run(&["schedule", "check", "fuzzing"], &[], &[]);
    assert_eq!(said.code, Some(3), "{}", said.all);
    assert!(
        said.all.contains("unknown command 'check'") && !said.all.contains("decision 0082"),
        "{}",
        said.all
    );
    for (arguments, why) in [
        (
            &["schedule", "verify", "fuzzing"][..],
            "cargo xtask schedule verify: fuzzing keeps no snapshot to check",
        ),
        (
            &["schedule", "run", "--checkout", ".", "toolchain-snapshot"],
            "cargo xtask schedule run: --checkout is taken by advisory-snapshot alone",
        ),
        (
            &["schedule", "verify"],
            "cargo xtask schedule verify: verify holds a job's snapshot and timer",
        ),
    ] {
        let said = home.run(arguments, &[], &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {}", said.all);
        assert!(said.all.contains(why), "{why}: {}", said.all);
    }
}

/// Verifies: REQ-CI-15. Technique: state transitions -- no snapshot,
/// refreshed, current. Oracle: specification -- the copy and stamp in
/// `CARGO_HOME`'s place, the check's verdict before and after, cargo-deny
/// asked to fetch.
#[test]
fn the_advisories_are_refreshed_into_one_copy_stamped_and_then_current() {
    let home = Home::new();
    let place = home.path("home/.cargo/advisory-dbs");
    let said = home.run(&["schedule", "verify", "advisory-snapshot"], &[], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the advisory snapshot holds 0 copies of the database, not one")
            && said
                .all
                .contains("refresh it with cargo xtask schedule run advisory-snapshot"),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains("the advisory snapshot refreshed at "),
        "{}",
        said.all
    );
    assert!(place.join("advisory-db-0123/crates").is_dir());
    assert!(place.join("atomos-refreshed").is_file());
    let calls = home.calls();
    let fetches: Vec<&str> = calls.lines().collect();
    assert!(
        fetches.len() == 1
            && fetches[0].starts_with("cargo-deny --manifest-path ")
            && fetches[0].ends_with(" fetch db"),
        "{fetches:?}"
    );
    // The fetch's scratch crate is gone; the refresh's lock stays, the
    // file every refresh takes it on.
    let left: Vec<String> = std::fs::read_dir(&place)
        .expect("the place")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with('.'))
        .collect();
    assert_eq!(
        left,
        [".atomos-refresh.lock"],
        "the fetch's scratch crate is gone"
    );
    // No adopted crate recorded yet: said, and no failure.
    assert!(
        said.all.contains("no crate's index entries are kept yet"),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "verify", "advisory-snapshot"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains("the advisory snapshot was refreshed "),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-15. Technique: fault injection -- a fetch that fails,
/// one that leaves two copies, no HOME. Oracle: specification -- the error,
/// and no stamp.
#[test]
fn a_refresh_that_fails_or_leaves_two_copies_is_refused_and_stamps_nothing() {
    let home = Home::new();
    let stamp = home.path("home/.cargo/advisory-dbs/atomos-refreshed");
    let said = home.run(
        &["schedule", "run", "advisory-snapshot"],
        &[("FIXTURE_FETCH_FAILS", "1")],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the advisory database could not be fetched: error: the network is down"),
        "{}",
        said.all
    );
    assert!(!stamp.exists());
    let said = home.run(
        &["schedule", "run", "advisory-snapshot"],
        &[("FIXTURE_TWO", "1")],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("holds 2 copies of the database, not one"),
        "{}",
        said.all
    );
    assert!(!stamp.exists());
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &[], &["HOME"]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the advisory snapshot: neither its variable nor HOME is set"),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-15, REQ-CI-20. Technique: equivalence partitions over
/// the list's answer -- a list, none, one that lists no release. Oracle:
/// specification -- every stable release kept under `RUSTUP_HOME` with its
/// day, curl asked for the list of Rust's manifests, what each failure
/// says.
#[test]
fn the_toolchain_s_stable_releases_are_kept_with_their_days_and_refused_unread() {
    let home = Home::new();
    let rustup = home.path("rustup");
    let environment = [("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path"))];
    let said = home.run(
        &["schedule", "run", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains("the toolchain snapshot refreshed at "),
        "{}",
        said.all
    );
    assert_eq!(
        std::fs::read_to_string(rustup.join("atomos-toolchain-snapshot/stable")).expect("kept"),
        "1.91.0 2025-10-30\n1.92.0 2025-12-11\n"
    );
    assert!(
        said.all
            .contains("2 stable releases, the newest 1.92.0 2025-12-11"),
        "{}",
        said.all
    );
    assert!(
        home.calls()
            .contains("https://static.rust-lang.org/manifests.txt"),
        "{}",
        home.calls()
    );
    let said = home.run(
        &["schedule", "verify", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    for (channel, wanted) in [
        (
            "down",
            "the list of Rust's manifests could not be fetched: curl: (6) Could not resolve host",
        ),
        (
            "junk",
            "the list of Rust's manifests names no stable release",
        ),
    ] {
        let said = home.run(
            &["schedule", "run", "toolchain-snapshot"],
            &[environment[0], ("FIXTURE_CHANNEL", channel)],
            &[],
        );
        assert_eq!(said.code, Some(1), "{}", said.all);
        assert!(said.all.contains(wanted), "{wanted}: {}", said.all);
    }
}

/// Verifies: REQ-CI-19. Technique: scenarios -- an install, one systemd
/// refuses, one without HOME. Oracle: specification -- the copy, the units,
/// systemctl asked to reload and enable the timers.
#[test]
fn the_jobs_are_installed_as_timers_of_a_copy_of_the_program() {
    let home = Home::new();
    let said = home.run(&["schedule", "install"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let copy = home.path("home/.local/libexec/atomos/atomos-xtask");
    assert!(copy.is_file(), "{}", said.all);
    let units = home.path("home/.config/systemd/user");
    for unit in [
        "atomos-advisory-snapshot.service",
        "atomos-advisory-snapshot.timer",
        "atomos-toolchain-snapshot.service",
        "atomos-toolchain-snapshot.timer",
    ] {
        assert!(units.join(unit).is_file(), "{unit}");
    }
    let service = std::fs::read_to_string(units.join("atomos-advisory-snapshot.service"))
        .expect("the service");
    assert!(
        service.contains(&format!(
            "{} schedule run advisory-snapshot",
            copy.display()
        )),
        "{service}"
    );
    assert_eq!(
        home.calls(),
        "systemctl --user daemon-reload\nsystemctl --user enable --now atomos-advisory-snapshot.timer atomos-toolchain-snapshot.timer\n"
    );
    let said = home.run(&["schedule", "install"], &[("FIXTURE_REFUSE", "1")], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("systemctl --user enable --now atomos-advisory-snapshot.timer atomos-toolchain-snapshot.timer failed: Failed to connect to bus: No medium found"),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "install"], &[], &["HOME"]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(said.all.contains("HOME is not set"), "{}", said.all);
}

/// Verifies: REQ-CI-19. Technique: state transition testing over the
/// install: none, this program's, another's, one that cannot be read; a
/// predecessor present, absent, not removable. Oracle: specification --
/// the check's verdict and what it says, the predecessor's presence.
#[test]
fn the_check_holds_the_timers_program_to_this_one_and_install_removes_its_predecessor() {
    let home = Home::new();
    let cargo_home = home.path("home/.cargo");
    let environment = [("CARGO_HOME", cargo_home.to_str().expect("a UTF-8 path"))];
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let check = |unset: &[&str]| {
        home.run(
            &["schedule", "verify", "advisory-snapshot"],
            &environment,
            unset,
        )
    };
    let said = check(&[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all
            .contains("no timer refreshes it here: cargo xtask schedule install installs them"),
        "{}",
        said.all
    );
    // No home to find an install in: the snapshot alone is judged.
    let said = check(&["HOME"]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(!said.all.contains("timer"), "{}", said.all);
    let libexec = home.path("home/.local/libexec/atomos");
    let predecessor = libexec.join("advisory-snapshot.py");
    std::fs::create_dir_all(&libexec).expect("made");
    std::fs::write(&predecessor, "#!/usr/bin/python3\n").expect("written");
    let said = home.run(&["schedule", "install"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(!predecessor.exists(), "the Python job is removed");
    let said = check(&[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains("its timer runs this program, "),
        "{}",
        said.all
    );
    // A program of an earlier install: the timers refresh what it reads.
    let installed = libexec.join("atomos-xtask");
    std::fs::write(&installed, "an earlier build").expect("written");
    let said = check(&[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the timers run {}, which is not this program: reinstall them with cargo xtask schedule install",
            installed.display()
        )),
        "{}",
        said.all
    );
    std::fs::remove_file(&installed).expect("removed");
    std::fs::create_dir(&installed).expect("made");
    let said = check(&[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains(&format!("{} could not be read: ", installed.display())),
        "{}",
        said.all
    );
    std::fs::remove_dir(&installed).expect("removed");
    // A predecessor that is no file: said, and the install stops.
    std::fs::create_dir_all(predecessor.join("kept")).expect("made");
    let said = home.run(&["schedule", "install"], &[], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains(&format!("{} could not be removed: ", predecessor.display())),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-6, REQ-CI-650. Technique: scenario -- the program
/// asked for its schedule's code, then whether it is the schedule of this
/// workspace's files (copied by their paths), of a checkout of an older
/// line whose reader of the adopted code differs, and of a place that
/// holds none. Oracle: specification -- the files a
/// line each; 0 where every file is the same, else 1 naming each that
/// differs and how to renew the program.
#[test]
fn the_program_says_whether_it_is_the_schedule_of_a_checkout() {
    let home = Home::new();
    let said = home.run(&["schedule", "show"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let paths: Vec<&str> = said.all.lines().collect();
    assert!(
        paths.contains(&"crates/atomos-ci/src/adopted.rs")
            && paths.contains(&"crates/atomos-ci/src/schedule.rs"),
        "{}",
        said.all
    );
    // This workspace's files, copied by their paths from the directories
    // they lie in, so that a change to one tests this.
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let (crates, jobs) = (here.join("../../crates"), here.join("../../ci/jobs"));
    let copy = home.path("this-workspace");
    for path in &paths {
        let from = match path.strip_prefix("crates/") {
            Some(rest) => crates.join(rest),
            None => jobs.join(
                path.strip_prefix("ci/jobs/")
                    .expect("in crates/ or ci/jobs/"),
            ),
        };
        let to = copy.join(path);
        std::fs::create_dir_all(to.parent().expect("a file's directory")).expect("made");
        std::fs::copy(from, to).expect("copied");
    }
    let workspace = copy.to_str().expect("a UTF-8 path");
    let said = home.run(&["schedule", "verify", "--checkout", workspace], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "this program is built from the schedule's code {workspace} holds, its {} files the same",
            paths.len()
        )),
        "{}",
        said.all
    );
    // An older line: its reader of the list is another.
    let older = home.path("older");
    for path in &paths {
        let from = copy.join(path);
        let to = older.join(path);
        std::fs::create_dir_all(to.parent().expect("a file's directory")).expect("made");
        std::fs::copy(from, to).expect("copied");
    }
    std::fs::write(
        older.join("crates/atomos-ci/src/adopted.rs"),
        "//! the reader before\n",
    )
    .expect("written");
    let said = home.run(
        &[
            "schedule",
            "verify",
            "--checkout",
            older.to_str().expect("a UTF-8 path"),
        ],
        &[],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "this program is not built from the schedule's code {} holds: crates/atomos-ci/src/adopted.rs differ; install it from there with cargo xtask schedule install",
            older.display()
        )),
        "{}",
        said.all
    );
    let nowhere = home.path("nowhere");
    let said = home.run(
        &[
            "schedule",
            "verify",
            "--checkout",
            nowhere.to_str().expect("a UTF-8 path"),
        ],
        &[],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("crates/atomos-ci/src/schedule.rs (No such file or directory"),
        "{}",
        said.all
    );
    for arguments in [
        &["schedule", "show", "--all"][..],
        &["schedule", "show", workspace],
        &["schedule", "code", workspace],
    ] {
        let said = home.run(arguments, &[], &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {}", said.all);
    }
}

/// Verifies: REQ-CI-18. Technique: equivalence partitions -- a stage that
/// passes, one that fails, one that cannot start. Oracle: specification --
/// the stage's script handed the stage, the exit code, the status said.
#[test]
fn a_stage_s_job_runs_the_ci_here_and_says_how_it_ended() {
    let home = Home::new();
    let repository = home.repository();
    let target = home.path("target");
    let history = home.path("history");
    let environment = [
        ("FIXTURE_IN", repository.to_str().expect("a UTF-8 path")),
        ("CARGO_TARGET_DIR", target.to_str().expect("a UTF-8 path")),
        ("ATOMOS_CI_HISTORY", history.to_str().expect("a UTF-8 path")),
        ("ATOMOS_CI_CORES", "4"),
    ];
    let said = home.run(&["schedule", "run", "fuzzing"], &environment, &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(said.all.contains("== fuzz"), "{}", said.all);
    let said = home.run(
        &["schedule", "run", "fuzzing"],
        &[
            environment[0],
            environment[1],
            environment[2],
            environment[3],
            ("FIXTURE_FAIL", "1"),
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("cargo xtask test fuzz ended with status"),
        "{}",
        said.all
    );
    // No process may be started (RLIMIT_NPROC, which counts the
    // person's own): the stage's run cannot be, and that is said.
    let said = Run::new("prlimit")
        .args(["--nproc=1", "--", PROGRAM, "schedule", "run", "fuzzing"])
        .current_dir(&repository)
        .env("HOME", home.path("home"))
        .timeout(Timeout::Start)
        .output()
        .expect("prlimit ran");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&said.stdout),
        String::from_utf8_lossy(&said.stderr)
    );
    assert_eq!(said.status.code(), Some(1), "{all}");
    assert!(
        all.contains("the stage's run could not be started: "),
        "{all}"
    );
}

/// Verifies: REQ-CI-17. Technique: scenarios -- a refresh that succeeds,
/// one that fails. Oracle: specification -- the refresh's note before any
/// job, and no job after a refresh that failed, with why.
#[test]
fn the_release_tier_refreshes_its_snapshots_first_and_stops_where_it_cannot() {
    let home = Home::new();
    let repository = home.repository();
    let target = home.path("target");
    let history = home.path("history");
    let environment = [
        ("FIXTURE_IN", repository.to_str().expect("a UTF-8 path")),
        ("CARGO_TARGET_DIR", target.to_str().expect("a UTF-8 path")),
        ("ATOMOS_CI_HISTORY", history.to_str().expect("a UTF-8 path")),
        ("ATOMOS_CI_CORES", "4"),
    ];
    let said = home.run(&["publish", "deps"], &environment, &[]);
    assert!(
        said.all.contains("the advisory snapshot refreshed at "),
        "{}",
        said.all
    );
    assert!(said.all.contains("== deps"), "{}", said.all);
    let said = home.run(
        &["publish", "deps"],
        &[
            environment[0],
            environment[1],
            environment[2],
            environment[3],
            ("FIXTURE_FETCH_FAILS", "1"),
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "the release tier refreshes its snapshots first: the advisory database could not be fetched: error: the network is down"
        ),
        "{}",
        said.all
    );
    assert!(!said.all.contains("== deps"), "{}", said.all);
}

/// Verifies: C-TECHNOLOGY-2. Technique: scenarios -- the job run in a
/// checkout whose commit holds a register no clock can find lapsed, then
/// one whose look is decades old. Oracle: specification -- the exit code,
/// the lapsed row named and the count of rows that want a look, from the
/// directory the job runs in.
#[test]
fn the_technology_choices_job_reads_the_commit_it_runs_in() {
    let home = Home::new();
    let repository = home.path("register");
    let register = repository.join("docs/planning/performance.md");
    std::fs::create_dir_all(register.parent().expect("a directory")).expect("made");
    let commit = |looked: &str| {
        std::fs::write(
            &register,
            format!(
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | rust-lld | Q-1 | GNU ld | none | {looked} |\n"
            ),
        )
        .expect("written");
        for arguments in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "a register",
            ],
        ] {
            let said = Run::new("git")
                .args(arguments)
                .current_dir(&repository)
                .output()
                .expect("git ran");
            assert!(said.status.success(), "git {arguments:?}: {said:?}");
        }
    };
    let within = [("FIXTURE_IN", repository.to_str().expect("a UTF-8 path"))];
    commit("9999-12-31");
    let said = home.run(&["schedule", "run", "technology-choices"], &within, &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all
            .contains("every row of docs/planning/performance.md was looked at within 60 days of "),
        "{}",
        said.all
    );
    commit("2000-01-01");
    let said = home.run(&["schedule", "run", "technology-choices"], &within, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    for line in [
        "docs/planning/performance.md:5: Build, \"rust-lld\": last looked at on 2000-01-01, ",
        "1 row(s) of the register of technology choices want a look: look at each again and \
         write the day (D-20261224-0545-5)",
    ] {
        assert!(said.all.contains(line), "{line}: {}", said.all);
    }
}

/// Verifies: REQ-CI-15, REQ-CI-19. Technique: fault injection -- no curl,
/// no cargo-deny, no systemctl along PATH; a place that cannot be written;
/// a HOME that is a file; units where `XDG_CONFIG_HOME` says. Oracle:
/// specification -- the exit code and what each failure says.
#[test]
fn a_program_that_cannot_be_started_or_a_place_that_cannot_be_written_is_said() {
    let home = Home::new();
    let nowhere = [("PATH", "/nonexistent")];
    let said = home.run(&["schedule", "run", "toolchain-snapshot"], &nowhere, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the list of Rust's manifests could not be fetched: "),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &nowhere, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the advisory database could not be fetched: "),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "install"], &nowhere, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("systemctl --user daemon-reload could not be run: "),
        "{}",
        said.all
    );
    // A place the refresh may not make its scratch crate in.
    let place = home.path("home/.cargo/advisory-dbs");
    std::fs::create_dir_all(&place).expect("made");
    let mode = |bits| {
        std::fs::set_permissions(&place, std::os::unix::fs::PermissionsExt::from_mode(bits))
            .expect("its mode");
    };
    mode(0o555);
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &[], &[]);
    mode(0o755);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("/.fetching-") && said.all.contains("could not be written: "),
        "{}",
        said.all
    );
    // Units where XDG_CONFIG_HOME says.
    let config = home.path("config");
    let said = home.run(
        &["schedule", "install"],
        &[("XDG_CONFIG_HOME", config.to_str().expect("a UTF-8 path"))],
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        config
            .join("systemd/user/atomos-advisory-snapshot.timer")
            .is_file()
    );
    // A HOME that is a file: nothing can be made under it.
    let file = home.path("a-file");
    std::fs::write(&file, "x").expect("written");
    let said = home.run(
        &["schedule", "install"],
        &[("HOME", file.to_str().expect("a UTF-8 path"))],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "{}/.local/libexec/atomos could not be written: ",
            file.display()
        )),
        "{}",
        said.all
    );
}
