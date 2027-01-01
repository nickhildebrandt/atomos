// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask schedule` and `cargo xtask validate schedule` end to end
//! (decision 0200, Q-625, roadmap M0.83):
//! the CI's scheduled jobs, defined once, listed, run, checked and
//! installed by the driver's program in a home of the test's own, the
//! programs it starts -- cargo-deny's fetch, curl, systemctl -- the test's,
//! answering as each test asks and noting how they were asked. Technique:
//! scenario tests over the snapshot's requirements and the portable job's;
//! the oracle is the exit code, what the program said, the files a refresh
//! and an install leave, and the calls of the programs.

use std::path::{Path, PathBuf};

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

/// curl as the tests' own: each release's manifest -- here the record the
/// verifier says of it -- and its signature written where it is asked,
/// answered by its HTTP status; the candidate's only where the test asks,
/// a forged signature or a network that is down where it asks; and the
/// list of Rust's manifests on its output, or one that lists no release,
/// or the server's refusal of the list alone, where the test asks.
const CURL: &str = r#"#!/bin/bash
printf 'curl %s\n' "$*" >> "$FIXTURE_CALLS"
while [ $# -gt 1 ]; do [ "$1" = --output ] && output=$2; shift; done
record() { printf '{"version":"%s","said":"%s (ded5c06cf 2025-12-08)","digest":"%s","artefacts":{"rustc x86_64-unknown-linux-gnu":"%s"}}' "$1" "$1" "$2" "$2" > "$output"; }
case "$FIXTURE_CHANNEL:$1" in
    down:*) echo "curl: (6) Could not resolve host" >&2; exit 6 ;;
    junk:https://static.rust-lang.org/manifests.txt) echo "<html>moved</html>"; exit 0 ;;
    listless:https://static.rust-lang.org/manifests.txt) echo "curl: (22) The requested URL returned error: 404" >&2; exit 22 ;;
    *:https://static.rust-lang.org/manifests.txt)
        printf 'static.rust-lang.org/dist/2025-12-11/channel-rust-1.92.0.toml\nstatic.rust-lang.org/dist/2025-12-11/channel-rust-1.92.toml\nstatic.rust-lang.org/dist/2025-10-30/channel-rust-1.91.0.toml\nstatic.rust-lang.org/dist/2025-12-12/channel-rust-nightly.toml\n'
        exit 0 ;;
    forged:*.asc) echo forged > "$output" ;;
    *.asc) echo signed > "$output" ;;
    *:https://static.rust-lang.org/dist/channel-rust-stable.toml) record 1.92.0 "$(printf 'a%.0s' {1..64})" ;;
    *:https://static.rust-lang.org/dist/channel-rust-1.91.0.toml) record 1.91.0 "$(printf 'c%.0s' {1..64})" ;;
    *:https://dev-static.rust-lang.org/dist/channel-rust-1.93.0.toml)
        [ -n "$FIXTURE_CANDIDATE" ] || { printf 404; exit 0; }
        record 1.93.0 "$(printf 'b%.0s' {1..64})" ;;
    *) printf 404; exit 0 ;;
esac
printf 200
"#;

/// The verifier as the tests' own, as the install lays it: a manifest
/// whose signature says `signed` is believed and said as it is; once it
/// believed one, the tests' curl taken away where the test asks.
const VERIFIER: &str = r#"#!/bin/bash
[ "$1 $2 $3" = "rust-release verify --signature" ] || exit 3
[ "$(< "$4")" = signed ] || { echo "error: $5 is not a release of Rust's as its project signs one" >&2; exit 1; }
[ -n "$FIXTURE_CURL_TAKEN" ] && /usr/bin/rm "${FIXTURE_CALLS%/*}/bin/curl"
printf '%s\n' "$(< "$5")"
"#;

/// cargo as the tests' own, building the verifier: the call noted, and the
/// program it built named as cargo names it, or the build failed or naming
/// nothing where the test asks.
const CARGO: &str = r#"#!/bin/bash
printf 'cargo %s\n' "$*" >> "$FIXTURE_CALLS"
[ -n "$FIXTURE_UNBUILT" ] && { echo "error: could not compile" >&2; exit 101; }
echo '{"reason":"build-finished","success":true}'
[ -n "$FIXTURE_UNNAMED" ] && exit 0
echo "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"atomos-manual-build\"},\"executable\":\"${FIXTURE_CALLS%/*}/bin/atomos-manual-build\"}"
"#;

/// systemctl as the tests' own: every call noted, the enabling refused
/// where the test asks, and asked to show its units, the judged budgets'
/// service installed and its last run failed.
const SYSTEMCTL: &str = r#"#!/bin/bash
printf 'systemctl %s\n' "$*" >> "$FIXTURE_CALLS"
if [ "$2" = enable ] && [ -n "$FIXTURE_REFUSE" ]; then
    echo "Failed to connect to bus: No medium found" >&2; exit 1
fi
if [ "$2" = show ]; then
    printf 'Id=atomos-budgets-judged.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=inactive\nResult=exit-code\nNRestarts=0\n'
fi
exit 0
"#;

/// journalctl as the tests' own: every call noted, a cursor where one is
/// asked for, else the lines of the run asked of, an earlier line first.
const JOURNALCTL: &str = r#"#!/bin/bash
printf 'journalctl %s\n' "$*" >> "$FIXTURE_CALLS"
case "$*" in
    *--show-cursor*) printf -- '-- cursor: s=5f1c;i=1a7;b=77e2\n' ;;
    *) printf 'building\nerror: the stage ended with status 1\n' ;;
esac
"#;

/// The pipeline of the stage job's repository: it says the stage it was
/// handed, and fails where the test asks.
const LEGACY: &str = "#!/bin/bash\n[ -n \"$ATOMOS_CI_DRIVER\" ] || exit 3\necho \"== $1\"\n[ -z \"$FIXTURE_FAIL\" ]\n";

/// The revision a run builds, stated as two variables.
const REVISION: &str = "print(\"FIXTURE_REVISION=0123abc\")\nprint(\"FIXTURE_DIRTY=0\")\n";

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
            ("journalctl", JOURNALCTL),
            ("cargo", CARGO),
            ("atomos-manual-build", VERIFIER),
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
        self.run_as(Path::new(PROGRAM), arguments, environment, unset)
    }

    /// [`Home::run`] of `program`, a copy of the program.
    fn run_as(
        &self,
        program: &Path,
        arguments: &[&str],
        environment: &[(&str, &str)],
        unset: &[&str],
    ) -> Answer {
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
        let mut run = Run::new(program)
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

    /// The jobs installed, with `environment` beside the program and every
    /// variable of `unset` taken away: the verifier built by the tests'
    /// cargo.
    fn install(&self, environment: &[(&str, &str)], unset: &[&str]) -> Answer {
        let cargo = self.path("bin/cargo");
        let cargo = cargo.to_str().expect("a UTF-8 path");
        self.run(
            &["schedule", "install"],
            &[&[("CARGO", cargo)], environment].concat(),
            unset,
        )
    }

    /// The verifier laid where the install lays it, as no install did.
    fn verifier(&self) {
        let libexec = self.path("home/.local/libexec/atomos");
        std::fs::create_dir_all(&libexec).expect("made");
        atomos_testkit::executable::write(libexec.join("atomos-manual-build"), VERIFIER, 0o755);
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
                "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\t[owner:]\t[spellings:]\t[through:]\t[unreached:]\twhy\n\
                 device\t/dev/null\t-\tall\tci/host-setup.sh\tthe tests' one need\n",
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
        atomos_testkit::repository::made(&repository, &[]);
        let said = Run::new("git")
            .args(["add", "."])
            .current_dir(&repository)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git add: {said:?}");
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
        "| Fuzzing | `cargo xtask schedule run fuzzing`",
        "| Mutation | `cargo xtask __mutation run <results>`",
        "| Advisory snapshot | `cargo xtask schedule run advisory-snapshot`",
        "| Toolchain snapshot | `cargo xtask schedule run toolchain-snapshot`",
        "| Release build | `cargo xtask build release --environment reference --tested-by <run> --into ",
        "| Release signature | `cargo xtask __release request <commit> ",
    ] {
        assert!(said.all.contains(job), "{job}: {}", said.all);
    }
    for (arguments, help) in [
        (&["schedule", "run", "nothing"][..], "schedule run"),
        (&["schedule", "again"], "schedule"),
        (&["validate", "schedule", "--checkout"], "validate schedule"),
        (&["build", "units", "fuzzing"], "build units"),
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
            &["validate", "schedule", "fuzzing"][..],
            "cargo xtask validate schedule: fuzzing keeps no snapshot to check",
        ),
        (
            &["schedule", "run", "--checkout", ".", "toolchain-snapshot"],
            "cargo xtask schedule run: --checkout is taken by advisory-snapshot alone",
        ),
        (
            &["validate", "schedule"],
            "cargo xtask validate schedule: validate schedule holds a job's snapshot and timer",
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
    let said = home.run(&["validate", "schedule", "advisory-snapshot"], &[], &[]);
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
    let said = home.run(&["validate", "schedule", "advisory-snapshot"], &[], &[]);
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
/// the servers' answers -- the stable release signed with no candidate,
/// with a candidate, a forged signature, a network that is down, a list of
/// Rust's manifests that lists no release; no verifier, no home to find it
/// in. Oracle: specification -- every stable release kept under
/// `RUSTUP_HOME` with its day, the candidate recorded and checked, curl
/// asked for both manifests and the list, what each failure says (roadmap
/// M0.279).
#[test]
fn the_toolchain_s_stable_releases_are_kept_with_their_days_and_the_candidate_beside_them() {
    let home = Home::new();
    let rustup = home.path("rustup");
    let environment = [("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path"))];
    let refresh = |more: &[(&str, &str)], unset: &[&str]| {
        home.run(
            &["schedule", "run", "toolchain-snapshot"],
            &[&environment[..], more].concat(),
            unset,
        )
    };
    let said = refresh(&[], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the verifier's word on a release's manifest could not be fetched: "),
        "{}",
        said.all
    );
    home.verifier();
    let said = refresh(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "no candidate of Rust 1.93.0 is published on https://dev-static.rust-lang.org"
        ) && said.all.contains("the toolchain snapshot refreshed at "),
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
    for asked in [
        "https://static.rust-lang.org/dist/channel-rust-stable.toml",
        "https://static.rust-lang.org/dist/channel-rust-stable.toml.asc",
        "https://dev-static.rust-lang.org/dist/channel-rust-1.93.0.toml",
        "https://static.rust-lang.org/manifests.txt",
    ] {
        assert!(
            home.calls().contains(&format!(" {asked}\n")),
            "{}",
            home.calls()
        );
    }
    let said = refresh(&[("FIXTURE_CANDIDATE", "1")], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "attention: Rust 1.93.0 (ded5c06cf 2025-12-08) is signed on https://dev-static.rust-lang.org"
        ),
        "{}",
        said.all
    );
    let said = home.run(
        &["validate", "schedule", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "attention: a candidate is recorded, Rust 1.93.0 (ded5c06cf 2025-12-08) (its manifest bbbb"
        ),
        "{}",
        said.all
    );
    for (channel, wanted) in [
        (
            "down",
            "a release's manifest could not be fetched: curl: (6) Could not resolve host",
        ),
        (
            "forged",
            "https://static.rust-lang.org/dist/channel-rust-stable.toml is not a release of Rust's \
             as its project signs one",
        ),
        (
            "junk",
            "the list of Rust's manifests names no stable release",
        ),
    ] {
        let said = refresh(&[("FIXTURE_CHANNEL", channel)], &[]);
        assert_eq!(said.code, Some(1), "{}", said.all);
        assert!(said.all.contains(wanted), "{wanted}: {}", said.all);
    }
    let said = refresh(&[], &["HOME"]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "HOME is not set: the verifier the toolchain snapshot believes Rust's releases by is installed under it"
        ),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-6146, REQ-CI-6147. Technique: scenario -- the state
/// every build VM was in on 2026-12-28: a toolchain snapshot an older
/// installed program refreshed (its list undated, no form said) and no
/// record of the code beside that program; then the install and the
/// refresh the check names. Oracle: the brief schedulerenewed: the
/// check names the older program and the install, never a count of
/// versions; after both it passes, the place in this program's form.
#[test]
fn a_snapshot_an_older_program_wrote_is_named_so_until_the_install_renews_it() {
    let home = Home::new();
    let rustup = home.path("rustup");
    let place = rustup.join("atomos-toolchain-snapshot");
    let environment = [("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path"))];
    let stamp = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    std::fs::create_dir_all(&place).expect("made");
    std::fs::write(place.join("atomos-refreshed"), &stamp.stdout).expect("stamped");
    std::fs::write(place.join("stable"), "1.91.0\n1.92.0\n").expect("written");
    let libexec = home.path("home/.local/libexec/atomos");
    std::fs::create_dir_all(&libexec).expect("made");
    std::fs::write(libexec.join("atomos-xtask"), "an older program").expect("written");
    let check = || {
        home.run(
            &["validate", "schedule", "toolchain-snapshot"],
            &environment,
            &[],
        )
    };
    let said = check();
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the toolchain snapshot in {} was written by an older program, which says no form, \
             and this one reads form {}: run cargo xtask schedule install from a checkout of \
             the live head -- develop, or the newest line QA has pinned -- never a lane's, then \
             cargo xtask schedule run toolchain-snapshot",
            place.display(),
            atomos_ci::snapshot::TOOLCHAIN_FORM
        )),
        "{}",
        said.all
    );
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let said = home.run_as(
        &libexec.join("atomos-xtask"),
        &["schedule", "run", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    let cargo = home.path("bin/cargo");
    let said = home.run(
        &["validate", "schedule", "toolchain-snapshot"],
        &[
            environment[0],
            ("CARGO", cargo.to_str().expect("a UTF-8 path")),
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "its timer runs {}, built from this program's schedule code",
            libexec.join("atomos-xtask").display()
        )),
        "{}",
        said.all
    );
    assert_eq!(
        std::fs::read_to_string(place.join("stable")).expect("kept"),
        "1.91.0 2025-10-30\n1.92.0 2025-12-11\n"
    );
    // Its form said with the moment of its stamp.
    assert_eq!(
        std::fs::read_to_string(place.join("atomos-form")).expect("its form said"),
        format!(
            "{} {}",
            atomos_ci::snapshot::TOOLCHAIN_FORM,
            std::fs::read_to_string(place.join("atomos-refreshed")).expect("stamped")
        )
    );
}

/// Verifies: REQ-CI-15, REQ-CI-20. Technique: fault injection -- the
/// stable release believed, then the list of Rust's manifests refused by
/// its server, or not asked for at all: curl along PATH alone, and taken
/// away once the stable release is believed. Oracle: specification -- the
/// refresh fails naming the list, and stamps nothing.
#[test]
fn a_list_of_rust_s_manifests_not_had_after_the_stable_release_fails_the_refresh() {
    for (fault, wanted) in [
        (
            ("FIXTURE_CHANNEL", "listless"),
            "the list of Rust's manifests could not be fetched: curl: (22) The requested URL \
             returned error: 404",
        ),
        (
            ("FIXTURE_CURL_TAKEN", "1"),
            "the list of Rust's manifests could not be fetched: ",
        ),
    ] {
        let home = Home::new();
        home.verifier();
        let rustup = home.path("rustup");
        let bin = home.path("bin");
        let said = home.run(
            &["schedule", "run", "toolchain-snapshot"],
            &[
                ("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path")),
                ("PATH", bin.to_str().expect("a UTF-8 path")),
                fault,
            ],
            &[],
        );
        assert_eq!(said.code, Some(1), "{}", said.all);
        assert!(said.all.contains(wanted), "{wanted}: {}", said.all);
        assert!(
            home.calls()
                .contains(" https://static.rust-lang.org/dist/channel-rust-stable.toml.asc\n"),
            "{}",
            home.calls()
        );
        assert!(
            !rustup
                .join("atomos-toolchain-snapshot/atomos-refreshed")
                .exists(),
            "{}",
            said.all
        );
    }
}

/// A toolchain of `release` as rustup installs one in `rustup`: its record
/// of the artefact it installed, rustc for the GNU target, and the
/// manifest it installed from, which names rustc's hash `rustc`.
fn installed(rustup: &Path, release: &str, rustc: char) -> PathBuf {
    let toolchain = rustup.join(format!("toolchains/{release}-x86_64-unknown-linux-gnu"));
    let rustlib = toolchain.join("lib/rustlib");
    std::fs::create_dir_all(&rustlib).expect("made");
    std::fs::write(
        rustlib.join("multirust-config.toml"),
        "config_version = \"1\"\n\n[[components]]\npkg = \"rustc\"\n\
         target = \"x86_64-unknown-linux-gnu\"\nis_extension = false\n",
    )
    .expect("written");
    std::fs::write(
        rustlib.join("multirust-channel-manifest.toml"),
        format!(
            "manifest-version = \"2\"\n[pkg.rust]\nversion = \"{release} (ded5c06cf 2025-12-08)\"\n\
             [pkg.rustc.target.x86_64-unknown-linux-gnu]\navailable = true\nxz_url = \"https://static.rust-lang.org/dist/artefact.tar.xz\"\nxz_hash = \"{}\"\n",
            rustc.to_string().repeat(64)
        ),
    )
    .expect("written");
    toolchain
}

/// Verifies: REQ-CI-637. Technique: scenarios -- the pinned release's
/// toolchain installed by rustup as the stable release's record says, and
/// of other bytes; no HOME; no release.
/// Oracle: specification -- docs/ci.md, "A release of Rust, gated before
/// its day": nothing runs under a toolchain whose artefacts are not the
/// ones the Rust project signed.
#[test]
fn the_toolchain_installed_for_a_release_is_held_to_its_signed_record() {
    let home = Home::new();
    home.verifier();
    let rustup = home.path("rustup");
    let environment = [("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path"))];
    let said = home.run(
        &["schedule", "run", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    let check = |release: &str, unset: &[&str]| {
        home.run(
            &[
                "validate",
                "schedule",
                "--release",
                release,
                "toolchain-snapshot",
            ],
            &environment,
            unset,
        )
    };
    let toolchain = installed(&rustup, "1.92.0", 'a');
    let said = check("1.92.0", &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the record of Rust 1.92.0 the toolchain snapshot keeps, {}",
            rustup
                .join("atomos-toolchain-snapshot/believed/1.92.0")
                .display()
        )) && said.all.contains(&format!(
            "Rust 1.92.0 (ded5c06cf 2025-12-08), installed in {}: every artefact rustup installed \
             of it (1) is the one its signed manifest names ({})",
            toolchain.display(),
            "a".repeat(64)
        )),
        "{}",
        said.all
    );
    installed(&rustup, "1.92.0", 'e');
    let said = check("1.92.0", &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the toolchain in {} is not the one Rust's signed manifest names: rustup installed \
             other bytes than the release recorded: rustc x86_64-unknown-linux-gnu: {} \
             installed, {} recorded",
            toolchain.display(),
            "e".repeat(64),
            "a".repeat(64)
        )),
        "{}",
        said.all
    );
    let said = check("1.92.0", &["HOME"]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "HOME is not set: the verifier the toolchain snapshot believes Rust's releases by is \
             installed under it"
        ),
        "{}",
        said.all
    );
    let said = check("stable", &[]);
    assert_eq!(said.code, Some(3), "{}", said.all);
    assert!(
        said.all.contains("stable is no Rust release"),
        "{}",
        said.all
    );
    // The snapshot refreshed since by a program older than its form: its
    // records are neither read nor written (REQ-CI-6146).
    std::fs::remove_file(rustup.join("atomos-toolchain-snapshot/atomos-form")).expect("removed");
    installed(&rustup, "1.92.0", 'a');
    let said = check("1.92.0", &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the toolchain snapshot in {} was written by an older program, which says no form",
            rustup.join("atomos-toolchain-snapshot").display()
        )),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-637. Technique: scenarios -- a release not installed;
/// one the snapshot keeps no record of, believed from its own manifest and
/// then kept; one not published. Oracle: specification -- docs/ci.md, "A
/// release of Rust, gated before its day": a release never the stable one
/// here is believed by its own signature before its toolchain is held to
/// it, and nothing is fetched for a toolchain that is not there.
#[test]
fn a_release_the_snapshot_keeps_no_record_of_is_believed_from_its_own_manifest() {
    let home = Home::new();
    home.verifier();
    let rustup = home.path("rustup");
    let environment = [("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path"))];
    let check = |release: &str| {
        home.run(
            &[
                "validate",
                "schedule",
                "--release",
                release,
                "toolchain-snapshot",
            ],
            &environment,
            &[],
        )
    };
    // A release not installed is said so, and nothing is fetched for it.
    let said = check("1.91.0");
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "Rust 1.91.0 is not installed in {}",
            rustup
                .join("toolchains/1.91.0-x86_64-unknown-linux-gnu")
                .display()
        )) && !home.calls().contains("channel-rust-1.91.0.toml"),
        "{}",
        said.all
    );
    // A release never the stable one here: its own manifest believed, and
    // its record kept for the next check.
    installed(&rustup, "1.91.0", 'c');
    let said = check("1.91.0");
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "Rust 1.91.0 believed from https://static.rust-lang.org/dist/channel-rust-1.91.0.toml \
             by its signature"
        ),
        "{}",
        said.all
    );
    let said = check("1.91.0");
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all
            .contains("the record of Rust 1.91.0 the toolchain snapshot keeps"),
        "{}",
        said.all
    );
    installed(&rustup, "1.89.0", 'c');
    let said = check("1.89.0");
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "https://static.rust-lang.org/dist/channel-rust-1.89.0.toml is not published"
        ),
        "{}",
        said.all
    );
}

/// Verifies: CLI-060 as amended for `cargo xtask` (2026-12-29).
/// Technique: scenario -- an install rehearsed in a home that holds none.
/// Oracle: specification -- each act said, nothing copied, written or
/// asked of cargo or systemctl, and 0.
#[test]
fn a_rehearsed_install_says_its_acts_and_takes_none() {
    let home = Home::new();
    let said = home.run(&["schedule", "install", "--dry-run"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains("would copy ")
            && said
                .all
                .contains("would run systemctl --user enable --now "),
        "{}",
        said.all
    );
    assert!(!home.path("home/.local").exists(), "{}", said.all);
    assert!(!home.path("home/.config").exists(), "{}", said.all);
    assert!(!home.path("calls").exists(), "nothing asked");
}

/// Verifies: REQ-CI-19. Technique: scenarios -- an install, one systemd
/// refuses, one without HOME. Oracle: specification -- the copy, the units,
/// systemctl asked to reload and enable the timers.
#[test]
fn the_jobs_are_installed_as_timers_of_a_copy_of_the_program() {
    let home = Home::new();
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let copy = home.path("home/.local/libexec/atomos/atomos-xtask");
    assert!(copy.is_file(), "{}", said.all);
    assert_eq!(
        std::fs::read_to_string(home.path("home/.local/libexec/atomos/atomos-manual-build"))
            .expect("the verifier, copied"),
        VERIFIER
    );
    let units = home.path("home/.config/systemd/user");
    for unit in [
        "atomos-advisory-snapshot.service",
        "atomos-advisory-snapshot.timer",
        "atomos-toolchain-snapshot.service",
        "atomos-toolchain-snapshot.timer",
        "atomos-jobs-read.service",
        "atomos-jobs-read.timer",
        // The drop-in that records each run's end, beside a service the
        // install writes and one it does not.
        "atomos-advisory-snapshot.service.d/ended.conf",
        "atomos-budgets-judged.service.d/ended.conf",
    ] {
        assert!(units.join(unit).is_file(), "{unit}");
    }
    let ended = std::fs::read_to_string(units.join("atomos-budgets-judged.service.d/ended.conf"))
        .expect("the drop-in");
    for (key, command) in [("ExecCondition", "began"), ("ExecStopPost", "ended")] {
        assert!(
            ended.contains(&format!(
                "\n{key}=-{} __schedule {command} budgets-judged\n",
                copy.display()
            )),
            "{ended}"
        );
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
        "cargo --locked build --quiet --message-format json-render-diagnostics --package atomos-manual-build\n\
         systemctl --user daemon-reload\nsystemctl --user enable --now atomos-advisory-snapshot.timer atomos-toolchain-snapshot.timer atomos-jobs-read.timer\n"
    );
    for (asked, wanted) in [
        (
            "FIXTURE_UNBUILT",
            "the verifier, atomos-manual-build, could not be built here: cargo ended with status 101: error: could not compile",
        ),
        (
            "FIXTURE_UNNAMED",
            "the verifier, atomos-manual-build, could not be built here: cargo named no program it built",
        ),
    ] {
        let said = home.install(&[(asked, "1")], &[]);
        assert_eq!(said.code, Some(1), "{}", said.all);
        assert!(said.all.contains(wanted), "{wanted}: {}", said.all);
    }
    let said = home.install(&[("CARGO", "/nonexistent/cargo")], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "the verifier, atomos-manual-build, could not be built here: /nonexistent/cargo --locked build"
        ),
        "{}",
        said.all
    );
    let said = home.install(&[("FIXTURE_REFUSE", "1")], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("systemctl --user enable --now atomos-advisory-snapshot.timer atomos-toolchain-snapshot.timer atomos-jobs-read.timer failed: Failed to connect to bus: No medium found"),
        "{}",
        said.all
    );
    let said = home.install(&[], &["HOME"]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(said.all.contains("HOME is not set"), "{}", said.all);
}

/// Verifies: REQ-CI-6205. Technique: scenarios -- a copy laid for another
/// home, the toolchain refresh run from it with its verifier and without,
/// a path that is not absolute, a place that cannot be written. Oracle:
/// specification -- the program, its verifier and their record laid
/// beneath the directory as beneath a home, the units naming the copy in
/// the other home, no timer started and the home itself untouched; the
/// keeper's refresh believes a release by the verifier laid beside the
/// copy, which a new machine has no other of (REQ-CI-20).
#[test]
fn a_copy_is_laid_for_another_home_and_nothing_started() {
    let home = Home::new();
    let cargo = home.path("bin/cargo");
    let cargo = cargo.to_str().expect("a UTF-8 path");
    let into = home.path("laid");
    let into = into.to_str().expect("a UTF-8 path");
    // `schedule install`, its copy laid `into` for the account at `home`.
    let install = |into: &str, at: &str| {
        let words = ["schedule", "install", "--into", into, "--home", at];
        home.run(&words, &[("CARGO", cargo)], &[])
    };
    let said = install(into, "/var/lib/atomos/advisories");
    assert_eq!(said.code, Some(0), "{}", said.all);
    let libexec = home.path("laid/.local/libexec/atomos");
    assert!(libexec.join("atomos-xtask").is_file(), "{}", said.all);
    assert_eq!(
        std::fs::read_to_string(libexec.join("atomos-manual-build")).expect("the verifier"),
        VERIFIER
    );
    let units = home.path("laid/.config/systemd/user");
    let service = std::fs::read_to_string(units.join("atomos-toolchain-snapshot.service"))
        .expect("the service");
    assert!(
        service.contains(
            "ExecStart=/var/lib/atomos/advisories/.local/libexec/atomos/atomos-xtask schedule run toolchain-snapshot"
        ),
        "{service}"
    );
    assert!(units.join("atomos-advisory-snapshot.timer").is_file());
    assert!(
        said.all.contains(
            "the scheduled jobs atomos-advisory-snapshot.timer, atomos-toolchain-snapshot.timer, atomos-jobs-read.timer laid in "
        ),
        "{}",
        said.all
    );
    assert_eq!(
        home.calls(),
        "cargo --locked build --quiet --message-format json-render-diagnostics --package atomos-manual-build\n"
    );
    assert!(!home.path("home/.local").exists(), "{}", said.all);
    // The keeper's refresh, the laid copy run with the laid place as its
    // home, as root moves it in: Rust's release believed by the verifier
    // laid beside it, before any other refresh there; without it, none.
    let rustup = home.path("rustup");
    let keeper = [
        ("HOME", into),
        ("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path")),
    ];
    let refreshed = || {
        home.run_as(
            &libexec.join("atomos-xtask"),
            &["schedule", "run", "toolchain-snapshot"],
            &keeper,
            &[],
        )
    };
    let said = refreshed();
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
    std::fs::remove_file(libexec.join("atomos-manual-build")).expect("removed");
    let said = refreshed();
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("the verifier's word on a release's manifest could not be fetched: "),
        "{}",
        said.all
    );
    for (into, other) in [("laid", "/var/lib/atomos/advisories"), (into, "advisories")] {
        let said = install(into, other);
        assert_eq!(said.code, Some(3), "{}", said.all);
        assert!(
            said.all
                .contains("schedule install lays for another account by absolute paths alone"),
            "{}",
            said.all
        );
    }
    std::fs::write(home.path("file"), "").expect("written");
    let beneath = format!("{}/beneath", home.path("file").display());
    let said = install(&beneath, "/var/lib/atomos/advisories");
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(said.all.contains("file/beneath"), "{}", said.all);
}

/// Verifies: REQ-CI-16, REQ-CI-6227. Technique: scenario. Oracle: specification.
/// The router's watch has its units laid where asked, bounded by its
/// measured run; a job whose place installs its own units is refused, and
/// so is a gate machine's, whose units `install` lays with the program.
#[test]
fn the_router_s_units_are_laid_where_the_command_names() {
    let home = Home::new();
    let laid = home.path("router/units");
    let directory = laid.to_str().expect("a UTF-8 path");
    let said = home.run(
        &["build", "units", "--into", directory, "upstream-watch"],
        &[],
        &["HOME"],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    let service =
        std::fs::read_to_string(laid.join("atomos-upstream-watch.service")).expect("the service");
    assert!(service.contains("\nTimeoutStartSec="), "{service}");
    assert!(service.contains("\nMemoryMax="), "{service}");
    assert!(
        laid.join("atomos-upstream-watch.timer").is_file(),
        "{}",
        said.all
    );
    let said = home.run(
        &["build", "units", "--into", directory, "fuzzing"],
        &[],
        &[],
    );
    assert_eq!(said.code, Some(3), "{}", said.all);
    assert!(
        said.all.contains("the schedule writes no units of fuzzing"),
        "{}",
        said.all
    );
    let said = home.run(
        &["build", "units", "--into", directory, "advisory-snapshot"],
        &[],
        &[],
    );
    assert_eq!(said.code, Some(3), "{}", said.all);
    assert!(
        said.all
            .contains("the units of advisory-snapshot are laid by `cargo xtask schedule install`"),
        "{}",
        said.all
    );
    assert!(!laid.join("atomos-advisory-snapshot.service").exists());
}

/// Verifies: REQ-CI-6241. Technique: scenario -- the drop-ins alone
/// installed on a machine of no gate's, the router's VM. Oracle:
/// specification -- the program copied, the drop-in beside each judged
/// job's service of no gate machine's place, no service, timer, verifier
/// or gate machine's drop-in written, systemd asked to reload alone.
#[test]
fn the_drop_ins_alone_are_installed_where_no_gate_s_job_runs() {
    let home = Home::new();
    let said = home.run(&["schedule", "install", "--drop-ins"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        home.path("home/.local/libexec/atomos/atomos-xtask")
            .is_file()
    );
    assert!(
        !home
            .path("home/.local/libexec/atomos/atomos-manual-build")
            .exists()
    );
    let units = home.path("home/.config/systemd/user");
    for unit in [
        "atomos-fuzzing.service.d/ended.conf",
        "atomos-sanitizers.service.d/ended.conf",
        "atomos-upstream-watch.service.d/ended.conf",
    ] {
        assert!(units.join(unit).is_file(), "{unit}");
    }
    for unit in [
        "atomos-advisory-snapshot.service",
        "atomos-advisory-snapshot.timer",
        "atomos-advisory-snapshot.service.d",
        "atomos-jobs-read.timer",
    ] {
        assert!(!units.join(unit).exists(), "{unit}");
    }
    assert_eq!(home.calls(), "systemctl --user daemon-reload\n");
    assert!(said.all.contains("; no timer"), "{}", said.all);
}

/// Verifies: REQ-CI-6239, REQ-CI-6241. Technique: scenario through the
/// program, end to end -- a run's start recorded as systemd hands it to
/// the service's `ExecCondition=`, the journal's cursor taken; its end as
/// systemd hands it to `ExecStopPost=`, its lines asked of the journal by
/// its service after that cursor; a run outside it refused with 1; then
/// the machine's reading of its jobs kept, that end in it. Oracle:
/// `systemd.exec(5)`'s variables of a service's commands, decision 0256
/// §1 and the brief jobsalive's addenda.
#[test]
fn a_run_s_end_is_recorded_and_the_machine_s_jobs_read() {
    let home = Home::new();
    let invocation = ("INVOCATION_ID", "9bc1ca59b0904f4b869efb04178b4175");
    let said = home.run(
        &["__schedule", "began", "budgets-judged"],
        &[invocation],
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    let said = home.run(
        &["__schedule", "ended", "budgets-judged"],
        &[
            ("SERVICE_RESULT", "exit-code"),
            ("EXIT_CODE", "exited"),
            ("EXIT_STATUS", "1"),
            invocation,
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "budgets-judged: its run ended with status 1, its last line \"error: the stage ended \
             with status 1\""
        ),
        "{}",
        said.all
    );
    assert_eq!(
        home.calls(),
        "journalctl --user --lines=0 --show-cursor --quiet\n\
         journalctl --user --output=cat --no-pager --after-cursor=s=5f1c;i=1a7;b=77e2 \
         _SYSTEMD_USER_UNIT=atomos-budgets-judged.service\n"
    );
    let said = home.run(
        &["__schedule", "ended", "budgets-judged"],
        &[],
        &["SERVICE_RESULT"],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "$SERVICE_RESULT is not set as systemd sets it for a service's command: \
             __schedule began and ended run there alone"
        ),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "run", "jobs-read"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let kept = std::fs::read_to_string(home.path("home/.local/state/atomos-jobs/reading.tsv"))
        .expect("the reading kept");
    let reading = atomos_ci::liveness::reading::read(&kept).expect("a reading");
    assert_eq!(reading.jobs.len(), atomos_ci::schedule::JOBS.len());
    let judged = reading
        .jobs
        .iter()
        .find(|seen| seen.job == "budgets-judged")
        .expect("its row");
    assert_eq!(
        judged.ended.as_ref().map(|end| end.status.as_str()),
        Some("1")
    );
    // Each job installed said, as systemd keeps it, with its last run.
    assert!(judged.service.loaded(), "{kept}");
    assert!(
        said.all.contains(
            "budgets-judged: enabled, inactive, systemd's result exit-code, restarted 0 \
             time(s); its last run recorded at "
        ),
        "{}",
        said.all
    );
    assert!(home.calls().contains(
        "systemctl --user show --property=Id,LoadState,UnitFileState,ActiveState,Result,NRestarts \
         -- atomos-fuzzing.service atomos-fuzzing.timer"
    ));
}

/// Verifies: REQ-CI-19, REQ-CI-20. Technique: state transition testing
/// over the verifier the timers run: this checkout's, asked by the
/// installed copy itself, one this checkout no longer builds, none
/// buildable. Oracle: specification -- the review of 2026-12-24: a
/// verifier of an engine whose key or word changed is named before its
/// refreshes fail and the snapshot goes stale.
#[test]
fn the_check_holds_the_timers_verifier_to_the_one_this_checkout_builds() {
    let home = Home::new();
    let rustup = home.path("rustup");
    let cargo = home.path("bin/cargo");
    let environment = [
        ("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path")),
        ("CARGO", cargo.to_str().expect("a UTF-8 path")),
    ];
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let said = home.run(
        &["schedule", "run", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    let libexec = home.path("home/.local/libexec/atomos");
    let check = |more: &[(&str, &str)]| {
        home.run(
            &["validate", "schedule", "toolchain-snapshot"],
            &[&environment[..], more].concat(),
            &[],
        )
    };
    let said = check(&[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "its verifier is the one this checkout builds, {}",
            libexec.join("atomos-manual-build").display()
        )),
        "{}",
        said.all
    );
    // The installed copy, which has no checkout: laid beside its verifier.
    let said = home.run_as(
        &libexec.join("atomos-xtask"),
        &["validate", "schedule", "toolchain-snapshot"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all
            .contains("its verifier is the one installed beside it, "),
        "{}",
        said.all
    );
    // The checkout's engine changed: its verifier is no longer the one the
    // timers run.
    atomos_testkit::executable::write(
        home.path("bin/atomos-manual-build"),
        format!("{VERIFIER}# another release key\n"),
        0o755,
    );
    let said = check(&[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the timers' verifier {} is not the one this checkout builds: reinstall them from \
             a checkout of the live head -- develop, or the newest line QA has pinned -- never \
             a lane's: cargo xtask schedule install",
            libexec.join("atomos-manual-build").display()
        )),
        "{}",
        said.all
    );
    let said = check(&[("FIXTURE_UNBUILT", "1")]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "the verifier, atomos-manual-build, could not be built here: cargo ended with status \
             101: error: could not compile"
        ),
        "{}",
        said.all
    );
    std::fs::remove_file(libexec.join("atomos-manual-build")).expect("removed");
    let said = check(&[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "{} could not be read",
            libexec.join("atomos-manual-build").display()
        )),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-19. Technique: state transition testing over the
/// install: none, none findable without a home, this program's, a place
/// where the program cannot be looked for; a predecessor present, absent,
/// not removable. Oracle: specification -- the check's verdict and what it
/// says, the predecessor's presence.
#[test]
fn the_check_holds_the_timers_program_to_this_one_and_install_removes_its_predecessor() {
    let home = Home::new();
    let cargo_home = home.path("home/.cargo");
    let environment = [("CARGO_HOME", cargo_home.to_str().expect("a UTF-8 path"))];
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let check = |unset: &[&str]| {
        home.run(
            &["validate", "schedule", "advisory-snapshot"],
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
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(!predecessor.exists(), "the Python job is removed");
    let installed = libexec.join("atomos-xtask");
    let said = check(&[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "its timer runs {}, built from this program's schedule code, its {} files the same",
            installed.display(),
            atomos_ci::schedule::CODE.len()
        )),
        "{}",
        said.all
    );
    // A place where the program cannot be looked for.
    std::fs::remove_dir_all(&libexec).expect("removed");
    std::fs::write(&libexec, "a file").expect("written");
    let said = check(&[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains(&format!("{} could not be read: ", installed.display())),
        "{}",
        said.all
    );
    std::fs::remove_file(&libexec).expect("removed");
    // A predecessor that is no file: said, and the install stops.
    std::fs::create_dir_all(predecessor.join("kept")).expect("made");
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains(&format!("{} could not be removed: ", predecessor.display())),
        "{}",
        said.all
    );
}

/// Verifies: REQ-CI-6147. Technique: state transition testing over the
/// record beside the program the timers run: this program's code; the
/// program another build of it; a record of an older line, one file
/// differing; no record; one that cannot be looked at; laid again by the
/// install. Oracle: specification -- the check's verdict and what it says:
/// the code compared, never the program's bytes, and each differing file
/// named.
#[test]
fn the_check_holds_the_record_of_the_timers_program_to_this_one_s_code() {
    let home = Home::new();
    let cargo_home = home.path("home/.cargo");
    let environment = [("CARGO_HOME", cargo_home.to_str().expect("a UTF-8 path"))];
    let said = home.run(&["schedule", "run", "advisory-snapshot"], &[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let check = || {
        home.run(
            &["validate", "schedule", "advisory-snapshot"],
            &environment,
            &[],
        )
    };
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    let libexec = home.path("home/.local/libexec/atomos");
    let installed = libexec.join("atomos-xtask");
    // Another build of the same schedule code -- the same files built in
    // another checkout, whose path is in it -- is the same schedule.
    std::fs::write(&installed, "another build of the same code").expect("written");
    let said = check();
    assert_eq!(said.code, Some(0), "{}", said.all);
    // An install from an older line, whose reader of the snapshot differs:
    // the timers refresh what it reads, in its form.
    let record = libexec.join(atomos_ci::schedule::RECORD);
    std::fs::write(
        record.join("crates/atomos-ci/src/snapshot/mod.rs"),
        "//! an older reader\n",
    )
    .expect("written");
    let said = check();
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the timers run {}, built from other schedule code than this program: \
             crates/atomos-ci/src/snapshot/mod.rs differ; install them anew from a checkout of \
             the live head -- develop, or the newest line QA has pinned -- never a lane's: cargo \
             xtask schedule install",
            installed.display()
        )),
        "{}",
        said.all
    );
    // An install by a program older than the record: none beside it.
    std::fs::remove_dir_all(&record).expect("removed");
    let said = check();
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(&format!(
            "the timers run {}, which keeps no record of the schedule's code it was built from \
             beside it -- an older program installed it, or an install stopped before the \
             record: reinstall them from a checkout of the live head -- develop, or the newest \
             line QA has pinned -- never a lane's: cargo xtask schedule install",
            installed.display()
        )),
        "{}",
        said.all
    );
    // A record that cannot be looked at: a link to itself.
    std::os::unix::fs::symlink(&record, &record).expect("linked");
    let said = check();
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains(&format!("{} could not be read: ", record.display())),
        "{}",
        said.all
    );
    std::fs::remove_file(&record).expect("removed");
    // Renewed by the install: the record laid again, and the check passes.
    let said = home.install(&[], &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert_eq!(check().code, Some(0));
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
            && paths.contains(&"crates/atomos-ci/src/schedule/mod.rs"),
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
    let said = home.run(&["validate", "schedule", "--checkout", workspace], &[], &[]);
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
            "validate",
            "schedule",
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
            "validate",
            "schedule",
            "--checkout",
            nowhere.to_str().expect("a UTF-8 path"),
        ],
        &[],
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("crates/atomos-ci/src/schedule/mod.rs (No such file or directory"),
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
/// ends red, one that cannot start; a stage that passes is the unit
/// test's (`atomos_ci::schedule`'s
/// `a_stage_s_job_runs_under_the_release_its_checkout_pins_or_not_at_all`),
/// as no stage a job names passes in a checkout of the test's own. Oracle:
/// specification -- the stage's own job and its refusal said, the exit
/// code, the status said.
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
    // The fuzz stage, the driver's own job: the test's checkout holds no
    // fuzz target, so the stage runs and ends red, and the job with it.
    let said = home.run(&["schedule", "run", "fuzzing"], &environment, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("fuzz/campaign") && said.all.contains("the index holds no fuzz target"),
        "{}",
        said.all
    );
    assert!(
        said.all.contains("cargo xtask test fuzz ended with status"),
        "{}",
        said.all
    );
    // No process may be started (RLIMIT_NPROC, which counts the
    // person's own): Git cannot be asked where the checkout is, and that
    // is said -- the stage, which runs in it, cannot start either.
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
        all.contains("the checkout the job runs in could not be found: "),
        "{all}"
    );
}

/// Verifies: REQ-CI-17. Technique: scenarios -- a refresh that succeeds,
/// one that fails. Oracle: specification -- the refresh's note before any
/// job, and no job after a refresh that failed, with why. The stage's
/// header, which the driver writes before its script starts (REQ-CI-6197),
/// is the proof of a job run, and its absence of none -- though the
/// stage's other jobs fail in this repository and end the rest.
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
    let words = ["publish", "deps"];
    let said = home.run(&words, &environment, &[]);
    assert!(
        said.all.contains("the advisory snapshot refreshed at "),
        "{}",
        said.all
    );
    assert!(said.all.contains("== deps"), "{}", said.all);
    let said = home.run(
        &words,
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
            .contains("a release's manifest could not be fetched: curl "),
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
    let said = home.install(&nowhere, &[]);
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
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test shuts and opens the place it just made"
        )]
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
    let said = home.install(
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
    let said = home.install(&[("HOME", file.to_str().expect("a UTF-8 path"))], &[]);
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

/// Verifies: REQ-CI-6141. Technique: scenarios -- the job run in a
/// checkout whose table names one absolute budget, its history where the
/// environment names it: holding no record, then a run the step's writer
/// kept that judged the budget, then a later run that did not run it.
/// Oracle: specification -- the exit code and what the job says.
#[test]
fn the_budgets_judged_job_finds_each_budget_in_the_record_the_step_keeps() {
    use atomos_ci::budgets::record::{FILE, Judged, Judgement, Run, kept};
    use atomos_conformance::budgets::{ABSOLUTE, COLUMNS, Tested};
    let home = Home::new();
    let checkout = home.path("checkout");
    std::fs::create_dir_all(checkout.join("ci")).expect("made");
    let scope = "test:atomos-a/test/speed/the_work_keeps_its_budget";
    std::fs::write(
        checkout.join(atomos_ci::budgets::LIST),
        format!(
            "# The budgets.\n# kind: data\n# columns:\t{}\nwork\tthe work's processor time\t\
             processor-seconds\t{scope}\tcpu-gate\t<= 0.01\tthe runs alone on their core\t\
             {ABSOLUTE}\t0427\tSTD-PERF-03\tcrates/atomos-testkit/src/budget/mod.rs::fails\t\
             ten ms\n",
            COLUMNS.join("\t")
        ),
    )
    .expect("written");
    let history = home.path("history");
    let within = [
        ("FIXTURE_IN", checkout.to_str().expect("a UTF-8 path")),
        ("ATOMOS_CI_HISTORY", history.to_str().expect("a UTF-8 path")),
    ];
    let said = home.run(&["schedule", "run", "budgets-judged"], &within, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("holds no run of the budgets step"),
        "{}",
        said.all
    );
    let record = history.join(FILE);
    // Each run of the step ends at a second of its own, the later now.
    let second = std::time::Duration::from_secs(1);
    let now = std::time::SystemTime::now();
    let ran = |judged: Judged, ended: std::time::SystemTime| {
        let budgets = [Judgement {
            judged,
            ..Judgement::unjudged(&Tested::written(scope).expect("a budget's test"))
        }];
        let run = Run {
            ended,
            tier: "release",
            tree: "t",
            took: second,
            passed: judged == Judged::Kept,
            budgets: &budgets,
        };
        kept(&record, &run).expect("kept");
    };
    ran(Judged::Kept, now - second);
    let said = home.run(&["schedule", "run", "budgets-judged"], &within, &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "every absolute budget of ci/budgets.tsv judged within its bound in the last run of \
             the budgets step, 0\u{a0}s ago"
        ),
        "{}",
        said.all
    );
    // A later run that did not run it: only the last run counts.
    ran(Judged::Unjudged, now);
    let said = home.run(&["schedule", "run", "budgets-judged"], &within, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    for line in [
        &format!(
            "{scope} was not judged within its bound in the last run of the budgets step: the \
             run did not run its test"
        )[..],
        "1 finding(s) of the absolute budgets' record, each said above",
    ] {
        assert!(said.all.contains(line), "{line}: {}", said.all);
    }
}

/// Verifies: REQ-TEST-225. Technique: equivalence partitions -- the guard
/// of repeatable steps over a stage that passes comparing nothing and over
/// one that fails, and the effect stage run alone. Oracle:
/// D-20261229-1656: the guard runs the effect stage here with its tests
/// told to compare, and a run that compared nothing judges nothing, a
/// stage that failed is said as such; each run is kept in the machine's
/// history, and its check is red where the guard kept none or its last
/// compared nothing (the coordinator's ruling on stepshare-review finding
/// 3); the stage alone shares in a directory of its own; each directory
/// goes with its run, and one a killed run left behind with the next
/// (finding 4).
#[test]
fn the_guard_of_repeatable_steps_runs_the_effect_stage_here_and_judges_nothing_it_did_not_compare()
{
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
    // Before the guard ever ran, its check finds no run: red.
    let said = home.run(
        &["validate", "schedule", "steps-compared"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all
            .contains("holds no run of the guard of repeatable image steps"),
        "{}",
        said.all
    );
    let said = home.run(&["schedule", "run", "steps-compared"], &environment, &[]);
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains("== effect") && said.all.contains("the run compared nothing"),
        "{}",
        said.all
    );
    // A comparison a killed guard left behind goes with the next.
    let place = repository.join(atomos_ci::steps::PLACE);
    std::fs::create_dir_all(place.join("compared-killed").join("ran")).expect("left behind");
    let said = home.run(
        &["schedule", "run", "steps-compared"],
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
        said.all
            .contains("cargo xtask test effect ended with status")
            && said.all.contains(
                "compared-killed, which a run left behind as it ended without taking it away \
                 (D-20261229-1656), taken away"
            ),
        "{}",
        said.all
    );
    // Each run kept in the machine's history; the last compared nothing,
    // so the check of the guard is red.
    let record = std::fs::read_to_string(history.join(atomos_ci::steps::RECORD)).expect("kept");
    assert_eq!(
        record
            .lines()
            .filter(|line| line.ends_with("\tuncompared\tsteps-compared\t-\t-\t-\t-"))
            .count(),
        2,
        "{record}"
    );
    let said = home.run(
        &["validate", "schedule", "steps-compared"],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(1), "{}", said.all);
    assert!(
        said.all.contains(
            "did not find every repeated step, index table and compressed block alike in its \
                 last run"
        ),
        "{}",
        said.all
    );
    // The effect stage alone shares its steps in a directory of its own,
    // said as its job ends and taken away -- and one a killed run left
    // behind, which nobody holds, with it.
    std::fs::create_dir_all(place.join("run-killed").join("ran")).expect("left behind");
    let said = home.run(&["test", "effect"], &environment, &[]);
    assert_eq!(said.code, Some(0), "{}", said.all);
    assert!(
        said.all.contains(
            "the run's image steps (D-20261229-1656): 0 ran, 0 distinct, 0 run more than once; \
             0 served from the run's share"
        ),
        "{}",
        said.all
    );
    assert!(
        said.all.contains("run-killed, which a run left behind as it ended without taking it away (D-20261229-1656), taken away"),
        "{}",
        said.all
    );
    assert_eq!(
        std::fs::read_dir(&place).map(Iterator::count).ok(),
        Some(0),
        "each run's directory taken away, and nothing of the hold on the place left"
    );
}
