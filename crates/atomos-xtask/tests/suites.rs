// SPDX-License-Identifier: Apache-2.0

//! Every test in the stages of its suite (CONTRIBUTING §10, roadmap
//! M0.256), end to end over a repository of the test's own -- two crates,
//! each kind of gate §5d rule 33 gives a test target, and the fuzz targets'
//! project -- whose targets the real `cargo metadata` says: the contract
//! stage's job reading the files the index holds, and `cargo xtask suite list`
//! listing what the stages of the shell script run. Technique: scenario
//! tests over the requirement, one cause each; the oracle is the
//! specification -- each target's suite as rule 33 gives it, and the
//! stages that run it.

mod common;

use std::path::PathBuf;

use atomos_ci::run::Outcome;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The cargo that built the tests: the one that says the targets.
const CARGO: &str = env!("CARGO");

/// A member's manifest: `name`, with `more` after its `[package]`.
fn manifest(name: &str, more: &str) -> String {
    format!(
        "[package]\nname = \"{name}\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.1.0\"\n{more}"
    )
}

/// A repository planted for the test, in a directory removed when the test
/// ends.
struct Planted {
    directory: tempfile::TempDir,
}

impl Planted {
    /// The workspace: `atomos-alpha`, a library with a test of no gate, a
    /// test its head gates on the network, a `harness = false` target its
    /// manifest gates so, and a module of tests behind its feature
    /// `harness`; `atomos-beta`, an acceptance target gated on qemu and
    /// network that holds the measurements' module `real_world`, a
    /// `harness = false` target gated on qemu that holds none (as
    /// atomos-cli's `variants_booted`), and the features real-world and
    /// kms, which gate within its targets; and one fuzz target. Both locks
    /// written by the real cargo, every file staged.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let planted = Self { directory };
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\"]\n",
            ),
            (
                "crates/atomos-alpha/Cargo.toml",
                &manifest(
                    "atomos-alpha",
                    "\n[features]\nharness = []\nnetwork = []\n\n[[test]]\nname = \"built\"\nharness = false\nrequired-features = [\"network\"]\n",
                ),
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! The library.\n#[cfg(feature = \"harness\")]\nmod harness;\n",
            ),
            (
                "crates/atomos-alpha/src/harness.rs",
                "//! The reference server.\n#[test]\nfn answers() {}\n",
            ),
            (
                "crates/atomos-alpha/tests/plain.rs",
                "#[test]\nfn holds() {}\n",
            ),
            (
                "crates/atomos-alpha/tests/names.rs",
                include_str!("fixtures/suites/names.rs.txt"),
            ),
            ("crates/atomos-alpha/tests/built.rs", "fn main() {}\n"),
            (
                "crates/atomos-beta/Cargo.toml",
                &manifest(
                    "atomos-beta",
                    "\n[features]\nnetwork = []\nqemu = []\nreal-world = [\"qemu\", \"network\"]\nkms = []\n\n[[test]]\nname = \"booted\"\nharness = false\nrequired-features = [\"qemu\"]\n",
                ),
            ),
            ("crates/atomos-beta/src/main.rs", "fn main() {}\n"),
            (
                "crates/atomos-beta/tests/qemu.rs",
                include_str!("fixtures/suites/qemu.rs.txt"),
            ),
            (
                "crates/atomos-beta/tests/qemu/real_world.rs",
                "#![cfg(feature = \"real-world\")]\n#[test]\n#[ignore]\nfn measures() {}\n",
            ),
            ("crates/atomos-beta/tests/booted.rs", "fn main() {}\n"),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"atomos-fuzz\"\nedition = \"2024\"\nlicense = \"Apache-2.0\"\npublish = false\nversion = \"0.0.0\"\n\n[[bin]]\nname = \"read_a\"\npath = \"targets/read_a.rs\"\n\n[workspace]\n",
            ),
            ("fuzz/targets/read_a.rs", "fn main() {}\n"),
        ] {
            planted.write(path, text);
        }
        for project in [".", "fuzz"] {
            let said = Run::new(CARGO)
                .args(["generate-lockfile", "--offline"])
                .current_dir(planted.root().join(project))
                .timeout(Timeout::Start)
                .output()
                .expect("cargo ran");
            assert!(said.status.success(), "the lock of {project}: {said:?}");
        }
        atomos_testkit::repository::made(&planted.root(), &[]);
        planted.git(&["add", "."]);
        planted
    }

    /// The repository.
    fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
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
            .timeout(Timeout::Start)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    }

    /// The contract stage's job over the repository: how it came out, and
    /// its log.
    fn checked(&self) -> (Outcome, String) {
        let log = self.directory.path().join("suites.log");
        let outcome =
            atomos_ci::suites::run(&self.root(), std::fs::File::create(&log).expect("a log"));
        (outcome, std::fs::read_to_string(&log).expect("its log"))
    }

    /// `cargo xtask` with `arguments` after `__suites` -- or `suite list`
    /// for `["list"]` -- in the repository.
    fn suites(&self, arguments: &[&str]) -> Said {
        let command: &[&str] = if arguments == ["list"] {
            &["suite", "list"]
        } else {
            &["__suites"]
        };
        let arguments: &[&str] = if arguments == ["list"] {
            &[]
        } else {
            arguments
        };
        Said::from(
            Run::new(PROGRAM)
                .args(command)
                .args(arguments)
                .current_dir(self.root())
                .env("CARGO_TARGET_DIR", self.directory.path().join("target"))
                .timeout(Timeout::Start)
                .output()
                .expect("the driver ran"),
        )
    }
}

/// Verifies: REQ-CI-587. Technique: scenario. Oracle: specification -- a
/// tree whose every test is in its suite passes, the tests run by hand
/// named with the decision that says so; the head of a test's file is
/// read from the index, so that a change not staged is not judged, and a
/// staged one is.
#[test]
fn the_contract_job_passes_a_tree_whose_every_test_is_in_its_stages_by_the_index() {
    let planted = Planted::new();
    let (outcome, log) = planted.checked();
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains(
            "every test in its stages: 12 units -- 3 ordinary, 1 feature-gated, 2 over the \
             network, 2 acceptance, 1 measured, 1 documented, 1 fuzzed, 0 modelled by loom, 1 \
             by hand"
        ),
        "{log}"
    );
    assert!(
        log.contains("atomos-beta feature kms: by hand, decision 0157"),
        "{log}"
    );

    // A gate no suite runs, in the working tree alone: the index is what
    // the next commit holds.
    let either = include_str!("fixtures/suites/either.rs.txt");
    planted.write("crates/atomos-alpha/tests/names.rs", either);
    assert_eq!(planted.checked().0, Outcome::Passed);
    planted.git(&["add", "crates/atomos-alpha/tests/names.rs"]);
    let (outcome, log) = planted.checked();
    assert_eq!(
        outcome,
        Outcome::Failed("1 test(s) or target(s) in no stage".to_owned()),
        "{log}"
    );
    assert!(
        log.contains(
            "  FAIL  atomos-alpha/names (crates/atomos-alpha/tests/names.rs): gates the file by \
             a predicate that names a feature otherwise"
        ),
        "{log}"
    );
}

/// Verifies: REQ-CI-587. Technique: partition. Oracle: specification --
/// where cargo or git cannot say what the check reads, the job fails,
/// saying which, rather than pass on nothing.
#[test]
fn the_contract_job_fails_where_cargo_or_git_cannot_say_the_tree() {
    let planted = Planted::new();
    std::fs::remove_file(planted.root().join("fuzz/Cargo.lock")).expect("removed");
    let (outcome, log) = planted.checked();
    assert!(
        matches!(&outcome, Outcome::Failed(why) if why.contains("the targets could not be asked of cargo")),
        "{outcome:?}: {log}"
    );
    assert!(log.contains("the fuzz targets"), "{log}");

    let unversioned = tempfile::tempdir().expect("a directory of the test's own");
    let log = unversioned.path().join("suites.log");
    let outcome = atomos_ci::suites::run(
        unversioned.path(),
        std::fs::File::create(&log).expect("a log"),
    );
    assert!(
        matches!(&outcome, Outcome::Failed(why) if why.contains("the index could not be read")),
        "{outcome:?}"
    );
}

/// Verifies: REQ-CI-587, REQ-CI-588, REQ-CI-668. Technique: partition. Oracle:
/// specification -- each suite's targets as the stages of the shell script
/// read them, of a crate named or of every crate, and the table a person
/// reads.
#[test]
fn the_stages_are_told_the_targets_of_their_suite_from_cargo_s_metadata() {
    let planted = Planted::new();
    let network = planted.suites(&["network"]);
    assert_eq!(network.code, Some(0), "{}", network.all());
    // No crate of the tree reads a pinned public test collection: its
    // store is `-`, and nothing is laid (decision 0442).
    assert_eq!(network.output, "atomos-alpha\tnetwork\t-\tbuilt\tnames\n");
    let named = planted.suites(&["network", "atomos-beta"]);
    assert_eq!((named.code, named.output.as_str()), (Some(0), ""));
    let effect = planted.suites(&["effect"]);
    assert_eq!(
        effect.output,
        "atomos-beta\tqemu\tbooted\natomos-beta\tnetwork,qemu\tqemu\n"
    );
    // The measurements' feature turns on qemu and the network, which both
    // acceptance targets need; of them, the one that holds the module
    // real_world is the measurements', read from the index.
    let measured = planted.suites(&["measurements"]);
    assert_eq!(measured.output, "atomos-beta\treal-world\tqemu\n");
    // The library's tests behind the product's feature: built with it.
    let gated = planted.suites(&["feature-gated"]);
    assert_eq!(gated.output, "atomos-alpha\tharness\t--lib\n");
    let listed = planted.suites(&["list"]);
    assert_eq!(listed.code, Some(0), "{}", listed.all());
    assert!(
        listed.output.contains(
            "atomos-alpha\ttest\tbuilt\tnetwork\tnetwork\tfeature/affected release/mechanism\n"
        ),
        "{}",
        listed.output
    );
    assert!(
        listed.output.contains(
            "atomos-alpha\ttest\tplain\t-\tordinary\tfeature/affected feature/coverage \
             release/mechanism release/coverage release/flakes\n"
        ),
        "{}",
        listed.output
    );
    assert!(
        listed
            .output
            .contains("atomos-fuzz\tfuzz\tread_a\t-\tcorpus\tfeature/replay release/replay\n"),
        "{}",
        listed.output
    );
}

/// Verifies: REQ-CI-6180, REQ-PDF-247. Technique: scenario, the network's
/// suite of a tree one of whose crates' tests take `atomos-corpora`, run by
/// the driver's program beside a Cargo that is the real one but for the
/// lay, which says a note on its standard error and an answer on its
/// standard output. Oracle: decision 0442 -- the reader's line names the
/// host's store, in atomos's own directory of this user's cache, laid by
/// `cargo xtask setup corpora` told it and the run's tier; the lay's notes
/// reach the driver's errors as they are said, its answer is not the
/// listing's, and its time is written down in the run's history.
#[test]
fn the_network_s_reader_is_handed_the_host_s_store_laid_first() {
    let planted = Planted::new();
    planted.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\", \"crates/atomos-corpora\"]\n",
    );
    planted.write(
        "crates/atomos-alpha/Cargo.toml",
        &manifest(
            "atomos-alpha",
            "\n[features]\nharness = []\nnetwork = []\n\n[dev-dependencies]\natomos-corpora = { path = \"../atomos-corpora\" }\n\n[[test]]\nname = \"built\"\nharness = false\nrequired-features = [\"network\"]\n",
        ),
    );
    planted.write(
        "crates/atomos-corpora/Cargo.toml",
        &manifest("atomos-corpora", ""),
    );
    planted.write("crates/atomos-corpora/src/lib.rs", "//! The store.\n");
    let said = Run::new(CARGO)
        .args(["generate-lockfile", "--offline"])
        .current_dir(planted.root())
        .timeout(Timeout::Start)
        .output()
        .expect("cargo ran");
    assert!(said.status.success(), "the lock: {said:?}");
    planted.git(&["add", "."]);
    let here = planted.directory.path();
    let cargo = here.join("cargo");
    atomos_testkit::executable::write(
        &cargo,
        format!(
            "#!/bin/sh\n\
             [ \"$1\" = xtask ] || exec '{CARGO}' \"$@\"\n\
             printf '%s\\n' \"$*\" >'{asked}'\n\
             echo 'laying the corpora: 0 of 1 files' >&2\n\
             echo '/the/lay/s/own/answer'\n",
            asked = here.join("asked").display()
        ),
        0o755,
    );
    let history = here.join("history");
    std::fs::create_dir(&history).expect("made");
    let said = Said::from(
        Run::new(PROGRAM)
            .args(["__suites", "network", "atomos-alpha"])
            .current_dir(planted.root())
            .env("CARGO", &cargo)
            .env("CARGO_TARGET_DIR", here.join("target"))
            .env("XDG_CACHE_HOME", here.join("cache"))
            .env("ATOMOS_CI_HISTORY", &history)
            .env("ATOMOS_CI_KEPT", "release")
            .env("ATOMOS_CI_TIER", "release")
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    );
    assert_eq!(said.code, Some(0), "{}", said.all());
    let store = here.join("cache/atomos/corpora");
    assert_eq!(
        said.output,
        format!("atomos-alpha\tnetwork\t{}\tbuilt\tnames\n", store.display())
    );
    assert!(
        said.errors.contains("laying the corpora: 0 of 1 files\n"),
        "{}",
        said.all()
    );
    let asked = std::fs::read_to_string(here.join("asked")).expect("the lay asked");
    assert!(
        asked.starts_with(&format!(
            "xtask setup corpora --into {} --within 3600 --tier release",
            store.display()
        )),
        "{asked}"
    );
    let written =
        std::fs::read_to_string(history.join("corpora.tsv")).expect("its time written down");
    assert!(
        written
            .lines()
            .any(|row| row.split('\t').nth(5) == Some("corpora")),
        "{written}"
    );
}

/// Verifies: REQ-CI-587. Technique: partition. Oracle: specification --
/// the task's usage, a tree with a test in no suite, which no stage is told
/// a part of, and one cargo cannot say.
#[test]
fn the_task_refuses_what_is_no_suite_and_a_tree_with_a_test_in_none() {
    let planted = Planted::new();
    for (arguments, said) in [
        (&[][..], "cargo xtask: missing suite operand"),
        (
            &["ordinary"][..],
            "cargo xtask: invalid argument 'ordinary' for 'SUITE'",
        ),
    ] {
        let refused = planted.suites(arguments);
        assert_eq!(refused.code, Some(3), "{}", refused.all());
        assert!(refused.errors.contains(said), "{}", refused.errors);
    }
    planted.write(
        "crates/atomos-alpha/Cargo.toml",
        &manifest(
            "atomos-alpha",
            "\n[features]\nnetwork = []\nshortwave = []\n\n[[test]]\nname = \"built\"\nharness = false\nrequired-features = [\"shortwave\"]\n",
        ),
    );
    let refused = planted.suites(&["network"]);
    assert_eq!(refused.code, Some(1), "{}", refused.all());
    assert!(
        refused.errors.contains(
            "atomos-alpha/built (crates/atomos-alpha/tests/built.rs) is gated on shortwave"
        ),
        "{}",
        refused.errors
    );
    assert!(refused.output.is_empty(), "{}", refused.output);

    // Where cargo cannot say the fuzz targets' project, nothing is listed.
    std::fs::remove_file(planted.root().join("fuzz/Cargo.lock")).expect("removed");
    let unasked = planted.suites(&["list"]);
    assert_eq!(unasked.code, Some(1), "{}", unasked.all());
    assert!(
        unasked
            .errors
            .contains("the targets could not be asked of cargo"),
        "{}",
        unasked.errors
    );

    // Where git cannot read the index the tests are read from, nothing is
    // listed either.
    std::fs::write(planted.root().join(".git/index"), b"no index").expect("written");
    let unread = planted.suites(&["list"]);
    assert_eq!(unread.code, Some(1), "{}", unread.all());
    // Git's own words, said whole: its index is corrupt.
    assert!(unread.errors.contains("index"), "{}", unread.errors);
    assert!(unread.output.is_empty(), "{}", unread.output);

    let unversioned = tempfile::tempdir().expect("a directory of the test's own");
    let outside = Said::from(
        Run::new(PROGRAM)
            .args(["suite", "list"])
            .current_dir(unversioned.path())
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    );
    assert_eq!(outside.code, Some(1), "{}", outside.all());
}
