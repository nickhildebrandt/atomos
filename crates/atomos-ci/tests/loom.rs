// SPDX-License-Identifier: Apache-2.0

//! The job that runs the loom models (decision 0435, CONTRIBUTING §7a rule
//! 13), over a repository of the test's own: crates whose library tests
//! hold a module `interleavings` compiled with `--cfg loom` alone, as a
//! crate of models does, with no loom of their own, so that nothing is
//! asked of the world (§7). Its pass, and each way it fails or is
//! cancelled.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atomos_ci::loom::{self, BOUNDS, Bounds, REPLACING};
use atomos_ci::plan::{LOOM_BUILD, LOOM_CRATES};
use atomos_ci::replay::Setting;
use atomos_ci::run::Outcome;
use atomos_syscall_process::supervision::Stop;

/// The variable of loom's that bounds an exploration's permutations,
/// which every fixture's environment sets and its model holds absent.
const BOUNDING: &str = "LOOM_MAX_PERMUTATIONS";

/// A library whose tests hold a model, compiled with `--cfg loom` alone,
/// its body `body`, and a test beside it that a run of the models leaves
/// out.
fn modelled(body: &str) -> String {
    format!(
        "#[cfg(test)]\nmod tests {{\n    #[cfg(loom)]\n    mod interleavings {{\n        \
         #[test]\n        fn a_model() {{\n            {body}\n        }}\n    }}\n\n    \
         #[test]\n    fn a_plain_test() {{}}\n}}\n"
    )
}

/// A model that passes where loom's bound on permutations is not handed
/// to it.
fn unbounded() -> String {
    modelled(&format!(
        "assert!(std::env::var_os(\"{BOUNDING}\").is_none());"
    ))
}

/// A repository of the test's own.
struct Models {
    directory: tempfile::TempDir,
}

impl Models {
    /// A workspace of the crates `crates`, each its name and its library.
    fn new(crates: &[(&str, &str)]) -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().expect("a directory of the test's own"),
        };
        let members: Vec<String> = crates
            .iter()
            .map(|(name, _)| format!("\"crates/{name}\""))
            .collect();
        fixture.write(
            "Cargo.toml",
            &format!(
                "[workspace]\nmembers = [{}]\nresolver = \"3\"\n",
                members.join(", ")
            ),
        );
        let mut names: Vec<&str> = crates.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        let lock: String = std::iter::once("version = 4\n".to_owned())
            .chain(
                names
                    .into_iter()
                    .map(|name| format!("\n[[package]]\nname = \"{name}\"\nversion = \"0.0.0\"\n")),
            )
            .collect();
        fixture.write("Cargo.lock", &lock);
        for (name, library) in crates {
            fixture.write(
                &format!("crates/{name}/Cargo.toml"),
                &format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \
                     \"2024\"\npublish = false\n\n[lints.rust]\nunexpected_cfgs = {{ level = \
                     \"warn\", check-cfg = [\"cfg(loom)\"] }}\n"
                ),
            );
            fixture.write(&format!("crates/{name}/src/lib.rs"), library);
        }
        fixture
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// What every program of the job is given: never a compiler wrapper of
    /// a coverage run the test may be part of; the variables that would
    /// take the place of the models' flags, set -- empty, as a run under
    /// another's flags would hand them -- and loom's bound of one
    /// permutation, all of which the job takes out.
    fn setting(&self, stop: bool) -> Setting {
        let mut environment: Vec<(String, String)> = ["RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"]
            .into_iter()
            .chain(REPLACING)
            .map(|name| (name.to_owned(), String::new()))
            .collect();
        environment.push((BOUNDING.to_owned(), "1".to_owned()));
        environment.push((
            "CARGO_TARGET_DIR".to_owned(),
            self.root().join("target").display().to_string(),
        ));
        Setting {
            root: self.root().to_owned(),
            build: self.root().join("target/loom"),
            environment,
            jobserver: Some(
                atomos_syscall_process::jobserver::Server::new_in(
                    self.root().parent().expect("the fixture's own directory"),
                    2,
                )
                .expect("a jobserver"),
            ),
            stop: {
                let stopped = Stop::new();
                if stop {
                    stopped.set();
                }
                Arc::new(stopped)
            },
        }
    }

    /// The job over `setting` and the crates `crates`, within `bounds`:
    /// how it came out, and its log.
    fn judged_by(&self, setting: &Setting, crates: &[&str], bounds: Bounds) -> (Outcome, String) {
        let log = self.root().join("job.log");
        let outcome = loom::judged(
            setting,
            crates,
            &setting.build,
            std::fs::File::create(&log).expect("made"),
            bounds,
        );
        (outcome, std::fs::read_to_string(&log).expect("read"))
    }

    /// The job over the fixture's crates `crates`.
    fn judged(&self, crates: &[&str], bounds: Bounds) -> (Outcome, String) {
        self.judged_by(&self.setting(false), crates, bounds)
    }
}

/// Verifies: REQ-CI-6142. Technique: the positive partition, under the
/// variables that would replace the models' flags and loom's own bound.
/// Oracle: specification -- each crate's models are linted, built with
/// `--cfg loom` and run with no bound of loom's handed to them, the plain
/// test beside them left out, and the job passes counting them.
#[test]
fn crates_whose_models_pass_pass_the_job() {
    let fixture = Models::new(&[("first", &unbounded()), ("second", &unbounded())]);
    let (outcome, log) = fixture.judged(&["first", "second"], BOUNDS);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("test tests::interleavings::a_model ... ok")
            && !log.contains("a_plain_test ... ok")
            && log.contains(
                "        2 loom model(s) of 2 crate(s) explored every interleaving and passed\n"
            ),
        "{log}"
    );
}

/// Verifies: REQ-CI-6142. Technique: error guessing -- a crate without
/// models, a model that fails, a model clippy refuses, models that do not
/// compile, a step past its bound, and cargo that cannot be started.
/// Oracle: specification -- each is a failure that says why, never a pass.
#[test]
fn a_crate_without_models_a_failing_one_or_one_not_built_fails_the_job() {
    let fixture = Models::new(&[
        ("modelled", &unbounded()),
        (
            "plain",
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn a_plain_test() {}\n}\n",
        ),
        ("failing", &modelled("panic!(\"a race\");")),
        // Compiled, but refused by clippy: `len() == 0` (clippy::len_zero),
        // in a model, which no other stage lints.
        (
            "linted",
            &modelled("let found: Vec<u8> = Vec::new();\n            assert!(found.len() == 0);"),
        ),
        ("broken", "fn not rust"),
    ]);
    let (outcome, log) = fixture.judged(&["modelled", "plain"], BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "plain ran no loom model: its library holds no module `interleavings` of tests built \
             with `--cfg loom` (decision 0435, CONTRIBUTING \u{a7}7a rule 13)"
                .to_owned()
        ),
        "{log}"
    );
    let (outcome, log) = fixture.judged(&["failing"], BOUNDS);
    assert_eq!(
        outcome,
        Outcome::Failed(
            "failing's loom models failed: cargo ended with status 101; what they said is above \
             (decision 0435, CONTRIBUTING \u{a7}7a rule 13)"
                .to_owned()
        ),
        "{log}"
    );
    for crates in [["modelled", "linted"], ["modelled", "broken"]] {
        let (outcome, log) = fixture.judged(&crates, BOUNDS);
        assert_eq!(
            outcome,
            Outcome::Failed(format!(
                "the loom models of {} did not pass clippy: cargo ended with status 101; what it \
                 said is above (decision 0435, CONTRIBUTING \u{a7}7a rule 13)",
                crates.join(", ")
            )),
            "{log}"
        );
    }
    assert!(
        fixture
            .judged(&["linted"], BOUNDS)
            .1
            .contains("clippy::len_zero"),
        "the model's own line is what clippy refused"
    );
    let (outcome, _) = fixture.judged(
        &["modelled"],
        Bounds {
            checking: Duration::ZERO,
            ..BOUNDS
        },
    );
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains(" clippy --locked ") && why.contains("ran past its deadline of 0 s and was ended (decision 0435")),
        "{outcome:?}"
    );
    let (outcome, _) = fixture.judged(
        &["modelled"],
        Bounds {
            building: Duration::ZERO,
            ..BOUNDS
        },
    );
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains(" --no-run ran past its deadline of 0 s and was ended (decision 0435")),
        "{outcome:?}"
    );
    // Built, then run past its bound.
    let (outcome, log) = fixture.judged(
        &["modelled"],
        Bounds {
            running: Duration::ZERO,
            ..BOUNDS
        },
    );
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains("ran past its deadline of 0 s and was ended (decision 0435")),
        "{outcome:?}\n{log}"
    );
    // cargo that cannot be started: a variable past the kernel's bound.
    let mut setting = fixture.setting(false);
    setting.environment.push((
        "FIXTURE_PAST_THE_KERNEL_S_BOUND".to_owned(),
        "x".repeat(32 * 4096),
    ));
    let (outcome, _) = fixture.judged_by(&setting, &["modelled"], BOUNDS);
    assert!(
        matches!(outcome, Outcome::Failed(ref why) if why.contains(" could not be started: Argument list too long")),
        "{outcome:?}"
    );
}

/// Verifies: REQ-CI-6142, REQ-CI-12. Technique: state transition -- the
/// job asked to end before its build. Oracle: the job is cancelled, as
/// every job of the driver is (decision 0200), and runs no model.
#[test]
fn a_job_asked_to_end_is_cancelled() {
    let fixture = Models::new(&[("modelled", &unbounded())]);
    let (outcome, log) = fixture.judged_by(&fixture.setting(true), &["modelled"], BOUNDS);
    assert_eq!(outcome, Outcome::Cancelled, "{log}");
    assert!(!log.contains("a_model ... ok"), "{log}");
}

/// Verifies: REQ-CI-6142. Technique: the positive partition of the job as
/// the driver starts it. Oracle: specification -- the crates of
/// `plan::LOOM_CRATES` are built into the directory the job's setting
/// names, which a run under a candidate puts below the candidate's home,
/// and nothing into the checkout's own `target/loom`.
#[test]
fn the_job_builds_where_its_setting_says() {
    let models = unbounded();
    let crates: Vec<(&str, &str)> = LOOM_CRATES
        .iter()
        .map(|name| (*name, models.as_str()))
        .collect();
    let fixture = Models::new(&crates);
    let mut setting = fixture.setting(false);
    setting.build = fixture.root().join("home/target/loom");
    let log = fixture.root().join("job.log");
    let outcome = loom::run(&setting, std::fs::File::create(&log).expect("made"));
    let log = std::fs::read_to_string(&log).expect("read");
    assert_eq!(outcome, Outcome::Passed, "{log}");
    for name in LOOM_CRATES {
        assert!(
            setting.build.join(format!("{name}.models")).is_file(),
            "{name}'s log is in the setting's build directory"
        );
    }
    assert!(
        !fixture.root().join(LOOM_BUILD).exists(),
        "nothing is built in the checkout's own"
    );
}
