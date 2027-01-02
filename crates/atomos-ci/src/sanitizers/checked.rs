// SPDX-License-Identifier: Apache-2.0

//! The sanitizers' targets checked where a change could break their build:
//! the `clippy` stage's job `sanitizer-targets`, in stages 2 and 3
//! (assurance-r1 A1, finding assurance-a1-2).
//!
//! The sanitizers' jobs run on the router's VM alone, in no tier
//! ([`super`]): nothing else builds for their targets, so that a change
//! that breaks that build lands green and the next daily run fails before
//! it runs a test. Two did, one past the other, and the jobs never ran on
//! `develop` (2026-12-29): a dependency's build script that parsed the
//! triple with a library that knows neither target (`tss-esapi-sys`
//! 0.6.0), and Cargo's configuration giving the processor's baseline to the
//! target alone, which `atomos-hardware` refuses to be built without.
//!
//! So where the change since its base ([`crate::base`]) touches what a
//! build for either target is made by beside the Rust code -- a manifest,
//! a build script, either lock, Cargo's configuration or the toolchain's
//! pin ([`is_built_by`]) -- the job asks
//! cargo to check, for each sanitizer's target, the very crates its job
//! builds -- the decision table's ([`super::selection`]), their tests and
//! examples among them (`cargo check --tests --examples`, what `cargo test
//! --no-run` builds) -- and under AddressSanitizer the fuzz
//! workspace's targets: every build script runs, every crate is compiled
//! to its metadata, nothing is linked or run. It fails where cargo does,
//! naming the target. The list of the crates `unsafe` is allowed in
//! ([`EXCEPTIONS`]) is among them: Rust code, but what decides which crates
//! both jobs build ([`super::selection`]). A change that touches none of
//! them changes Rust code alone, which both targets compile as the target
//! does -- Cargo's
//! configuration gives them its very settings, the processor's features
//! among them, held equal by its one reader -- and which the stages before
//! compile for the target. It builds into the jobs' own directory
//! ([`super::BUILD`]), apart from every other stage's, below the
//! candidate's home in a run under the next release's candidate
//! ([`crate::candidate::builds`]), as the replay does.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use super::selection::{self, Sanitizer};
use super::{Setting, Stopped};
use crate::base::Base;
use crate::run::Outcome;

/// The file of the crates `unsafe` is allowed in
/// (`atomos_conformance::exception_crates`), by its path from the
/// repository's root: Rust code, which decides which crates each
/// sanitizer's job builds -- a crate it adds is built for both targets the
/// next day.
pub const EXCEPTIONS: &str = atomos_conformance::EXCEPTION_SOURCE;

/// The files a build for a sanitizer's target is made by beside the Rust
/// code, by their paths from the repository's root: both locks, Cargo's
/// configuration, the toolchain's pin and the list of the crates `unsafe`
/// is allowed in, which selects what is built -- and every manifest and
/// every build script, matched by their names ([`is_built_by`]).
pub const BUILT_BY: [&str; 5] = [
    "Cargo.lock",
    "fuzz/Cargo.lock",
    ".cargo/config.toml",
    "rust-toolchain.toml",
    EXCEPTIONS,
];

/// The names of a manifest and of a package's build script, wherever
/// they stand: a build script runs for the target it builds, and may
/// refuse one.
const NAMED: [&str; 2] = ["Cargo.toml", "build.rs"];

/// How long one build of a check may take of the clock -- a target's
/// crates, or AddressSanitizer's fuzz targets: an hour, the
/// `affected` stage's bound for a crate's tests. Measured on 2026-12-29
/// on a build VM of 64 processors loaded by other runs (atomos-build19,
/// load 103 to 133): both targets from nothing in 188 s -- AddressSanitizer's
/// 69 crates and the fuzz targets in 142 s, ThreadSanitizer's 21 crates in
/// 43 s --, and 18 s built.
pub const BOUND: Duration = Duration::from_hours(1);

/// Whether a change to the file at `path`, from the repository's root,
/// changes what a build for a sanitizer's target is made by.
#[must_use]
pub fn is_built_by(path: &str) -> bool {
    BUILT_BY.contains(&path)
        || NAMED.iter().any(|name| {
            path == *name
                || path
                    .strip_suffix(name)
                    .is_some_and(|folder| folder.ends_with('/'))
        })
}

/// The job over the repository at `root`, the change judged since the
/// base `named` gives ([`crate::base::resolved`]), each sanitizer's
/// setting `setting` gives it, its builds below `build`: what it did
/// written to `log`, and how it came out.
#[must_use]
pub fn run(
    root: &Path,
    mut log: File,
    named: Option<&str>,
    setting: &dyn Fn(Sanitizer) -> Setting,
    build: &Path,
) -> Outcome {
    let (base, inputs) = match changed(root, named) {
        Ok(changed) => changed,
        // The reason and its remedy, as every job that compares says them.
        Err(Unread::Baseless(baseless)) => return failed(&mut log, baseless.reported()),
        Err(error) => return failed(&mut log, atomos_error::said(&error)),
    };
    if inputs.is_empty() {
        let _ = writeln!(
            log,
            "        nothing a build for the sanitizers' targets is made by changed since {base}: \
             no manifest, build script, lock, Cargo configuration, toolchain pin or list of \
             the crates unsafe is allowed in; only Rust code, which they compile as the target \
             does"
        );
        return Outcome::Passed;
    }
    let _ = writeln!(
        log,
        "        changed since {base}, which builds for the sanitizers' targets are made by: {}",
        inputs.join(", ")
    );
    match checked(&mut log, setting, build) {
        Ok(()) => Outcome::Passed,
        Err(Stopped::Cancelled) => Outcome::Cancelled,
        Err(Stopped::Failed(why)) => failed(&mut log, why),
    }
}

/// Why the change could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// It has no base to compare with.
    #[error("the change has no base to compare with")]
    Baseless(#[source] crate::base::Baseless),
    /// Git could not compare the tree with its base.
    #[error("Git cannot compare the tree with its base")]
    Uncompared(#[source] crate::repository::Error),
}

/// The base the change of the repository at `root` is judged since, as
/// `named` gives it, and the files it changes that a build for a
/// sanitizer's target is made by ([`is_built_by`]), in order.
///
/// # Errors
///
/// [`Unread`]: no base, or Git could not compare with it.
pub fn changed(root: &Path, named: Option<&str>) -> Result<(Base, Vec<String>), Unread> {
    let base = crate::base::resolved(root, named).map_err(Unread::Baseless)?;
    let mut inputs: Vec<String> = crate::repository::changed(root, base.compared())
        .map_err(Unread::Uncompared)?
        .into_iter()
        .filter(|path| is_built_by(path))
        .collect();
    inputs.sort_unstable();
    inputs.dedup();
    Ok((base, inputs))
}

/// Each sanitizer's crates checked for its target, and under
/// AddressSanitizer the fuzz targets, as `setting` gives each, built below
/// `build`, what cargo said and how long each took written to `log`.
fn checked(
    log: &mut File,
    setting: &dyn Fn(Sanitizer) -> Setting,
    build: &Path,
) -> Result<(), Stopped> {
    // The graph is the host's triple's, whichever target builds.
    let crates = super::crates_of(&setting(Sanitizer::Address))?;
    for sanitizer in Sanitizer::ALL {
        let setting = setting(sanitizer);
        let tested = selection::tested(sanitizer, &crates);
        let began = Instant::now();
        if !tested.is_empty() {
            // What `cargo test --no-run` builds: the tests and the examples.
            let mut arguments = vec!["check", "--tests", "--examples"];
            for name in &tested {
                arguments.extend(["-p", name]);
            }
            super::built(
                &setting.cargo(&setting.root, &arguments, build),
                &setting,
                log,
                BOUND,
                "the crates' tests",
            )?;
        }
        let fuzzed = sanitizer.fuzzes() && setting.root.join(crate::replay::MANIFEST).is_file();
        if fuzzed {
            super::built(
                &setting.cargo(
                    &setting.root,
                    &[
                        "check",
                        "--bins",
                        "--manifest-path",
                        crate::replay::MANIFEST,
                    ],
                    &build.join("fuzz"),
                ),
                &setting,
                log,
                BOUND,
                "the fuzz targets",
            )?;
        }
        let _ = writeln!(
            log,
            "        {}: the tests of {} crate(s){} checked for {} in {} s",
            sanitizer.word(),
            tested.len(),
            if fuzzed { " and the fuzz targets" } else { "" },
            setting.target,
            began.elapsed().as_secs()
        );
    }
    Ok(())
}

/// `why` written to `log` as the job's failure, and the failure.
fn failed(log: &mut File, why: String) -> Outcome {
    let _ = writeln!(log, "  FAIL  sanitizer-targets: {why}");
    Outcome::Failed(why)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use atomos_syscall_process::supervision::Stop;

    use super::{BUILT_BY, is_built_by, run};
    use crate::run::Outcome;
    use crate::sanitizers::Setting;

    /// The workspace's crates, each by its folder, written whole as the
    /// root manifest writes it, and its name: an exception's and one of no
    /// exception and no binding.
    const MEMBERS: [(&str, &str); 2] = [
        ("crates/atomos-syscall", "atomos-syscall"),
        ("crates/atomos-plain", "atomos-plain"),
    ];

    /// The host's own target, which these tests check for: the sanitizers'
    /// need their runtimes, which the job's own run is for.
    const HOST: &str = "x86_64-unknown-linux-gnu";

    /// `text` written to `path` under `root`, its folders made.
    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// Git asked in `root`, which must agree: what it said, trimmed.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args(
                [
                    "-c",
                    "user.name=atomos",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                ]
                .iter()
                .chain(arguments),
            )
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success(), "git {arguments:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// A workspace of the test's own laid in `repository` under
    /// `directory`: an exception's crate and a crate of no exception that
    /// depends on nothing -- or, `refused`, on `refuser-sys` beside the
    /// repository, a binding by its name whose build script refuses every
    /// target --, and a fuzz workspace of one target.
    fn laid(directory: &Path, refused: bool) {
        let root = directory.join("repository");
        write(
            directory,
            "refuser-sys/Cargo.toml",
            "[package]\nname = \"refuser-sys\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             links = \"refuser\"\n",
        );
        write(directory, "refuser-sys/src/lib.rs", "");
        write(
            directory,
            "refuser-sys/build.rs",
            "fn main() {\n    panic!(\"refuses {:?}\", std::env::var(\"TARGET\"));\n}\n",
        );
        write(&root, ".gitignore", "/target/\n");
        write(
            &root,
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-syscall\", \"crates/atomos-plain\"]\n",
        );
        let (dependency, depends, package) = if refused {
            (
                "\n[dependencies]\nrefuser-sys = { path = \"../../../refuser-sys\" }\n",
                "dependencies = [\n \"refuser-sys\",\n]\n",
                "\n[[package]]\nname = \"refuser-sys\"\nversion = \"0.1.0\"\n",
            )
        } else {
            ("", "", "")
        };
        write(
            &root,
            "Cargo.lock",
            &format!(
                "version = 4\n\n[[package]]\nname = \"atomos-plain\"\nversion = \"0.1.0\"\n\
                 {depends}\n[[package]]\nname = \"atomos-syscall\"\nversion = \"0.1.0\"\n{package}"
            ),
        );
        for ((directory, name), dependency) in MEMBERS.into_iter().zip(["", dependency]) {
            write(
                &root,
                &format!("{directory}/Cargo.toml"),
                &format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                     {dependency}"
                ),
            );
            write(
                &root,
                &format!("{directory}/src/lib.rs"),
                "pub fn read() {}\n",
            );
        }
        write(
            &root,
            "fuzz/Cargo.toml",
            "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n\n\
             [[bin]]\nname = \"read_x\"\npath = \"targets/read_x.rs\"\n",
        );
        write(
            &root,
            "fuzz/Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"fuzz\"\nversion = \"0.0.0\"\n",
        );
        write(&root, "fuzz/targets/read_x.rs", "fn main() {}\n");
    }

    /// [`laid`]'s workspace, of no binding, committed: the commit's name.
    fn repository(directory: &Path) -> String {
        laid(directory, false);
        let root = directory.join("repository");
        atomos_testkit::repository::made(&root, &[]);
        git(&root, &["add", "."]);
        git(
            &root,
            &["commit", "-q", "-m", "test: a repository of the test's own"],
        );
        git(&root, &["rev-parse", "HEAD"])
    }

    /// The job run over `root` since the base `named`, each sanitizer's
    /// setting the host's target, `stopped` or not: its outcome and what it
    /// said.
    fn ran(root: &Path, named: &str, stopped: bool) -> (Outcome, String) {
        let logs = tempfile::tempdir().expect("a directory of the test's own");
        let path = logs.path().join("log");
        let log = std::fs::File::create(&path).expect("a log");
        let setting = |sanitizer| Setting {
            target: HOST.to_owned(),
            stop: Arc::new({
                let stop = Stop::new();
                if stopped {
                    stop.set();
                }
                stop
            }),
            ..Setting::of(sanitizer, root, None)
        };
        let outcome = run(
            root,
            log,
            Some(named),
            &setting,
            &root.join(crate::sanitizers::BUILD),
        );
        (outcome, std::fs::read_to_string(&path).expect("the log"))
    }

    /// Verifies: REQ-CI-6198. Technique: equivalence partitioning over the
    /// paths of a change -- each of the files a build is made by, a
    /// manifest at the root and below, and paths that only resemble one.
    /// Oracle: specification -- a manifest and a build script wherever they
    /// stand, both locks, Cargo's configuration and the toolchain's pin,
    /// nothing else.
    #[test]
    fn a_build_for_the_sanitizers_targets_is_made_by_the_manifests_locks_and_pins() {
        for path in BUILT_BY.into_iter().chain([
            "Cargo.toml",
            "crates/atomos-a/Cargo.toml",
            "fuzz/Cargo.toml",
            "build.rs",
            "crates/atomos-a/build.rs",
        ]) {
            assert!(is_built_by(path), "{path}");
        }
        for path in [
            "crates/atomos-a/src/lib.rs",
            "crates/atomos-aCargo.toml",
            "crates/atomos-a/src/build.rs.in",
            "crates/atomos-a/rebuild.rs",
            "Cargo.toml.orig",
            "docs/Cargo.lock",
            "crates/atomos-a/.cargo/config.toml",
            "rust-toolchain",
            "crates/atomos-conformance/src/lib.rs",
        ] {
            assert!(!is_built_by(path), "{path}");
        }
    }

    /// Verifies: REQ-CI-6198. Technique: scenario -- the list that selects
    /// what each sanitizer's job builds, Rust code of a crate of its own.
    /// Oracle: specification (review of sanitizertargets, finding 1) -- a
    /// change to the file its crate names it by
    /// (`atomos_conformance::EXCEPTION_SOURCE`, held to the file by that
    /// crate's own test) is a change a build for the sanitizers' targets is
    /// made by.
    #[test]
    fn the_list_that_selects_the_crates_built_is_what_a_build_is_made_by() {
        assert!(is_built_by(atomos_conformance::EXCEPTION_SOURCE));
        assert!(BUILT_BY.contains(&atomos_conformance::EXCEPTION_SOURCE));
    }

    /// Verifies: REQ-CI-6198. Technique: scenario on the host's target -- a
    /// change of no file a build is made by, of a source alone, of a
    /// manifest; no base. Oracle: specification (assurance-a1-2) -- not
    /// checked and said so where nothing a build is made by changed;
    /// checked where a manifest did, each sanitizer's crates and
    /// AddressSanitizer's fuzz targets, each target's time said; a change
    /// with no base fails, saying how to give one.
    #[test]
    fn the_sanitizers_crates_are_checked_where_a_change_touches_what_they_are_built_by() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let base = repository(directory.path());
        let root = directory.path().join("repository");
        let (outcome, said) = ran(&root, &base, false);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains(&format!(
                "nothing a build for the sanitizers' targets is made by changed since {base}, as \
                 ATOMOS_AFFECTED_BASE holds it: no manifest, build script, lock, Cargo \
                 configuration, toolchain pin or list of the crates unsafe is allowed in; only \
                 Rust code, which they compile as the target does"
            )),
            "{said}"
        );
        write(
            &root,
            "crates/atomos-plain/src/lib.rs",
            "pub fn read() {}\npub fn more() {}\n",
        );
        let (outcome, said) = ran(&root, &base, false);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(!said.contains("checked for"), "{said}");
        write(
            &root,
            "crates/atomos-plain/Cargo.toml",
            "[package]\nname = \"atomos-plain\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             description = \"plain\"\n",
        );
        let (outcome, said) = ran(&root, &base, false);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains(&format!(
                "changed since {base}, as ATOMOS_AFFECTED_BASE holds it, which builds for the \
                 sanitizers' targets are made by: crates/atomos-plain/Cargo.toml"
            )),
            "{said}"
        );
        assert!(
            said.contains(&format!(
                "address: the tests of 1 crate(s) and the fuzz targets checked for {HOST} in "
            )),
            "{said}"
        );
        assert!(
            said.contains(&format!(
                "thread: the tests of 1 crate(s) checked for {HOST} in "
            )),
            "{said}"
        );
        assert!(
            root.join("target/sanitizers/fuzz").is_dir()
                && root.join(format!("target/sanitizers/{HOST}")).is_dir(),
            "built in the sanitizers' own directory"
        );
        let (outcome, said) = ran(&root, "no-such-commit", false);
        let why = outcome.failure().unwrap_or_default();
        assert!(matches!(outcome, Outcome::Failed(_)), "no base: {said}");
        assert!(
            why.starts_with("the change has no base to compare with: ")
                && why.contains("no-such-commit")
                && why.contains("ATOMOS_AFFECTED_BASE"),
            "{why}"
        );
        assert!(
            said.contains(&format!("  FAIL  sanitizer-targets: {why}")),
            "{said}"
        );
        // A job asked to end ends where its first build waits.
        let (outcome, said) = ran(&root, &base, true);
        assert_eq!(outcome, Outcome::Cancelled, "{said}");
    }

    /// Verifies: REQ-CI-6198. Technique: boundary -- a workspace of one crate
    /// of no `unsafe` and no binding, neither sanitizer's job testing it, a
    /// manifest and the lock changed; and fault injection, an index Git
    /// cannot read. Oracle: specification -- no crate is checked and each
    /// target says it of none, AddressSanitizer's fuzz targets checked all
    /// the same; a change Git cannot compare with its base fails, saying so.
    #[test]
    fn a_job_that_tests_no_crate_checks_none_and_a_change_git_cannot_read_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let base = repository(directory.path());
        let root = directory.path().join("repository");
        write(
            &root,
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/atomos-plain\"]\n",
        );
        write(
            &root,
            "Cargo.lock",
            "version = 4\n\n[[package]]\nname = \"atomos-plain\"\nversion = \"0.1.0\"\n",
        );
        let (outcome, said) = ran(&root, &base, false);
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains(&format!(
                "address: the tests of 0 crate(s) and the fuzz targets checked for {HOST} in "
            )) && said.contains(&format!(
                "thread: the tests of 0 crate(s) checked for {HOST} in "
            )),
            "{said}"
        );
        std::fs::write(root.join(".git/index"), "no index").expect("written");
        let (outcome, said) = ran(&root, &base, false);
        assert!(
            outcome
                .failure()
                .is_some_and(|why| why.starts_with("Git cannot compare the tree with its base")),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6198. Technique: fault injection, the check's
    /// breaker -- a crate's dependency, a binding by its name, whose build
    /// script refuses the target, added by a change to a manifest and a
    /// lock. Oracle:
    /// specification (assurance-a1-2, `tss-esapi-sys` 0.6.0) -- the job
    /// fails, naming the target the crates do not build for, and the
    /// script's refusal is in what it said.
    #[test]
    fn a_dependency_whose_build_script_refuses_the_target_fails_the_check() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let base = repository(directory.path());
        let root = directory.path().join("repository");
        laid(directory.path(), true);
        let (outcome, said) = ran(&root, &base, false);
        let why = outcome.failure().unwrap_or_default();
        assert!(
            matches!(outcome, Outcome::Failed(_)),
            "the refusal fails it: {said}"
        );
        assert!(
            why.starts_with(&format!(
                "the crates' tests do not build for {HOST}: cargo ended with status "
            )),
            "{why}"
        );
        assert!(
            said.contains("refuses Ok(\"x86_64-unknown-linux-gnu\")"),
            "{said}"
        );
        assert!(
            said.contains(
                "which builds for the sanitizers' targets are made by: Cargo.lock, \
                 crates/atomos-plain/Cargo.toml"
            ),
            "{said}"
        );
    }
}
