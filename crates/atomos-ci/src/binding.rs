// SPDX-License-Identifier: Apache-2.0

//! The generated binding held to its generator (decision 0261): a job of
//! the `deps` stage.
//!
//! `atomos-openssl`'s declarations of OpenSSL's C interface,
//! `src/raw/ffi.rs`, are bindgen's output over Debian's OpenSSL headers,
//! written by the crate's `generate/generate.sh` from `bindings.list` and
//! `bindings.h`, and checked in. The job writes them again into a scratch
//! path and compares the two byte for byte, so that a file edited by hand,
//! or one older than its inputs or than the OpenSSL installed, fails it.
//!
//! A repository that holds no `crates/atomos-openssl` holds no binding,
//! and the job says so and passes: the crate taken out of the workspace is
//! the members', the locks' and the cryptography lists' to refuse, and a
//! test's repository of the driver's own holds none.
//!
//! It runs the generator where the change since the block's base
//! ([`crate::base`]) touches the generator, its inputs or the
//! file, or where the `libssl-dev` the file's header names is not the one
//! dpkg says is installed; elsewhere it says so and costs nothing.
//! bindgen, clang and `libssl-dev` are `ci/tools.tsv`'s rows for the
//! stage.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use crate::base;
use crate::process::Program;
use crate::repository;
use crate::run::Outcome;

/// The crate whose binding is generated.
pub const CRATE: &str = "crates/atomos-openssl";

/// What the binding is generated from, and the binding, under [`CRATE`].
pub const INPUTS: [&str; 4] = ["generate", "bindings.list", "bindings.h", "src/raw/ffi.rs"];

/// The generator, under [`CRATE`].
const GENERATOR: &str = "generate/generate.sh";

/// The binding, under [`CRATE`].
const BINDING: &str = "src/raw/ffi.rs";

/// How long the generator may take: bindgen, clang and rustfmt over the
/// headers take seconds.
const DEADLINE: Duration = Duration::from_mins(10);

/// How the `libssl-dev` installed is asked of dpkg.
const INSTALLED: [&str; 4] = ["-W", "-f", "${Version}", "libssl-dev"];

/// What every finding of the job cites.
const DECISION: &str = "decision 0261";

/// The binding of the repository at `root` held to its generator, what it
/// found written to `log`, and how the job came out; `scratch` a path of
/// the run's own, not yet there, the generator writes into and which is
/// removed after; `named` the base the run was given ([`base::VARIABLE`]),
/// none for the repository's own.
#[must_use]
pub fn run(root: &Path, scratch: &Path, log: File, named: Option<&str>) -> Outcome {
    let (lines, outcome) = checked(root, named, scratch, &installed);
    crate::run::written(log, &lines);
    outcome
}

/// Why dpkg named no `libssl-dev` installed: what it said, or why it could
/// not be asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{said}")]
pub struct Uninstalled {
    /// What dpkg said, or why it could not be asked.
    said: String,
}

/// The `libssl-dev` dpkg says is installed.
///
/// # Errors
///
/// [`Uninstalled`], where dpkg could not be asked or names none.
fn installed() -> Result<String, Uninstalled> {
    installed_by("dpkg-query")
}

/// The `libssl-dev` the program `query`, run with dpkg-query's arguments,
/// says is installed.
///
/// # Errors
///
/// [`Uninstalled`], where `query` could not be run or names none.
fn installed_by(query: &str) -> Result<String, Uninstalled> {
    let said = Program::new(query).args(INSTALLED).output(DEADLINE);
    said.map_err(|error| Uninstalled {
        said: atomos_error::said(&error),
    })
    .and_then(|said| version(said.exit.success(), &said.output, &said.errors))
}

/// The version dpkg answered, where it ended well with one.
///
/// # Errors
///
/// [`Uninstalled`] with what dpkg said on its standard error, where it
/// ended otherwise or answered nothing.
fn version(ended_well: bool, output: &[u8], errors: &[u8]) -> Result<String, Uninstalled> {
    let answer = String::from_utf8_lossy(output).trim().to_owned();
    (ended_well && !answer.is_empty())
        .then_some(answer)
        .ok_or_else(|| Uninstalled {
            said: String::from_utf8_lossy(errors).trim().to_owned(),
        })
}

/// The `libssl-dev` version the binding's header names: its line `//
/// libssl-dev <version>, /usr/include/openssl...`.
fn named_in(binding: &[u8]) -> Option<String> {
    String::from_utf8_lossy(binding).lines().find_map(|line| {
        let rest = line.strip_prefix("// libssl-dev ")?;
        let (version, after) = rest.split_once(", ")?;
        after
            .starts_with("/usr/include/openssl")
            .then(|| version.to_owned())
    })
}

/// The first line at which `committed` and `written` part, counted from
/// one, with each one's text there.
fn parted(committed: &[u8], written: &[u8]) -> String {
    let committed = String::from_utf8_lossy(committed);
    let written = String::from_utf8_lossy(written);
    let mut theirs = written.lines();
    let mut at = 0;
    for line in committed.lines() {
        at += 1;
        let other = theirs.next().unwrap_or("(nothing)");
        if line != other {
            return format!("line {at}: committed {line:?}, generated {other:?}");
        }
    }
    let other = theirs.next().unwrap_or("(nothing)");
    format!("line {}: committed (nothing), generated {other:?}", at + 1)
}

/// What [`run`] writes and how the job comes out, `named` the base
/// `ATOMOS_AFFECTED_BASE` names and `installed` the `libssl-dev` installed.
fn checked(
    root: &Path,
    named: Option<&str>,
    scratch: &Path,
    installed: &dyn Fn() -> Result<String, Uninstalled>,
) -> (Vec<String>, Outcome) {
    let crate_root = root.join(CRATE);
    if !crate_root.is_dir() {
        return (
            vec![format!(
                "        no {CRATE} in this repository: no binding to hold to its generator"
            )],
            Outcome::Passed,
        );
    }
    let (generator, file) = (format!("{CRATE}/{GENERATOR}"), format!("{CRATE}/{BINDING}"));
    let Ok(committed) = std::fs::read(crate_root.join(BINDING)) else {
        return failed(
            format!(
                "{file} could not be read, and the generated binding's check reads it ({DECISION})"
            ),
            "put the file back: run sh crates/atomos-openssl/generate/generate.sh",
        );
    };
    if !crate_root.join(GENERATOR).is_file() {
        return failed(
            format!(
                "{generator} is missing, and the generated binding's check runs it ({DECISION})"
            ),
            "put the generator back",
        );
    }
    let paths: Vec<String> = INPUTS
        .iter()
        .map(|input| format!("{CRATE}/{input}"))
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let base = match base::resolved(root, named) {
        Ok(base) => base,
        Err(baseless) => {
            return failed(
                format!(
                    "the generated binding: the change has no base to compare with: {} \
                     ({DECISION})",
                    atomos_error::said(&baseless)
                ),
                &baseless.remedy(),
            );
        }
    };
    let diff = [&["diff", "--name-only", base.compared(), "--"][..], &paths].concat();
    let untracked = [
        &["ls-files", "--others", "--exclude-standard", "--"][..],
        &paths,
    ]
    .concat();
    let changed = repository::asked(root, &diff, None).and_then(|changed| {
        repository::asked(root, &untracked, None)
            .map(|added| !changed.is_empty() || !added.is_empty())
    });
    let changed = match changed {
        Ok(changed) => changed,
        Err(error) => {
            return failed(
                format!(
                    "the generated binding: Git cannot compare the tree with its base: {} ({DECISION})",
                    atomos_error::said(&error)
                ),
                "make the repository readable (git status says why) and run the stage again",
            );
        }
    };
    let base = base.commit().unwrap_or("the start").to_owned();
    let installed = match installed() {
        Ok(installed) => installed,
        Err(Uninstalled { said }) => {
            return failed(
                format!(
                    "the generated binding: dpkg says no libssl-dev is installed, whose headers \
                     {file} is generated from ({DECISION}): {said}"
                ),
                "cargo xtask setup --for deps",
            );
        }
    };
    let named = named_in(&committed);
    if !changed && named.as_deref() == Some(installed.as_str()) {
        return (
            vec![format!(
                "        {file}: nothing it is generated from changed since {base}, and it names \
                 the libssl-dev installed, {installed}"
            )],
            Outcome::Passed,
        );
    }
    held(root, scratch, &committed, &installed)
}

/// A failure of the job: why, and what it asks of the one who reads it.
fn failed(why: String, action: &str) -> (Vec<String>, Outcome) {
    (
        vec![
            format!("  FAIL  {why}"),
            format!("        \u{2192} {action}"),
        ],
        Outcome::Failed(why),
    )
}

/// The generator of the repository at `root` run into `scratch`, removed
/// after, and what it wrote held to `committed`, byte for byte, over the
/// `libssl-dev` `installed`.
fn held(root: &Path, scratch: &Path, committed: &[u8], installed: &str) -> (Vec<String>, Outcome) {
    let (generator, file) = (format!("{CRATE}/{GENERATOR}"), format!("{CRATE}/{BINDING}"));
    let generated = scratch.join("ffi.rs");
    let ran = std::fs::create_dir_all(scratch)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|()| {
            Program::new("sh")
                .arg(root.join(&generator))
                .arg(&generated)
                .current_dir(root)
                .output(DEADLINE)
                .map_err(|error| atomos_error::said(&error))
        });
    let written = std::fs::read(&generated);
    let _ = std::fs::remove_dir_all(scratch);
    match (ran, written) {
        (Ok(said), Ok(written)) if said.exit.success() && written == committed => (
            vec![format!(
                "        {file} is what {generator} writes, byte for byte, over libssl-dev {installed}"
            )],
            Outcome::Passed,
        ),
        (Ok(said), Ok(written)) if said.exit.success() => failed(
            format!(
                "{file} is not what {generator} writes over libssl-dev {installed} ({DECISION}): {}",
                parted(committed, &written)
            ),
            "change bindings.list, bindings.h or the generator, never the file: run sh \
             crates/atomos-openssl/generate/generate.sh and commit what it writes",
        ),
        (Ok(said), _) => failed(
            format!(
                "{generator} ended with status {}, so {file} could not be held to it ({DECISION}): {}",
                said.exit.status(),
                String::from_utf8_lossy(&said.errors).trim()
            ),
            "cargo xtask setup --for deps installs what it runs; then run it and read what it says",
        ),
        (Err(why), _) => failed(
            format!("{generator} could not be run ({DECISION}): {why}"),
            "make the run's directory writable and the generator readable",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        CRATE, Uninstalled, checked, held, installed, installed_by, named_in, parted, run, version,
    };
    use crate::run::Outcome;

    /// The `libssl-dev` the tests' generator writes and their dpkg answers.
    const INSTALLED: &str = "3.5.10-1~deb13u1";

    /// Git asked in `root`, by a person of the test's own.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=breaker",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "git {arguments:?}: {}",
            String::from_utf8_lossy(&said.stderr)
        );
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// `text` written to `path` under the crate in `root`.
    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(CRATE).join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// The header the tests' generator writes, naming `version`.
    fn header(version: &str) -> String {
        format!("// libssl-dev {version}, /usr/include/openssl\npub fn declared() {{}}\n")
    }

    /// A repository of the test's own: a generator that writes the header
    /// of [`INSTALLED`], and a binding naming `version`, committed on
    /// develop -- the base -- and a branch made from it.
    fn repository(version: &str) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        write(
            root,
            "generate/generate.sh",
            &format!(
                "printf '{}' >\"$1\"\n",
                header(INSTALLED).replace('\n', "\\n")
            ),
        );
        write(root, "bindings.list", "");
        write(root, "src/raw/ffi.rs", &header(version));
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "feat: the binding"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        git(root, &["checkout", "-q", "-b", "block"]);
        (directory, base)
    }

    /// The job over `root`, its base `base`, dpkg answering `installed`;
    /// the scratch path removed after.
    fn judged(
        root: &Path,
        base: &str,
        installed: &Result<String, Uninstalled>,
    ) -> (Vec<String>, Outcome) {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("binding");
        let said = checked(root, Some(base), &path, &|| installed.clone());
        assert!(!path.exists(), "the scratch path is removed");
        said
    }

    /// Verifies: REQ-CI-30. Technique: equivalence partitioning. Oracle:
    /// specification. A binding that nothing changed and that names the
    /// OpenSSL installed passes without the generator; one whose inputs
    /// changed and that is what the generator writes passes after it.
    #[test]
    fn a_binding_the_generator_writes_again_byte_for_byte_passes() {
        let (directory, base) = repository(INSTALLED);
        let root = directory.path();
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            lines[0].contains("nothing it is generated from changed since"),
            "{lines:?}"
        );
        write(root, "bindings.list", "SSL_new\n");
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            lines[0].contains("byte for byte, over libssl-dev 3.5.10-1~deb13u1"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-30. Technique: error guessing (the legacy check's
    /// breakers). Oracle: specification. A binding edited by hand on the
    /// branch, committed or not yet tracked, fails, naming where it parts.
    #[test]
    fn a_binding_edited_by_hand_fails() {
        let (directory, base) = repository(INSTALLED);
        let root = directory.path();
        write(
            root,
            "src/raw/ffi.rs",
            &format!("{}pub fn by_hand() {{}}\n", header(INSTALLED)),
        );
        git(root, &["commit", "-q", "-am", "fix: by hand"]);
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains(
                "src/raw/ffi.rs is not what crates/atomos-openssl/generate/generate.sh writes"
            ) && lines[0]
                .contains("line 3: committed \"pub fn by_hand() {}\", generated \"(nothing)\""),
            "{lines:?}"
        );
        write(root, "bindings.h", "#include <openssl/ssl.h>\n");
        write(root, "src/raw/ffi.rs", "pub fn other() {}\n");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert!(
            lines[0].contains("line 1: committed \"pub fn other() {}\""),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-30. Technique: error guessing (the legacy check's
    /// breakers). Oracle: specification. A binding nothing changed but
    /// that names another `libssl-dev` than the one installed is generated
    /// again, and fails where the two differ; a generator that fails fails
    /// the job with what it said.
    #[test]
    fn an_openssl_moved_since_the_binding_or_a_failing_generator_fails() {
        let (directory, base) = repository("0.0.0-older");
        let root = directory.path();
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains("committed \"// libssl-dev 0.0.0-older"),
            "{lines:?}"
        );
        write(
            root,
            "generate/generate.sh",
            "echo 'bindgen 0.73.2 is needed' >&2\nexit 1\n",
        );
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert!(
            lines[0].contains("generate.sh ended with status 1")
                && lines[0].ends_with("bindgen 0.73.2 is needed"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-30. Technique: error guessing. Oracle:
    /// specification. What the job cannot read fails it, each saying what:
    /// a binding or a generator gone, a base Git does not know, no
    /// `libssl-dev` installed, a scratch path that cannot be made, a
    /// generator that cannot be started and a dpkg that cannot be run.
    #[test]
    fn what_the_job_cannot_read_or_run_fails_it() {
        let (directory, base) = repository(INSTALLED);
        let root = directory.path();
        let reason = |lines: &[String]| lines[0].clone();
        let (lines, _) = judged(root, "no-such-base", &Ok(INSTALLED.to_owned()));
        assert!(
            reason(&lines).contains(
                "the change has no base to compare with: ATOMOS_AFFECTED_BASE names \
                 no-such-base, which is no commit of the repository"
            ),
            "{lines:?}"
        );
        let uninstalled = Uninstalled {
            said: "no packages found".to_owned(),
        };
        assert_eq!(uninstalled.to_string(), "no packages found");
        let (lines, _) = judged(root, &base, &Err(uninstalled));
        assert!(
            reason(&lines).contains("dpkg says no libssl-dev is installed")
                && reason(&lines).ends_with("no packages found"),
            "{lines:?}"
        );
        let blocked = root.join("blocked");
        std::fs::write(&blocked, "a file, not a directory").expect("written");
        write(root, "bindings.list", "SSL_new\n");
        let (lines, outcome) = checked(root, Some(&base), &blocked.join("binding"), &|| {
            Ok(INSTALLED.to_owned())
        });
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(reason(&lines).contains("could not be run"), "{lines:?}");
        let (lines, outcome) = held(&root.join("gone"), &root.join("scratch"), b"", INSTALLED);
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(
            reason(&lines).contains("generate.sh could not be run"),
            "a generator in a directory that is gone cannot be started: {lines:?}"
        );
        assert!(!root.join("scratch").exists(), "the scratch is removed");
        let unasked = installed_by(&root.join("no-such-dpkg-query").to_string_lossy());
        assert!(
            unasked.as_ref().is_err_and(|why| !why.said.is_empty()),
            "a dpkg that cannot be run is said why: {unasked:?}"
        );
        std::fs::remove_file(root.join(CRATE).join("generate/generate.sh")).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert!(
            reason(&lines).contains("generate.sh is missing"),
            "{lines:?}"
        );
        std::fs::remove_file(root.join(CRATE).join("src/raw/ffi.rs")).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()));
        assert!(
            reason(&lines).contains("ffi.rs could not be read"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-30. Technique: equivalence partitioning. Oracle:
    /// specification. The version is read from the header's one form, dpkg's
    /// answer is taken only where it ended well with one, and where two
    /// files part is said by line, a file shorter than the other's too.
    #[test]
    fn the_header_dpkg_and_the_parting_are_read_as_written() {
        assert_eq!(
            named_in(header(INSTALLED).as_bytes()).as_deref(),
            Some(INSTALLED)
        );
        assert_eq!(named_in(b"// libssl-dev 3.5, /elsewhere\n"), None);
        assert_eq!(named_in(b"// libssl-dev 3.5\n"), None);
        assert_eq!(version(true, b"3.5.10\n", b""), Ok("3.5.10".to_owned()));
        let words = |said: &str| {
            Err(Uninstalled {
                said: said.to_owned(),
            })
        };
        assert_eq!(version(true, b"", b"none\n"), words("none"));
        assert_eq!(version(false, b"3.5.10", b"refused"), words("refused"));
        assert_eq!(
            parted(b"a\n", b"a\nb\n"),
            "line 2: committed (nothing), generated \"b\""
        );
        // The machine's own dpkg answers, or says why not: either is a
        // version or words.
        assert!(installed().map_or_else(|why| !why.said.is_empty(), |version| !version.is_empty()));
    }

    /// Verifies: REQ-CI-30, REQ-CI-654. Technique: fault injection.
    /// Oracle: specification. A change without a base, and a tree Git
    /// cannot compare with its base, each fail the job, saying how to
    /// mend it: never a comparison with the last commit alone.
    #[test]
    fn a_change_without_a_base_or_one_git_cannot_compare_fails_the_job() {
        let (directory, _) = repository(INSTALLED);
        let root = directory.path();
        let scratch = root.join("scratch");
        let installed = || -> Result<String, Uninstalled> { Ok(INSTALLED.to_owned()) };
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
        let (lines, outcome) = checked(root, None, &scratch, &installed);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains(
                "the change has no base to compare with: ATOMOS_AFFECTED_BASE is not set, and \
                 the repository has no branch develop to part from"
            ),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("git fetch <remote> develop:develop"),
            "{lines:?}"
        );
        std::fs::write(root.join(".git/index"), "no index").expect("written");
        let (lines, outcome) = checked(root, Some("elsewhere"), &scratch, &installed);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains("Git cannot compare the tree with its base"),
            "{lines:?}"
        );
        assert!(!scratch.exists(), "nothing generated");
    }

    /// Verifies: REQ-CI-30. Technique: state-transition. Oracle:
    /// specification. The job writes what it found to its log and comes
    /// out as it judged, the base the one named, else Git's; here a
    /// repository without the crate, which holds no
    /// binding and passes saying so, and one whose crate lost its binding,
    /// which fails.
    #[test]
    fn the_job_writes_its_log_and_comes_out_as_judged() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let log = root.join("log");
        let judged = || {
            let outcome = run(
                root,
                &root.join("scratch"),
                std::fs::File::create(&log).expect("made"),
                None,
            );
            (outcome, std::fs::read_to_string(&log).expect("read"))
        };
        let (outcome, written) = judged();
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            written.contains("no crates/atomos-openssl in this repository"),
            "{written}"
        );
        std::fs::create_dir_all(root.join(CRATE)).expect("made");
        let (outcome, written) = judged();
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(written.contains("ffi.rs could not be read"), "{written}");
    }
}
