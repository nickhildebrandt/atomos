// SPDX-License-Identifier: Apache-2.0

//! The generated bindings to C libraries (decision 0261, and the owner's
//! rule of 2026-12-22 for every C library: generated, one checked wrapper,
//! only what atomos uses): their one generator, `cargo xtask binding
//! update`, and the job of the `deps` stage that holds each to it.
//!
//! A binding is a crate's declarations of a library's C interface,
//! `src/raw/ffi.rs`: bindgen's output over the headers the crate's
//! `bindings.h` includes, for exactly the symbols of its `bindings.list`,
//! with the changes [`annotation`] makes and the link attributes and
//! `SAFETY:` comment of its `generate/safety.txt`, written by [`generator`]
//! and checked in. [`BINDINGS`] names each, with what is its own: the
//! package whose headers it is read from, the library's name, its opaque
//! types and the names of its parameters.
//!
//! The job writes each binding again into a scratch path and compares the
//! two byte for byte, so that a file edited by hand, or one older than its
//! inputs or than the headers installed, fails it. It runs the generator
//! where the change since the block's base ([`crate::repository::base`])
//! touches the binding's inputs or the file, or where the package version
//! the file's header names is not the one dpkg says is installed; elsewhere
//! it says so and costs nothing. A repository that holds no crate of a
//! binding holds no binding to hold: the job says so and passes, the crate
//! taken out of the workspace being the members' and the locks' to refuse.
//! bindgen, clang and the packages are `ci/tools.tsv`'s rows for the stage.

pub mod annotation;
pub mod generator;

use std::fs::File;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{Argument, Arity, Choice, Command, Example, Invocation, Operand};
use atomos_output::Output;

use crate::process::Program;
use crate::repository;
use crate::run::Outcome;
use crate::task::grammar::TASK_EXITS;
use crate::task::{Misread, operands};

/// `binding regenerate`: the bindings named, or every one, written again.
pub static REGENERATE: Command = Command {
    description: "Writes each binding named, or every binding of the generator's table, from \
                  its crate's bindings.h and bindings.list over the headers of its package's \
                  installed version, in place.",
    operands: &[Operand::new(
        Argument::choice::<Binding>("CRATE"),
        Arity::Any,
        "a crate whose binding is written; every binding where none is named",
    )],
    examples: &[Example {
        line: "cargo xtask binding regenerate atomos-pam",
        says: "Linux-PAM's binding written again from its headers",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "regenerate",
        "Write the bindings to C libraries again from their headers",
    )
};

/// The noun `binding`.
pub static BINDING: Command = Command {
    commands: &[&REGENERATE],
    ..Command::named(
        "binding",
        "Bindings to C libraries, generated from their headers",
    )
};

/// A library's binding, and what is its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// The crate, under the repository.
    pub path: &'static str,
    /// The library, as its declarations are said to be its own:
    /// `OpenSSL`, `Linux-PAM`.
    pub library: &'static str,
    /// The release whose headers it is generated from: `OpenSSL 3.5`.
    pub release: &'static str,
    /// The licence the headers are under, as the header names it.
    pub licence: &'static str,
    /// The package whose headers it is generated from, which dpkg is
    /// asked the version of.
    pub package: &'static str,
    /// The directory of the library's own headers; a header outside it is
    /// the C library's.
    pub headers: &'static str,
    /// The types bindgen declares opaque.
    pub opaque: &'static [&'static str],
    /// A parameter named `e` or `err`, named by its type: each type's name.
    pub renamed: &'static [(&'static str, &'static str)],
    /// The precondition the line above each callback's type names.
    pub precondition: &'static str,
}

impl Binding {
    /// Its crate's name: the last part of its path.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.path.rsplit('/').next().unwrap_or(self.path)
    }

    /// Whose declaration a header at `path` holds: the library's, where it
    /// is under its headers, and the C library's otherwise.
    #[must_use]
    pub fn owner_of(&self, path: &str) -> String {
        path.strip_prefix(self.headers)
            .filter(|rest| rest.starts_with('/'))
            .map_or_else(
                || "The C library's".to_owned(),
                |_| format!("{}'s", self.library),
            )
    }
}

/// Every generated binding of the repository.
pub const BINDINGS: [Binding; 2] = [
    // OpenSSL's, which atomos-cryptography alone depends on (decision 0261).
    Binding {
        path: "crates/atomos-openssl",
        library: "OpenSSL",
        release: "OpenSSL 3.5",
        licence: "under the Apache License 2.0",
        package: "libssl-dev",
        headers: "/usr/include/openssl",
        opaque: &["conf_method_st", "v3_ext_ctx"],
        renamed: &[
            // An ENGINE, which OpenSSL 3 ignores but still takes.
            ("ENGINE", "engine"),
            // The RSA public exponent, the only BIGNUM called e.
            ("BIGNUM", "exponent"),
            // An error code of the error queue.
            ("::std::os::raw::c_ulong", "code"),
        ],
        precondition: "OS-1",
    },
    // Linux-PAM's, which atomos-login alone depends on (decision 0039).
    Binding {
        path: "crates/atomos-pam",
        library: "Linux-PAM",
        release: "Linux-PAM 1.7",
        licence: "under the BSD-3-Clause licence or the GPL",
        package: "libpam0g-dev",
        headers: "/usr/include/security",
        opaque: &[],
        renamed: &[],
        precondition: "PAM-6",
    },
];

/// A binding is named on the command line by its crate's name, in
/// [`BINDINGS`]'s order.
impl Choice for Binding {
    const NAMES: &'static [&'static [&'static str]] = &[&["atomos-openssl"], &["atomos-pam"]];
    const VALUES: &'static [Self] = &BINDINGS;
}

/// What a binding is generated from, and the binding, under its crate.
pub const INPUTS: [&str; 4] = ["generate", "bindings.list", "bindings.h", "src/raw/ffi.rs"];

/// The binding, under its crate.
pub const GENERATED: &str = "src/raw/ffi.rs";

/// The generator's own code, under the repository: a change to it may
/// change what every binding is.
pub const GENERATOR: &str = "crates/atomos-ci/src/binding";

/// How long dpkg may take to answer.
const DEADLINE: Duration = Duration::from_mins(1);

/// What every finding of the job cites.
const DECISION: &str = "decision 0261";

/// The generator, as a job or the task hands it a binding: from the crate
/// at its root, over a version of its package, into a path.
pub type Generate<'a> = dyn Fn(&Path, &Binding, &str, &Path) -> Result<(), generator::Error> + 'a;

/// What dpkg is asked for a package's version.
pub type Installed<'a> = dyn Fn(&Binding) -> Result<String, Uninstalled> + 'a;

/// The bindings of the repository at `root` held to their generator, what
/// it found written to `log`, and how the job came out; `scratch` a path of
/// the run's own, not yet there, the generator writes into and which is
/// removed after.
#[must_use]
pub fn job(root: &Path, scratch: &Path, log: File) -> Outcome {
    let named = std::env::var(repository::BASE).ok();
    let (lines, outcome) = on_the_machine(|installed, generate| {
        every(
            root,
            &BINDINGS,
            named.as_deref(),
            scratch,
            installed,
            generate,
        )
    });
    crate::run::written(log, &lines);
    outcome
}

/// What `then` makes of the machine's own dpkg and generator -- the
/// tools installed -- as the job and the task both hand them on.
fn on_the_machine<T>(then: impl FnOnce(&Installed<'_>, &Generate<'_>) -> T) -> T {
    let tools = generator::Tools::installed();
    let generate = |crate_root: &Path, binding: &Binding, version: &str, out: &Path| {
        generator::generate(crate_root, binding, version, &tools, out)
    };
    then(&|binding| installed(binding.package), &generate)
}

/// Each of `bindings` held to the generator, its scratch path below
/// `scratch`: every one's lines, and the job failed where one failed.
fn every(
    root: &Path,
    bindings: &[Binding],
    named: Option<&str>,
    scratch: &Path,
    installed: &Installed<'_>,
    generate: &Generate<'_>,
) -> (Vec<String>, Outcome) {
    let mut lines = Vec::new();
    let mut failures = Vec::new();
    for binding in bindings {
        let (said, outcome) = checked(
            root,
            binding,
            named,
            &scratch.join(binding.name()),
            installed,
            generate,
        );
        lines.extend(said);
        if let Outcome::Failed(why) = outcome {
            failures.push(why);
        }
    }
    let outcome = if failures.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(failures.join("; "))
    };
    (lines, outcome)
}

/// Why dpkg named no package installed: what it said, or why it could not
/// be asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{said}")]
pub struct Uninstalled {
    /// What dpkg said, or why it could not be asked.
    said: String,
}

/// The version of `package` dpkg says is installed.
///
/// # Errors
///
/// [`Uninstalled`], where dpkg could not be asked or names none.
fn installed(package: &str) -> Result<String, Uninstalled> {
    installed_by("dpkg-query", package)
}

/// The version of `package` the program `query`, run with dpkg-query's
/// arguments, says is installed.
///
/// # Errors
///
/// [`Uninstalled`], where `query` could not be run or names none.
fn installed_by(query: &str, package: &str) -> Result<String, Uninstalled> {
    let said = Program::new(query)
        .args(["-W", "-f", "${Version}", package])
        .output(DEADLINE);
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

/// The package version a binding's header names: its line `// <package>
/// <version>, <headers>`.
fn named_in(binding: &Binding, text: &[u8]) -> Option<String> {
    let prefix = format!("// {} ", binding.package);
    String::from_utf8_lossy(text).lines().find_map(|line| {
        let rest = line.strip_prefix(&prefix)?;
        let (version, after) = rest.split_once(", ")?;
        (after == binding.headers).then(|| version.to_owned())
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

/// What the job finds of `binding` in the repository at `root`, and how
/// it comes out for it, `named` the base `ATOMOS_AFFECTED_BASE` names.
fn checked(
    root: &Path,
    binding: &Binding,
    named: Option<&str>,
    scratch: &Path,
    installed: &Installed<'_>,
    generate: &Generate<'_>,
) -> (Vec<String>, Outcome) {
    let crate_root = root.join(binding.path);
    let (path, file, task) = (
        binding.path,
        format!("{}/{GENERATED}", binding.path),
        format!("cargo xtask binding regenerate {}", binding.name()),
    );
    if !crate_root.is_dir() {
        return (
            vec![format!(
                "        no {path} in this repository: no binding of {} to hold to its generator",
                binding.library
            )],
            Outcome::Passed,
        );
    }
    let Ok(committed) = std::fs::read(crate_root.join(GENERATED)) else {
        return failed(
            format!(
                "{file} could not be read, and the generated binding's check reads it ({DECISION})"
            ),
            &format!("put the file back: run {task}"),
        );
    };
    let paths: Vec<String> = INPUTS
        .iter()
        .map(|input| format!("{path}/{input}"))
        .chain([GENERATOR.to_owned()])
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let changed = repository::base(root, named).and_then(|base| {
        let diff = [&["diff", "--name-only", base.as_str(), "--"][..], &paths].concat();
        let untracked = [
            &["ls-files", "--others", "--exclude-standard", "--"][..],
            &paths,
        ]
        .concat();
        let changed = repository::asked(root, &diff, None)?;
        let added = repository::asked(root, &untracked, None)?;
        Ok((base, !changed.is_empty() || !added.is_empty()))
    });
    let (base, changed) = match changed {
        Ok(changed) => changed,
        Err(error) => {
            return failed(
                format!(
                    "the generated binding {file}: Git cannot compare the tree with its base: {} \
                     ({DECISION})",
                    atomos_error::said(&error)
                ),
                "name a base that exists in ATOMOS_AFFECTED_BASE",
            );
        }
    };
    let installed = match installed(binding) {
        Ok(installed) => installed,
        Err(Uninstalled { said }) => {
            return failed(
                format!(
                    "the generated binding {file}: dpkg says no {} is installed, whose headers \
                     it is generated from ({DECISION}): {said}",
                    binding.package
                ),
                "cargo xtask setup --for deps",
            );
        }
    };
    if !changed && named_in(binding, &committed).as_deref() == Some(installed.as_str()) {
        return (
            vec![format!(
                "        {file}: nothing it is generated from changed since {base}, and it names \
                 the {} installed, {installed}",
                binding.package
            )],
            Outcome::Passed,
        );
    }
    held(
        &crate_root,
        binding,
        scratch,
        &committed,
        &installed,
        generate,
    )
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

/// `binding` of the crate at `crate_root` generated into `scratch`,
/// removed after, and what was written held to `committed`, byte for byte,
/// over its package's version `installed`.
fn held(
    crate_root: &Path,
    binding: &Binding,
    scratch: &Path,
    committed: &[u8],
    installed: &str,
    generate: &Generate<'_>,
) -> (Vec<String>, Outcome) {
    let (file, task, package) = (
        format!("{}/{GENERATED}", binding.path),
        format!("cargo xtask binding regenerate {}", binding.name()),
        binding.package,
    );
    let generated = scratch.join("ffi.rs");
    let ran = std::fs::create_dir_all(scratch)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|()| {
            generate(crate_root, binding, installed, &generated)
                .map_err(|error| atomos_error::said(&error))
        });
    let written = std::fs::read(&generated);
    let _ = std::fs::remove_dir_all(scratch);
    match (ran, written) {
        (Ok(()), Ok(written)) if written == committed => (
            vec![format!(
                "        {file} is what {task} writes, byte for byte, over {package} {installed}"
            )],
            Outcome::Passed,
        ),
        (Ok(()), Ok(written)) => failed(
            format!(
                "{file} is not what {task} writes over {package} {installed} ({DECISION}): {}",
                parted(committed, &written)
            ),
            &format!(
                "change bindings.list, bindings.h or generate/safety.txt, never the file: run \
                 {task} and commit what it writes"
            ),
        ),
        (Ok(()), Err(error)) => failed(
            format!(
                "{task} wrote nothing that can be read, so {file} could not be held to it \
                 ({DECISION}): {}",
                atomos_error::said(&error)
            ),
            "make the run's directory writable",
        ),
        (Err(why), _) => failed(
            format!("{task} failed, so {file} could not be held to it ({DECISION}): {why}"),
            "cargo xtask setup --for deps installs what it runs; then run it and read what it says",
        ),
    }
}

/// Why the task wrote a binding not.
#[derive(Debug, thiserror::Error)]
pub enum Unwritten {
    /// Its package is not installed, so it has no headers to be generated
    /// from.
    #[error("{file}: dpkg says no {package} is installed, whose headers it is generated from")]
    Uninstalled {
        /// The binding, under the repository.
        file: String,
        /// The package that installs its headers.
        package: &'static str,
        /// What dpkg said.
        #[source]
        source: Uninstalled,
    },
    /// The generator failed.
    #[error("{file}")]
    Failed {
        /// The binding, under the repository.
        file: String,
        /// Why the generator failed.
        #[source]
        source: generator::Error,
    },
}

/// Each of `bindings` of the repository at `root` written again in place,
/// over the version of its package `installed` says: a line for each,
/// saying what was written or why not.
fn written(
    root: &Path,
    bindings: &[Binding],
    installed: &Installed<'_>,
    generate: &Generate<'_>,
) -> Vec<Result<String, Unwritten>> {
    bindings
        .iter()
        .map(|binding| {
            let file = format!("{}/{GENERATED}", binding.path);
            let version = match installed(binding) {
                Ok(version) => version,
                Err(source) => {
                    return Err(Unwritten::Uninstalled {
                        file,
                        package: binding.package,
                        source,
                    });
                }
            };
            let crate_root = root.join(binding.path);
            match generate(&crate_root, binding, &version, &crate_root.join(GENERATED)) {
                Ok(()) => Ok(format!("{file}, over {} {version}", binding.package)),
                Err(source) => Err(Unwritten::Failed { file, source }),
            }
        })
        .collect()
}

/// What the task exits with after `lines`, each said to `output`: 0 where
/// every binding was written, 1 otherwise.
fn said(output: &Output, lines: &[Result<String, Unwritten>]) -> ExitCode {
    for line in lines {
        match line {
            Ok(line) => output.note(&format!("written: {line}")),
            Err(why) => output.error(&atomos_error::said(why)),
        }
    }
    if lines.iter().all(Result::is_ok) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The bindings `named` by their crate's name, in [`BINDINGS`]'s order,
/// each once; every binding where none is named.
fn chosen(named: &[Binding]) -> Vec<Binding> {
    BINDINGS
        .into_iter()
        .filter(|binding| named.is_empty() || named.contains(binding))
        .collect()
}

/// `cargo xtask binding regenerate [<CRATE>...]`: the bindings of the crates
/// named, or every binding, written again in the repository the command
/// runs in: 0 where every one was written, 1 otherwise.
pub(crate) fn run(invocation: &Invocation) -> Result<ExitCode, Misread> {
    let output = crate::task::output(invocation);
    let bindings = chosen(&operands::<Binding>(invocation, 0)?);
    let here = std::env::current_dir().unwrap_or_default();
    let root = match repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return Ok(ExitCode::FAILURE);
        }
    };
    Ok(on_the_machine(|installed, generate| {
        said(&output, &written(&root, &bindings, installed, generate))
    }))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use atomos_arguments::{Asked as Read, Choice, Environment, Refusal};
    use atomos_output::Output;

    use super::{
        BINDINGS, Binding, GENERATED, GENERATOR, Uninstalled, Unwritten, chosen, every, generator,
        installed_by, job, named_in, on_the_machine, parted, said, version, written,
    };
    use crate::run::Outcome;

    /// A binding of the tests' own.
    const X: Binding = Binding {
        path: "crates/atomos-x",
        library: "X",
        release: "X 1",
        licence: "under the X licence",
        package: "libx-dev",
        headers: "/usr/include/x",
        opaque: &[],
        renamed: &[],
        precondition: "X-1",
    };

    /// The version the tests' dpkg answers.
    const INSTALLED: &str = "1.0-1";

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

    /// `text` written to `path` under the tests' crate in `root`.
    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(X.path).join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// The header the tests' generator writes, naming `version`.
    fn header(version: &str) -> String {
        format!("// libx-dev {version}, /usr/include/x\npub fn declared() {{}}\n")
    }

    /// The tests' generator: the header of the version it is handed,
    /// written where it is told, and the bytes of `bindings.list` after
    /// it -- or what `failing` says it fails with.
    fn generator(
        failing: Option<&'static str>,
    ) -> impl Fn(&Path, &Binding, &str, &Path) -> Result<(), generator::Error> {
        move |crate_root: &Path, binding: &Binding, version: &str, out: &Path| {
            assert_eq!(binding.name(), "atomos-x");
            if let Some(failing) = failing {
                return Err(generator::Error::Version {
                    found: failing.to_owned(),
                });
            }
            let list =
                std::fs::read_to_string(crate_root.join("bindings.list")).unwrap_or_default();
            std::fs::write(out, format!("{}{list}", header(version))).map_err(|source| {
                generator::Error::File {
                    path: out.to_owned(),
                    done: "written",
                    source,
                }
            })
        }
    }

    /// A repository of the test's own: the tests' crate with a binding
    /// naming `version` and an empty list, committed on develop -- the
    /// base -- and a branch made from it.
    fn repository(version: &str) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        write(root, "generate/safety.txt", "");
        write(root, "bindings.list", "");
        write(root, GENERATED, &header(version));
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "feat: the binding"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        git(root, &["checkout", "-q", "-b", "block"]);
        (directory, base)
    }

    /// The job over the tests' binding in `root`, its base `base`, dpkg
    /// answering `installed`, the generator failing as `failing` says;
    /// the scratch path removed after.
    fn judged(
        root: &Path,
        base: &str,
        installed: &Result<String, Uninstalled>,
        failing: Option<&'static str>,
    ) -> (Vec<String>, Outcome) {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("bindings");
        let said = every(
            root,
            &[X],
            Some(base),
            &path,
            &|binding| {
                assert_eq!(binding.package, "libx-dev");
                installed.clone()
            },
            &generator(failing),
        );
        assert!(
            !path.join("atomos-x").exists(),
            "the scratch path is removed"
        );
        said
    }

    /// Verifies: REQ-CI-30. Technique: equivalence partitioning. Oracle:
    /// specification. A binding that nothing changed and that names the
    /// headers installed passes without the generator; one whose inputs
    /// changed, or the generator's own code, and that is what the
    /// generator writes passes after it.
    #[test]
    fn a_binding_the_generator_writes_again_byte_for_byte_passes() {
        let (directory, base) = repository(INSTALLED);
        let root = directory.path();
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            lines[0].contains("nothing it is generated from changed since")
                && lines[0].ends_with("the libx-dev installed, 1.0-1"),
            "{lines:?}"
        );
        let generated = |lines: &[String]| {
            lines[0].contains(
                "crates/atomos-x/src/raw/ffi.rs is what cargo xtask binding regenerate atomos-x writes, \
                 byte for byte, over libx-dev 1.0-1",
            )
        };
        let generator = root.join(GENERATOR);
        std::fs::create_dir_all(&generator).expect("made");
        std::fs::write(generator.join("mod.rs"), "// changed\n").expect("written");
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert_eq!(outcome, Outcome::Passed);
        assert!(generated(&lines), "the generator changed: {lines:?}");
        std::fs::remove_dir_all(root.join("crates/atomos-ci")).expect("removed");
        write(root, "bindings.list", "x_new\n");
        write(root, GENERATED, &format!("{}x_new\n", header(INSTALLED)));
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert_eq!(outcome, Outcome::Passed);
        assert!(generated(&lines), "the list changed: {lines:?}");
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
            GENERATED,
            &format!("{}pub fn by_hand() {{}}\n", header(INSTALLED)),
        );
        git(root, &["commit", "-q", "-am", "fix: by hand"]);
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains(
                "src/raw/ffi.rs is not what cargo xtask binding regenerate atomos-x writes over libx-dev"
            ) && lines[0]
                .contains("line 3: committed \"pub fn by_hand() {}\", generated \"(nothing)\""),
            "{lines:?}"
        );
        assert!(lines[1].contains("never the file"), "{lines:?}");
        write(root, "bindings.h", "#include <x/x.h>\n");
        write(root, GENERATED, "pub fn other() {}\n");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            lines[0].contains("line 1: committed \"pub fn other() {}\""),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-30. Technique: error guessing. Oracle:
    /// specification. A binding nothing changed but that names another
    /// version than the one installed is generated again, and fails where
    /// the two differ; a generator that fails fails the job with what it
    /// said.
    #[test]
    fn headers_moved_since_the_binding_or_a_failing_generator_fails() {
        let (directory, base) = repository("0.0.0-older");
        let root = directory.path();
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains("committed \"// libx-dev 0.0.0-older"),
            "{lines:?}"
        );
        let (lines, _) = judged(
            root,
            &base,
            &Ok(INSTALLED.to_owned()),
            Some("bindgen 0.70.0"),
        );
        assert!(
            lines[0].contains("cargo xtask binding regenerate atomos-x failed")
                && lines[0].ends_with("bindgen 0.73.2 is needed, found: bindgen 0.70.0"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-30. Technique: error guessing. Oracle:
    /// specification. What the job cannot read fails it, each saying what:
    /// a binding gone, a base Git does not know, no package installed, a
    /// scratch path that cannot be made, a generator that writes nothing,
    /// and a dpkg that cannot be run.
    #[test]
    fn what_the_job_cannot_read_or_run_fails_it() {
        let (directory, base) = repository(INSTALLED);
        let root = directory.path();
        let reason = |lines: &[String]| lines[0].clone();
        let (lines, _) = judged(root, "no-such-base", &Ok(INSTALLED.to_owned()), None);
        assert!(
            reason(&lines).contains("Git cannot compare the tree with its base"),
            "{lines:?}"
        );
        let uninstalled = Uninstalled {
            said: "no packages found".to_owned(),
        };
        assert_eq!(uninstalled.to_string(), "no packages found");
        let (lines, _) = judged(root, &base, &Err(uninstalled), None);
        assert!(
            reason(&lines).contains("dpkg says no libx-dev is installed")
                && reason(&lines).ends_with("no packages found"),
            "{lines:?}"
        );
        write(root, "bindings.list", "x_new\n");
        let blocked = root.join("blocked");
        std::fs::write(&blocked, "a file, not a directory").expect("written");
        let (lines, outcome) = every(
            root,
            &[X],
            Some(&base),
            &blocked,
            &|_| Ok(INSTALLED.to_owned()),
            &generator(None),
        );
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(reason(&lines).contains("failed, so"), "{lines:?}");
        let silent = |_: &Path, _: &Binding, _: &str, _: &Path| Ok(());
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (lines, outcome) = every(
            root,
            &[X],
            Some(&base),
            scratch.path(),
            &|_| Ok(INSTALLED.to_owned()),
            &silent,
        );
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(
            reason(&lines).contains("wrote nothing that can be read"),
            "a generator that ends well and writes nothing: {lines:?}"
        );
        let unasked = installed_by(
            &root.join("no-such-dpkg-query").to_string_lossy(),
            "libx-dev",
        );
        assert!(
            unasked.as_ref().is_err_and(|why| !why.said.is_empty()),
            "a dpkg that cannot be run is said why: {unasked:?}"
        );
        std::fs::remove_file(root.join(X.path).join(GENERATED)).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            reason(&lines).contains("ffi.rs could not be read")
                && lines[1].contains("run cargo xtask binding regenerate atomos-x"),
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
            named_in(&X, header(INSTALLED).as_bytes()).as_deref(),
            Some(INSTALLED)
        );
        assert_eq!(named_in(&X, b"// libx-dev 1.0, /elsewhere\n"), None);
        assert_eq!(named_in(&X, b"// libx-dev 1.0\n"), None);
        assert_eq!(named_in(&BINDINGS[1], header(INSTALLED).as_bytes()), None);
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
        assert!(
            installed_by("dpkg-query", "libc6")
                .map_or_else(|why| !why.said.is_empty(), |version| !version.is_empty())
        );
    }

    /// Verifies: REQ-CI-30. Technique: state-transition. Oracle:
    /// specification. The job writes what it found to its log and comes
    /// out as it judged, every binding judged and each failure named; here
    /// a repository without the crates, which holds no binding and passes
    /// saying so for each, and one whose crates lost their bindings, which
    /// fails naming both.
    #[test]
    fn the_job_writes_its_log_and_comes_out_as_judged() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let log = root.join("log");
        let judged = || {
            let outcome = job(
                root,
                &root.join("scratch"),
                std::fs::File::create(&log).expect("made"),
            );
            (outcome, std::fs::read_to_string(&log).expect("read"))
        };
        let (outcome, written) = judged();
        assert_eq!(outcome, Outcome::Passed);
        for binding in BINDINGS {
            assert!(
                written.contains(&format!("no {} in this repository", binding.path)),
                "{written}"
            );
        }
        for binding in BINDINGS {
            std::fs::create_dir_all(root.join(binding.path)).expect("made");
        }
        let (outcome, written) = judged();
        let Outcome::Failed(why) = outcome else {
            panic!("failed: {outcome:?}");
        };
        assert_eq!(why.matches("could not be read").count(), 2, "{why}");
        assert!(
            written.contains("atomos-pam/src/raw/ffi.rs could not be read"),
            "{written}"
        );
    }

    /// Verifies: REQ-CI-30, REQ-CI-640. Technique: error guessing.
    /// Oracle: the machine itself -- no package is named `libx-dev`, and
    /// no generator writes a binding of a crate that has no inputs. The
    /// job and the task are handed the machine's own dpkg and generator,
    /// each asked for what it is given.
    #[test]
    fn the_job_and_the_task_ask_the_machine_s_dpkg_and_generator() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let out = directory.path().join("ffi.rs");
        let (installed, generated) = on_the_machine(|installed, generate| {
            (
                installed(&X),
                generate(directory.path(), &X, INSTALLED, &out)
                    .map_err(|error| atomos_error::said(&error)),
            )
        });
        assert!(installed.is_err(), "{installed:?}");
        assert!(generated.is_err(), "{generated:?}");
        assert!(!out.exists(), "nothing passed off as generated");
    }

    /// The task's lines as it says them.
    fn read(lines: Vec<Result<String, Unwritten>>) -> Vec<Result<String, String>> {
        lines
            .into_iter()
            .map(|line| line.map_err(|why| atomos_error::said(&why)))
            .collect()
    }

    /// The words of `line`, read by the driver's tree: the bindings
    /// `binding regenerate` writes of them, or the reader's refusal.
    fn named(line: &str) -> Result<Vec<Binding>, atomos_arguments::Error> {
        let words: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        match atomos_arguments::read(
            &crate::task::grammar::PROGRAM,
            &words,
            &Environment::default(),
        )? {
            Read::Run(invocation) => Ok(chosen(
                &crate::task::operands::<Binding>(&invocation, 0)
                    .expect("the tree and the reading agree"),
            )),
            other => panic!("{line}: {other:?}"),
        }
    }

    /// Verifies: REQ-CI-640, CLI-020, CLI-021, CLI-027. Technique:
    /// partition (no crate, one, one by a prefix, one twice, both in
    /// either order) and a refusal per kind (a crate of no binding, a
    /// prefix of both, a former spelling). Oracle: specification (the
    /// bindings' table, in its order, each once; a name of no binding
    /// refused with exit 3 and the names there are).
    #[test]
    fn the_command_line_names_bindings_by_their_crates() {
        let names = |bindings: Vec<Binding>| -> Vec<&'static str> {
            bindings.iter().map(Binding::name).collect()
        };
        let read = |line: &str| names(named(line).expect(line));
        assert_eq!(read("binding regenerate"), ["atomos-openssl", "atomos-pam"]);
        assert_eq!(read("binding regenerate atomos-pam"), ["atomos-pam"]);
        assert_eq!(read("binding regenerate atomos-o"), ["atomos-openssl"]);
        assert_eq!(
            read("binding regenerate atomos-pam atomos-openssl atomos-pam"),
            ["atomos-openssl", "atomos-pam"]
        );
        for line in [
            "binding regenerate atomos-pam atomos-nothing",
            "binding regenerate atomos-",
        ] {
            let error = named(line).expect_err(line);
            assert_eq!(error.status, crate::task::USAGE, "{line}");
            assert!(
                matches!(&error.refusal, Refusal::InvalidArgument { of, .. } if of == "CRATE"),
                "{line}: {:?}",
                error.refusal
            );
            let said = String::from_utf8_lossy(&error.report(std::ffi::OsStr::new("cargo xtask")))
                .into_owned();
            assert!(
                said.contains("'atomos-openssl'") && said.contains("'atomos-pam'"),
                "{said}"
            );
        }
        let former = named("binding atomos-pam").expect_err("refused");
        assert!(matches!(former.refusal, Refusal::UnknownCommand { .. }));
    }

    /// Verifies: CLI-027. Technique: exhaustive (every binding). Oracle:
    /// specification (a binding is chosen by its crate's name, in the
    /// table's order).
    #[test]
    fn every_binding_is_chosen_by_its_crate_s_name() {
        let words: Vec<&str> = Binding::NAMES.iter().map(|group| group[0]).collect();
        let crates: Vec<&str> = Binding::VALUES.iter().map(Binding::name).collect();
        assert_eq!(words, crates);
        assert_eq!(Binding::VALUES, BINDINGS);
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning. Oracle:
    /// specification. The task writes the bindings named, or every one,
    /// in place, says each, and exits 0 only where every one was written.
    #[test]
    fn the_task_writes_the_bindings_named_and_says_each() {
        let (directory, _) = repository(INSTALLED);
        let root = directory.path();
        let lines = read(written(
            root,
            &[X],
            &|_| Ok(INSTALLED.to_owned()),
            &generator(None),
        ));
        assert_eq!(
            lines,
            [Ok(
                "crates/atomos-x/src/raw/ffi.rs, over libx-dev 1.0-1".to_owned()
            )]
        );
        assert_eq!(
            std::fs::read_to_string(root.join(X.path).join(GENERATED)).expect("read"),
            header(INSTALLED)
        );
        let lines = read(written(
            root,
            &[X, X],
            &|_| {
                Err(Uninstalled {
                    said: "gone".to_owned(),
                })
            },
            &generator(None),
        ));
        assert!(
            lines
                .iter()
                .all(|line| line.as_ref().is_err_and(|why| why.ends_with(
                    "dpkg says no libx-dev is installed, whose headers it is generated from: gone"
                ))),
            "{lines:?}"
        );
        let lines = read(written(
            root,
            &[X],
            &|_| Ok(INSTALLED.to_owned()),
            &generator(Some("old")),
        ));
        assert!(
            lines[0]
                .as_ref()
                .is_err_and(|why| why.contains("found: old")),
            "{lines:?}"
        );
        let output = Output::new(false);
        assert_eq!(
            said(&output, &[Ok("a".to_owned())]),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            said(
                &output,
                &[
                    Ok("a".to_owned()),
                    Err(Unwritten::Uninstalled {
                        file: "b".to_owned(),
                        package: "libx-dev",
                        source: Uninstalled {
                            said: "gone".to_owned()
                        },
                    })
                ]
            ),
            std::process::ExitCode::FAILURE
        );
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning. Oracle:
    /// the bindings' table: a crate's name, and a header's owner by its
    /// directory alone.
    #[test]
    fn a_binding_is_named_by_its_crate_and_owns_its_headers_alone() {
        let pam = BINDINGS[1];
        assert_eq!(pam.name(), "atomos-pam");
        assert_eq!(
            pam.owner_of("/usr/include/security/pam_appl.h"),
            "Linux-PAM's"
        );
        for other in [
            "/usr/include/securityx/a.h",
            "/usr/include/security",
            "/usr/include/stdio.h",
        ] {
            assert_eq!(pam.owner_of(other), "The C library's", "{other}");
        }
    }
}
