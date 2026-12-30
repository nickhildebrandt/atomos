// SPDX-License-Identifier: Apache-2.0

//! The generated bindings to C libraries (decisions 0261 and 0422, and the owner's
//! rule of 2026-12-22 for every C library: generated, one checked wrapper,
//! only what atomos uses): their one generator, `cargo xtask binding`, and
//! the job of the `deps` stage that holds each to it.
//!
//! A binding is a crate's declarations of a library's C interface,
//! `src/raw/ffi.rs`: bindgen's output over the headers the crate's
//! `bindings.h` includes, for exactly the symbols of its `bindings.list`,
//! with the changes [`annotation`] makes and the link attributes and
//! `SAFETY:` comment of its `generate/safety.txt`, written by [`generator`]
//! and checked in. [`BINDINGS`] names each, with what is its own: where
//! its headers are read from ([`Source`]), the library's name, its opaque
//! types, the names of its parameters and how bindgen names its constants.
//!
//! A binding's headers are a component's of the project's sysroot
//! (`atomos-sysroot`, roadmap M24.8), the root the crate's build script
//! links the library from: their release and the SHA-256 of the
//! component's pin are what the program `atomos-sysroot-check` answers once
//! it has held the sysroot to every pin, and the file carries no link
//! attribute. The job lays no sysroot: the driver lays it before a run's
//! clock starts, as it does before anything compiles against it
//! ([`crate::sysroot`]), wherever the job will ask it for a binding's
//! headers ([`asks_the_sysroot`]), so that the laying is never spent
//! inside the job's time, which stage 1's bound holds; a sysroot the job
//! finds not its pins is the driver's lay at fault, and fails it. The task
//! lays it before it writes, by the same laying. Until a library is a
//! component of the sysroot, its headers are a Debian package's of the
//! build host, its version asked of dpkg, and the file links the library
//! by its link attributes (decision 0039 as amended by decision 0300: the
//! base's SDK, roadmap M24.8, lays every library's headers in time).
//!
//! The job writes each binding again into a scratch path and compares the
//! two byte for byte, so that a file edited by hand, or one older than its
//! inputs or than its headers, fails it. It runs the generator where the
//! change since the block's base ([`crate::base`]) touches the binding's
//! inputs or the file -- for a component's headers, its pin and the program
//! that answers it among them --, or where the package version
//! the file's header names is not the one dpkg says is installed; elsewhere
//! it says so and costs nothing. A repository that holds no crate of a
//! binding holds no binding to hold: the job says so and passes, the crate
//! taken out of the workspace being the members' and the locks' to refuse.
//! bindgen, clang and the packages are `ci/tools.tsv`'s rows for the stage.

pub mod annotation;
pub mod generator;
pub mod handles;
pub mod probe;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_conformance::bindings;
use atomos_output::Output;

use crate::base;
use crate::process::{Program, Said};
use crate::repository;
use crate::run::Outcome;

/// A library's binding, and what is its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// The crate, under the repository.
    pub path: &'static str,
    /// The library, as its declarations are said to be its own:
    /// `OpenSSL`, `Linux-PAM`.
    pub library: &'static str,
    /// The licence the headers are under, as the header names it.
    pub licence: &'static str,
    /// Where its headers are read from, and with them its release.
    pub source: Source,
    /// The macros the headers are read with, as the library's own build
    /// defines them: `_GNU_SOURCE`, handed to clang as `-D_GNU_SOURCE`.
    pub defines: &'static [&'static str],
    /// The types bindgen declares opaque.
    pub opaque: &'static [&'static str],
    /// A parameter named `e` or `err`, named by its type: each type's name.
    pub renamed: &'static [(&'static str, &'static str)],
    /// How bindgen names the constants of a C enumeration.
    pub enumerators: Enumerators,
    /// The type bindgen gives a macro's integer constant.
    pub macros: Macros,
    /// The precondition the line above each callback's type names.
    pub precondition: &'static str,
}

/// Where a binding's headers are read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A component of the project's sysroot (`atomos-sysroot`, roadmap
    /// M24.8), the root the crate's build script links the library from
    /// through `atomos_sysroot::link`, the one way it is linked: the
    /// release is the component's and its pin's SHA-256 is named beside
    /// it, as the program `atomos-sysroot-check` answers them, and the
    /// binding carries no link attribute.
    Sysroot {
        /// The component, as its pin names it: `openzfs`.
        component: &'static str,
        /// The directories below the sysroot the headers are included
        /// from, in the order the compiler searches them, which hold the
        /// library's own headers: `usr/include/libzfs`.
        include: &'static [&'static str],
    },
    /// A Debian package of the build host's, whose version dpkg is asked,
    /// only until the library is a component of the sysroot (decision 0039
    /// as amended by decisions 0300 and 0422): the binding links the
    /// library by its link attributes. The block 04-bindingsysroot lays
    /// the remaining libraries in the sysroot and ends this form.
    Package {
        /// The package: `libssl-dev`.
        package: &'static str,
        /// The release whose headers it installs: `OpenSSL 3.5`.
        release: &'static str,
        /// The directory of the library's own headers; a header outside it
        /// is the C library's.
        headers: &'static str,
    },
}

/// How bindgen names the constants of a C enumeration, each declared a
/// `pub const` of the enumeration's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enumerators {
    /// After the enumeration's name, as bindgen does by itself:
    /// `point_conversion_form_t_POINT_CONVERSION_UNCOMPRESSED`.
    Prefixed,
    /// By their own C names, `--no-prepend-enum-name`:
    /// `ZFS_TYPE_FILESYSTEM`.
    Unprefixed,
}

/// The type bindgen gives a macro's integer constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Macros {
    /// `i32` where the value fits, `--default-macro-constant-type signed`.
    Signed,
    /// `u32` where the value fits, as bindgen does by itself.
    Unsigned,
}

impl Binding {
    /// Its crate's name: the last part of its path.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.path.rsplit('/').next().unwrap_or(self.path)
    }

    /// What its headers are, said after `over`: the package and its
    /// version, or the sysroot's component, its release and its pin.
    #[must_use]
    pub fn over(&self, headers: &Headers) -> String {
        match self.source {
            Source::Package { package, .. } => format!("{package} {}", headers.version),
            Source::Sysroot { component, .. } => format!(
                "the sysroot's {component} {}, its pin {}",
                headers.version,
                headers.pin.as_deref().unwrap_or_default()
            ),
        }
    }

    /// What its source says where it has no headers to be generated from.
    #[must_use]
    pub fn absent(&self) -> String {
        match self.source {
            Source::Package { package, .. } => format!("dpkg says no {package} is installed"),
            Source::Sysroot { component, .. } => {
                format!(
                    "atomos-sysroot-check answers no {component} of its pin, once the sysroot is \
                     laid"
                )
            }
        }
    }

    /// What lays its headers, as the one who reads a finding runs it.
    #[must_use]
    pub fn laying(&self) -> &'static str {
        match self.source {
            Source::Package { .. } => "cargo xtask setup --for deps",
            Source::Sysroot { .. } => "cargo xtask sysroot lay",
        }
    }
}

/// The headers a binding is generated from, as its source says they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headers {
    /// Their release: the package's version, as dpkg names it, or the
    /// component's, as its pin does.
    pub version: String,
    /// The SHA-256 of the component's pin, in hexadecimal, as
    /// `atomos-sysroot-check` answers it; none for a package's.
    pub pin: Option<String>,
    /// The root they are laid below: `/` for a package's, the sysroot for
    /// a component's.
    pub root: PathBuf,
}

/// Every generated binding of the repository, each the generator's row
/// of a crate of the table of binding crates (`atomos_conformance::bindings`,
/// decision 0422), whose path it takes from there: a crate the table
/// declares generated has a row here, and a row here is a crate of the
/// table, so that every binding generated is a crate the `unsafe` stage and
/// the sanitizers stage judge.
pub const BINDINGS: &[Binding] = &[
    // OpenSSL's, which atomos-cryptography alone depends on (decision 0261).
    Binding {
        path: bindings::OPENSSL.path,
        library: "OpenSSL",
        licence: "under the Apache License 2.0",
        source: Source::Package {
            package: "libssl-dev",
            release: "OpenSSL 3.5",
            headers: "/usr/include/openssl",
        },
        defines: &[],
        opaque: &["conf_method_st", "v3_ext_ctx"],
        renamed: &[
            // An ENGINE, which OpenSSL 3 ignores but still takes.
            ("ENGINE", "engine"),
            // The RSA public exponent, the only BIGNUM called e.
            ("BIGNUM", "exponent"),
            // An error code of the error queue.
            ("::core::ffi::c_ulong", "code"),
        ],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "OS-1",
    },
    // Linux-PAM's, which atomos-login alone depends on (decision 0039).
    Binding {
        path: bindings::PAM.path,
        library: "Linux-PAM",
        licence: "under the BSD-3-Clause licence or the GPL",
        source: Source::Package {
            package: "libpam0g-dev",
            release: "Linux-PAM 1.7",
            headers: "/usr/include/security",
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "PAM-6",
    },
    // OpenZFS's libzfs, libzfs_core and libnvpair, which atomos-zfs alone
    // depends on (decision 0054), from the project's sysroot: the crate's
    // build script links them.
    Binding {
        path: bindings::ZFS.path,
        library: "OpenZFS",
        licence: "under the CDDL-1.0",
        source: Source::Sysroot {
            component: "openzfs",
            include: &["usr/include/libzfs", "usr/include/libspl"],
        },
        defines: &["_GNU_SOURCE"],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Unprefixed,
        macros: Macros::Unsigned,
        precondition: "ZF-1",
    },
    // The C library's functions the `libc` crate does not declare, in the
    // crate that binds glibc's (decision 0422 §1.3): `vsnprintf`, which the
    // binding crates' log handlers format a library's line with (§5.5).
    Binding {
        path: bindings::SYSCALL.path,
        library: "glibc",
        licence: "under the LGPL-2.1-or-later",
        source: Source::Package {
            package: "libc6-dev",
            release: "glibc 2.41",
            headers: "/usr/include",
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "SC-22",
    },
];

/// What a binding is generated from, and what the generator writes, under
/// its crate: a change to any is a change to the binding.
pub const INPUTS: [&str; 8] = [
    "generate",
    "bindings.list",
    "bindings.h",
    handles::LIST,
    probe::LIST,
    BINDING,
    handles::HANDLES,
    probe::PROBE,
];

/// The binding, under its crate.
pub const BINDING: &str = "src/raw/ffi.rs";

/// What the generator writes under a crate, each held byte for byte: the
/// declarations, the owning types where the crate has a `handles.list`
/// (decision 0422 §4), and the header probe where it has a `probe.list`
/// (§7.2).
pub const OUTPUTS: [&str; 3] = [BINDING, handles::HANDLES, probe::PROBE];

/// The generator's own code, under the repository: a change to it may
/// change what every binding is.
pub const GENERATOR: &str = "crates/atomos-ci/src/binding";

/// How long dpkg may take to answer.
const DEADLINE: Duration = Duration::from_mins(1);

/// The code that answers a component's release and pin, under the
/// repository -- the sysroot's library, which works it out, and the
/// program on it, `atomos-sysroot-check`, which says it: a change to either
/// may change what a binding's header names.
const ANSWERERS: [&str; 2] = [
    "crates/atomos-sysroot/src",
    "crates/atomos-sysroot-check/src",
];

/// What the job says of a sysroot it finds not its pins: whose lay that
/// is, as the job lays none.
const LAID_BY_THE_DRIVER: &str = "the driver lays it before the run's clock starts wherever a \
                                  binding of it changed since the base, and the job never \
                                  does, so the driver's lay is at fault";

/// What the task says of a sysroot it finds not its pins once it laid it
/// ([`task`]).
const LAID_BY_THE_TASK: &str = "the task laid it before it wrote, so its laying is at fault";

/// What the task says where it could not lay the sysroot, and so writes
/// nothing over it.
const UNLAID: &str = "the sysroot is not laid, so no binding is written: its check or its laying \
                      said why, above";

/// What every finding of the job cites.
const DECISION: &str = "decision 0422";

/// The generator, as a job or the task hands it a binding: from the crate
/// at its root, over the headers its source says, into a path of the
/// binding, every other file of [`OUTPUTS`] beside it, as they are beside
/// it in the crate.
pub type Generate<'a> =
    dyn Fn(&Path, &Binding, &Headers, &Path) -> Result<(), generator::Error> + 'a;

/// What a binding's source is asked for its headers: dpkg for a package's
/// version, `atomos-sysroot-check` for a component's.
pub type Installed<'a> = dyn Fn(&Binding) -> Result<Headers, Uninstalled> + 'a;

/// The bindings of the repository at `root` held to their generator, what
/// it found written to `log`, and how the job came out; `scratch` a path of
/// the run's own, not yet there, the generator writes into and which is
/// removed after; `named` the base the run was given ([`base::VARIABLE`]),
/// none for the repository's own.
#[must_use]
pub fn run(root: &Path, scratch: &Path, log: File, named: Option<&str>) -> Outcome {
    let (lines, outcome) = on_the_machine(root, LAID_BY_THE_DRIVER, |installed, generate| {
        every(root, BINDINGS, named, scratch, installed, generate)
    });
    crate::run::written(log, &lines);
    outcome
}

/// What `then` makes of the machine's own sources and generator -- dpkg,
/// the program `atomos-sysroot-check` of the workspace at `root`, and the
/// tools installed -- as the job and the task both hand them on; `laid`
/// whose lay a sysroot found not its pins is, as [`answered`] says it.
fn on_the_machine<T>(
    root: &Path,
    laid: &str,
    then: impl FnOnce(&Installed<'_>, &Generate<'_>) -> T,
) -> T {
    let tools = generator::Tools::installed();
    let generate = |crate_root: &Path, binding: &Binding, headers: &Headers, out: &Path| {
        generator::generate(crate_root, binding, headers, &tools, out)
    };
    let installed = |binding: &Binding| match binding.source {
        Source::Package { package, .. } => installed(package).map(|version| Headers {
            version,
            pin: None,
            root: PathBuf::from("/"),
        }),
        Source::Sysroot { component, .. } => {
            answered(&crate::sysroot::answering(root), component, laid)
        }
    };
    then(&installed, &generate)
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

/// Why a binding's source names no headers -- dpkg no package installed,
/// or `atomos-sysroot-check` no component of its pin --: what it said, or
/// why it could not be asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{said}")]
pub struct Uninstalled {
    /// What the source said, or why it could not be asked.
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
    asked(
        &Program::new(query).args(["-W", "-f", "${Version}", package]),
        DEADLINE,
    )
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

/// The headers of the sysroot's `component` as `answering` --
/// `atomos-sysroot-check components`, which holds the sysroot to every pin
/// first -- answers them, asked once and laying nothing: the sysroot was
/// laid before, where it was not its pins, and `laid` says by whom, which
/// an answer ending with [`crate::sysroot::NOT_ITS_PINS`] names as at
/// fault.
///
/// # Errors
///
/// [`Uninstalled`], with what the program said, where it could not be run
/// or ended otherwise than well -- the sysroot not its pins said with
/// `laid` --, or the answer names no such component.
fn answered(answering: &Program, component: &str, laid: &str) -> Result<Headers, Uninstalled> {
    let said = asked(answering, crate::sysroot::CHECKED_WITHIN)?;
    if said.exit == crate::sysroot::NOT_ITS_PINS {
        return Err(Uninstalled {
            said: format!("the sysroot is not its pins ({}): {laid}", refusal(&said)),
        });
    }
    if !said.exit.success() {
        return Err(Uninstalled {
            said: refusal(&said),
        });
    }
    component_of(&String::from_utf8_lossy(&said.output), component)
}

/// What `program` said and how it ended, within `deadline`.
///
/// # Errors
///
/// [`Uninstalled`], with why, where it could not be run.
fn asked(program: &Program, deadline: Duration) -> Result<Said, Uninstalled> {
    program.output(deadline).map_err(|error| Uninstalled {
        said: atomos_error::said(&error),
    })
}

/// Why a program that ended otherwise than well refused: the last line it
/// said on its standard error -- its error, after any note before it --,
/// or its status where it said nothing there.
fn refusal(said: &Said) -> String {
    String::from_utf8_lossy(&said.errors)
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map_or_else(
            || {
                format!(
                    "it ended with status {} and said nothing",
                    said.exit.status()
                )
            },
            str::to_owned,
        )
}

/// The headers of `component` as `answer` -- what `atomos-sysroot-check`
/// answers: `sysroot <path>`, then `component <name> <release> <SHA-256 of
/// its pin>` a line each -- names them, the sysroot an absolute path,
/// named without a `/` at its end.
///
/// # Errors
///
/// [`Uninstalled`], saying why: the answer names no sysroot by an absolute
/// path below `/`, or no such component.
fn component_of(answer: &str, component: &str) -> Result<Headers, Uninstalled> {
    let mut lines = answer.lines();
    let root = lines
        .next()
        .and_then(|line| line.strip_prefix("sysroot /"))
        .map(|below| below.trim_end_matches('/'))
        .filter(|below| !below.is_empty())
        .ok_or_else(|| Uninstalled {
            said: "its answer names no sysroot by an absolute path below `/`: the variable \
                   ATOMOS_SYSROOT names it so, as the workspace's cargo configuration sets it"
                .to_owned(),
        })?;
    lines
        .find_map(|line| {
            let mut words = line.strip_prefix("component ")?.split(' ');
            let (Some(name), Some(version), Some(pin), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                return None;
            };
            (name == component && !version.is_empty() && !pin.is_empty()).then(|| Headers {
                version: version.to_owned(),
                pin: Some(pin.to_owned()),
                root: PathBuf::from(format!("/{root}")),
            })
        })
        .ok_or_else(|| Uninstalled {
            said: format!(
                "its answer names no component {component}: a binding of the sysroot's names one \
                 of the components `atomos_sysroot::COMPONENTS` pins"
            ),
        })
}

/// The package version a binding's header names: its line `// <package>
/// <version>, <headers>`. None for a binding of the sysroot's, whose
/// header the job holds to its pin by the pin's file.
fn named_in(binding: &Binding, text: &[u8]) -> Option<String> {
    let Source::Package {
        package, headers, ..
    } = binding.source
    else {
        return None;
    };
    let prefix = format!("// {package} ");
    String::from_utf8_lossy(text).lines().find_map(|line| {
        let rest = line.strip_prefix(&prefix)?;
        let (version, after) = rest.split_once(", ")?;
        (after == headers).then(|| version.to_owned())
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

/// Whether anything of `paths` changed since the base `named` resolves to,
/// in the repository at `root`, and that base as the job says it; or the
/// job failed for `file`, saying why, where there is no base or Git cannot
/// compare.
fn changed_since(
    root: &Path,
    named: Option<&str>,
    paths: &[&str],
    file: &str,
) -> Result<(bool, String), (Vec<String>, Outcome)> {
    let base = match base::resolved(root, named) {
        Ok(base) => base,
        Err(baseless) => {
            return Err(failed(
                format!(
                    "the generated binding {file}: the change has no base to compare with: {} \
                     ({DECISION})",
                    atomos_error::said(&baseless)
                ),
                &baseless.remedy(),
            ));
        }
    };
    let diff = [&["diff", "--name-only", base.compared(), "--"][..], paths].concat();
    let untracked = [
        &["ls-files", "--others", "--exclude-standard", "--"][..],
        paths,
    ]
    .concat();
    let changed = repository::asked(root, &diff, None).and_then(|changed| {
        repository::asked(root, &untracked, None)
            .map(|added| !changed.is_empty() || !added.is_empty())
    });
    let changed = match changed {
        Ok(changed) => changed,
        Err(error) => {
            return Err(failed(
                format!(
                    "the generated binding {file}: Git cannot compare the tree with its base: {} \
                     ({DECISION})",
                    atomos_error::said(&error)
                ),
                "make the repository readable (git status says why) and run the stage again",
            ));
        }
    };
    Ok((changed, base.commit().unwrap_or("the start").to_owned()))
}

/// What the job read of a binding before it asks its source
/// ([`compared`]).
struct Compared {
    /// Its crate, under the repository's root.
    crate_root: PathBuf,
    /// The binding, under the repository: `<crate>/src/raw/ffi.rs`.
    file: String,
    /// The binding, as the tree holds it.
    committed: Vec<u8>,
    /// Whether anything it is generated from changed since the base.
    changed: bool,
    /// The base, as the job says it.
    base: String,
}

impl Compared {
    /// Whether the job asks the sysroot for `binding`'s headers: a binding
    /// of a component's that changed since the base. One that did not is
    /// held by its pin's file, unasked; a package's asks dpkg.
    fn asks_the_sysroot(&self, binding: &Binding) -> bool {
        self.changed && matches!(binding.source, Source::Sysroot { .. })
    }
}

/// Whether the job of a run handed the base `named` will ask the sysroot
/// of the repository at `root` for a binding's headers: where a binding of
/// a component's is there to be read and anything it is generated from --
/// its [`INPUTS`], the [`GENERATOR`], its pin and the code that answers it
/// -- changed since that base, by the job's own comparison. What the
/// driver lays the sysroot for before the run's clock starts (`ready` in
/// [`crate::task`]), as the job lays none.
#[must_use]
pub fn asks_the_sysroot(root: &Path, named: Option<&str>) -> bool {
    any_asks(root, BINDINGS, named)
}

/// Whether the job asks the sysroot for any of `bindings`
/// ([`asks_the_sysroot`]): none it reads no further -- no crate, a binding
/// it cannot read, no base -- asks it.
fn any_asks(root: &Path, bindings: &[Binding], named: Option<&str>) -> bool {
    bindings
        .iter()
        .filter(|binding| matches!(binding.source, Source::Sysroot { .. }))
        .any(|binding| {
            compared(root, binding, named).is_ok_and(|compared| compared.asks_the_sysroot(binding))
        })
}

/// What the job reads of `binding` in the repository at `root` before it
/// asks its source, `named` the base it was handed -- or how it comes out
/// for it where it reads no further: passed where the repository holds no
/// crate of it, failed where the binding cannot be read or the change has
/// no base Git can compare with.
fn compared(
    root: &Path,
    binding: &Binding,
    named: Option<&str>,
) -> Result<Compared, (Vec<String>, Outcome)> {
    let crate_root = root.join(binding.path);
    let (path, file) = (binding.path, format!("{}/{BINDING}", binding.path));
    if !crate_root.is_dir() {
        return Err((
            vec![format!(
                "        no {path} in this repository: no binding of {} to hold to its generator",
                binding.library
            )],
            Outcome::Passed,
        ));
    }
    let Ok(committed) = std::fs::read(crate_root.join(BINDING)) else {
        return Err(failed(
            format!(
                "{file} could not be read, and the generated binding's check reads it ({DECISION})"
            ),
            &format!(
                "put the file back: run cargo xtask binding {}",
                binding.name()
            ),
        ));
    };
    let paths: Vec<String> = INPUTS
        .iter()
        .map(|input| format!("{path}/{input}"))
        .chain([GENERATOR.to_owned()])
        .chain(answered_by(binding))
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let (changed, base) = changed_since(root, named, &paths, &file)?;
    Ok(Compared {
        crate_root,
        file,
        committed,
        changed,
        base,
    })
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
    let read = match compared(root, binding, named) {
        Ok(read) => read,
        Err(said) => return said,
    };
    let file = &read.file;
    if let Source::Sysroot { component, .. } = binding.source
        && !read.asks_the_sysroot(binding)
    {
        return (
            vec![format!(
                "        {file}: nothing it is generated from changed since {}, the \
                 sysroot's pin of {component} and the program that answers it among it",
                read.base
            )],
            Outcome::Passed,
        );
    }
    let installed = match installed(binding) {
        Ok(installed) => installed,
        Err(Uninstalled { said }) => {
            return failed(
                format!(
                    "the generated binding {file}: {}, whose headers it is generated from \
                     ({DECISION}): {said}",
                    binding.absent()
                ),
                binding.laying(),
            );
        }
    };
    if let (false, Source::Package { package, .. }) = (read.changed, binding.source)
        && named_in(binding, &read.committed).as_deref() == Some(installed.version.as_str())
    {
        return (
            vec![format!(
                "        {file}: nothing it is generated from changed since {}, and it names \
                 the {package} installed, {}",
                read.base, installed.version
            )],
            Outcome::Passed,
        );
    }
    held(binding, &read, scratch, &installed, generate)
}

/// What a binding of a component's headers is generated over beside its
/// inputs, under the repository: the file of the sysroot's pin and the
/// code that answers it ([`ANSWERERS`]), a change to any a change to what
/// its header names. None for a package's.
fn answered_by(binding: &Binding) -> Vec<String> {
    match binding.source {
        Source::Sysroot { component, .. } => {
            std::iter::once(format!("{}/{component}.pin", crate::sysroot::PINS))
                .chain(ANSWERERS.map(str::to_owned))
                .collect()
        }
        Source::Package { .. } => Vec::new(),
    }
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

/// `binding`, as the job `read` it, generated into `scratch` from its
/// crate, removed after, and what was written held to what the crate
/// holds, byte for byte, every file of [`OUTPUTS`], the binding as
/// committed among them, over the headers its source says, `installed`.
fn held(
    binding: &Binding,
    read: &Compared,
    scratch: &Path,
    installed: &Headers,
    generate: &Generate<'_>,
) -> (Vec<String>, Outcome) {
    let Compared {
        crate_root,
        file,
        committed,
        ..
    } = read;
    let (task, over) = (
        format!("cargo xtask binding {}", binding.name()),
        binding.over(installed),
    );
    let binding_at = scratch.join(BINDING);
    let ran = std::fs::create_dir_all(binding_at.parent().unwrap_or(scratch))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|()| {
            generate(crate_root, binding, installed, &binding_at)
                .map_err(|error| atomos_error::said(&error))
        });
    let written = std::fs::read(&binding_at);
    let others: Vec<Kept> = OUTPUTS[1..]
        .iter()
        .map(|&output| Kept {
            output,
            committed: std::fs::read(crate_root.join(output)).ok(),
            written: std::fs::read(scratch.join(output)).ok(),
        })
        .collect();
    let _ = std::fs::remove_dir_all(scratch);
    match (ran, written) {
        (Ok(()), Ok(written)) if written == *committed => {
            let mut lines = vec![format!(
                "        {file} is what {task} writes, byte for byte, over {over}"
            )];
            let (mut more, outcome) = beyond(binding, &task, &others);
            lines.append(&mut more);
            (lines, outcome)
        }
        (Ok(()), Ok(written)) => failed(
            format!(
                "{file} is not what {task} writes over {over} ({DECISION}): {}",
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

/// One file the generator writes beyond the binding ([`OUTPUTS`]): the
/// bytes the crate holds and the bytes written, either none where there is
/// no such file.
struct Kept {
    /// The file's path in the crate.
    output: &'static str,
    /// What the crate holds.
    committed: Option<Vec<u8>>,
    /// What the generator wrote.
    written: Option<Vec<u8>>,
}

/// What the job finds of the files the generator writes beyond the binding
/// ([`OUTPUTS`]) of `binding`, `task` the command that writes them. Each
/// file held byte for byte passes, and a file of neither is none of the
/// crate's; the first that differs, that the crate holds and the generator
/// writes no more, or that it writes and the crate does not hold, fails
/// the job.
fn beyond(binding: &Binding, task: &str, outputs: &[Kept]) -> (Vec<String>, Outcome) {
    let mut lines = Vec::new();
    for kept in outputs {
        let file = format!("{}/{}", binding.path, kept.output);
        let why = match (&kept.committed, &kept.written) {
            (Some(committed), Some(written)) if committed == written => {
                lines.push(format!(
                    "        {file} is what {task} writes, byte for byte"
                ));
                continue;
            }
            (None, None) => continue,
            (Some(committed), Some(written)) => format!(
                "{file} is not what {task} writes ({DECISION}): {}",
                parted(committed, written)
            ),
            (Some(_), None) => {
                format!("{file} is committed, and {task} writes it no more ({DECISION})")
            }
            (None, Some(_)) => {
                format!("{file} is what {task} writes, and the crate does not hold it ({DECISION})")
            }
        };
        let (mut failure, outcome) = failed(
            why,
            &format!(
                "change the crate's lists, never the file: run {task} and commit what it writes"
            ),
        );
        lines.append(&mut failure);
        return (lines, outcome);
    }
    (lines, Outcome::Passed)
}

/// A crate's name the task was given that names no binding of
/// [`BINDINGS`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{name} names no binding; the bindings are {known}")]
pub struct Unknown {
    /// The name given.
    name: String,
    /// The bindings' names, in [`BINDINGS`]'s order.
    known: String,
}

/// The bindings `arguments` name by their crate's name, in
/// [`BINDINGS`]'s order; every binding where none is named.
///
/// # Errors
///
/// [`Unknown`], for the first name that names no binding.
fn chosen(arguments: &[String]) -> Result<Vec<Binding>, Unknown> {
    if let Some(unknown) = arguments.iter().find(|name| {
        !BINDINGS
            .iter()
            .any(|binding| binding.name() == name.as_str())
    }) {
        let known: Vec<&str> = BINDINGS.iter().map(Binding::name).collect();
        return Err(Unknown {
            name: unknown.clone(),
            known: known.join(", "),
        });
    }
    Ok(BINDINGS
        .iter()
        .copied()
        .filter(|binding| {
            arguments.is_empty() || arguments.iter().any(|name| name == binding.name())
        })
        .collect())
}

/// Why the task wrote a binding not.
#[derive(Debug, thiserror::Error)]
pub enum Unwritten {
    /// Its source holds no headers for it to be generated from: no package
    /// installed, or no component of the sysroot laid as its pin.
    #[error("{file}: {absent}, whose headers it is generated from")]
    Uninstalled {
        /// The binding, under the repository.
        file: String,
        /// What its source says: [`Binding::absent`].
        absent: String,
        /// What dpkg or `atomos-sysroot-check` said.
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
/// over the headers its source says, as `installed` asks it: a line for
/// each, saying what was written or why not.
fn written(
    root: &Path,
    bindings: &[Binding],
    installed: &Installed<'_>,
    generate: &Generate<'_>,
) -> Vec<Result<String, Unwritten>> {
    bindings
        .iter()
        .map(|binding| {
            let file = format!("{}/{BINDING}", binding.path);
            let headers = match installed(binding) {
                Ok(headers) => headers,
                Err(source) => {
                    return Err(Unwritten::Uninstalled {
                        file,
                        absent: binding.absent(),
                        source,
                    });
                }
            };
            let crate_root = root.join(binding.path);
            match generate(&crate_root, binding, &headers, &crate_root.join(BINDING)) {
                Ok(()) => Ok(format!("{file}, over {}", binding.over(&headers))),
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

/// `cargo xtask binding [<crate>...]`: the bindings of the crates named,
/// or every binding, written again in the repository the command runs in
/// -- the sysroot, where one of them is a component's, laid first as the
/// driver lays it ([`crate::sysroot::laid_in`]).
pub fn task(arguments: &[String], output: &Output) -> ExitCode {
    let bindings = match chosen(arguments) {
        Ok(bindings) => bindings,
        Err(unknown) => {
            output.error(&atomos_error::said(&unknown));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    let root = match repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    // The sysroot laid by the one laying the driver and the setup use; one
    // it could not lay is said by its check or its laying, and nothing is
    // written over it.
    let of_the_sysroot = bindings
        .iter()
        .any(|binding| matches!(binding.source, Source::Sysroot { .. }));
    if of_the_sysroot {
        match crate::sysroot::laid_in(&root, false, output) {
            Ok(true) => {}
            Ok(false) => {
                output.error(UNLAID);
                return ExitCode::FAILURE;
            }
            Err(error) => {
                output.error(&atomos_error::said(&error));
                return ExitCode::FAILURE;
            }
        }
    }
    on_the_machine(&root, LAID_BY_THE_TASK, |installed, generate| {
        said(output, &written(&root, &bindings, installed, generate))
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_output::Output;

    use super::{
        ANSWERERS, BINDING, BINDINGS, Binding, Enumerators, GENERATOR, Headers, INPUTS,
        LAID_BY_THE_DRIVER, LAID_BY_THE_TASK, Macros, Source, Uninstalled, Unwritten, answered,
        any_asks, chosen, component_of, every, generator, handles, installed_by, named_in,
        on_the_machine, parted, run, said, version, written,
    };
    use crate::process::Program;
    use crate::run::Outcome;

    /// A binding of the tests' own, of a package's headers.
    const X: Binding = Binding {
        path: "crates/atomos-x",
        library: "X",
        licence: "under the X licence",
        source: Source::Package {
            package: "libx-dev",
            release: "X 1",
            headers: "/usr/include/x",
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "X-1",
    };

    /// A binding of the tests' own, of a component's headers of the
    /// sysroot.
    const Z: Binding = Binding {
        path: "crates/atomos-z",
        library: "Z",
        licence: "under the Z licence",
        source: Source::Sysroot {
            component: "z",
            include: &["usr/include/z"],
        },
        defines: &["_GNU_SOURCE"],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Unprefixed,
        macros: Macros::Unsigned,
        precondition: "Z-1",
    };

    /// The version the tests' dpkg answers.
    const INSTALLED: &str = "1.0-1";

    /// The headers of the package's `version`.
    fn package(version: &str) -> Headers {
        Headers {
            version: version.to_owned(),
            pin: None,
            root: PathBuf::from("/"),
        }
    }

    /// The headers of the sysroot's component at release 1, its pin
    /// `pin`.
    fn laid(pin: &str) -> Headers {
        Headers {
            version: "1".to_owned(),
            pin: Some(pin.to_owned()),
            root: PathBuf::from("/sysroot"),
        }
    }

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
        written_to(root, X.path, path, text);
    }

    /// `text` written to `path` under `directory` in `root`.
    fn written_to(root: &Path, directory: &str, path: &str, text: &str) {
        let path = root.join(directory).join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// The header the tests' generator writes, naming `version`.
    fn header(version: &str) -> String {
        format!("// libx-dev {version}, /usr/include/x\npub fn declared() {{}}\n")
    }

    /// The header the tests' generator writes for the sysroot's binding,
    /// naming its headers.
    fn header_laid(headers: &Headers) -> String {
        format!("// {}\npub fn declared() {{}}\n", Z.over(headers))
    }

    /// The tests' generator: the header of the headers it is handed,
    /// written where it is told, and the bytes of `bindings.list` after it,
    /// and the bytes of `handles.list` as the owning types beside it where
    /// the crate has one -- or what `failing` says it fails with.
    fn generator(
        failing: Option<&'static str>,
    ) -> impl Fn(&Path, &Binding, &Headers, &Path) -> Result<(), generator::Error> {
        move |crate_root: &Path, binding: &Binding, headers: &Headers, out: &Path| {
            assert!(
                ["atomos-x", "atomos-z"].contains(&binding.name()),
                "{binding:?}"
            );
            if let Some(failing) = failing {
                return Err(generator::Error::Version {
                    found: failing.to_owned(),
                });
            }
            let list =
                std::fs::read_to_string(crate_root.join("bindings.list")).unwrap_or_default();
            let header = match binding.source {
                Source::Package { .. } => header(&headers.version),
                Source::Sysroot { .. } => header_laid(headers),
            };
            if let Ok(handles) = std::fs::read_to_string(crate_root.join(handles::LIST)) {
                std::fs::write(out.with_file_name("handles.rs"), handles).expect("written");
            }
            std::fs::write(out, format!("{header}{list}")).expect("written");
            Ok(())
        }
    }

    /// A repository of the test's own: the tests' crate with a binding
    /// naming `version` and an empty list, committed on develop -- the
    /// base -- and a branch made from it.
    fn repository(version: &str) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        write(root, "generate/safety.txt", "");
        write(root, "bindings.list", "");
        write(root, BINDING, &header(version));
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
                assert_eq!(binding.name(), "atomos-x");
                installed.clone().map(|version| package(&version))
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
                "crates/atomos-x/src/raw/ffi.rs is what cargo xtask binding atomos-x writes, \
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
        write(root, BINDING, &format!("{}x_new\n", header(INSTALLED)));
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert_eq!(outcome, Outcome::Passed);
        assert!(generated(&lines), "the list changed: {lines:?}");
    }

    /// Verifies: REQ-CI-30. Technique: state-transition, the owning types'
    /// file of each state. Oracle: decision 0422 §4 -- every file the
    /// generator writes is held byte for byte: the owning types of a crate
    /// with a `handles.list` pass where they are what it writes, and fail,
    /// naming the file, where they differ, where the crate holds them and
    /// the generator writes them no more, and where it writes them and the
    /// crate does not hold them.
    #[test]
    fn the_owning_types_are_held_byte_for_byte_beside_the_binding() {
        let (directory, base) = repository(INSTALLED);
        let root = directory.path();
        let file = "crates/atomos-x/src/raw/handles.rs";
        write(root, handles::LIST, "x object x_free - - -\n");
        write(root, handles::HANDLES, "x object x_free - - -\n");
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert_eq!(
            lines[1],
            format!("        {file} is what cargo xtask binding atomos-x writes, byte for byte")
        );
        write(root, handles::HANDLES, "by hand\n");
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[1].contains(&format!(
                "{file} is not what cargo xtask binding atomos-x writes (decision 0422): line 1: \
                 committed \"by hand\""
            )),
            "{lines:?}"
        );
        std::fs::remove_file(root.join(X.path).join(handles::LIST)).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            lines[1].contains(&format!(
                "{file} is committed, and cargo xtask binding atomos-x writes it no more"
            )),
            "{lines:?}"
        );
        write(root, handles::LIST, "x object x_free - - -\n");
        std::fs::remove_file(root.join(X.path).join(handles::HANDLES)).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            lines[1].contains(&format!(
                "{file} is what cargo xtask binding atomos-x writes, and the crate does not hold it"
            )),
            "{lines:?}"
        );
        assert!(lines[2].contains("never the file"), "{lines:?}");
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
            BINDING,
            &format!("{}pub fn by_hand() {{}}\n", header(INSTALLED)),
        );
        git(root, &["commit", "-q", "-am", "fix: by hand"]);
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains(
                "src/raw/ffi.rs is not what cargo xtask binding atomos-x writes over libx-dev"
            ) && lines[0]
                .contains("line 3: committed \"pub fn by_hand() {}\", generated \"(nothing)\""),
            "{lines:?}"
        );
        assert!(lines[1].contains("never the file"), "{lines:?}");
        write(root, "bindings.h", "#include <x/x.h>\n");
        write(root, BINDING, "pub fn other() {}\n");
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
            lines[0].contains("cargo xtask binding atomos-x failed")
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
            &|_| Ok(package(INSTALLED)),
            &generator(None),
        );
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(reason(&lines).contains("failed, so"), "{lines:?}");
        let silent = |_: &Path, _: &Binding, _: &Headers, _: &Path| Ok(());
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let (lines, outcome) = every(
            root,
            &[X],
            Some(&base),
            scratch.path(),
            &|_| Ok(package(INSTALLED)),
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
        std::fs::remove_file(root.join(X.path).join(BINDING)).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            reason(&lines).contains("ffi.rs could not be read")
                && lines[1].contains("run cargo xtask binding atomos-x"),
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

    /// Verifies: REQ-CI-30, REQ-CI-654. Technique: fault injection.
    /// Oracle: specification. A change without a base, and a tree Git
    /// cannot compare with its base, each fail the job, saying how to
    /// mend it: never a comparison with the last commit alone.
    #[test]
    fn a_change_without_a_base_or_one_git_cannot_compare_fails_the_job() {
        let (directory, _) = repository(INSTALLED);
        let root = directory.path();
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("bindings");
        let installed = |_: &Binding| -> Result<Headers, Uninstalled> { Ok(package(INSTALLED)) };
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
        let (lines, outcome) = every(root, &[X], None, &path, &installed, &generator(None));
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
        let (lines, outcome) = every(
            root,
            &[X],
            Some("elsewhere"),
            &path,
            &installed,
            &generator(None),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains("Git cannot compare the tree with its base"),
            "{lines:?}"
        );
        assert!(!path.join(X.name()).exists(), "nothing generated");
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
        assert_eq!(
            why.matches("could not be read").count(),
            BINDINGS.len(),
            "{why}"
        );
        assert!(
            written.contains("atomos-pam/src/raw/ffi.rs could not be read"),
            "{written}"
        );
    }

    /// Verifies: REQ-CI-30, REQ-CI-640. Technique: error guessing.
    /// Oracle: the machine itself -- no package is named `libx-dev`, no
    /// `atomos-sysroot-check` runs in a workspace that is not there, and
    /// no generator writes a binding of a crate that has no inputs. The job
    /// and the task are handed the machine's own dpkg,
    /// `atomos-sysroot-check` and generator, each asked for what it is
    /// given.
    #[test]
    fn the_job_and_the_task_ask_the_machine_s_sources_and_generator() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let out = directory.path().join("ffi.rs");
        let nowhere = directory.path().join("no-such-workspace");
        let (installed, laid, generated) =
            on_the_machine(&nowhere, LAID_BY_THE_DRIVER, |installed, generate| {
                (
                    installed(&X),
                    installed(&Z),
                    generate(directory.path(), &X, &package(INSTALLED), &out)
                        .map_err(|error| atomos_error::said(&error)),
                )
            });
        assert!(installed.is_err(), "{installed:?}");
        assert!(
            laid.as_ref()
                .is_err_and(|why| why.said.contains("could not be started")),
            "{laid:?}"
        );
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

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning. Oracle:
    /// specification. The task writes the bindings named, or every one,
    /// in place, says each, and exits 0 only where every one was written;
    /// a name of no binding is refused with the names there are.
    #[test]
    fn the_task_writes_the_bindings_named_and_says_each() {
        assert_eq!(chosen(&[]).expect("all"), BINDINGS, "every one, in order");
        let one = chosen(&["atomos-pam".to_owned()]).expect("one");
        assert_eq!(one, [BINDINGS[1]]);
        let names: Vec<&str> = BINDINGS.iter().map(Binding::name).collect();
        assert!(names.starts_with(&["atomos-openssl", "atomos-pam"]));
        assert_eq!(
            chosen(&["atomos-pam".to_owned(), "atomos-nothing".to_owned()])
                .map_err(|unknown| unknown.to_string()),
            Err(format!(
                "atomos-nothing names no binding; the bindings are {}",
                names.join(", ")
            ))
        );

        let (directory, _) = repository(INSTALLED);
        let root = directory.path();
        let lines = read(written(
            root,
            &[X],
            &|_| Ok(package(INSTALLED)),
            &generator(None),
        ));
        assert_eq!(
            lines,
            [Ok(
                "crates/atomos-x/src/raw/ffi.rs, over libx-dev 1.0-1".to_owned()
            )]
        );
        assert_eq!(
            std::fs::read_to_string(root.join(X.path).join(BINDING)).expect("read"),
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
            &|_| Ok(package(INSTALLED)),
            &generator(Some("old")),
        ));
        assert!(
            lines[0]
                .as_ref()
                .is_err_and(|why| why.contains("found: old")),
            "{lines:?}"
        );
        let (output, _kept) = Output::kept(false);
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
                        absent: X.absent(),
                        source: Uninstalled {
                            said: "gone".to_owned()
                        },
                    })
                ]
            ),
            std::process::ExitCode::FAILURE
        );
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a
    /// binding of each source. Oracle: the bindings' table: a crate's
    /// name, and what each source says of its headers.
    #[test]
    fn a_binding_is_named_by_its_crate_and_its_headers_by_their_source() {
        assert_eq!(BINDINGS[1].name(), "atomos-pam");
        assert_eq!(X.over(&package(INSTALLED)), "libx-dev 1.0-1");
        assert_eq!(Z.over(&laid("0abc")), "the sysroot's z 1, its pin 0abc");
        assert_eq!(X.absent(), "dpkg says no libx-dev is installed");
        assert_eq!(
            Z.absent(),
            "atomos-sysroot-check answers no z of its pin, once the sysroot is laid"
        );
        assert_eq!(X.laying(), "cargo xtask setup --for deps");
        assert_eq!(Z.laying(), "cargo xtask sysroot lay");
        assert_eq!(named_in(&Z, header_laid(&laid("0abc")).as_bytes()), None);
    }

    /// Verifies: REQ-CI-791. Technique: a review of both tables, row by
    /// row. Oracle: decision 0422 -- the table of binding crates is the one
    /// list: every crate it declares generated is a binding of the
    /// generator's, and every binding of the generator's is a crate of the
    /// table, generated or the C library's (whose functions `libc` lacks
    /// are generator rows, §1.3), which the stages that judge `unsafe` read.
    #[test]
    fn every_binding_generated_is_a_crate_of_the_table_of_binding_crates() {
        use atomos_conformance::bindings::{CRATES, Declarations};
        for row in CRATES {
            let generated = BINDINGS.iter().any(|binding| binding.path == row.path);
            match row.declarations {
                Declarations::Generated => assert!(generated, "{} has no binding", row.path),
                Declarations::ByHand { .. } => assert!(!generated, "{} by hand", row.path),
                Declarations::CLibrary => {}
            }
        }
        for binding in BINDINGS {
            let row = CRATES.iter().find(|row| row.path == binding.path);
            assert!(
                row.is_some_and(|row| matches!(
                    row.declarations,
                    Declarations::Generated | Declarations::CLibrary
                )),
                "{} is no generated crate of the table",
                binding.path
            );
            assert!(
                binding
                    .precondition
                    .starts_with(&format!("{}-", row.map_or("", |row| row.prefix))),
                "{}'s precondition is its crate's",
                binding.path
            );
        }
    }

    /// A repository of the test's own holding the sysroot's binding: its
    /// crate, a binding over the pin `pin` and the list `list`, and the
    /// component's pin, committed on develop -- the base -- and a branch
    /// made from it.
    fn sysroot_repository(pin: &str, list: &str) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        written_to(root, Z.path, "generate/safety.txt", "");
        written_to(root, Z.path, "bindings.list", list);
        written_to(
            root,
            Z.path,
            BINDING,
            &format!("{}{list}", header_laid(&laid(pin))),
        );
        written_to(root, crate::sysroot::PINS, "z.pin", &format!("{pin}\n"));
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "feat: the binding"]);
        let base = git(root, &["rev-parse", "HEAD"]);
        git(root, &["checkout", "-q", "-b", "block"]);
        (directory, base)
    }

    /// The job over the sysroot's binding in `root`, its base `base`,
    /// `atomos-sysroot-check` answering `answered` -- or, where that is none,
    /// the job asking it not at all.
    fn judged_laid(
        root: &Path,
        base: &str,
        answered: Option<&Result<Headers, Uninstalled>>,
    ) -> (Vec<String>, Outcome) {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        every(
            root,
            &[Z],
            Some(base),
            &scratch.path().join("bindings"),
            &|binding| {
                assert_eq!(binding.name(), "atomos-z");
                answered
                    .cloned()
                    .expect("atomos-sysroot-check asked only where something changed")
            },
            &generator(None),
        )
    }

    /// Verifies: REQ-CI-30. Technique: state-transition, and error guessing
    /// (the breakers of the sysroot's source). Oracle: specification. A
    /// binding of the sysroot's that nothing changed passes without asking
    /// `atomos-sysroot-check`; one over the pin the sysroot is passes after
    /// the generator; a pin unlike the header's, a hand's edit and an item
    /// listed but not generated each fail, naming the binding and where it
    /// parts; a sysroot not its pins fails, naming what lays it.
    #[test]
    fn a_binding_of_the_sysroot_s_is_held_to_its_pin_and_its_list() {
        let file = "crates/atomos-z/src/raw/ffi.rs";
        let (directory, base) = sysroot_repository("0aaa", "z_one\n");
        let root = directory.path();
        let (lines, outcome) = judged_laid(root, &base, None);
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            lines,
            [format!(
                "        {file}: nothing it is generated from changed since {base}, the \
                 sysroot's pin of z and the program that answers it among it"
            )]
        );

        // The code that answers the pin changes, the library's or the
        // program's: the job asks it, and the file, generated over that
        // pin, passes.
        for (answerer, changed) in ANSWERERS.into_iter().zip(["lib.rs", "main.rs"]) {
            written_to(root, answerer, changed, "// The answer, changed.\n");
            let (lines, outcome) = judged_laid(root, &base, Some(&Ok(laid("0aaa"))));
            assert_eq!(outcome, Outcome::Passed, "{answerer}: {lines:?}");
            assert!(
                lines[0].ends_with("writes, byte for byte, over the sysroot's z 1, its pin 0aaa"),
                "{lines:?}"
            );
            std::fs::remove_file(root.join(answerer).join(changed)).expect("removed");
        }

        // The pin moves: the file names the one before.
        written_to(root, crate::sysroot::PINS, "z.pin", "0bbb\n");
        git(root, &["commit", "-q", "-am", "build(sysroot): z rebuilt"]);
        let (lines, outcome) = judged_laid(root, &base, Some(&Ok(laid("0bbb"))));
        let Outcome::Failed(why) = outcome else {
            panic!("a pin unlike the header's: {lines:?}");
        };
        assert!(
            why.starts_with(&format!(
                "{file} is not what cargo xtask binding atomos-z writes over the sysroot's z 1, \
                 its pin 0bbb (decision 0422): line 1: committed \"// the sysroot's z 1, its pin \
                 0aaa\""
            )),
            "{why}"
        );
        // Generated again over that pin, it passes.
        written_to(
            root,
            Z.path,
            BINDING,
            &format!("{}z_one\n", header_laid(&laid("0bbb"))),
        );
        let (lines, outcome) = judged_laid(root, &base, Some(&Ok(laid("0bbb"))));
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert!(
            lines[0].ends_with("writes, byte for byte, over the sysroot's z 1, its pin 0bbb"),
            "{lines:?}"
        );

        // A hand's edit.
        written_to(
            root,
            Z.path,
            BINDING,
            &format!(
                "{}z_one\npub fn by_hand() {{}}\n",
                header_laid(&laid("0bbb"))
            ),
        );
        let (lines, outcome) = judged_laid(root, &base, Some(&Ok(laid("0bbb"))));
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[0].contains(&format!("{file} is not what cargo xtask binding atomos-z"))
                && lines[0].ends_with(
                    "line 4: committed \"pub fn by_hand() {}\", generated \"(nothing)\""
                ),
            "{lines:?}"
        );

        // An item listed but not generated.
        written_to(
            root,
            Z.path,
            BINDING,
            &format!("{}z_one\n", header_laid(&laid("0bbb"))),
        );
        written_to(root, Z.path, "bindings.list", "z_one\nz_two\n");
        let (lines, outcome) = judged_laid(root, &base, Some(&Ok(laid("0bbb"))));
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[0].contains(&format!("{file} is not what cargo xtask binding atomos-z"))
                && lines[0].ends_with("line 4: committed (nothing), generated \"z_two\""),
            "{lines:?}"
        );

        // A sysroot not its pins.
        let (lines, outcome) = judged_laid(
            root,
            &base,
            Some(&Err(Uninstalled {
                said: "openzfs's usr/include/z/z.h differs".to_owned(),
            })),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert_eq!(
            lines,
            [
                format!(
                    "  FAIL  the generated binding {file}: atomos-sysroot-check answers no z of \
                     its pin, once the sysroot is laid, whose headers it is generated from \
                     (decision 0422): openzfs's usr/include/z/z.h differs"
                ),
                "        \u{2192} cargo xtask sysroot lay".to_owned(),
            ]
        );
    }

    /// Verifies: REQ-CI-30, REQ-CI-640. Technique: equivalence
    /// partitioning and error guessing, a case for each form of the
    /// answer. Oracle: what `atomos-sysroot-check` answers
    /// (`atomos_sysroot::identified`): the sysroot first, then a component
    /// a line, three words after `component`.
    #[test]
    fn the_sysroot_s_answer_is_read_for_its_component_alone() {
        let answer = "sysroot /work/target/sysroot\n\
                      component other 2 0ccc\n\
                      component z 1 0aaa\n";
        assert_eq!(
            component_of(answer, "z"),
            Ok(Headers {
                version: "1".to_owned(),
                pin: Some("0aaa".to_owned()),
                root: PathBuf::from("/work/target/sysroot"),
            })
        );
        // A root said with a `/` at its end is named without it.
        assert_eq!(
            component_of("sysroot /s/\ncomponent z 1 0aaa\n", "z").map(|headers| headers.root),
            Ok(PathBuf::from("/s"))
        );
        let unrooted = "its answer names no sysroot by an absolute path below `/`: the variable \
                        ATOMOS_SYSROOT names it so, as the workspace's cargo configuration sets it";
        for (answer, why) in [
            ("component z 1 0aaa\n", "no sysroot first"),
            ("sysroot \ncomponent z 1 0aaa\n", "an empty sysroot"),
            ("sysroot s\ncomponent z 1 0aaa\n", "a relative sysroot"),
            ("sysroot /\ncomponent z 1 0aaa\n", "the root itself"),
            ("", "nothing"),
        ] {
            assert_eq!(
                component_of(answer, "z"),
                Err(Uninstalled {
                    said: unrooted.to_owned()
                }),
                "{why}: {answer:?}"
            );
        }
        let unnamed = "its answer names no component z: a binding of the sysroot's names one of \
                       the components `atomos_sysroot::COMPONENTS` pins";
        for (answer, why) in [
            ("sysroot /s\ncomponent other 2 0ccc\n", "no such component"),
            ("sysroot /s\ncomponent z 1\n", "no pin"),
            ("sysroot /s\ncomponent z 1 0aaa more\n", "a word too many"),
            ("sysroot /s\ncomponent z  0aaa\n", "an empty release"),
            ("sysroot /s\ncomponent z 1 \n", "an empty pin"),
            ("sysroot /s\nz 1 0aaa\n", "no word component"),
        ] {
            assert_eq!(
                component_of(answer, "z"),
                Err(Uninstalled {
                    said: unnamed.to_owned()
                }),
                "{why}: {answer:?}"
            );
        }
    }

    /// The program `atomos-sysroot-check components` stood in for, in a
    /// directory of the test's own: a refusal, the sysroot not its pins,
    /// until the mark the driver's laying leaves is there ([`Self::lay`]);
    /// then the sysroot and the component z. It notes each time it is
    /// asked.
    struct StandIns {
        directory: tempfile::TempDir,
    }

    impl StandIns {
        fn new() -> Self {
            Self {
                directory: tempfile::tempdir().expect("a directory of the test's own"),
            }
        }

        /// A path in the stand-ins' directory.
        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }

        /// A shell script `text` at `name`, as a program.
        fn program(&self, name: &str, text: &str) -> Program {
            let path = self.path(name);
            atomos_testkit::executable::write(&path, format!("#!/bin/sh\n{text}"), 0o755);
            Program::new(path)
        }

        /// The answering.
        fn answering(&self) -> Program {
            self.program(
                "answering",
                &format!(
                    "echo asked >> '{}'\n\
                     test -e '{}' || {{ echo 'note: checking' >&2; echo 'error: openzfs: \
                     usr/include/z/z.h differs' >&2; exit 1; }}\n\
                     printf 'sysroot /s\\ncomponent z 1 0aaa\\n'\n",
                    self.path("asked").display(),
                    self.path("laid").display()
                ),
            )
        }

        /// The sysroot laid, as the driver lays it before a run.
        fn lay(&self) {
            std::fs::write(self.path("laid"), "").expect("laid");
        }

        /// How often the answering was asked.
        fn asked(&self) -> usize {
            std::fs::read_to_string(self.path("asked")).map_or(0, |text| text.lines().count())
        }
    }

    /// What the job says of a sysroot not its pins, `refusal` the check's.
    fn not_its_pins(refusal: &str) -> String {
        format!("the sysroot is not its pins ({refusal}): {LAID_BY_THE_DRIVER}")
    }

    /// Verifies: REQ-CI-30, REQ-CI-6208. Technique: state-transition (a
    /// sysroot not its pins, then laid by the driver), the program stood
    /// in for. Oracle: specification -- the job asks the sysroot once a
    /// binding and lays nothing: a sysroot not its pins fails it, naming
    /// the driver's lay as at fault and what lays it, and once the driver
    /// laid it the binding generated over its pin passes.
    #[test]
    fn the_job_asks_a_laid_sysroot_once_and_names_the_driver_s_lay_where_it_is_not() {
        let stand_ins = StandIns::new();
        let answering = stand_ins.answering();
        let refusal = "error: openzfs: usr/include/z/z.h differs";
        assert_eq!(
            answered(&answering, "z", LAID_BY_THE_DRIVER),
            Err(Uninstalled {
                said: not_its_pins(refusal)
            })
        );
        assert_eq!(stand_ins.asked(), 1, "asked once");

        // The job over a binding whose pin's file changed since the base,
        // the sysroot answered as the job's own program answers it.
        let file = "crates/atomos-z/src/raw/ffi.rs";
        let (directory, base) = sysroot_repository("0aaa", "z_one\n");
        let root = directory.path();
        written_to(root, crate::sysroot::PINS, "z.pin", "0aaa\n# moved\n");
        let job = || {
            let scratch = tempfile::tempdir().expect("a directory of the test's own");
            every(
                root,
                &[Z],
                Some(&base),
                &scratch.path().join("bindings"),
                &|binding| {
                    let Source::Sysroot { component, .. } = binding.source else {
                        panic!("a binding of the sysroot's: {binding:?}");
                    };
                    answered(&answering, component, LAID_BY_THE_DRIVER)
                },
                &generator(None),
            )
        };
        let (lines, outcome) = job();
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert_eq!(
            lines,
            [
                format!(
                    "  FAIL  the generated binding {file}: atomos-sysroot-check answers no z of \
                     its pin, once the sysroot is laid, whose headers it is generated from \
                     (decision 0422): {}",
                    not_its_pins(refusal)
                ),
                "        \u{2192} cargo xtask sysroot lay".to_owned(),
            ]
        );
        assert_eq!(stand_ins.asked(), 2, "asked once, and nothing laid");

        // Laid by the driver before the run: the job finds it its pins.
        stand_ins.lay();
        let (lines, outcome) = job();
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert!(
            lines[0].ends_with("writes, byte for byte, over the sysroot's z 1, its pin 0aaa"),
            "{lines:?}"
        );
        assert_eq!(stand_ins.asked(), 3, "asked once a run");
        assert_eq!(
            answered(&answering, "y", LAID_BY_THE_DRIVER),
            Err(Uninstalled {
                said: "its answer names no component y: a binding of the sysroot's names one of \
                       the components `atomos_sysroot::COMPONENTS` pins"
                    .to_owned()
            })
        );

        // The task, which asked the sysroot laid itself, says so.
        let refusing = stand_ins.program("refusing", "echo 'error: e' >&2\nexit 1\n");
        assert_eq!(
            answered(&refusing, "z", LAID_BY_THE_TASK),
            Err(Uninstalled {
                said: format!("the sysroot is not its pins (error: e): {LAID_BY_THE_TASK}")
            })
        );
    }

    /// Verifies: REQ-CI-30, REQ-CI-640. Technique: fault injection, the
    /// program stood in for: an answering that fails otherwise than by the
    /// sysroot, says nothing, names a relative sysroot or cannot be
    /// started. Oracle: specification -- what it said last on its standard
    /// error, its status where it said nothing there, or why it could not
    /// be run.
    #[test]
    fn a_failure_of_the_sysroot_s_answer_is_named_as_it_failed() {
        let stand_ins = StandIns::new();
        let failing = stand_ins.program(
            "failing",
            "echo 'note: checking' >&2\necho 'error: no such package' >&2\nexit 101\n",
        );
        assert_eq!(
            answered(&failing, "z", LAID_BY_THE_DRIVER),
            Err(Uninstalled {
                said: "error: no such package".to_owned()
            })
        );
        let silent = stand_ins.program("silent", "exit 3\n");
        assert_eq!(
            answered(&silent, "z", LAID_BY_THE_DRIVER),
            Err(Uninstalled {
                said: "it ended with status 3 and said nothing".to_owned()
            })
        );
        let relative =
            stand_ins.program("relative", "printf 'sysroot s\\ncomponent z 1 0aaa\\n'\n");
        assert!(
            answered(&relative, "z", LAID_BY_THE_DRIVER).is_err_and(|why| why
                .said
                .starts_with("its answer names no sysroot by an absolute")),
            "a sysroot named relative to where the program ran"
        );
        let absent = Program::new(stand_ins.path("no-such-program"));
        let said = answered(&absent, "z", LAID_BY_THE_DRIVER);
        assert!(
            said.as_ref()
                .is_err_and(|why| why.said.contains("could not be started")),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-6208. Technique: equivalence partitioning over
    /// what changed since the base, and error guessing over what the job
    /// reads no further. Oracle: specification -- the job asks the sysroot
    /// where a binding of a component's is there and anything it is
    /// generated from changed since the base, by the job's own comparison;
    /// nothing asks it where nothing did, where a package's binding alone
    /// changed, or where the job reads no further.
    #[test]
    fn the_sysroot_is_asked_where_a_binding_of_it_changed_since_the_base() {
        let (directory, base) = sysroot_repository("0aaa", "z_one\n");
        let root = directory.path();
        let asks = |bindings: &[Binding], named: &str| any_asks(root, bindings, Some(named));
        assert!(!asks(&[Z, X], &base), "nothing changed");
        assert!(
            !super::asks_the_sysroot(root, Some(&base)),
            "the repository's own bindings: none is in this repository"
        );

        // A package's binding added: dpkg is asked for it, never the
        // sysroot.
        write(root, "bindings.list", "x_new\n");
        write(root, BINDING, &header(INSTALLED));
        assert!(!asks(&[X, Z], &base), "a package's binding changed");
        std::fs::remove_dir_all(root.join(X.path)).expect("removed");

        // Each of what a binding of the sysroot's is generated from.
        let generated_from = INPUTS
            .iter()
            .map(|input| {
                let input = if *input == "generate" {
                    "generate/safety.txt"
                } else {
                    input
                };
                format!("{}/{input}", Z.path)
            })
            .chain([
                format!("{GENERATOR}/mod.rs"),
                format!("{}/z.pin", crate::sysroot::PINS),
                format!("{}/lib.rs", ANSWERERS[0]),
                format!("{}/main.rs", ANSWERERS[1]),
            ]);
        for path in generated_from {
            written_to(root, "", &path, "// changed\n");
            assert!(asks(&[X, Z], &base), "{path} changed");
            git(root, &["reset", "-q", "--hard"]);
            git(root, &["clean", "-q", "-f", "-d"]);
            assert!(!asks(&[Z], &base), "{path} as it was");
        }

        // What the job reads no further asks nothing: no base, a binding it
        // cannot read, no crate.
        written_to(root, crate::sysroot::PINS, "z.pin", "0bbb\n");
        assert!(asks(&[Z], &base));
        assert!(!asks(&[Z], "no-such-base"), "no base");
        std::fs::remove_file(root.join(Z.path).join(BINDING)).expect("removed");
        assert!(!asks(&[Z], &base), "a binding that cannot be read");
        std::fs::remove_dir_all(root.join(Z.path)).expect("removed");
        assert!(!asks(&[Z], &base), "no crate");
    }
}
