// SPDX-License-Identifier: Apache-2.0

//! The generated bindings to C libraries (decisions 0261 and 0422, and the owner's
//! rule of 2026-12-22 for every C library: generated, one checked wrapper,
//! only what atomos uses): their one generator, `cargo xtask build
//! binding`, and the job of the `deps` stage that holds each to it.
//!
//! A binding is a crate's declarations of a library's C interface,
//! `src/raw/ffi.rs`: bindgen's output over the headers the crate's
//! `bindings.h` includes, for exactly the symbols of its `bindings.list`,
//! with the changes [`annotation`] makes and the link attributes and
//! `SAFETY:` comment of its `generate/safety.txt`, written by [`generator`]
//! and checked in. [`BINDINGS`] names each, with what is its own: where
//! its headers are read from ([`Source`]), the library's name, its opaque
//! types, the names of its parameters and how bindgen names its constants.
//! A binding whose declarations outgrow one file is split by subject
//! (decision 0422 §3.8): each of its [`Binding::subjects`] has a list of
//! its own, `bindings/<subject>.list`, and a file of its own beside the
//! binding, `src/raw/ffi_<subject>.rs`, every symbol one list's.
//!
//! A binding's headers are a component's of the project's sysroot
//! (`atomos-sysroot`, roadmap M24.8), the root the crate's build script
//! links the library from: their release and the SHA-256 of the
//! component's pin are what the program `atomos-sysroot-check` answers once
//! it has held the sysroot to every pin, and the file carries no link
//! attribute. A sysroot not laid, or not its pins, is laid by the run
//! before its first job, as it is before anything compiles against it
//! ([`crate::sysroot`]), where the job will generate a binding of its
//! ([`reads_the_sysroot`]): the job asks the sysroot and never lays it, so
//! that a laying's build is no job's time and never makes its stage slow
//! enough to be run again (decision 0358), and a sysroot it finds not its
//! pins fails it, the run's laying named at fault. The task holds the
//! sysroot as the run does ([`crate::sysroot::held`]) before it asks it,
//! laid where it is not its pins, and writes nothing over one it could not
//! lay: the module keeps no laying of its own. Until a library is a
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

use atomos_arguments::{Choice, Invocation};
use atomos_conformance::bindings;
use atomos_output::Output;
use atomos_syscall_process::supervision::Said;

use crate::base;
use crate::process::Program;
use crate::repository;
use crate::run::Outcome;
use crate::sysroot::{CHECKED_WITHIN, LAYING_DEADLINE, NOT_ITS_PINS};
use crate::task::{Misread, operands};

/// What the job says of a sysroot it finds not its pins: whose laying that
/// is, as the job lays none.
const LAID_BY_THE_RUN: &str = "the run checks and lays it before its first job wherever a \
                               binding of it is generated again, and the job never lays it, so \
                               the run's laying is at fault";

/// What the task says of a sysroot it finds not its pins once it held it
/// to them ([`task`]).
const LAID_BY_THE_TASK: &str = "the task checked it, and laid it where it was not its pins, \
                                before it asked, so its laying is at fault";

/// What the task says where it could not lay the sysroot, and so writes
/// nothing over it.
const UNLAID: &str = "the sysroot is not laid, so no binding is written: its check or its laying \
                      said why, above";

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
    /// The subjects the binding's declarations are split by beside its own,
    /// each a list of its own, `bindings/<subject>.list`, and a file of its
    /// own, `src/raw/ffi_<subject>.rs`, a module the crate's `raw` declares,
    /// so that no file outgrows C-LENGTH-1's bound: `provider`. Every
    /// symbol is one list's.
    pub subjects: &'static [&'static str],
}

/// Which of a binding's files is made: the binding itself, or the file of
/// one of its subjects beside it ([`Binding::subjects`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part<'a> {
    /// `src/raw/ffi.rs`, from `bindings.list`, beside the files of its
    /// `subjects`.
    Binding {
        /// The binding's subjects.
        subjects: &'a [&'a str],
    },
    /// `src/raw/ffi_<subject>.rs`, from `bindings/<subject>.list`.
    Subject(&'a str),
}

impl Part<'_> {
    /// Its list, under the crate.
    #[must_use]
    pub fn list(&self) -> String {
        match self {
            Self::Binding { .. } => LIST.to_owned(),
            Self::Subject(subject) => format!("{SUBJECTS}/{subject}.list"),
        }
    }

    /// Its file, under the crate.
    #[must_use]
    pub fn file(&self) -> String {
        match self {
            Self::Binding { .. } => BINDING.to_owned(),
            Self::Subject(subject) => subject_file(subject),
        }
    }

    /// Whether the crate has another list whose symbols bindgen is asked
    /// not to declare in this file.
    #[must_use]
    pub fn blocks(&self) -> bool {
        match self {
            Self::Binding { subjects } => !subjects.is_empty(),
            Self::Subject(_) => true,
        }
    }
}

/// The file of a binding's `subject`, under its crate: beside the binding,
/// its name the binding's and the subject's, `src/raw/ffi_<subject>.rs`.
#[must_use]
pub fn subject_file(subject: &str) -> String {
    format!("{}_{subject}.rs", BINDING.trim_end_matches(".rs"))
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
            Source::Sysroot { .. } => "cargo xtask build sysroot",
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
        // A provider of atomos's own and the asynchronous jobs its
        // signatures pause (forwardingkey), apart from the rest.
        subjects: &["provider"],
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
        subjects: &[],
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
        subjects: &[],
    },
    // tpm2-tss's ESAPI, the layout of a transmission interface, its
    // marshalling and its response codes, which atomos-cryptography alone
    // depends on (decisions 0074 and 0422): one binding, since their headers
    // share TPM 2.0's types.
    Binding {
        path: bindings::TSS2.path,
        library: "tpm2-tss",
        licence: "under the BSD-2-Clause licence",
        source: Source::Package {
            package: "libtss2-dev",
            release: "tpm2-tss 4.1",
            headers: "/usr/include/tss2",
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Unsigned,
        precondition: "TS-1",
        subjects: &[],
    },
    // libpq, PostgreSQL's client library, which atomos-libpq alone depends
    // on (decision 0422), from the project's sysroot, Debian's packages of
    // it: the crate's build script links it.
    Binding {
        path: bindings::LIBPQ.path,
        library: "libpq",
        licence: "under the PostgreSQL Licence",
        source: Source::Sysroot {
            component: "libpq",
            include: &["usr/include/postgresql"],
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Unprefixed,
        macros: Macros::Signed,
        precondition: "PQ-1",
        subjects: &[],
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
        subjects: &[],
    },
    // zlib's, which the one decoder and the one encoder alone depend on
    // (decisions 0300 and 0422): on an image the shared libz.so.1 is
    // zlib-rs's C interface, built to the same header.
    Binding {
        path: bindings::ZLIB.path,
        library: "zlib",
        licence: "under the zlib licence",
        source: Source::Package {
            package: "zlib1g-dev",
            release: "zlib 1.3",
            headers: "/usr/include",
        },
        defines: &[],
        opaque: &["internal_state"],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "ZL-1",
        subjects: &[],
    },
    // libbzip2's, which the one decoder and the one encoder alone depend on
    // (decisions 0300 and 0422): on an image the shared libbz2.so.1.0 is
    // libbz2-rs's C interface, built to the same header.
    Binding {
        path: bindings::BZIP2.path,
        library: "libbzip2",
        licence: "under the bzip2-1.0.6 licence",
        source: Source::Package {
            package: "libbz2-dev",
            release: "libbzip2 1.0",
            headers: "/usr/include",
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Prefixed,
        macros: Macros::Signed,
        precondition: "BZ-1",
        subjects: &[],
    },
];

/// A binding is named on the command line by its crate's name, in
/// [`BINDINGS`]'s order.
impl Choice for Binding {
    const NAMES: &'static [&'static [&'static str]] = &atomos_task_grammar::binding::CRATES;
    const VALUES: &'static [Self] = BINDINGS;
}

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

/// The binding's list, under its crate.
pub const LIST: &str = "bindings.list";

/// The directory of the lists of a binding's subjects, under its crate
/// ([`Binding::subjects`]).
pub const SUBJECTS: &str = "bindings";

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
pub fn job(root: &Path, scratch: &Path, log: File, named: Option<&str>) -> Outcome {
    let sysroot = asked_laid(crate::sysroot::answering(root), LAID_BY_THE_RUN);
    let (lines, outcome) = on_the_machine(&sysroot, |installed, generate| {
        every(root, BINDINGS, named, scratch, installed, generate)
    });
    crate::run::written(log, &lines);
    outcome
}

/// Whether the job reads atomos's sysroot in the repository at `root`
/// against the base `named` ([`base::VARIABLE`], none for the repository's
/// own): where it holds a binding generated from a component of the
/// sysroot and anything that binding is generated from changed since the
/// base -- the one case in which the job asks the sysroot for headers. Its
/// run lays the sysroot before its first job where this holds
/// ([`crate::sysroot`]); a base it cannot compare with is no reading, the
/// job's own failure to say.
#[must_use]
pub fn reads_the_sysroot(root: &Path, named: Option<&str>) -> bool {
    reads_a_sysroot_of(root, BINDINGS, named)
}

/// Whether the job reads the sysroot for one of `bindings`, as
/// [`reads_the_sysroot`] says it of every binding.
fn reads_a_sysroot_of(root: &Path, bindings: &[Binding], named: Option<&str>) -> bool {
    bindings
        .iter()
        .filter(|binding| matches!(binding.source, Source::Sysroot { .. }))
        .filter(|binding| root.join(binding.path).join(BINDING).is_file())
        .any(|binding| {
            let paths = generated_from(binding);
            let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
            let file = format!("{}/{BINDING}", binding.path);
            changed_since(root, named, &paths, &file).is_ok_and(|(changed, _)| changed)
        })
}

/// What the sysroot is asked for a component's headers ([`asked_laid`]).
type Component<'a> = dyn Fn(&str) -> Result<Headers, Uninstalled> + 'a;

/// The sysroot as the job and the task ask it once it was held to its pins
/// -- by the job's run before its first job ([`reads_the_sysroot`]), by the
/// task before it asks ([`run`]) --, `answering` its
/// `atomos-sysroot-check components`: that alone, never a laying, a
/// sysroot not its pins said with `laid`, whose laying is at fault.
fn asked_laid(
    answering: Program,
    laid: &'static str,
) -> impl Fn(&str) -> Result<Headers, Uninstalled> {
    move |component| answered(&answering, component, laid)
}

/// What `then` makes of the machine's own sources and generator -- dpkg,
/// the sysroot as `sysroot` asks it, and the tools installed -- as the job
/// and the task both hand them on.
fn on_the_machine<T>(
    sysroot: &Component<'_>,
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
        Source::Sysroot { component, .. } => sysroot(component),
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
/// held to its pins before, and `laid` says by whom, which an answer ending
/// with [`NOT_ITS_PINS`] names as at fault.
///
/// # Errors
///
/// [`Uninstalled`], with what the program said, where it could not be run
/// or ended otherwise than well -- the sysroot not its pins said with
/// `laid` --, or the answer names no such component.
fn answered(answering: &Program, component: &str, laid: &str) -> Result<Headers, Uninstalled> {
    let said = asked(answering, CHECKED_WITHIN)?;
    if said.exit == NOT_ITS_PINS {
        return Err(Uninstalled {
            said: format!("the sysroot is not its pins ({}): {laid}", refusal(&said)),
        });
    }
    headers(&said, component)
}

/// The headers of `component` in what `atomos-sysroot-check components`
/// `said`.
///
/// # Errors
///
/// [`Uninstalled`], with what it said, where it ended otherwise than well,
/// or its answer names no such component.
fn headers(said: &Said, component: &str) -> Result<Headers, Uninstalled> {
    if !said.exit.success() {
        return Err(Uninstalled {
            said: refusal(said),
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
        format!("{}/{BINDING}", binding.path),
        format!("cargo xtask build binding {}", binding.name()),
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
    let Ok(committed) = std::fs::read(crate_root.join(BINDING)) else {
        return failed(
            format!(
                "{file} could not be read, and the generated binding's check reads it ({DECISION})"
            ),
            &format!("put the file back: run {task}"),
        );
    };
    let paths = generated_from(binding);
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    let (changed, base) = match changed_since(root, named, &paths, &file) {
        Ok(found) => found,
        Err(said) => return said,
    };
    if let (false, Source::Sysroot { component, .. }) = (changed, binding.source) {
        return (
            vec![format!(
                "        {file}: nothing it is generated from changed since {base}, the \
                 sysroot's pin of {component} and the program that answers it among it"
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
    if let (false, Source::Package { package, .. }) = (changed, binding.source)
        && named_in(binding, &committed).as_deref() == Some(installed.version.as_str())
    {
        return (
            vec![format!(
                "        {file}: nothing it is generated from changed since {base}, and it names \
                 the {package} installed, {}",
                installed.version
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

/// The paths under the repository `binding` is generated from: its
/// crate's inputs and the file, each subject's list and file, the
/// generator's own code, and for a component's headers its pin and the
/// code that answers it.
fn generated_from(binding: &Binding) -> Vec<String> {
    INPUTS
        .iter()
        .map(|input| format!("{}/{input}", binding.path))
        .chain(binding.subjects.iter().flat_map(|subject| {
            let part = Part::Subject(subject);
            [part.list(), part.file()].map(|path| format!("{}/{path}", binding.path))
        }))
        .chain([GENERATOR.to_owned()])
        .chain(answered_by(binding))
        .collect()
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

/// `binding` of the crate at `crate_root` generated into `scratch`,
/// removed after, and what was written held to what the crate holds,
/// byte for byte, every file of [`OUTPUTS`], `committed` its binding, over
/// the headers its source says, `installed`.
fn held(
    crate_root: &Path,
    binding: &Binding,
    scratch: &Path,
    committed: &[u8],
    installed: &Headers,
    generate: &Generate<'_>,
) -> (Vec<String>, Outcome) {
    let (file, task, over) = (
        format!("{}/{BINDING}", binding.path),
        format!("cargo xtask build binding {}", binding.name()),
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
    let others: Vec<Kept> = binding
        .subjects
        .iter()
        .map(|subject| subject_file(subject))
        .chain(OUTPUTS[1..].iter().map(|&output| output.to_owned()))
        .map(|output| Kept {
            committed: std::fs::read(crate_root.join(&output)).ok(),
            written: std::fs::read(scratch.join(&output)).ok(),
            output,
        })
        .collect();
    let _ = std::fs::remove_dir_all(scratch);
    match (ran, written) {
        (Ok(()), Ok(written)) if written == committed => {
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
    output: String,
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

/// The bindings `named` by their crate's name, in [`BINDINGS`]'s order,
/// each once; every binding where none is named.
fn chosen(named: &[Binding]) -> Vec<Binding> {
    BINDINGS
        .iter()
        .copied()
        .filter(|binding| named.is_empty() || named.contains(binding))
        .collect()
}

/// `cargo xtask build binding [<CRATE>...]`: the bindings of the crates
/// named, or every binding, written again in the repository the command
/// runs in -- the sysroot, where one of them is a component's, held to its
/// pins first as a run holds it ([`crate::sysroot::held`]): 0 where every
/// one was written, 1 otherwise.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let bindings = chosen(&operands::<Binding>(invocation, 0)?);
    let here = std::env::current_dir().unwrap_or_default();
    let root = match repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return Ok(ExitCode::FAILURE);
        }
    };
    let of_the_sysroot = bindings
        .iter()
        .any(|binding| matches!(binding.source, Source::Sysroot { .. }));
    if of_the_sysroot && !held_for_the_task(&root, output) {
        return Ok(ExitCode::FAILURE);
    }
    let sysroot = asked_laid(crate::sysroot::answering(&root), LAID_BY_THE_TASK);
    Ok(on_the_machine(&sysroot, |installed, generate| {
        said(output, &written(&root, &bindings, installed, generate))
    }))
}

/// Whether the sysroot of the workspace at `root` is its pins, where the
/// workspace has one, once the task held it as a run holds it before its
/// first job ([`crate::sysroot::held`]): checked, and laid where it is not
/// its pins, each within its deadline, what they say relayed on `output`
/// -- a sysroot laid said by the laying alone (REQ-CI-6192); why not said
/// there too.
fn held_for_the_task(root: &Path, output: &Output) -> bool {
    if !crate::sysroot::declared(root) {
        return true;
    }
    match crate::sysroot::held(
        &crate::sysroot::checking(root),
        &crate::sysroot::laying(root),
        (CHECKED_WITHIN, LAYING_DEADLINE),
        &|said| output.relayed(said),
    ) {
        Ok(held) if held.pins => true,
        Ok(_) => {
            output.error(UNLAID);
            false
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atomos_arguments::{Asked as Read, Choice, Environment, Refusal};
    use atomos_output::Output;

    use super::{
        ANSWERERS, BINDING, BINDINGS, Binding, Enumerators, GENERATOR, Headers, INPUTS,
        LAID_BY_THE_RUN, LAID_BY_THE_TASK, Macros, Source, Uninstalled, Unwritten, answered,
        asked_laid, chosen, component_of, every, generator, handles, installed_by, job, named_in,
        on_the_machine, parted, reads_a_sysroot_of, said, version, written,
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
        subjects: &[],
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
        subjects: &[],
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
                "crates/atomos-x/src/raw/ffi.rs is what cargo xtask build binding atomos-x writes, \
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
            format!(
                "        {file} is what cargo xtask build binding atomos-x writes, byte for byte"
            )
        );
        write(root, handles::HANDLES, "by hand\n");
        let (lines, outcome) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(
            lines[1].contains(&format!(
                "{file} is not what cargo xtask build binding atomos-x writes (decision 0422): line 1: \
                 committed \"by hand\""
            )),
            "{lines:?}"
        );
        std::fs::remove_file(root.join(X.path).join(handles::LIST)).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            lines[1].contains(&format!(
                "{file} is committed, and cargo xtask build binding atomos-x writes it no more"
            )),
            "{lines:?}"
        );
        write(root, handles::LIST, "x object x_free - - -\n");
        std::fs::remove_file(root.join(X.path).join(handles::HANDLES)).expect("removed");
        let (lines, _) = judged(root, &base, &Ok(INSTALLED.to_owned()), None);
        assert!(
            lines[1].contains(&format!(
                "{file} is what cargo xtask build binding atomos-x writes, and the crate does not hold it"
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
                "src/raw/ffi.rs is not what cargo xtask build binding atomos-x writes over libx-dev"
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
            lines[0].contains("cargo xtask build binding atomos-x failed")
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
                && lines[1].contains("run cargo xtask build binding atomos-x"),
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
            let outcome = job(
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
        let sysroot = asked_laid(crate::sysroot::answering(&nowhere), LAID_BY_THE_RUN);
        let (installed, laid, generated) = on_the_machine(&sysroot, |installed, generate| {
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

    /// The words of `line`, read by the driver's tree: the bindings
    /// `build binding` writes of them, or the reader's refusal.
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
        let every_one: Vec<&str> = BINDINGS.iter().map(Binding::name).collect();
        assert!(every_one.starts_with(&["atomos-openssl", "atomos-pam"]));
        assert_eq!(read("build binding"), every_one, "every one, in order");
        assert_eq!(read("build binding atomos-pam"), ["atomos-pam"]);
        assert_eq!(read("build binding atomos-o"), ["atomos-openssl"]);
        assert_eq!(
            read("build binding atomos-pam atomos-openssl atomos-pam"),
            ["atomos-openssl", "atomos-pam"]
        );
        for line in [
            "build binding atomos-pam atomos-nothing",
            "build binding atomos-",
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
        for former in ["binding atomos-pam", "binding regenerate atomos-pam"] {
            let refused = named(former).expect_err(former);
            assert!(
                matches!(refused.refusal, Refusal::UnknownCommand { .. }),
                "{former}"
            );
        }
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
        assert_eq!(Z.laying(), "cargo xtask build sysroot");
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
                Declarations::ByHand { .. } | Declarations::Specification { .. } => {
                    assert!(!generated, "{} by hand", row.path);
                }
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
                "{file} is not what cargo xtask build binding atomos-z writes over the sysroot's z 1, \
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
            lines[0].contains(&format!(
                "{file} is not what cargo xtask build binding atomos-z"
            )) && lines[0]
                .ends_with("line 4: committed \"pub fn by_hand() {}\", generated \"(nothing)\""),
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
            lines[0].contains(&format!(
                "{file} is not what cargo xtask build binding atomos-z"
            )) && lines[0].ends_with("line 4: committed (nothing), generated \"z_two\""),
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
                "        \u{2192} cargo xtask build sysroot".to_owned(),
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

    /// Verifies: REQ-CI-30, REQ-CI-6186. Technique: equivalence
    /// partitioning, each path a binding of the sysroot's is generated from
    /// changed in turn.
    /// Oracle: the job itself -- the run is told the job reads the sysroot
    /// exactly where the job, over the same tree and base, asks it.
    #[test]
    fn the_run_is_told_the_job_reads_the_sysroot_where_the_job_asks_it() {
        let (directory, base) = sysroot_repository("0aaa", "z_one\n");
        let root = directory.path();
        // What the job does over `bindings`: whether it asked the sysroot.
        let asks = |bindings: &[Binding], base: &str| {
            let scratch = tempfile::tempdir().expect("a directory of the test's own");
            let asked = std::cell::Cell::new(false);
            let _ = every(
                root,
                bindings,
                Some(base),
                &scratch.path().join("bindings"),
                &|binding| {
                    asked.set(asked.get() || matches!(binding.source, Source::Sysroot { .. }));
                    Ok(laid("0aaa"))
                },
                &generator(None),
            );
            asked.get()
        };
        let told = |bindings: &[Binding], base: &str| {
            let told = reads_a_sysroot_of(root, bindings, Some(base));
            assert_eq!(told, asks(bindings, base), "{bindings:?} against {base}");
            told
        };
        // Nothing it is generated from changed.
        assert!(!told(&[Z], &base));
        // A package's binding never reads the sysroot, whatever changed.
        for input in INPUTS {
            written_to(root, X.path, input, "// changed\n");
        }
        assert!(!told(&[X, Z], &base));
        // Each path the sysroot's binding is generated from, changed.
        let pin = format!("{}/z.pin", crate::sysroot::PINS);
        // `generate` is a directory: a file of it changed.
        let paths = INPUTS
            .iter()
            .map(|input| match *input {
                "generate" => format!("{}/generate/safety.txt", Z.path),
                input => format!("{}/{input}", Z.path),
            })
            .chain([format!("{GENERATOR}/mod.rs"), pin])
            .chain(ANSWERERS.map(|answerer| format!("{answerer}/lib.rs")));
        for path in paths {
            let before = std::fs::read(root.join(&path)).ok();
            std::fs::create_dir_all(root.join(&path).parent().expect("a directory")).expect("made");
            std::fs::write(root.join(&path), "// changed\n").expect("written");
            assert!(told(&[X, Z], &base), "{path} changed");
            match before {
                Some(before) => std::fs::write(root.join(&path), before).expect("put back"),
                None => std::fs::remove_file(root.join(&path)).expect("removed"),
            }
            assert!(!told(&[Z], &base), "{path} put back");
        }
        // A base that cannot be compared with: no reading, the job's
        // failure to say (it asks nothing either).
        written_to(root, Z.path, "bindings.h", "// changed\n");
        assert!(!told(&[Z], "no-such-commit"));
        // No such crate here: nothing to read it for.
        std::fs::remove_dir_all(root.join(Z.path)).expect("removed");
        assert!(!told(&[Z], &base));
    }

    /// Verifies: REQ-CI-30, REQ-CI-640, REQ-CI-6186. Technique:
    /// state-transition (a sysroot not its pins, then laid), the job's and
    /// the task's ways of asking it over the same program stood in for.
    /// Oracle: specification -- each asks the sysroot once and lays nothing;
    /// a sysroot not its pins fails it, saying what the check said and whose
    /// laying is at fault: the run's for the job, the task's own for the
    /// task; once laid, the answer is the sysroot's.
    #[test]
    fn the_job_and_the_task_ask_the_sysroot_and_name_whose_laying_is_at_fault() {
        let stand_ins = StandIns::new();
        let refusal = "error: openzfs: usr/include/z/z.h differs";
        for laid in [LAID_BY_THE_RUN, LAID_BY_THE_TASK] {
            let asked = asked_laid(stand_ins.answering(), laid);
            assert_eq!(
                asked("z"),
                Err(Uninstalled {
                    said: format!("the sysroot is not its pins ({refusal}): {laid}")
                }),
                "not its pins"
            );
        }
        assert_eq!(stand_ins.asked(), 2, "asked once each, and nothing laid");
        assert!(
            LAID_BY_THE_RUN.ends_with("the run's laying is at fault")
                && LAID_BY_THE_TASK.ends_with("its laying is at fault"),
            "each names whose laying"
        );
        // Laid, as the run or the task lays it before: the sysroot's answer.
        stand_ins.lay();
        let job = asked_laid(stand_ins.answering(), LAID_BY_THE_RUN);
        assert_eq!(
            job("z").map(|headers| (headers.version, headers.pin)),
            Ok(("1".to_owned(), Some("0aaa".to_owned())))
        );
        assert_eq!(stand_ins.asked(), 3, "asked once more");
        assert_eq!(
            job("y"),
            Err(Uninstalled {
                said: "its answer names no component y: a binding of the sysroot's names one of \
                       the components `atomos_sysroot::COMPONENTS` pins"
                    .to_owned()
            })
        );
    }

    /// The program `atomos-sysroot-check components` stood in for, in a
    /// directory of the test's own: a refusal, the sysroot not its pins,
    /// until the mark a laying leaves is there ([`Self::lay`]); then the
    /// sysroot and the component z. It notes each time it is asked.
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

        /// The sysroot laid, as the run or the task lays it before asking.
        fn lay(&self) {
            std::fs::write(self.path("laid"), "").expect("laid");
        }

        /// How often the answering was asked.
        fn asked(&self) -> usize {
            std::fs::read_to_string(self.path("asked")).map_or(0, |text| text.lines().count())
        }
    }

    /// Verifies: REQ-CI-30, REQ-CI-640. Technique: fault injection, the
    /// program stood in for: an answering that fails otherwise than by the
    /// sysroot, says nothing, names a relative sysroot or cannot be
    /// started. Oracle: specification -- what it said last on its standard
    /// error, its status where it said nothing there, or why it could not
    /// be run; no laying's fault named where the sysroot was not refused.
    #[test]
    fn a_failure_of_the_sysroot_s_answer_is_said_as_it_failed() {
        let stand_ins = StandIns::new();
        let failing = stand_ins.program(
            "failing",
            "echo 'note: checking' >&2\necho 'error: no such package' >&2\nexit 101\n",
        );
        assert_eq!(
            answered(&failing, "z", LAID_BY_THE_RUN),
            Err(Uninstalled {
                said: "error: no such package".to_owned()
            })
        );
        let silent = stand_ins.program("silent", "exit 3\n");
        assert_eq!(
            answered(&silent, "z", LAID_BY_THE_RUN),
            Err(Uninstalled {
                said: "it ended with status 3 and said nothing".to_owned()
            })
        );
        let relative =
            stand_ins.program("relative", "printf 'sysroot s\\ncomponent z 1 0aaa\\n'\n");
        assert!(
            answered(&relative, "z", LAID_BY_THE_RUN).is_err_and(|why| why
                .said
                .starts_with("its answer names no sysroot by an absolute")),
            "a sysroot named relative to where the program ran"
        );
        let absent = Program::new(stand_ins.path("no-such-program"));
        let said = answered(&absent, "z", LAID_BY_THE_RUN);
        assert!(
            said.as_ref()
                .is_err_and(|why| why.said.contains("could not be started")),
            "{said:?}"
        );
    }
}
