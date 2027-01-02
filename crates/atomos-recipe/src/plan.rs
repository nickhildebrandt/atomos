// SPDX-License-Identifier: Apache-2.0

//! A recipe's plan: every variable its build sees and every command it
//! runs, in order, worked out from the recipe and its line before anything
//! runs -- a pure function, so that what is built is what a reviewer and a
//! golden file read, and a recipe's key is made of it.
//!
//! The build runs in a sandbox of the facility (decision 0056) whose places
//! are fixed, so that no path of a builder reaches a result: the release
//! unpacked into [`SOURCE`] (its top directory stripped), a build directory
//! [`BUILD`] for the kinds that build apart, the crates a cargo build
//! compiles unpacked into [`CRATES`], the modules a Go build takes laid as
//! a module proxy's files in [`MODULES`], what it installs into
//! [`DESTINATION`], and the record of its switches a build system prints
//! rather than writes into [`EFFECTIVE`].
//!
//! A Go build takes its modules from [`MODULES`] alone (`GOPROXY=file://`,
//! no network): the go command holds each module it takes to its hash in
//! the release's own `go.sum` as it unpacks it, and fails where one
//! differs or is missing -- Go's own check, with the release's own lock,
//! and with no checksum database, which is the network (`GOSUMDB=off`). It
//! builds with the Go of its environment and no other (`GOTOOLCHAIN=local`:
//! a `go.mod` asking a newer one fails rather than fetching it), reads no
//! person's settings (`GOENV=off`), builds for the line's level as Go
//! names it (`GOAMD64`), and leaves its module cache writable
//! (`GOFLAGS=-modcacherw`), so that its build directory can be removed.
//! Parallelism is the facility's -- the run's job server, which every
//! program is told in `MAKEFLAGS` (`atomos_recipe_runner::makeflags`) --
//! for every tool that takes its jobs from it: make, cargo, rustc, and
//! the line's own ninja, which every meson build runs ([`NINJA`]); how
//! many come makes no other bytes. A tool that asks no job server is to
//! be given a fixed number of the plan, keyed with it (a recipe's
//! `parallelism`, roadmap M15.122, a block of its own). glibc's heap step,
//! which could make other bytes, is the plan's, given every kind of build
//! but cargo's ([`HEAP_STEP`]).
//!
//! Once its build is configured, a plan holds the build system's own record
//! of what it took to every switch the recipe asks ([`Step::Hold`],
//! [`super::effective`]), and keeps what it read as the recipe's effective
//! switches ([`SWITCHES`]): a switch taken otherwise fails the build there,
//! naming it. So
//! that the record holds every choice, the plan leaves none to the build
//! host: meson is configured with `-Dauto_features=disabled`, so that no
//! `auto` feature is decided by what the host holds and one a recipe
//! enables fails at configure where its dependency is missing; autotools
//! with `--enable-option-checking=fatal`, so that an option the release
//! does not have fails rather than being ignored -- or, where its script
//! refuses no unknown option (Dickey's), the script held to taking each
//! switch before it runs -- and `--runstatedir` only where its script
//! takes it; `CMake` with `--warn-uninitialized`, in the directory of the
//! release its recipe names ([`super::system::Cmake::directory`]); a
//! Makefile configured by its variables with each of them on every make
//! line, make's data base of them printed in the C locale, whose words its
//! reader reads.
//!
//! The release is the project's own release configuration (decision 0300,
//! point 10): meson is set up with `--buildtype=release` and `CMake` with
//! `CMAKE_BUILD_TYPE=Release`, each build system's own; an autotools or a
//! make build is given the flags its project's configuration sets for its
//! release, which the environment's `CFLAGS` would otherwise replace
//! ([`super::profile::ReleaseFlags`]); cargo builds by the release profile.
//! The compile line is the line's: the processor's level (`-march=` for C,
//! `-C target-cpu=` for Rust), then the project's release flags and the
//! build profile with the recipe's departures and constraints applied
//! ([`super::profile::BuildProfile::applied`]). `CMake`'s assembler takes
//! its flags from `ASMFLAGS` alone (`CMake`'s documentation, "ASMFLAGS"),
//! so a `CMake` build is given the compile line there too: an assembly
//! file built without it would carry no property note of CET's, and the
//! linker gives a library only the features every object of it has.
//!
//! A build placed against a **root** ([`Root`]) -- the toolchain's passes
//! that build the root's own runtime by the official Clang
//! ([`super::toolchain`]) -- is compiled for the root's machine and
//! against the root alone (`CMake`'s `CMAKE_SYSROOT` and
//! `CMAKE_<LANG>_COMPILER_TARGET`) and linked with the root's link line;
//! its build system is not asked to link a test program of each language,
//! which the root can link only once its runtime is there
//! (`CMAKE_<LANG>_COMPILER_WORKS`, as LLVM's own runtimes build passes them,
//! `llvm/runtimes/CMakeLists.txt:152-154@llvmorg-23.1.8`), and where the
//! root has no start file yet, its configuration's checks compile and never
//! link (`CMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY`, as compiler-rt's own
//! builtins build sets it, `compiler-rt/lib/builtins/CMakeLists.txt:8`).
//!
//! The kernel takes no profile: it is built by its own configuration, its
//! hardening a matter of its Kconfig switches. It takes the line's level
//! by Kbuild's own variable for it, `KCFLAGS=-march=<level>`, which its
//! Makefile appends after the architecture's flags (`Makefile:1234@v7.3.10`,
//! after `arch/x86/Makefile:172`'s `-march=x86-64 -mtune=generic`), so the
//! level is the one the compiler takes and the architecture's `-mno-sse`
//! and `-mno-avx` stand (decision 0301; the coordinator, 2026-12-24).
//!
//! A GN build takes no profile either: GN takes its compiler and every
//! flag from its build files and its arguments, never from the
//! environment, so neither the compiler nor a flag of the line reaches it.
//! Its project's toolchain comes inside the release, as its packager
//! fetched it ([`super::system::Gn`]); the plan generates the build in
//! [`super::system::GN_OUT`] with the arguments it passes itself
//! ([`GN_PLANNED`]: the official configuration, ninja as its executor, the
//! thin LTO's cache off) and the switches, captures what
//! `gn args --list --json` says of every argument and what GN gives a
//! target's link where the recipe holds it to flags
//! ([`super::system::Linked`]), holds both, and runs ninja of the targets
//! -- each by the release's own program. Its Python
//! writes no bytecode beside the build's scripts
//! (`PYTHONDONTWRITEBYTECODE`): a cache that names the build's directory
//! and a script's moment is the one difference two builds in two
//! directories had (chromiumrepeat, 2026-12-24).

use std::fmt::{self, Write as _};

use super::checks::Log;
use super::effective::{Format, Requested};
use super::input::Use;
use super::key::INPUTS;
use super::options;
use super::outputs::{Kind, Outputs};
use super::profile::{CMAKE_RELEASE, GN_PLANNED, Language, MESON_RELEASE, Phase};
use super::system::{
    Autotools, Build, Configure, DirectoryVariable, Fragment, Kernel, Makefile, ReleasePath,
    Switch, Targets, Toggle,
};
use super::value::Word;
use super::{Line, Recipe};

/// Where the release is unpacked.
pub const SOURCE: &str = "/source";

/// Where a build apart from its source builds: meson's, `CMake`'s, and an
/// autotools build whose project demands it.
pub const BUILD: &str = "/build";

/// Where the crates a cargo build compiles are unpacked, one directory each.
pub const CRATES: &str = "/crates";

/// Where the modules a Go build takes are laid, as a module proxy's files
/// (`<module>/@v/<version>.mod`, `.zip`, `list`): what its release's
/// `go.sum` pins, never fetched by the build.
pub const MODULES: &str = "/modules";

/// Where the build installs into.
pub const DESTINATION: &str = "/destination";

/// Where a record of the switches a build took that its build system
/// prints rather than writes is kept.
pub const EFFECTIVE: &str = "/effective";

/// The architecture every build is for, as the kernel's Makefile names it
/// (`ARCH=x86_64`, `Makefile:417-418@v7.3.10`): x86-64 alone, no 32-bit
/// (the owner, 2026-12-23 02:29).
pub const ARCHITECTURE: &str = "x86_64";

/// Where a kernel's build finds the certificate it trusts its modules by,
/// in its source tree: what the recipe's `SYSTEM_TRUSTED_KEYS` names, and
/// where the plan lays the certificate its key was given
/// ([`super::key::ModuleCertificate`]).
pub const MODULE_CERTIFICATE: &str = "certs/atomos-release-modules.pem";

/// Where a kernel's modules only the tests load are kept apart, below the
/// layout's library directory's parent and by the kernel's version:
/// `/usr/lib/kernel-test-modules/<version>/kernel/...`, a tree no image
/// lays (the recipe's `outputs.left_out`; roadmap M24.16).
pub const TEST_MODULES: &str = "kernel-test-modules";

/// Where every plan keeps its effective switches: what its build system's
/// record holds of the values the build took, read, an entry a line
/// ([`super::effective::Effective`]'s lines) -- never shipped, read by the
/// steps after the build and the reviews of a line.
pub const SWITCHES: &str = "/effective/switches";

/// glibc's heap step, as every program of a build is given it by
/// `GLIBC_TUNABLES`, the C library's own facility for it (the GNU C
/// Library manual, "Memory Allocation Tunables", `glibc.malloc.top_pad`):
/// each time a heap grows, it grows by 64 MiB more than the request, and
/// when it shrinks it keeps 64 MiB, where glibc's default is 128 KiB more
/// than the request. A heap grown by 64 MiB beyond each request is
/// faulted in by transparent huge pages on a host that takes them
/// `always`, as Debian's kernel and the build machines do, rather than
/// page by page: that time in the kernel is what it saves, the compilers
/// unchanged -- Linux's build of the line's configuration 9 % of its
/// processor time, 7.8 % in the sandbox a plan is carried out in at the
/// line's 8 jobs, glibc's 3.5 % (measurement 0528, after the study
/// compilerhost).
///
/// Laid by the plan's kind and never by a recipe: every kind but a cargo
/// build's (the coordinator's ruling on block mallocpad's review,
/// 2026-12-29). Rust's compiler allocates through its own allocator, which
/// the setting does not reach, and the Rust load measured no gain with it:
/// its processor time 6.6 % more, its page faults 31 % more, under the
/// build machines' load, not resolved.
///
/// A variable of the plan, so of the `plan` part of a recipe's key: a
/// program can make other bytes under it -- uninitialised heap memory it
/// writes out, which, with the `mmap` threshold glibc holds at its start
/// under the setting (`do_set_top_pad`, `malloc/malloc.c`), is the
/// kernel's zeroed memory where it would otherwise be reused -- and an
/// output it changed is kept under another key. None of the builds
/// measured made other bytes with it (measurement 0528).
pub const HEAP_STEP: &str = "glibc.malloc.top_pad=67108864";

/// The recipe of the line whose ninja every meson build runs, a `run`
/// input of each (the coordinator, 2026-12-30 16:50): ninja 1.13.2, a
/// client of the run's job server from 1.13 (roadmap M15.122), where the
/// build environment's 1.12.1 takes none. meson runs the ninja `NINJA`
/// names, and no other (`mesonbuild/environment.py:166` of meson 1.7.0),
/// so that a meson recipe that does not declare it fails at its setup
/// rather than building with the environment's.
pub const NINJA: &str = "ninja";

/// The machine file a meson build is configured with, in its build
/// directory: its `[cmake]` section, which meson writes into the toolchain
/// file of every `CMake` it runs to find a dependency (meson's "Machine
/// files", the `cmake` section; a dependency `zlib` asked of `CMake` on a
/// build VM, 2026-12-28: found at the host's `/usr` without it, not found
/// with it).
pub const MESON_MACHINE: &str = "/build/atomos-machine.ini";

/// A recipe's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The variables every command sees, in order.
    pub environment: Vec<(String, String)>,
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// What it declares it installs into [`DESTINATION`]: what an action's
    /// result is held to. None for the toolchain's proof, which installs
    /// nothing, and for a toolchain's pass of a recipe whose later pass
    /// declares them.
    pub outputs: Outputs,
    /// Its effective switches: the record its build system writes of what
    /// the build took, which the plan holds and reads, what it read kept in
    /// [`SWITCHES`] -- an output of the build beside what it installs,
    /// never shipped, which the steps after the build read (the kernel's
    /// requirements, the program manifest's compiler). None for a build
    /// whose record nothing reads ([`Build::read`]).
    pub effective: Option<Record>,
}

/// The record a build system writes of the switches a build took: where
/// the build leaves it, and its format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Where the build leaves it, or where the plan captures what the
    /// build system prints.
    pub path: String,
    /// Its format, which its one reader reads ([`Format::read`]).
    pub format: Format,
    /// The log of the checks its configuration ran, whose run-checks are
    /// held to having run their program ([`super::checks`]); none for a
    /// kind that runs none.
    pub log: Option<Logged>,
    /// Where the plan captures each program's symbols, to which every
    /// string the link sets is held ([`super::symbols::set`]): a Go
    /// build's, one a program; none for another kind.
    pub symbols: Vec<String>,
    /// Where the plan captures the flags GN gives a target's link, and the
    /// flags each held to be among them ([`super::linked::held`]): a GN
    /// build's whose recipe names them; none otherwise.
    pub linked: Option<Linked>,
}

/// The flags a target's link is held to: where the plan captures what GN
/// gives the link, the target, and each flag.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Linked {
    /// Where the plan captures them.
    pub path: String,
    /// The target, by its GN label.
    pub label: String,
    /// Each flag its link is to take.
    pub flags: Vec<String>,
}

/// A configuration's log of its checks: where the build leaves it, and
/// its kind.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Logged {
    /// Where the build leaves it.
    pub path: String,
    /// Its kind, which its one reader reads ([`Log::read`]).
    pub log: Log,
    /// Where the build leaves what each target is compiled and linked
    /// with, meson's `build.ninja`: held with the log to every header and
    /// library having been found at the build's places
    /// ([`super::found::held`]); none for another kind, and none for a
    /// build compiled against its environment, whose closure lies at the
    /// environment's own paths and is held by the line's door instead
    /// (`atomos_engine::line`).
    pub graph: Option<String>,
}

impl Record {
    /// The record a build of `build`'s kind writes, compiled and linked
    /// against `against`; none where nothing reads one ([`Build::read`]).
    #[must_use]
    pub fn of(build: &Build, against: Against) -> Option<Self> {
        let path = match build {
            Build::Kernel(_) => format!("{SOURCE}/.config"),
            Build::Meson(_) => format!("{BUILD}/meson-info/intro-buildoptions.json"),
            Build::Autotools(autotools) => format!("{}/config.log", configured_in(autotools)),
            Build::Make(_) => format!("{EFFECTIVE}/configdata-options"),
            Build::Makefile(_) => format!("{EFFECTIVE}/make-database"),
            Build::Cmake(_) => format!("{BUILD}/CMakeCache.txt"),
            Build::Cargo(_) => format!("{EFFECTIVE}/cargo-tree"),
            // The kernel's headers are installed, never configured: they
            // write no record.
            Build::Headers(_) => return None,
            Build::Go(_) => format!("{EFFECTIVE}/go-build-information"),
            Build::Gn(_) => format!("{EFFECTIVE}/gn-arguments"),
            Build::Configure(_) => format!("{EFFECTIVE}/configure-records"),
        };
        let format = Format::of(build)?;
        let log = Log::of(build).map(|log| match log {
            // Autoconf's record and its log are one file.
            Log::Autoconf => Logged {
                path: path.clone(),
                log,
                graph: None,
            },
            Log::Meson => Logged {
                path: format!("{BUILD}/meson-logs/meson-log.txt"),
                log,
                graph: (against == Against::Root).then(|| format!("{BUILD}/build.ninja")),
            },
        });
        let symbols = match build {
            Build::Go(go) => go
                .programs()
                .iter()
                .map(|program| format!("{EFFECTIVE}/go-symbols-{}", program.name))
                .collect(),
            _ => Vec::new(),
        };
        let linked = match build {
            Build::Gn(gn) => gn.linked().map(|linked| Linked {
                path: format!("{EFFECTIVE}/gn-ldflags"),
                label: linked.label.as_str().to_owned(),
                flags: (linked.flags.iter())
                    .map(|flag| flag.as_str().to_owned())
                    .collect(),
            }),
            _ => None,
        };
        Some(Self {
            path,
            format,
            log,
            symbols,
            linked,
        })
    }
}

/// Where an autotools build is configured: apart from its source where its
/// project demands it, in its source otherwise.
fn configured_in(autotools: &Autotools) -> &'static str {
    if autotools.apart().is_some() {
        BUILD
    } else {
        SOURCE
    }
}

/// Why the plan removes files of the release before the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Removal {
    /// The bootstrap makes them anew from the tag's sources.
    Regenerated,
    /// The build needs none of them.
    Unneeded,
}

impl Removal {
    /// Why the files go, as the plan says it.
    fn said(self) -> &'static str {
        match self {
            Self::Regenerated => "the bootstrap makes them anew",
            Self::Unneeded => "the build needs none of them",
        }
    }
}

/// One step of a plan: what the runner that carries it out is handed, as
/// the sandbox hands it over (`atomos-recipe-runner`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Step {
    /// A program run in a directory, with its arguments: no shell.
    Run {
        /// The directory it runs in.
        directory: String,
        /// The program and its arguments.
        command: Vec<String>,
    },
    /// A program run in a directory, whose standard output is kept as a
    /// file: a build system's record that it prints rather than writes.
    Capture {
        /// The directory it runs in.
        directory: String,
        /// The program and its arguments.
        command: Vec<String>,
        /// The file its standard output is kept as.
        into: String,
    },
    /// The build system's record of the switches it took, read in its
    /// format and held to every switch the recipe asks
    /// ([`super::effective::held`]): the build fails naming each that
    /// differs, with its requested and its effective value, and what it
    /// read is kept as the recipe's effective switches ([`SWITCHES`]). And
    /// the configuration's log of its checks, where its kind writes one,
    /// held to every run-check having run its program
    /// ([`super::checks::ran`]); meson's log with its `build.ninja`, where
    /// the build is compiled against the toolchain's root, to every header
    /// and library having been found at the build's places
    /// ([`super::found::held`]); each program's symbols, where its
    /// kind's link sets strings, held to every one naming a variable
    /// ([`super::symbols::set`]); and the flags GN gives a target's link,
    /// where the recipe names some, held to each being among them
    /// ([`super::linked::held`]).
    Hold {
        /// The record, where the build leaves it.
        record: String,
        /// Its format.
        format: Format,
        /// The configuration's log of its checks.
        log: Option<Logged>,
        /// Each program's symbols.
        symbols: Vec<String>,
        /// The flags a target's link takes, and those it is held to.
        linked: Option<Linked>,
        /// Each entry the record is held to with its value -- in the plan,
        /// and printed as the record says it ([`Requested::said`]), so that
        /// a recipe's key changes with what its build is held to.
        asked: Vec<Requested>,
    },
    /// A configuring script held to taking every option asked, read from
    /// its own text before it runs ([`super::options::taken`]): for one
    /// that refuses no unknown option.
    Accepts {
        /// The script.
        script: String,
        /// Each option, as the script's parser names it: `--enable-x` for
        /// `--enable-x` and `--disable-x`, `--with-x` for `--with-x` and
        /// `--without-x`, `--x` for `--x=v`.
        options: Vec<String>,
    },
    /// Files of the release removed before the build reads them: those its
    /// tarball adds to or changes against its tag's tree that the build
    /// regenerates ([`super::tag_tree::Pinned::regenerated`]), so that
    /// nothing of the tarball's copy reaches the build, or that it adds and
    /// the build needs not ([`super::tag_tree::Pinned::removed`]).
    Remove {
        /// Why they go.
        why: Removal,
        /// The files.
        paths: Vec<String>,
    },
    /// A file made empty where the release has none, and the build refused
    /// where it has one: what a bootstrap needs and the release lacks,
    /// never a file of the release changed.
    Create {
        /// The file.
        path: String,
    },
    /// The certificate a kernel's build trusts its modules by, laid at
    /// `path`: the one its key was given
    /// ([`super::key::ModuleCertificate`]).
    Certificate {
        /// The file.
        path: String,
    },
    /// The kernel's configuration: the fragments the line carries laid as
    /// they are, one after another, then the switches after them, which
    /// Kconfig reads last and so takes ([`super::system::Kernel`]).
    Configure {
        /// The file.
        path: String,
        /// The fragments it is made of, each by its file in the line's
        /// configurations and its SHA-256 -- in the plan, so that a
        /// recipe's key changes with every byte of them.
        fragments: Vec<Fragment>,
        /// The switches, as Kconfig spells each.
        lines: Vec<String>,
    },
    /// A file written with these lines: a build's own file of make
    /// variables, a probe.
    Write {
        /// The file.
        path: String,
        /// Its lines.
        lines: Vec<String>,
    },
    /// A file the build leaves, installed: for a build that installs
    /// nothing itself.
    Install {
        /// Where the build leaves it.
        from: String,
        /// Where it goes.
        to: String,
        /// Its mode.
        mode: String,
    },
    /// A link installed.
    Link {
        /// Where it goes.
        path: String,
        /// What it points to.
        target: String,
    },
    /// Every program, library and object a C or C++ build but GN's
    /// installed, and every member of each static library, held to its
    /// variadic functions handing their floating-point arguments on: none
    /// that LLVM compiled with a prologue that probes its stack in a loop,
    /// which reads them as zero (measurement 0584; REQ-BUILD-795), as each
    /// file's own debugging information and code say it, and no file of
    /// code that no debugging information describes -- read before
    /// [`Step::SeparateDebug`] takes the first away.
    Variadic,
    /// The debug information of every ELF file installed separated into
    /// an artefact of its own, which is never shipped: the profile's `-g`,
    /// and what Rust's standard library carries into a static library.
    SeparateDebug,
}

impl fmt::Display for Step {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run { directory, command } => {
                let words: Vec<String> = command.iter().map(|word| quoted(word)).collect();
                write!(formatter, "run in {directory}: {}", words.join(" "))
            }
            Self::Capture {
                directory,
                command,
                into,
            } => {
                let words: Vec<String> = command.iter().map(|word| quoted(word)).collect();
                write!(
                    formatter,
                    "capture in {directory}: {} into {into}",
                    words.join(" ")
                )
            }
            Self::Hold {
                record,
                format,
                log,
                symbols,
                linked,
                asked,
            } => write_hold(
                formatter,
                record,
                *format,
                Holds {
                    log: log.as_ref(),
                    symbols,
                    linked: linked.as_ref(),
                },
                asked,
            ),
            Self::Accepts { script, options } => {
                write!(formatter, "hold {script} to taking every option asked:")?;
                for option in options {
                    write!(formatter, "\n    {option}")?;
                }
                Ok(())
            }
            Self::Remove { why, paths } => {
                write!(formatter, "remove, as {}:", why.said())?;
                paths
                    .iter()
                    .try_for_each(|path| write!(formatter, " {}", quoted(path)))
            }
            Self::Create { path } => {
                write!(
                    formatter,
                    "create {path}, empty, where the release has none"
                )
            }
            Self::Certificate { path } => {
                write!(
                    formatter,
                    "lay the module certificate the key was given as {path}"
                )
            }
            Self::Configure {
                path,
                fragments,
                lines,
            } => {
                let carried: Vec<String> = (fragments.iter())
                    .map(|Fragment { file, sha256 }| format!("{file} (sha256 {sha256})"))
                    .collect();
                let carried = carried.join(", ");
                write!(
                    formatter,
                    "write {path}: the line's fragments {carried}, then:"
                )?;
                for line in lines {
                    write!(formatter, "\n    {line}")?;
                }
                Ok(())
            }
            Self::Write { path, lines } => {
                write!(formatter, "write {path}:")?;
                for line in lines {
                    write!(formatter, "\n    {line}")?;
                }
                Ok(())
            }
            Self::Install { from, to, mode } => write!(formatter, "install {from} as {to} {mode}"),
            Self::Link { path, target } => write!(formatter, "link {path} -> {target}"),
            Self::Variadic => write!(
                formatter,
                "hold every program, library and object under {DESTINATION} to debugging \
                 information that describes its code and to no variadic function LLVM compiled \
                 with a prologue that probes its stack in a loop"
            ),
            Self::SeparateDebug => write!(
                formatter,
                "separate the debug information of every ELF file under {DESTINATION}"
            ),
        }
    }
}

/// What a [`Step::Hold`] holds beside its record: the configuration's log,
/// the programs' symbols, the flags of a target's link.
struct Holds<'a> {
    log: Option<&'a Logged>,
    symbols: &'a [String],
    linked: Option<&'a Linked>,
}

/// Writes a [`Step::Hold`] as a plan prints it: the record `record` in
/// `format` held to the switches asked, the configuration's log to every
/// run-check having run, the programs' symbols to the link's strings, the
/// flags of a target's link to each asked being among them ([`Holds`]),
/// and each entry of `asked` on a line of its own, as the record says it.
/// Returns what the formatter returns.
fn write_hold(
    formatter: &mut fmt::Formatter<'_>,
    record: &str,
    format: Format,
    Holds {
        log,
        symbols,
        linked,
    }: Holds<'_>,
    asked: &[Requested],
) -> Result<(), fmt::Error> {
    write!(formatter, "hold {record}, {format}, to the switches asked")?;
    if let Some(Logged { path, log, graph }) = log {
        let checks = "every run-check having run its program";
        write!(formatter, ", and {path}, {log}, to {checks}")?;
        if let Some(graph) = graph {
            let found = "every header and library having been found at its closure's root, \
                         its run inputs' places or the toolchain's";
            let said = format!(", and with {graph}, meson's build.ninja, to {found}");
            formatter.write_str(&said)?;
        }
    }
    if !symbols.is_empty() {
        let named = format!(
            ", and {}, the symbols, to every string the link sets naming a variable",
            symbols.join(", ")
        );
        formatter.write_str(&named)?;
    }
    if let Some(Linked { path, label, flags }) = linked {
        let taken = format!(
            ", and {path}, the flags GN gives {label}'s link, to taking {}",
            flags.join(" ")
        );
        formatter.write_str(&taken)?;
    }
    write!(formatter, ", and keep what it took as {SWITCHES}:")?;
    for entry in asked {
        write!(formatter, "\n    {}", entry.said(format))?;
    }
    Ok(())
}

impl Plan {
    /// The plan's build, printed: every variable, every step, every output
    /// as its build installs it ([`Outputs::built`]: not its part, owner or
    /// licence, which no build reads) and where its effective switches are
    /// read from -- what a recipe's key holds of it ([`super::key`]).
    #[must_use]
    pub fn build_text(&self) -> String {
        let mut text = String::new();
        for (name, value) in &self.environment {
            let _ = writeln!(text, "environment {name}={value}");
        }
        for step in &self.steps {
            let _ = writeln!(text, "{step}");
        }
        for output in &self.outputs.built() {
            let _ = writeln!(text, "output {output}");
        }
        let _ = writeln!(text, "{}", Effective(self.effective.as_ref()));
        text
    }
}

/// Where a plan's effective switches are read from, as its text says it.
struct Effective<'a>(Option<&'a Record>);

impl fmt::Display for Effective<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(record) => write!(
                formatter,
                "effective {SWITCHES} read from {}, {}",
                record.path, record.format
            ),
            None => write!(formatter, "effective switches: no record is read"),
        }
    }
}

impl fmt::Display for Plan {
    /// Every variable, every step, every output with its part, owner and
    /// licence ([`Outputs::lines`]), and where its effective switches are
    /// read from.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (name, value) in &self.environment {
            writeln!(formatter, "environment {name}={value}")?;
        }
        for step in &self.steps {
            writeln!(formatter, "{step}")?;
        }
        for output in &self.outputs.lines() {
            writeln!(formatter, "output {output}")?;
        }
        writeln!(formatter, "{}", Effective(self.effective.as_ref()))
    }
}

/// `word` as a POSIX shell reads it back as one word: as it is where it
/// holds only characters no shell treats apart, in single quotes otherwise
/// -- cargo's `--config source.crates-io.replace-with="unpacked"` is one
/// word whose quotes are TOML's, which a shell would take away.
fn quoted(word: &str) -> String {
    let plain =
        |character: char| character.is_ascii_alphanumeric() || "_-./=,:+@%".contains(character);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// A step that runs `command` in `directory`.
fn run(directory: &str, command: &[&str]) -> Step {
    Step::Run {
        directory: directory.to_owned(),
        command: command.iter().map(|word| (*word).to_owned()).collect(),
    }
}

/// A root a build is compiled and linked against in place of the
/// environment's: the toolchain's destination, for its passes built by the
/// official Clang ([`super::toolchain`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Root<'a> {
    /// The machine its code runs on, by its GNU name: what the compiler is
    /// told it makes code for.
    pub target: &'a str,
    /// Where it lies in the build: the compiler's and the linker's system
    /// root.
    pub path: &'a str,
    /// The words of the link line after the profile's: the linker, and the
    /// runtime the root gives a link.
    pub link: &'a [String],
    /// Whether a program can be linked against it yet: not before its start
    /// files are there, so that a configuration's checks compile and never
    /// link.
    pub links: bool,
    /// The words C++ is compiled by against it, after the compile line:
    /// its C++ library and where its headers lie; none where the build's
    /// C++ is not compiled against it.
    pub cxx: &'a [String],
    /// The release's directory a `CMake` build is configured from, where
    /// it is not its recipe's.
    pub directory: Option<&'a ReleasePath>,
    /// The install components laid one by one, where the build builds
    /// nothing and lays these alone; none where it builds and installs all.
    pub components: &'a [Word],
}

/// Where a build is placed: every build is for the machine it runs on and
/// installs into [`DESTINATION`] in the line's layout, with its recipe's
/// own switches, the line's compile line and its recipe's compiler. An
/// image's recipe is placed so and no more ([`Placement::IMAGE`]); a pass
/// of the toolchain ([`super::toolchain`]) says its own switches, its
/// variables and, for the runtime built by the official Clang, the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement<'a> {
    /// The switches passed after the recipe's own.
    pub switches: &'a [Switch],
    /// Variables it sees before the plan's own.
    pub environment: &'a [(&'a str, &'a str)],
    /// What it is compiled and linked against besides its inputs.
    pub against: Against,
    /// The root it is compiled and linked against; none for the
    /// environment's.
    pub root: Option<Root<'a>>,
    /// The steps run after its install -- its build's own and the files
    /// its outputs name -- before the debug information of what it ships
    /// is separated: what its own build lays beside its install, as the C
    /// library's pass lays its locale ([`super::toolchain::Pass::locale`]).
    pub completing: &'a [Step],
}

impl Placement<'_> {
    /// An image's recipe: nothing beside its own.
    pub const IMAGE: Placement<'static> = Placement {
        switches: &[],
        environment: &[],
        against: Against::Root,
        root: None,
        completing: &[],
    };

    /// What `recipe` of `line` is compiled and linked by against the
    /// toolchain's root, where it is built against it; nothing where it
    /// is built against its environment.
    fn rooted(&self, recipe: &Recipe, line: &Line) -> Rooted {
        match self.against {
            Against::Root => against_the_root(recipe, line),
            Against::Environment => Rooted::default(),
        }
    }

    /// Where the closure of a build so placed lies below: the toolchain's
    /// root, [`ROOT`], where it is compiled against it -- its inputs and
    /// theirs laid over it, where its compilers look -- and nothing, the
    /// build's own root, where it is compiled against its environment.
    #[must_use]
    pub fn closure_root(&self) -> &'static str {
        match self.against {
            Against::Root => ROOT,
            Against::Environment => "",
        }
    }
}

/// The plan of `recipe` in `line`, for an image.
#[must_use]
pub fn plan(recipe: &Recipe, line: &Line) -> Plan {
    placed(recipe, line, &Placement::IMAGE)
}

/// The plan of `recipe` in `line`, for an image, compiled and linked
/// against `against`: as [`plan`] against the toolchain's root; against
/// the environment for a part of the line built without its toolchain,
/// on an environment whose own compilers compile it
/// ([`crate::key::Given::root`]).
#[must_use]
pub fn planned_against(recipe: &Recipe, line: &Line, against: Against) -> Plan {
    placed(
        recipe,
        line,
        &Placement {
            against,
            ..Placement::IMAGE
        },
    )
}

/// The plan of `recipe` in `line`, placed as `placement` says.
#[must_use]
pub fn placed(recipe: &Recipe, line: &Line, placement: &Placement<'_>) -> Plan {
    let language = recipe.language();
    let applied = line.profile.applied(language, &recipe.profile);
    let passed: Vec<&Switch> = (recipe.build.switches().iter())
        .chain(placement.switches)
        .collect();
    let given = Given {
        recipe,
        line,
        placement,
        applied: &applied,
        switches: passed.iter().map(|switch| switch.spelled()).collect(),
        passed,
        record: Record::of(&recipe.build, placement.against),
    };
    let mut environment = seen_first(recipe, placement);
    // Each `run` input at a place of its own ([`super::key::INPUTS`]),
    // named by its path where every kind of build looks for what it builds
    // against: pkg-config's path, CMake's prefixes, and the compile and
    // link lines.
    let places: Vec<String> = (recipe.inputs.iter())
        .filter(|input| input.used == Use::Run)
        .map(|input| format!("{INPUTS}/{}", input.recipe))
        .collect();
    if language == Language::C && !recipe.build.own_compiler() {
        environment.extend(compile_line(recipe, line, &applied, &places, placement));
    }
    // Its `link` inputs and theirs lie at the paths they were built for,
    // the line's own, over the root it is compiled against
    // ([`super::key::closure`]): found where every kind of build looks for
    // what it builds against, and pkg-config and CMake look nowhere else.
    let linked = (recipe.inputs.iter()).any(|input| input.used == Use::Link);
    environment.extend(searched(line, placement, linked, &places));
    // What the release adds that the build needs not goes before the build
    // begins, so that it reaches neither the build nor the image.
    let mut steps: Vec<Step> = unneeded(recipe).into_iter().collect();
    steps.extend(match &recipe.build {
        Build::Autotools(autotools) => {
            // A setting its release takes by a C definition alone, given
            // where configure and the Makefiles it writes take definitions.
            if let Some(definitions) = autotools.definitions() {
                environment.push(("CPPFLAGS".to_owned(), definitions.flags()));
            }
            configured(&given, autotools)
        }
        Build::Meson(_) => {
            environment.push((
                "NINJA".to_owned(),
                format!("{INPUTS}/{NINJA}{}/bin/ninja", line.layout.prefix),
            ));
            meson(&given)
        }
        Build::Cmake(build) => {
            environment.push(("DESTDIR".to_owned(), DESTINATION.to_owned()));
            cmake(&given, build.directory())
        }
        Build::Make(make) => made(&given, make),
        Build::Makefile(makefile) => {
            // Make's data base names a variable's origin in the language of
            // the locale it runs in; its reader reads the C locale's.
            environment.push(("LC_ALL".to_owned(), "C".to_owned()));
            variables(&given, makefile)
        }
        Build::Cargo(cargo) => {
            environment.extend(cargo_environment(&applied, line));
            cargo_steps(&given, cargo)
        }
        Build::Kernel(own) => {
            environment.extend(kernel_environment(recipe, line));
            kernel(&given, own)
        }
        Build::Headers(_) => headers(&given),
        Build::Go(go) => {
            environment.extend(go_environment(go, line, &placement.rooted(recipe, line)));
            go_steps(&given, go)
        }
        Build::Gn(gn) => {
            environment.push(("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned()));
            gn_steps(&given, gn)
        }
        Build::Configure(configure) => configured_own(&given, configure),
    });
    steps.extend(installed(recipe));
    steps.extend_from_slice(placement.completing);
    // What an image ships, but the kernel's, whose configuration says its
    // own debug information: a Rust library linked from cargo's static
    // archive keeps what the standard library was built with, which cargo's
    // `strip = "symbols"` never reaches (zlib-rs's libz.so.1: 5.5 MB in
    // M24.2's evidence build).
    if !recipe.build.kernel_s_own() {
        // What a C or C++ build compiled, read before its debugging
        // information goes: LLVM's x86-64 backend loses a variadic
        // function's floating-point arguments where its prologue probes in
        // a loop (measurement 0584), and a recipe with such a function is
        // built by GCC. GN's build, which takes its compiler and every
        // flag from its own files, is not held (roadmap M24.115).
        if recipe.build.language() == Language::C && !recipe.build.own_compiler() {
            steps.push(Step::Variadic);
        }
        steps.push(Step::SeparateDebug);
    }
    Plan {
        environment,
        steps,
        outputs: recipe.outputs.clone(),
        effective: given.record,
    }
}

/// What every build of `recipe` placed as `placement` sees before the
/// variables of its kind: the placement's own, the release's moment,
/// glibc's heap step where it is no cargo build ([`HEAP_STEP`]), and the
/// recipe's compilers. Returns the variables in that order.
fn seen_first(recipe: &Recipe, placement: &Placement<'_>) -> Vec<(String, String)> {
    let mut environment: Vec<(String, String)> = placement
        .environment
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    // The moment its project signed the release, which every program of
    // the build stamps for now (Q-277 as amended by decision 0300; the
    // reproducible-builds specification's `SOURCE_DATE_EPOCH`): so that
    // the recipe built on any day gives the same bytes, and a recipe's
    // date moves only with its release.
    environment.push((
        "SOURCE_DATE_EPOCH".to_owned(),
        recipe.released.seconds().to_string(),
    ));
    // glibc's heap step, by the build's kind: a cargo build's compiler
    // allocates through its own allocator ([`HEAP_STEP`]).
    if !matches!(recipe.build, Build::Cargo(_)) {
        environment.push(("GLIBC_TUNABLES".to_owned(), HEAP_STEP.to_owned()));
    }
    // Every C and C++ compile of a recipe -- a cargo build's build scripts
    // and their `cc` crate too -- by its compiler; the kernel's Makefile
    // takes its own on each make line.
    if !recipe.build.own_compiler() {
        environment.push(("CC".to_owned(), recipe.compiler.c().to_owned()));
        environment.push(("CXX".to_owned(), recipe.compiler.cxx().to_owned()));
    }
    environment
}

/// What a kernel build of `recipe` in `line` sees beside the common
/// variables: the line's processor level for every C file, and the moment
/// and builder the kernel writes of its build. Returns the variables.
fn kernel_environment(recipe: &Recipe, line: &Line) -> [(String, String); 4] {
    // The line's processor level for every C file of the kernel, by
    // Kbuild's own variable, which it appends after the architecture's
    // flags (`Makefile:1234@v7.3.10`, after `arch/x86/Makefile:172`'s
    // `-march=x86-64 -mtune=generic`): the later `-march` is the one the
    // compiler takes, and the architecture's `-mno-sse`, `-mno-avx` and
    // the rest stand (decision 0301; the coordinator, 2026-12-24, on
    // basebuildplan section 9 question 5).
    let level = format!("-march={}", line.baseline.word());
    // What the kernel writes of its build into `uname -v` and
    // `/proc/version` and dates its built-in initramfs by, which Kbuild
    // takes from these and not from `SOURCE_DATE_EPOCH`
    // (`init/Makefile:33@v7.3.10`, `usr/Makefile:67`;
    // `Documentation/kbuild/reproducible-builds.rst`): the release's
    // moment and the builder atomos, as OpenZFS's module is built
    // (`atomos_modules::zfs`).
    [
        ("KCFLAGS", level),
        ("KBUILD_BUILD_TIMESTAMP", recipe.released.to_string()),
        ("KBUILD_BUILD_USER", "atomos".to_owned()),
        ("KBUILD_BUILD_HOST", "atomos".to_owned()),
    ]
    .map(|(name, value)| (name.to_owned(), value))
}

/// Where pkg-config and `CMake` search for what a build placed so is built
/// against: where it has `linked` inputs, the line's own directories, where
/// they and theirs lie as they were built ([`super::key::closure`]) --
/// pkg-config's `lib/pkgconfig` and `share/pkgconfig` of the line's
/// layout, and `CMake`'s prefix, the line's -- below the toolchain's root
/// where it is compiled against it ([`Placement::closure_root`]), where
/// pkg-config prefixes every path a package names by the root
/// (`PKG_CONFIG_SYSROOT_DIR`; a `CMake` package finds its own prefix from
/// where its file lies); and the same directories of each `run` input's place,
/// `places`; and nowhere else. pkg-config looks in those alone, not in the
/// environment's directories, which `PKG_CONFIG_PATH` would only add to;
/// the build's root holds nothing of the environment's in them
/// (`atomos_engine::line`), so that a library a recipe forgets to declare
/// is not found in the environment and linked in its place: none where it
/// declares none.
fn searched(
    line: &Line,
    placement: &Placement<'_>,
    linked: bool,
    places: &[String],
) -> Vec<(String, String)> {
    let (layout, root) = (&line.layout, placement.closure_root());
    let roots: Vec<String> = (linked.then(|| root.to_owned()).into_iter())
        .chain(places.iter().cloned())
        .collect();
    let libdirs: Vec<String> = (roots.iter())
        .flat_map(|at| {
            [
                format!("{at}{}/pkgconfig", layout.libraries),
                format!("{at}{}/share/pkgconfig", layout.prefix),
            ]
        })
        .collect();
    let mut searched = vec![("PKG_CONFIG_LIBDIR".to_owned(), libdirs.join(":"))];
    if linked && !root.is_empty() {
        searched.push(("PKG_CONFIG_SYSROOT_DIR".to_owned(), root.to_owned()));
    }
    if !roots.is_empty() {
        let prefixes: Vec<String> = (roots.iter())
            .map(|at| format!("{at}{}", layout.prefix))
            .collect();
        searched.push(("CMAKE_PREFIX_PATH".to_owned(), prefixes.join(":")));
    }
    searched
}

/// Where the toolchain's destination -- the line's C library, its
/// kernel's headers and its compiler's runtime -- is laid for every build
/// of an image's recipe, read-only and nothing in it run: the system root
/// its compile and link lines name, in place of the build environment's
/// headers, start files and libraries (buildpath's hand-over 2 item 4).
pub const ROOT: &str = "/sysroot";

/// The words a build of `recipe` in `line` is compiled, linked and
/// compiled as C++ by against the toolchain's root at [`ROOT`]: by Clang,
/// for [`super::toolchain::TARGET`] with the root as its system root,
/// linked by LLD with the root's runtime and unwinder
/// ([`super::toolchain::linked_against`],
/// [`super::toolchain::UNWINDER`]), C++ against its libc++
/// ([`super::toolchain::compiled_against`]) -- as a proof's programs are
/// against its system; by GCC, with the root as its system root, its own
/// runtime being its installation's.
#[must_use]
pub fn against_the_root(recipe: &Recipe, line: &Line) -> Rooted {
    let sysroot = format!("--sysroot={ROOT}");
    match recipe.compiler {
        super::compiler::Compiler::Clang => {
            let target = format!("--target={}", super::toolchain::TARGET);
            let mut linking = vec![target.clone(), sysroot.clone()];
            linking.extend(super::toolchain::linked_against(ROOT, line.resources));
            linking.push(super::toolchain::UNWINDER.to_owned());
            Rooted {
                compile: vec![target, sysroot],
                link: linking,
                cxx: super::toolchain::compiled_against(ROOT),
            }
        }
        super::compiler::Compiler::Gcc(_) => Rooted {
            compile: vec![sysroot.clone()],
            link: vec![sysroot],
            cxx: Vec::new(),
        },
    }
}

/// What a build is compiled and linked against besides its inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Against {
    /// The toolchain's root laid at [`ROOT`] ([`against_the_root`]): an
    /// image's recipe.
    Root,
    /// The build environment's headers and libraries, or the root its
    /// placement names ([`Placement::root`]): a pass of the toolchain,
    /// which builds the toolchain's root, and a part of the line built
    /// without the toolchain ([`planned_against`]).
    Environment,
}

/// `words`, each after a space: as a compile or a link line takes them
/// after its own.
fn spoken(words: &[String]) -> String {
    words.iter().fold(String::new(), |mut said, word| {
        // Writing into a String does not fail.
        let _ = write!(said, " {word}");
        said
    })
}

/// What a build is compiled and linked by against a root: each a list of
/// words after the line's own ([`against_the_root`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rooted {
    /// After the compile line, C's and C++'s.
    pub compile: Vec<String>,
    /// After the link line.
    pub link: Vec<String>,
    /// After C++'s compile line.
    pub cxx: Vec<String>,
}

/// The flag that has GNU ld look for a library a linked library needs in
/// the directory it names before its own list (`ld.so.conf`'s directories,
/// the environment's multiarch one among them), followed by the line's
/// libraries: so that a build links against the closure's library of that
/// name, not the environment's -- measured on libselinux, whose
/// `libselinux.so` needs `libpcre2-8.so.0`, in the sweep of oneinputroot's
/// fix round 1 (the interdiff review's decision 2 (a)). A build laid in the
/// line's layout itself alone takes it ([`Placement::IMAGE`]'s), not a
/// toolchain pass (the interdiff review 2, finding 1).
pub const RPATH_LINK: &str = "-Wl,-rpath-link=";

/// The line's compile line for a C recipe, `applied` its profile as the
/// recipe takes it: the compile and link variables -- each followed by the
/// toolchain's root's words where the placement is against it
/// ([`against_the_root`]), the link line then by the line's libraries as
/// where the linker looks for what a library it links needs
/// ([`RPATH_LINK`]) where the build is laid in the line's layout itself,
/// and by the root's where the placement names one; each `run` input's
/// place, `places`, named on both -- and `CMake`'s assembler's.
///
/// What a library the build links needs in turn (its `DT_NEEDED`) GNU ld
/// never seeks in a `-L` directory but along `-rpath-link` (GNU ld's
/// manual, `-rpath-link`): readline's `libreadline.so` needs ncurses's
/// `libtinfow.so.6`, and util-linux's configure, linking `-lreadline`
/// alone, finds no readline without it. The `link` inputs and theirs lie in
/// the line's libraries, named by [`RPATH_LINK`] once; each `run` input's
/// place is named twice, by `-L`, where the linker looks for a library the
/// link names, and by `-rpath-link`. A run-link path is no run path:
/// nothing of it is written into what is linked.
fn compile_line(
    recipe: &Recipe,
    line: &Line,
    applied: &[(Phase, String)],
    places: &[String],
    placement: &Placement<'_>,
) -> Vec<(String, String)> {
    // The toolchain's root's words, where the build is compiled against
    // it, come first: each after the line's own and before the `run`
    // inputs' places.
    let against = placement.rooted(recipe, line);
    let mut included = String::new();
    let mut searched_at = String::new();
    for place in places {
        // Writing into a String does not fail.
        let _ = write!(included, " -I{place}{}/include", line.layout.prefix);
        let libraries = format!("{place}{}", line.layout.libraries);
        let _ = write!(searched_at, " -L{libraries} -Wl,-rpath-link,{libraries}");
    }
    let level = format!(
        "-march={} {}{}",
        line.baseline.word(),
        joined(applied, Phase::Compile),
        spoken(&against.compile)
    );
    let compile = format!("{level}{included}");
    // The profile's link line, the toolchain's root's, the `run` inputs'
    // places, the line's libraries, then the placement's root's.
    let mut linked = format!(
        "{}{}{searched_at}",
        joined(applied, Phase::Link),
        spoken(&against.link)
    );
    // The line's libraries, where the build is laid in the line's layout
    // itself, below the toolchain's root where it is compiled against it,
    // as its closure lies there. A toolchain pass -- the one placement that
    // brings variables of its own (`PATH`) -- builds that root itself,
    // natively or against it, no closure laid for it, and takes none.
    if placement.environment.is_empty() && placement.root.is_none() {
        // Writing into a String does not fail.
        let _ = write!(
            linked,
            " {RPATH_LINK}{}{}",
            placement.closure_root(),
            line.layout.libraries
        );
    }
    for word in placement.root.iter().flat_map(|root| root.link) {
        let _ = write!(linked, " {word}");
    }
    let mut cxx = format!("{level}{}{included}", spoken(&against.cxx));
    for word in placement.root.iter().flat_map(|root| root.cxx) {
        let _ = write!(cxx, " {word}");
    }
    let mut environment = vec![
        ("CFLAGS".to_owned(), compile.clone()),
        ("CXXFLAGS".to_owned(), cxx),
        // Where the profile links by no flag, the line starts at the
        // root's first word.
        ("LDFLAGS".to_owned(), linked.trim_start().to_owned()),
    ];
    // `CMake`'s assembler reads its own variable, and no other.
    if let Build::Cmake(_) = &recipe.build {
        environment.push(("ASMFLAGS".to_owned(), compile));
    }
    environment
}

/// What every kind's steps are worked out from: the recipe, its line, its
/// placement, the profile as the recipe applies it, its switches as its
/// build system spells them, and the record its build system writes.
struct Given<'a> {
    recipe: &'a Recipe,
    line: &'a Line,
    placement: &'a Placement<'a>,
    applied: &'a [(Phase, String)],
    /// The switches passed: the recipe's own, then the placement's.
    passed: Vec<&'a Switch>,
    /// Each of them as its build system spells it.
    switches: Vec<&'a str>,
    record: Option<Record>,
}

impl Given<'_> {
    /// The step that holds the build's record to every switch the recipe
    /// asks -- its own, and the placement's after them; none where nothing
    /// reads its record ([`Build::read`]).
    fn hold(&self) -> Option<Step> {
        let record = self.record.as_ref()?;
        let format = record.format;
        let mut asked = Requested::all(&self.recipe.build, &self.line.layout);
        asked.extend(
            (self.placement.switches.iter()).filter_map(|switch| switch.held().ok().cloned()),
        );
        // The compilers a configure of FFmpeg's design is given as its own
        // options, held to what its make fragment says it took.
        if let Build::Configure(configure) = &self.recipe.build {
            let compiler = &self.recipe.compiler;
            asked.extend(configure.compilers(compiler.c(), compiler.cxx()));
        }
        Some(Step::Hold {
            record: record.path.clone(),
            format,
            log: record.log.clone(),
            symbols: record.symbols.clone(),
            linked: record.linked.clone(),
            asked,
        })
    }

    /// Where its build system's record is: a kind's whose record is read
    /// ([`Build::read`]), which writes or captures it there.
    fn record_path(&self) -> String {
        self.record
            .as_ref()
            .map_or_default(|record| record.path.clone())
    }

    /// The prefix the build is configured for: the line's layout's.
    fn prefix(&self) -> &str {
        self.line.layout.prefix
    }

    /// `first`, then the switches: a configuration's command.
    fn configured(&self, first: &[String]) -> Step {
        let first: Vec<&str> = first.iter().map(String::as_str).collect();
        run(SOURCE, &[first.as_slice(), &self.switches].concat())
    }
}

/// `DESTDIR=` the destination, as make takes it.
fn destdir() -> String {
    format!("DESTDIR={DESTINATION}")
}

/// The settings of `applied` that go to `phase`, apart by spaces.
fn joined(applied: &[(Phase, String)], phase: Phase) -> String {
    applied
        .iter()
        .filter(|(of, _)| *of == phase)
        .map(|(_, setting)| setting.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The step that removes what `recipe`'s release adds and its build needs
/// not ([`super::tag_tree::Pinned::removed`]), where it removes any.
fn unneeded(recipe: &Recipe) -> Option<Step> {
    let paths: Vec<String> = recipe
        .tag_tree
        .as_ref()
        .and_then(super::tag_tree::TagTree::pinned)
        .into_iter()
        .flat_map(|pinned| &pinned.removed)
        .flat_map(|group| &group.files)
        .map(|file| format!("{SOURCE}/{file}"))
        .collect();
    (!paths.is_empty()).then_some(Step::Remove {
        why: Removal::Unneeded,
        paths,
    })
}

/// GNU's configure -- in the source, or in the build directory where the
/// project demands it, after a bootstrap where the release carries no
/// script; an option the release lacks fatal where its record is read, or
/// the script held to taking each switch where it refuses no unknown one
/// (Dickey's) -- its record held, make, and make's install by the install
/// targets the recipe names, else `install`.
fn configured(given: &Given<'_>, autotools: &Autotools) -> Vec<Step> {
    let layout = &given.line.layout;
    let directory = configured_in(autotools);
    let mut steps = Vec::new();
    if let Some(bootstrap) = autotools.bootstrap() {
        let regenerated = given
            .recipe
            .tag_tree
            .as_ref()
            .and_then(super::tag_tree::TagTree::pinned)
            .map_or(&[][..], |pinned| &pinned.regenerated[..]);
        if !regenerated.is_empty() {
            steps.push(Step::Remove {
                why: Removal::Regenerated,
                paths: regenerated
                    .iter()
                    .map(|file| format!("{SOURCE}/{file}"))
                    .collect(),
            });
        }
        steps.extend(bootstrap.empty.iter().map(|file| Step::Create {
            path: format!("{SOURCE}/{file}"),
        }));
        steps.push(run(
            SOURCE,
            &["autoreconf", "--force", "--install", "--verbose"],
        ));
    }
    let mut configure = vec![
        if autotools.apart().is_some() {
            format!("{SOURCE}/configure")
        } else {
            "./configure".to_owned()
        },
        format!("--prefix={}", given.prefix()),
        format!("--libdir={}", layout.libraries),
        format!("--sysconfdir={}", layout.configuration),
        format!("--localstatedir={}", layout.state),
    ];
    if autotools.takes_runstatedir() {
        configure.push(format!("--runstatedir={}", layout.runtime));
    }
    if autotools.dickey().is_some() {
        // A script that refuses no unknown option is held to taking each
        // switch, read from its own text, before it runs.
        steps.push(Step::Accepts {
            script: format!("{SOURCE}/configure"),
            options: (given.passed.iter())
                .filter_map(|switch| options::option(switch.toggle()))
                .collect(),
        });
    } else {
        // An option the release lacks fails: its record is read.
        configure.push("--enable-option-checking=fatal".to_owned());
    }
    if autotools.builddir().is_some() {
        configure.push("--disable-builddir".to_owned());
    }
    configure.extend(given.switches.iter().map(|switch| (*switch).to_owned()));
    steps.push(Step::Run {
        directory: directory.to_owned(),
        command: configure,
    });
    steps.extend(given.hold());
    steps.push(run(directory, &["make"]));
    steps.push(made_by(directory, autotools.install()));
    steps
}

/// A configure script of FFmpeg's design, run in the build directory apart
/// from the source with the line's directories -- and the recipe's
/// compilers where it takes them as its options -- and the switches; its
/// records captured, each after its heading (`tail -v -n +1`), and held;
/// make, and make's install into the destination.
fn configured_own(given: &Given<'_>, configure: &Configure) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut first = vec![
        format!("{SOURCE}/configure"),
        format!("--prefix={}", layout.prefix),
        format!("--libdir={}", layout.libraries),
    ];
    let compiler = &given.recipe.compiler;
    first.extend(
        (configure
            .compilers(compiler.c(), compiler.cxx())
            .into_iter())
        .map(|asked| asked.switch),
    );
    first.extend(given.switches.iter().map(|switch| (*switch).to_owned()));
    let mut tail = vec![
        "tail".to_owned(),
        "-v".to_owned(),
        "-n".to_owned(),
        "+1".to_owned(),
    ];
    tail.extend(configure.records().iter().map(ToString::to_string));
    let mut steps = vec![
        Step::Run {
            directory: BUILD.to_owned(),
            command: first,
        },
        Step::Capture {
            directory: BUILD.to_owned(),
            command: tail,
            into: given.record_path(),
        },
    ];
    steps.extend(given.hold());
    steps.push(run(BUILD, &["make"]));
    steps.push(made_by(BUILD, None));
    steps
}

/// make's install in `directory`: the targets given, or else `install`,
/// into the destination.
fn made_by(directory: &str, targets: Option<&Targets>) -> Step {
    let mut command = vec!["make".to_owned()];
    match targets {
        Some(targets) => command.extend(targets.targets.iter().map(ToString::to_string)),
        None => command.push("install".to_owned()),
    }
    command.push(destdir());
    Step::Run {
        directory: directory.to_owned(),
        command,
    }
}

/// Meson's setup into the build directory -- its release configuration
/// (`buildtype=release`: no debug information of its own, `optimization`
/// 3, and the release behaviour a project switches on it, such as
/// `b_ndebug=if-release`), every `auto` feature disabled, so that only a
/// switch enables one -- its record held, its compile, and its install.
/// A dependency meson asks `CMake` for is found as a `CMake` build's
/// packages are, under the prefixes `CMAKE_PREFIX_PATH` names alone -- the
/// closure's, below the root it lies over, and each `run` input's place:
/// its machine file sets
/// `CMAKE_FIND_USE_CMAKE_SYSTEM_PATH` off in the toolchain file meson hands
/// `CMake` ([`MESON_MACHINE`]).
fn meson(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![
        Step::Write {
            path: MESON_MACHINE.to_owned(),
            lines: vec![
                "[cmake]".to_owned(),
                "CMAKE_FIND_USE_CMAKE_SYSTEM_PATH = 'OFF'".to_owned(),
            ],
        },
        given.configured(&[
            "meson".to_owned(),
            "setup".to_owned(),
            BUILD.to_owned(),
            format!("--native-file={MESON_MACHINE}"),
            format!("--prefix={}", layout.prefix),
            format!("--libdir={}", layout.libraries),
            format!("--sysconfdir={}", layout.configuration),
            format!("--localstatedir={}", layout.state),
            MESON_RELEASE.to_owned(),
            "--wrap-mode=nodownload".to_owned(),
            "-Dauto_features=disabled".to_owned(),
        ]),
    ];
    steps.extend(given.hold());
    steps.push(run(SOURCE, &["meson", "compile", "-C", BUILD]));
    steps.push(run(
        SOURCE,
        &[
            "meson",
            "install",
            "-C",
            BUILD,
            "--no-rebuild",
            "--destdir",
            DESTINATION,
        ],
    ));
    steps
}

/// `CMake`'s configuration into the build directory -- of the release's
/// `directory`, its top where none, in its release configuration
/// (`CMAKE_BUILD_TYPE=Release`: `-O3 -DNDEBUG` after the environment's
/// flags), against the placement's root where it names one ([`Root`]) --
/// its record held, its build, and its install (`DESTDIR` in the
/// environment).
fn cmake(given: &Given<'_>, directory: Option<&ReleasePath>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut rooted = Vec::new();
    if let Some(root) = given.placement.root {
        rooted.push(format!("-DCMAKE_SYSROOT={}", root.path));
        for language in ["C", "CXX", "ASM"] {
            rooted.push(format!(
                "-DCMAKE_{language}_COMPILER_TARGET={}",
                root.target
            ));
        }
        for language in ["C", "CXX", "ASM"] {
            rooted.push(format!("-DCMAKE_{language}_COMPILER_WORKS=ON"));
        }
        if !root.links {
            rooted.push("-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY".to_owned());
        }
    }
    let directory = given
        .placement
        .root
        .and_then(|root| root.directory)
        .or(directory);
    let mut first = vec![
        "cmake".to_owned(),
        "-S".to_owned(),
        directory.map_or_else(
            || SOURCE.to_owned(),
            |directory| format!("{SOURCE}/{directory}"),
        ),
        "-B".to_owned(),
        BUILD.to_owned(),
        "--warn-uninitialized".to_owned(),
        format!("-DCMAKE_INSTALL_PREFIX={}", layout.prefix),
        format!("-DCMAKE_INSTALL_LIBDIR={}", layout.libraries),
        format!("-DCMAKE_INSTALL_SYSCONFDIR={}", layout.configuration),
        format!("-DCMAKE_INSTALL_LOCALSTATEDIR={}", layout.state),
        CMAKE_RELEASE.to_owned(),
        // Its packages and libraries found under the line's prefix alone,
        // below the root its `link` inputs and theirs lie over, and each
        // `run` input's place (`CMAKE_PREFIX_PATH`), never under CMake's
        // own system prefixes; the line's door refuses an environment
        // holding a package there (`atomos_engine::line`), and what a find
        // module reaches of its headers waits for M24.72.
        "-DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF".to_owned(),
    ];
    first.extend(rooted);
    let mut steps = vec![given.configured(&first)];
    steps.extend(given.hold());
    let components = given.placement.root.map_or(&[][..], |root| root.components);
    if components.is_empty() {
        steps.push(run(SOURCE, &["cmake", "--build", BUILD]));
        steps.push(run(SOURCE, &["cmake", "--install", BUILD]));
    }
    // A build that lays install components alone builds nothing: each
    // component's rules lay their files as the release holds them.
    for component in components {
        steps.push(run(
            SOURCE,
            &[
                "cmake",
                "--install",
                BUILD,
                "--component",
                component.as_str(),
            ],
        ));
    }
    steps
}

/// A project's own configuration program for its platform (OpenSSL's
/// `Configure`), the features it took captured and held, make, and make's
/// install targets.
fn made(given: &Given<'_>, make: &super::system::Make) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![
        given.configured(&[
            format!("./{}", make.configure()),
            make.platform().name.to_string(),
            format!("--prefix={}", layout.prefix),
            format!("--libdir={}", layout.libraries),
        ]),
        Step::Capture {
            directory: SOURCE.to_owned(),
            command: ["perl", "configdata.pm", "--options"]
                .map(str::to_owned)
                .to_vec(),
            into: given.record_path(),
        },
    ];
    steps.extend(given.hold());
    steps.push(run(SOURCE, &["make"]));
    let targets: Vec<&str> = make.install().targets.iter().map(Word::as_str).collect();
    let destdir = destdir();
    steps.push(run(
        SOURCE,
        &[&["make"], targets.as_slice(), &[destdir.as_str()]].concat(),
    ));
    steps
}

/// The name of the target the record's make is asked for: one the plan
/// defines with an empty recipe (`--eval`), so that make reads the
/// Makefile, prints its data base and builds nothing.
const RECORDED: &str = "atomos-record";

/// A Makefile configured by its variables alone: make's data base with the
/// variables, captured and held, make with the targets that build, and
/// make with the install targets -- the variables given on each
/// make line, as the Makefile reads them, its directory where it has one.
fn variables(given: &Given<'_>, makefile: &Makefile) -> Vec<Step> {
    let with = |targets: Vec<String>| {
        make_line(given, makefile.directory(), makefile.directories(), targets)
    };
    let recorded = [
        "--print-data-base".to_owned(),
        "--dry-run".to_owned(),
        format!("--eval={RECORDED}: ;"),
        RECORDED.to_owned(),
    ];
    let mut steps = vec![Step::Capture {
        directory: SOURCE.to_owned(),
        command: with(recorded.to_vec()),
        into: given.record_path(),
    }];
    steps.extend(given.hold());
    steps.push(Step::Run {
        directory: SOURCE.to_owned(),
        command: with(makefile.targets().map_or_else(Vec::new, words)),
    });
    let mut install = with(words(makefile.install()));
    install.push(destdir());
    steps.push(Step::Run {
        directory: SOURCE.to_owned(),
        command: install,
    });
    steps
}

/// `make` in `directory` of the release -- its top where none -- making
/// `targets` with the recipe's compiler, the line's directories as
/// `directories` name them, and the build's variables.
fn make_line(
    given: &Given<'_>,
    directory: Option<&ReleasePath>,
    directories: &[DirectoryVariable],
    targets: Vec<String>,
) -> Vec<String> {
    let mut make = vec!["make".to_owned()];
    make.extend(directory.map(|directory| format!("--directory={directory}")));
    make.extend(targets);
    // The recipe's compiler on the command line, which a Makefile's own
    // assignment does not override (libcap's `CC := gcc`, Make.Rules:68),
    // as the environment's would be.
    make.push(format!("CC={}", given.recipe.compiler.c()));
    make.push(format!("CXX={}", given.recipe.compiler.cxx()));
    make.extend(
        directories
            .iter()
            .map(|directory| directory.spelled(&given.line.layout)),
    );
    make.extend(given.switches.iter().map(|switch| (*switch).to_owned()));
    make
}

/// A Makefile's targets, as words of a command line.
fn words(targets: &super::system::Targets) -> Vec<String> {
    targets.targets.iter().map(ToString::to_string).collect()
}

/// Cargo's release profile as its variables, and the line's level as
/// rustc's.
fn cargo_environment(applied: &[(Phase, String)], line: &Line) -> Vec<(String, String)> {
    let mut environment: Vec<(String, String)> = applied
        .iter()
        .filter_map(|(_, setting)| setting.split_once('='))
        .map(|(key, value)| {
            let key = key.replace('-', "_").to_uppercase();
            (format!("CARGO_PROFILE_RELEASE_{key}"), value.to_owned())
        })
        .collect();
    environment.push((
        "RUSTFLAGS".to_owned(),
        format!("-C target-cpu={}", line.baseline.word()),
    ));
    environment
}

/// Cargo's offline build from the unpacked crates, and -- for a
/// C library made of a static archive -- its link with the profile's link
/// flags, its soname and, where the project has one, its symbols' version
/// script.
fn cargo_steps(given: &Given<'_>, cargo: &super::system::Cargo) -> Vec<Step> {
    let directory = within(Some(cargo.directory()));
    // What both cargo commands are given: the crates offline from where they
    // are unpacked, and the features the switches ask.
    let mut asked = vec![
        "--offline".to_owned(),
        "--locked".to_owned(),
        "--config".to_owned(),
        "source.crates-io.replace-with=\"unpacked\"".to_owned(),
        "--config".to_owned(),
        format!("source.unpacked.directory=\"{CRATES}\""),
    ];
    let switches = given.recipe.build.switches();
    if switches
        .iter()
        .any(|switch| matches!(switch.toggle(), Toggle::Disable(_)))
    {
        asked.push("--no-default-features".to_owned());
    }
    let features: Vec<&str> = switches
        .iter()
        .filter(|switch| matches!(switch.toggle(), Toggle::Enable(..)))
        .map(|switch| switch.toggle().name().as_str())
        .collect();
    if !features.is_empty() {
        asked.push("--features".to_owned());
        asked.push(features.join(","));
    }
    let tree = [
        "cargo",
        "tree",
        "--prefix",
        "none",
        "--format",
        "{p}\t{f}",
        "--edges",
        "normal,build",
    ];
    // A C library is linked from the static archive cargo makes of the
    // package's library, whatever crate types its manifest names: cargo's
    // own `rustc` command sets the type (`--crate-type`, cargo 1.64), so
    // that a package that declares a `cdylib` alone -- libbz2-rs's -- is
    // linked as zlib-rs's is, with its soname.
    let build: &[&str] = if cargo.library().is_some() {
        &[
            "cargo",
            "rustc",
            "--release",
            "--lib",
            "--crate-type",
            "staticlib",
        ]
    } else {
        &["cargo", "build", "--release"]
    };
    let mut steps = vec![Step::Capture {
        directory: directory.clone(),
        command: tree
            .iter()
            .map(|word| (*word).to_owned())
            .chain(asked.iter().cloned())
            .collect(),
        into: given.record_path(),
    }];
    steps.extend(given.hold());
    steps.push(Step::Run {
        directory: directory.clone(),
        command: build
            .iter()
            .map(|word| (*word).to_owned())
            .chain(asked)
            .collect(),
    });
    if let Some(library) = cargo.library() {
        steps.push(linked(given, library, directory));
    }
    steps
}

/// The C library `library`, linked in `directory` from the static archive
/// cargo made: with the profile's link flags, its soname and, where the
/// project has one, its symbols' version script.
fn linked(given: &Given<'_>, library: &super::system::Library, directory: String) -> Step {
    let mut command = vec![
        given.recipe.compiler.c().to_owned(),
        "-shared".to_owned(),
        "-Wl,--whole-archive".to_owned(),
        format!("target/release/{}", library.archive),
        "-Wl,--no-whole-archive".to_owned(),
    ];
    // The symbols' versions, where the project gives them a script: a
    // name the script lists and the release does not build is no error
    // (zlib-rs's gzprintf).
    if let Some(script) = &library.version_script {
        command.extend([
            format!("-Wl,--version-script={SOURCE}/{script}"),
            "-Wl,--undefined-version".to_owned(),
        ]);
    }
    command.push(format!("-Wl,-soname,{}", library.soname));
    let flags = given
        .line
        .profile
        .applied(Language::C, &super::profile::Changes::default());
    command.extend(
        flags
            .into_iter()
            .filter(|(phase, _)| *phase == Phase::Link)
            .map(|(_, setting)| setting),
    );
    command.extend([
        "-lc".to_owned(),
        "-o".to_owned(),
        format!("target/release/{}", library.soname),
    ]);
    Step::Run { directory, command }
}

/// The directory `directory` of the release where it is unpacked: its top
/// where none is named.
fn within(directory: Option<&ReleasePath>) -> String {
    directory.map_or_else(
        || SOURCE.to_owned(),
        |directory| format!("{SOURCE}/{directory}"),
    )
}

/// The level of x86-64 the line compiles for, as Go names it in `GOAMD64`:
/// the psABI's level, `v3` of `x86-64-v3`.
fn go_level(line: &Line) -> &'static str {
    let word = line.baseline.word();
    word.strip_prefix("x86-64-").unwrap_or(word)
}

/// The release configuration of a Go project's C: what the go command gives
/// cgo's compiler where `CGO_CFLAGS` is unset (`go env CGO_CFLAGS`:
/// `-O2 -g`), but the `-g` the profile gives already. Setting the variable
/// replaces the go command's own, so the plan gives it back.
const CGO_RELEASE: &str = "-O2";

/// What every command of a Go build sees: whether it builds with cgo, and
/// where it does, the go command's own release flags and the C half of the
/// profile for its C, followed by `against`, the toolchain's root's words
/// ([`against_the_root`]); the line's level;
/// the modules from where they are laid, held by the release's `go.sum`
/// alone; its Go and no other; no person's settings; and its caches in the
/// build directory.
fn go_environment(go: &super::system::Go, line: &Line, against: &Rooted) -> Vec<(String, String)> {
    let mut environment = Vec::new();
    let cgo = if go.cgo() { "1" } else { "0" };
    environment.push(("CGO_ENABLED".to_owned(), cgo.to_owned()));
    if go.cgo() {
        let flags = line
            .profile
            .applied(Language::C, &super::profile::Changes::default());
        let mut compile = format!(
            "-march={} {CGO_RELEASE} {}{}",
            line.baseline.word(),
            joined(&flags, Phase::Compile),
            spoken(&against.compile)
        );
        environment.push((
            "CGO_CXXFLAGS".to_owned(),
            format!("{compile}{}", spoken(&against.cxx)),
        ));
        if let Some(definitions) = go.definitions() {
            for definition in &definitions.definitions {
                compile.push(' ');
                compile.push_str(definition.as_str());
            }
        }
        environment.push(("CGO_CFLAGS".to_owned(), compile));
        environment.push((
            "CGO_LDFLAGS".to_owned(),
            format!("{}{}", joined(&flags, Phase::Link), spoken(&against.link))
                .trim_start()
                .to_owned(),
        ));
    }
    environment.extend(
        [
            ("GOOS", "linux".to_owned()),
            ("GOARCH", "amd64".to_owned()),
            ("GOAMD64", go_level(line).to_owned()),
            ("GOTOOLCHAIN", "local".to_owned()),
            ("GOENV", "off".to_owned()),
            ("GOPROXY", format!("file://{MODULES}")),
            ("GOSUMDB", "off".to_owned()),
            ("GOPATH", format!("{BUILD}/go")),
            ("GOCACHE", format!("{BUILD}/go-cache")),
            ("GOFLAGS", "-modcacherw".to_owned()),
        ]
        .map(|(name, value)| (name.to_owned(), value)),
    );
    environment
}

/// The build tags `build`'s switches enable, as the go command takes them
/// (`-tags=a,b`): every enabled switch but `cgo`, which is
/// `CGO_ENABLED`'s; none where it enables none.
fn go_tags(build: &Build) -> Option<String> {
    let tags: Vec<&str> = build
        .switches()
        .iter()
        .filter(|switch| {
            matches!(switch.toggle(), Toggle::Enable(name, None)
                if name.as_str() != super::system::CGO)
        })
        .map(|switch| switch.toggle().name().as_str())
        .collect();
    (!tags.is_empty()).then(|| format!("-tags={}", tags.join(",")))
}

/// Each program built, with the profile's flags, the build tags and the
/// strings the link sets, into the release's `bin`; Go's record of each
/// captured and held.
fn go_steps(given: &Given<'_>, go: &super::system::Go) -> Vec<Step> {
    let directory = within(go.directory());
    let switches = given.recipe.build.switches();
    let variables: Vec<&str> = switches
        .iter()
        .filter(|switch| matches!(switch.toggle(), Toggle::Set(..)))
        .map(super::system::Switch::spelled)
        .collect();
    let mut asked: Vec<String> = vec!["go".to_owned(), "build".to_owned()];
    asked.extend(
        given
            .applied
            .iter()
            .filter(|(phase, _)| *phase == Phase::Go)
            .map(|(_, setting)| setting.clone()),
    );
    asked.push("-buildvcs=false".to_owned());
    asked.extend(go_tags(&given.recipe.build));
    if !variables.is_empty() {
        asked.push(format!("-ldflags={}", variables.join(" ")));
    }
    let mut steps: Vec<Step> = go
        .embedded()
        .iter()
        .map(|embedded| {
            let from = format!("{}/.", embedded.from);
            run(&directory, &["cp", "-R", &from, embedded.into.as_str()])
        })
        .collect();
    steps.extend(go.programs().iter().map(|program| {
        Step::Run {
            directory: directory.clone(),
            command: asked
                .iter()
                .cloned()
                .chain([
                    "-o".to_owned(),
                    format!("bin/{}", program.name),
                    program.package.to_string(),
                ])
                .collect(),
        }
    }));
    steps.push(Step::Capture {
        directory: directory.clone(),
        command: ["go", "version", "-m"]
            .map(str::to_owned)
            .into_iter()
            .chain(
                go.programs()
                    .iter()
                    .map(|program| format!("bin/{}", program.name)),
            )
            .collect(),
        into: given.record_path(),
    });
    let symbols = given
        .record
        .as_ref()
        .map_or(&[][..], |record| &record.symbols);
    steps.extend(
        go.programs()
            .iter()
            .zip(symbols)
            .map(|(program, into)| Step::Capture {
                directory: directory.clone(),
                command: vec![
                    "go".to_owned(),
                    "tool".to_owned(),
                    "nm".to_owned(),
                    format!("bin/{}", program.name),
                ],
                into: into.clone(),
            }),
    );
    steps.extend(given.hold());
    steps
}

/// A GN build generated with the release configuration and the switches,
/// GN's record of every argument captured and held, and ninja of the
/// targets.
fn gn_steps(given: &Given<'_>, gn: &super::system::Gn) -> Vec<Step> {
    let program = |tool: &super::system::Tool| format!("{SOURCE}/{}", tool.path);
    let mut steps = Vec::new();
    let arguments = GN_PLANNED
        .into_iter()
        .chain(given.switches.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    let generator = program(gn.gn());
    steps.push(run(
        SOURCE,
        &[
            &generator,
            "gen",
            super::system::GN_OUT,
            &format!("--args={arguments}"),
        ],
    ));
    steps.push(Step::Capture {
        directory: SOURCE.to_owned(),
        command: [
            generator.as_str(),
            "args",
            super::system::GN_OUT,
            "--list",
            "--json",
        ]
        .map(str::to_owned)
        .to_vec(),
        into: given.record_path(),
    });
    if let Some(linked) = given
        .record
        .as_ref()
        .and_then(|record| record.linked.as_ref())
    {
        steps.push(Step::Capture {
            directory: SOURCE.to_owned(),
            command: [
                generator.as_str(),
                "desc",
                super::system::GN_OUT,
                linked.label.as_str(),
                "ldflags",
            ]
            .map(str::to_owned)
            .to_vec(),
            into: linked.path.clone(),
        });
    }
    steps.extend(given.hold());
    let ninja = program(gn.ninja());
    let mut command = vec![ninja.as_str(), "-C", super::system::GN_OUT];
    command.extend(gn.targets().targets.iter().map(Word::as_str));
    steps.push(run(SOURCE, &command));
    steps
}

/// The kernel's configuration -- the fragments the line carries, then its
/// switches -- filled in by its own defaults, held to its switches, built
/// for the line's architecture, its modules installed under the layout's
/// prefix with their debug information stripped (`INSTALL_MOD_STRIP=1`,
/// `--strip-debug`: `scripts/Makefile.modinst:76-85@v7.3.10`; the BTF the
/// kernel's BPF reads is a section of its own, which stays), and its image
/// installed beside them, where systemd's kernel-install finds a kernel
/// (`/usr/lib/modules/<version>/vmlinuz`).
fn kernel(given: &Given<'_>, own: &Kernel) -> Vec<Step> {
    let compiler = given.recipe.compiler.kernel();
    let architecture = format!("ARCH={ARCHITECTURE}");
    let make = |targets: &[&str]| {
        let mut command = vec!["make", architecture.as_str(), compiler];
        command.extend(targets);
        run(SOURCE, &command)
    };
    let mut steps = vec![
        Step::Certificate {
            path: format!("{SOURCE}/{MODULE_CERTIFICATE}"),
        },
        Step::Configure {
            path: given.record_path(),
            fragments: own.fragments().to_vec(),
            lines: given
                .switches
                .iter()
                .map(|switch| (*switch).to_owned())
                .collect(),
        },
        make(&["olddefconfig"]),
    ];
    steps.extend(given.hold());
    steps.push(make(&[]));
    let modules = format!("{DESTINATION}{}", given.prefix());
    let path = format!("INSTALL_MOD_PATH={modules}");
    steps.push(make(&["modules_install", &path, "INSTALL_MOD_STRIP=1"]));
    steps.extend(tests_apart(own, &modules, given.recipe.version.as_str()));
    steps.push(Step::Install {
        from: format!("{SOURCE}/arch/x86/boot/bzImage"),
        to: format!("{modules}/lib/modules/{}/vmlinuz", given.recipe.version),
        mode: "0644".to_owned(),
    });
    steps
}

/// The modules only the tests load moved out of the tree `modules_install`
/// laid under `modules` for `version`, to [`TEST_MODULES`] beside it, and
/// the tree's indexes made again without them -- by `depmod` as the
/// kernel's own `scripts/depmod.sh@v7.3.10` runs it after an install -- so
/// that what an image lays names no module it does not hold. None for a
/// kernel whose modules the tests all share with the images.
fn tests_apart(own: &Kernel, modules: &str, version: &str) -> Vec<Step> {
    if own.test_modules().is_empty() {
        return Vec::new();
    }
    let tree = format!("{modules}/lib/modules/{version}");
    let apart = format!("{modules}/lib/{TEST_MODULES}/{version}/kernel");
    let mut parents = vec!["mkdir".to_owned(), "-p".to_owned()];
    parents.extend(own.test_modules().iter().map(|path| {
        let path = path.to_string();
        path.rsplit_once('/')
            .map_or_else(|| apart.clone(), |(parent, _)| format!("{apart}/{parent}"))
    }));
    let parents: Vec<&str> = parents.iter().map(String::as_str).collect();
    let mut steps = vec![run(&tree, &parents)];
    for path in own.test_modules() {
        steps.push(run(
            &tree,
            &["mv", &format!("kernel/{path}"), &format!("{apart}/{path}")],
        ));
    }
    steps.push(run(
        SOURCE,
        &["depmod", "-ae", "-F", "System.map", "-b", modules, version],
    ));
    steps
}

/// The kernel's user-space interface installed by its own Makefile, for
/// the line's architecture by the recipe's compiler, under the destination
/// and the prefix.
fn headers(given: &Given<'_>) -> Vec<Step> {
    vec![run(
        SOURCE,
        &[
            "make",
            &format!("ARCH={ARCHITECTURE}"),
            given.recipe.compiler.kernel(),
            "headers_install",
            &format!("INSTALL_HDR_PATH={DESTINATION}{}", given.prefix()),
        ],
    )]
}

/// What a build leaves to the plan: for one that installs nothing itself
/// (cargo's, Go's, GN's), each file it declares taken from where the build
/// left it, then each link made -- to it, as a link's target is there by
/// then; for one that installs itself, each file of the release it declares
/// and does not install (a `from`, relative to the release's top), after
/// the install, its links the install's own.
fn installed(recipe: &Recipe) -> Vec<Step> {
    let (directory, linked) = match &recipe.build {
        Build::Cargo(cargo) => (within(Some(cargo.directory())), true),
        Build::Go(go) => (within(go.directory()), true),
        Build::Gn(_) => (format!("{SOURCE}/{}", super::system::GN_OUT), true),
        _ => (SOURCE.to_owned(), false),
    };
    let files = recipe
        .outputs
        .all()
        .filter_map(|output| match &output.kind {
            Kind::File {
                mode,
                from: Some(from),
                ..
            } => Some(Step::Install {
                from: format!("{directory}/{from}"),
                to: format!("{DESTINATION}{}", output.path),
                mode: mode.to_string(),
            }),
            _ => None,
        });
    let links = recipe
        .outputs
        .all()
        .filter_map(|output| match &output.kind {
            Kind::Link { target } if linked => Some(Step::Link {
                path: format!("{DESTINATION}{}", output.path),
                target: target.to_string(),
            }),
            _ => None,
        });
    files.chain(links).collect()
}

#[cfg(test)]
mod tests {
    use super::{Placement, ROOT, RPATH_LINK, Step, placed, plan, quoted};
    use crate::effective::Format;
    use crate::profile::PROFILE;
    use crate::{LAYOUT, Line};

    /// A GN recipe of Chromium's form: one switch, one implied argument,
    /// its program installed from the build's directory and linked.
    const GN: &str = r#"
name: gnt
project: gnt
version: 1.0.0
tag: 1.0.0
released: 2026-12-17T23:40:56Z
licence:
  expression: BSD-3-Clause
  verified_in: [LICENSE:1]
source:
  url: https://example.org/gnt-1.0.0.tar.xz
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
  size: 1
  unsigned:
    reason: "a test's"
    announced: https://example.org/
watch:
  chromium: Stable
  fixes_in: point
build:
  gn:
    gn: {path: buildtools/linux64/gn, verified_in: [DEPS:1]}
    ninja: {path: third_party/ninja/ninja, verified_in: [DEPS:2]}
    targets: {targets: [chrome], verified_in: [BUILD.gn:3]}
    implied:
      - {argument: is_cfi, value: "true", verified_in: [a.gni:4]}
    linked:
      label: //chrome:chrome_initial
      flags: ["-Wl,--lto-O2"]
      verified_in: [chrome/BUILD.gn:6]
    switches:
      - disable: use_cups
        verified_in: [b.gni:5]
        reason: {row: M24.24}
profile:
  kept: "its project's official configuration"
outputs:
  runtime:
    - file: /usr/lib/gnt/gnt
      mode: "0755"
      from: chrome
    - link: /usr/bin/gnt
      target: ../lib/gnt/gnt
tag_tree:
  absent: "a test's: a release assembled from many repositories, as Chromium's, has no one tag's tree"
"#;

    /// An autotools recipe built from one library of another recipe.
    const LINKED: &str = r#"
name: linked
project: linked
version: 1.0.0
tag: v1.0.0
released: 2026-12-17T23:40:56Z
licence:
  expression: MIT
  verified_in: [COPYING:1]
source:
  url: https://example.org/linked-1.0.0.tar.gz
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
  size: 1
  unsigned:
    reason: "a test's"
    announced: https://example.org/
watch:
  listing: https://example.org/
  fixes_in: point
inputs:
  - link: termlib
    verified_in: [configure.ac:1]
build:
  autotools:
    switches: []
profile:
  kept: "its project's release"
  release:
    flags: [-O2]
    verified_in: [configure.ac:2]
outputs:
  runtime:
    - file: /usr/lib/liblinked.so.1
      mode: "0644"
tag_tree:
  absent: "a test's: its source is a name, no release's tree"
"#;

    /// Requirement: what a linked library needs in turn (its `DT_NEEDED`),
    /// which GNU ld never seeks along `-L`, is found: a `link` input and
    /// theirs in the line's libraries below the root the build is compiled
    /// against, named once by `-rpath-link`; a `run` input's library at its
    /// place, named by `-L` and by `-rpath-link` (brief readlinemagic:
    /// libreadline needs ncurses's libtinfow; the coordinator's ruling of
    /// 2027-01-01 on oneinputroot's lay, (a)). Technique: partition -- the
    /// input linked, the input run. Oracle: GNU ld's manual, `-rpath-link`.
    #[test]
    fn an_input_s_libraries_are_given_to_the_linker_for_what_they_need_too() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let linked_of = |text: &str| -> String {
            let recipe = crate::read("linked", text).expect("a recipe");
            (plan(&recipe, &line).environment.into_iter())
                .find(|(name, _)| name == "LDFLAGS")
                .map_or_else(String::new, |(_, value)| value)
        };
        let linked = linked_of(LINKED);
        assert!(
            linked.ends_with(&format!(" {RPATH_LINK}{ROOT}/usr/lib")),
            "{linked}"
        );
        assert!(!linked.contains("/inputs/"), "{linked}");
        let run = linked_of(&LINKED.replace("  - link: termlib", "  - run: termlib"));
        assert!(
            run.contains(" -L/inputs/termlib/usr/lib -Wl,-rpath-link,/inputs/termlib/usr/lib "),
            "{run}"
        );
        assert!(
            run.ends_with(&format!(" {RPATH_LINK}{ROOT}/usr/lib")),
            "{run}"
        );
    }

    /// Requirement: a GN build is generated by the release's own gn in
    /// `out/Release` with the official configuration, ninja as its executor
    /// and the switches; GN's record of every argument is captured, held to
    /// what is asked and implied, and named as the build's record; then the
    /// release's ninja builds the targets and the plan installs and links
    /// what the recipe declares from the build's directory -- with no
    /// compiler or flag of the line's in the environment, and no bytecode
    /// written by its Python; thin LTO's cache passed off; and where the
    /// recipe holds a target's link to flags, what GN gives that link
    /// captured and held with the record (brief chromiumbuild; its review,
    /// findings 3 and 4); and its variadic functions not held, as GN takes
    /// its own flags (roadmap M24.115; the review of clangvariadic,
    /// decision 2). Technique: one recipe of the kind, planned whole.
    /// Oracle: GN's `gn help gen`,
    /// `gn help args` (`--list --json`), `gn help desc` and ninja's `-C`.
    #[test]
    fn a_gn_build_is_generated_held_built_and_installed() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let recipe = crate::read("gnt", GN).expect("a recipe");
        let planned = plan(&recipe, &line);
        let names: Vec<&str> = planned
            .environment
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert!(names.contains(&"PYTHONDONTWRITEBYTECODE"));
        for owned in ["CC", "CXX", "CFLAGS", "LDFLAGS"] {
            assert!(!names.contains(&owned), "{owned}");
        }
        let words = |step: &Step| -> Vec<String> {
            match step {
                Step::Run { command, .. } | Step::Capture { command, .. } => command.clone(),
                Step::Install { from, to, .. } => vec![from.clone(), to.clone()],
                Step::Link { path, target } => vec![path.clone(), target.clone()],
                _ => Vec::new(),
            }
        };
        let steps: Vec<Vec<String>> = planned.steps.iter().map(words).collect();
        assert_eq!(
            steps[0],
            [
                "/source/buildtools/linux64/gn",
                "gen",
                "out/Release",
                "--args=is_official_build=true use_siso=false thin_lto_enable_cache=false \
                 use_cups=false"
            ]
        );
        assert_eq!(
            steps[1],
            [
                "/source/buildtools/linux64/gn",
                "args",
                "out/Release",
                "--list",
                "--json"
            ]
        );
        assert_eq!(
            steps[2],
            [
                "/source/buildtools/linux64/gn",
                "desc",
                "out/Release",
                "//chrome:chrome_initial",
                "ldflags"
            ]
        );
        assert!(
            matches!(&planned.steps[2], Step::Capture { into, .. } if into == "/effective/gn-ldflags")
        );
        let linked = super::Linked {
            path: "/effective/gn-ldflags".to_owned(),
            label: "//chrome:chrome_initial".to_owned(),
            flags: vec!["-Wl,--lto-O2".to_owned()],
        };
        assert!(
            matches!(&planned.steps[3], Step::Hold { linked: Some(held), .. } if *held == linked)
        );
        assert!(planned.steps[3].to_string().contains(
            ", and /effective/gn-ldflags, the flags GN gives //chrome:chrome_initial's link, to \
             taking -Wl,--lto-O2, and keep"
        ));
        assert_eq!(
            steps[4],
            [
                "/source/third_party/ninja/ninja",
                "-C",
                "out/Release",
                "chrome"
            ]
        );
        assert_eq!(
            steps[5],
            ["/source/out/Release/chrome", "/destination/usr/lib/gnt/gnt"]
        );
        assert_eq!(steps[6], ["/destination/usr/bin/gnt", "../lib/gnt/gnt"]);
        assert!(matches!(planned.steps[7], Step::SeparateDebug));
        assert_eq!(planned.steps.len(), 8);
        let record = planned.effective.expect("its record");
        assert_eq!(
            (record.path.as_str(), record.format),
            ("/effective/gn-arguments", Format::Gn)
        );
        assert!(record.log.is_none());
        assert_eq!(record.linked, Some(linked));
    }

    /// Requirement: the steps a placement completes its build with run
    /// after its install and before the debug information of what it
    /// ships is separated, in their order; and a placement without them is
    /// planned as before (brief rootutf8; its review, finding 3: the C
    /// library's locale is laid after its install, not after the
    /// separation; the interdiff review, finding 2). Every placement ships
    /// into the destination (brief toolchaindebian, item 3). Technique: one
    /// recipe planned with two such steps and without. Oracle: the plan
    /// without them, the two inserted before its last step.
    #[test]
    fn a_placement_s_completing_steps_follow_its_install() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let recipe = crate::read("gnt", GN).expect("a recipe");
        let completing = ["first", "second"].map(|name| Step::Run {
            directory: super::BUILD.to_owned(),
            command: vec![name.to_owned()],
        });
        let without = plan(&recipe, &line);
        let with = placed(
            &recipe,
            &line,
            &Placement {
                completing: &completing,
                ..Placement::IMAGE
            },
        );
        let mut expected = without.steps.clone();
        let separated = expected.pop();
        assert_eq!(separated, Some(Step::SeparateDebug));
        assert!(matches!(expected.last(), Some(Step::Link { .. })));
        expected.extend(completing.iter().cloned());
        expected.extend(separated);
        assert_eq!(with.steps, expected);
        assert_eq!(
            (with.environment, with.outputs),
            (without.environment, without.outputs)
        );
    }

    /// The tag tree of a recipe the tests below make of GN's head and a
    /// build of their own: none, its source a name.
    const NO_TREE: &str =
        "tag_tree:\n  absent: \"a test's: its source is a name, no release's tree\"\n";

    /// Verifies: REQ-BUILD-793. Technique: partition. Oracle: specification.
    ///
    /// A build that installs itself lays a file of its release it does not
    /// install as the plan's own step, after the build's install and before
    /// what it ships is held and its debug information separated, taken
    /// from the release's top;
    /// the links it declares are its install's, never the plan's
    /// (publicsuffixfile: libpsl's list, D-20261229-0227) -- the recipes
    /// page's table of a plan's steps by kind.
    #[test]
    fn a_file_of_the_release_an_install_does_not_lay_is_laid_after_it() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let text = GN
            .replace(
                "watch:\n  chromium: Stable\n",
                "watch:\n  github: example/mt\n",
            )
            .split("build:\n")
            .next()
            .expect("the recipe's head")
            .to_owned()
            + "build:\n  meson:\n    switches:\n      - set: builtin\n        value: \"true\"\n        \
               verified_in: [meson_options.txt:5-7]\n        reason: {row: M24.18}\nprofile:\n  \
               kept: \"its project's release\"\noutputs:\n  runtime:\n    - file: \
               /usr/lib/libmt.so.1\n      mode: \"0644\"\n    - link: /usr/lib/libmt.so\n      \
               target: libmt.so.1\n    - file: /usr/share/mt/list.dat\n      mode: \"0644\"\n      \
               from: list/list.dat\n      reason: {decision: D-20261229-0227}\n"
            + NO_TREE;
        let recipe = crate::read("gnt", &text).expect("a recipe");
        let planned = plan(&recipe, &line);
        let last: Vec<String> = planned.steps[planned.steps.len() - 4..]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            last,
            [
                "run in /source: meson install -C /build --no-rebuild --destdir /destination",
                "install /source/list/list.dat as /destination/usr/share/mt/list.dat 0644",
                "hold every program, library and object under /destination to debugging \
                 information that describes its code and to no variadic function LLVM compiled \
                 with a prologue that probes its stack in a loop",
                "separate the debug information of every ELF file under /destination",
            ]
        );
        assert!(
            !planned
                .steps
                .iter()
                .any(|step| matches!(step, Step::Link { .. })),
            "{:?}",
            planned.steps
        );
    }

    /// Verifies: REQ-BUILD-793. Technique: partition. Oracle: specification.
    ///
    /// A build that installs nothing itself -- cargo's, Go's -- has each
    /// file it declares laid from where the build left it, below the
    /// directory the build runs in, and each link made by the plan: the
    /// other side of the partition whose installing half
    /// `a_file_of_the_release_an_install_does_not_lay_is_laid_after_it`
    /// holds.
    #[test]
    fn a_build_that_installs_nothing_has_its_files_laid_and_linked_by_the_plan() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let head = GN
            .replace(
                "watch:\n  chromium: Stable\n",
                "watch:\n  github: example/mt\n",
            )
            .split("build:\n")
            .next()
            .expect("the recipe's head")
            .to_owned();
        let outputs = "profile:\n  kept: \"its project's release\"\noutputs:\n  runtime:\n    - \
                       file: /usr/bin/mt\n      mode: \"0755\"\n      from: out/mt\n    - link: \
                       /usr/bin/mtt\n      target: mt\n";
        for (build, from) in [
            ("cargo:\n  directory: crate\n", "/source/crate/out/mt"),
            (
                "go:\n  programs:\n    - package: ./cmd/mt\n      name: mt\n      verified_in: \
                 [Makefile:1]\n  switches:\n    - disable: cgo\n      verified_in: [Makefile:1]\n      \
                 reason: {upstream: [Makefile:1]}\n",
                "/source/out/mt",
            ),
        ] {
            let text = format!(
                "{head}build:\n  {}{outputs}{NO_TREE}",
                build.replace("\n  ", "\n    ")
            );
            let recipe = crate::read("gnt", &text)
                .unwrap_or_else(|refused| panic!("{text}: {}", atomos_error::said(&refused)));
            let planned = plan(&recipe, &line);
            let laid: Vec<String> = planned
                .steps
                .iter()
                .filter(|step| matches!(step, Step::Install { .. } | Step::Link { .. }))
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                laid,
                [
                    format!("install {from} as /destination/usr/bin/mt 0755"),
                    "link /destination/usr/bin/mtt -> mt".to_owned(),
                ],
                "{build}"
            );
        }
    }

    /// Verifies: REQ-BUILD-793. Technique: partition. Oracle: specification.
    ///
    /// A file without `from` where cargo builds, a reason on a file cargo
    /// leaves, and a file of the release without its reason where meson
    /// builds are each refused at the recipe, named by the file.
    #[test]
    fn a_from_or_a_reason_where_its_build_has_none_is_refused() {
        let head = GN
            .replace(
                "watch:\n  chromium: Stable\n",
                "watch:\n  github: example/mt\n",
            )
            .split("build:\n")
            .next()
            .expect("the recipe's head")
            .to_owned();
        let cargo = "build:\n  cargo:\n    directory: crate\n";
        let meson = "build:\n  meson:\n    switches:\n      - set: builtin\n        value: \
                     \"true\"\n        verified_in: [meson_options.txt:5-7]\n        reason: {row: \
                     M24.18}\n";
        let file = "profile:\n  kept: \"its project's release\"\noutputs:\n  runtime:\n    - \
                    file: /usr/share/mt/list.dat\n      mode: \"0644\"\n";
        for (build, more, says) in [
            (
                cargo,
                "",
                "/usr/share/mt/list.dat: a file says where the build leaves it (from) where \
                 cargo, go or gn builds, which install nothing themselves",
            ),
            (
                cargo,
                "      from: out/list.dat\n      reason: {row: M24.18}\n",
                "/usr/share/mt/list.dat: a file cargo, go or gn leaves is what the build makes \
                 and says no reason",
            ),
            (
                meson,
                "      from: list/list.dat\n",
                "/usr/share/mt/list.dat: a file of the release the build does not install says \
                 why it is laid (reason), as a switch says why it is set",
            ),
        ] {
            let text = format!("{head}{build}{file}{more}{NO_TREE}");
            let refused = crate::read("gnt", &text).expect_err(&text);
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{text}: {said}");
        }
    }

    /// Requirement: a GN recipe that holds no target's link to flags has
    /// no capture of what GN gives a link, and its hold holds none (the
    /// review of chromiumbuild, finding 4). Technique: the recipe above
    /// without its `linked`. Oracle: the plan of the recipe with it.
    #[test]
    fn a_gn_build_that_holds_no_link_captures_none() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let (head, rest) = GN.split_once("    linked:\n").expect("its link");
        let (_, tail) = rest.split_once("    switches:\n").expect("its switches");
        let unlinked =
            crate::read("gnt", &format!("{head}    switches:\n{tail}")).expect("a recipe");
        let planned = plan(&unlinked, &line);
        assert_eq!(planned.steps.len(), 7);
        assert!(matches!(planned.steps[1], Step::Capture { .. }));
        assert!(matches!(planned.steps[2], Step::Hold { linked: None, .. }));
        assert!(!planned.to_string().contains("gn-ldflags"));
        assert_eq!(planned.effective.and_then(|record| record.linked), None);
    }

    /// Requirement: a GN recipe changes no flag of the profile -- GN takes
    /// its compiler and flags from its build files, so a departure or a
    /// constraint would be a tuning row that does nothing -- and its
    /// release departs only by a measured switch (brief chromiumbuild).
    /// Technique: the recipe above with each of the profile's two kinds of
    /// change, and the same recipe built as the kernel is, which is refused
    /// for the kernel's own reason. Oracle: the profile's own rule that a
    /// departure reaches the compile line (`profile.rs`), which neither a
    /// GN build nor the kernel's has.
    /// Requirement: a recipe whose address is refused is placed -- its file,
    /// its line -- and says no part of what the address holds that may be
    /// a secret. Technique: an address atomos-uri cannot read, with a user,
    /// a password and a token. Oracle: the coordinator's ruling of
    /// 2026-12-30 (the person still finds the place).
    #[test]
    fn a_refused_address_is_placed_and_says_no_secret() {
        let text = GN.replace(
            "url: https://example.org/gnt-1.0.0.tar.xz",
            "url: https://ada:hunter2@exa mple.org/gnt.tar.xz?key=tok3n",
        );
        let said = atomos_error::said(&crate::read("gnt", &text).expect_err("refused"));
        assert!(
            said.starts_with("gnt: ") && said.contains("line 11, column"),
            "{said}"
        );
        for secret in ["ada", "hunter2", "mple", "tok3n"] {
            assert!(!said.contains(secret), "{secret} in {said}");
        }
    }

    #[test]
    fn a_gn_recipe_changes_no_flag_of_the_profile() {
        for change in [
            "  departures:\n    - remove: -O2\n      add: -O3\n      measurement: 468\n",
            "  constraints:\n    - remove: -fstack-clash-protection\n      verified_in: [a:1]\n",
        ] {
            let text = GN.replace(
                "profile:\n  kept: \"its project's official configuration\"\n",
                &format!("profile:\n{change}"),
            );
            let refused = crate::read("gnt", &text).expect_err(change);
            assert!(
                atomos_error::said(&refused).contains("a gn build takes its compiler"),
                "{}",
                atomos_error::said(&refused)
            );
            let (head, rest) = text.split_once("  gn:\n").expect("the gn build");
            let (_, tail) = rest.split_once("profile:\n").expect("the profile");
            let kernel = format!(
                "{head}  kernel:\n    fragments:\n      - file: a.config\n        sha256: {}\n    \
                 switches: []\nprofile:\n{tail}",
                "0".repeat(64)
            );
            let refused = crate::read("gnt", &kernel).expect_err(change);
            assert!(
                atomos_error::said(&refused).contains("the kernel is built by its own"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// A meson recipe that runs the line's ninja, as every meson recipe of
    /// the line does.
    const MESON: &str = r#"
name: mt
project: mt
version: 1.0.0
tag: 1.0.0
released: 2026-12-17T23:40:56Z
licence:
  expression: MIT
  verified_in: [COPYING:1]
source:
  url: https://example.org/mt-1.0.0.tar.xz
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
  size: 1
  unsigned:
    reason: "a test's"
    announced: https://example.org/
watch:
  github: example/mt
  fixes_in: series
build:
  meson: {}
inputs:
  - run: ninja
    verified_in: [meson.build:1]
profile:
  kept: "its project's release"
outputs:
  runtime: []
  development:
    - file: /usr/include/mt.h
      mode: "0644"
tag_tree:
  absent: "a test's: its source is a name, no release's tree"
"#;

    /// Requirement: a meson build is told the line's ninja by `NINJA`, at
    /// the place its input is laid, and a build of another kind is told
    /// none (the coordinator, 2026-12-30 16:50; roadmap M15.122).
    /// Technique: one recipe of the kind, and the GN one beside it. Oracle:
    /// meson's own variable (`mesonbuild/environment.py:166` of meson
    /// 1.7.0) and the inputs' places (`/inputs/<recipe>`).
    #[test]
    fn a_meson_build_is_told_the_line_s_ninja() {
        let line = Line {
            baseline: atomos_hardware::level::BASELINE,
            profile: PROFILE,
            layout: LAYOUT,
            resources: "/usr/lib/clang/23",
        };
        let told = |name: &str, text: &str| -> Vec<String> {
            let recipe = crate::read(name, text).expect("a recipe");
            (plan(&recipe, &line).environment.into_iter())
                .filter(|(variable, _)| variable == "NINJA")
                .map(|(_, value)| value)
                .collect()
        };
        assert_eq!(told("mt", MESON), ["/inputs/ninja/usr/bin/ninja"]);
        assert_eq!(told("gnt", GN), Vec::<String>::new());
    }

    /// Verifies: REQ-BUILD-789. Technique: partition. Oracle: specification.
    ///
    /// A kernel's configuration step says each fragment it writes, in the
    /// order it writes them, by its file and its digest, then the switches'
    /// lines, one a line (brief kernelownconfig).
    #[test]
    fn a_kernel_s_configuration_step_says_its_fragments_in_their_order() {
        let fragment = |file: &str, byte: u8| crate::system::Fragment {
            file: crate::value::Word::try_from(file.to_owned()).expect("a word"),
            sha256: crate::value::Sha256::of(&[byte]),
        };
        let step = Step::Configure {
            path: "/source/.config".to_owned(),
            fragments: vec![fragment("b.config", 2), fragment("a.config", 1)],
            lines: vec!["CONFIG_A=y".to_owned(), "# CONFIG_B is not set".to_owned()],
        };
        assert_eq!(
            step.to_string(),
            format!(
                "write /source/.config: the line's fragments b.config (sha256 {}), a.config \
                 (sha256 {}), then:\n    CONFIG_A=y\n    # CONFIG_B is not set",
                crate::value::Sha256::of(&[2]),
                crate::value::Sha256::of(&[1])
            )
        );
    }

    /// Requirement: a plan's command, as printed, is the command a POSIX
    /// shell runs: each word read back as itself. Technique: equivalence
    /// partitioning -- a plain word, one with a shell's characters, an empty
    /// one, one with a single quote. Oracle: POSIX's quoting rules (XCU
    /// 2.2.2, single quotes).
    #[test]
    fn a_plan_s_word_is_printed_as_a_shell_reads_it_back() {
        assert_eq!(
            quoted("-Wl,--version-script=/source/a.map"),
            "-Wl,--version-script=/source/a.map"
        );
        assert_eq!(
            quoted("source.crates-io.replace-with=\"unpacked\""),
            "'source.crates-io.replace-with=\"unpacked\"'"
        );
        assert_eq!(quoted("a b"), "'a b'");
        assert_eq!(quoted(""), "''");
        assert_eq!(quoted("it's"), "'it'\\''s'");
    }
}
