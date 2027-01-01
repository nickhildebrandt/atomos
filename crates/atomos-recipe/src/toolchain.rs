// SPDX-License-Identifier: Apache-2.0

//! The base's toolchain: Linux's headers, GNU binutils, GCC and the GNU C
//! library, built from their releases in the Debian build environment, and
//! the runtime of the LLVM release the line pins -- compiler-rt, libunwind
//! as `libgcc_s.so.1`, libc++ -- as the root every other recipe of the line
//! is compiled against (decision 0300; roadmap M24.5; the owner,
//! D-20261224-0205, D-20261227-0946).
//!
//! The toolchain is a recipe of its own kind: the line's
//! (`atomos-base-line`'s `data/toolchain.yaml`) names
//! its environment -- the Debian stable packages it runs on, and what of
//! them its releases ask for at least -- the compiler that builds its tools,
//! the official LLVM release fetched finished (D-20261224-0014), and its
//! passes, each a recipe of the line built in one of three places. Its
//! [`Toolchain::key`] keys the toolchain in the line's run
//! (`atomos_engine::line`, M24.4), whose artefact is every other recipe's
//! environment ([`super::key::Environment`]): a changed environment,
//! compiler, pass, switch, source, baseline or profile rebuilds the whole
//! line, and nothing else.
//!
//! ## The passes
//!
//! The environment gives tools and nothing else: no header, library or
//! start file of it reaches what the line ships. So the passes build for a
//! root of their own, as GCC's installation manual and glibc's own
//! `scripts/build-many-glibcs.py` build a C library and the compiler that
//! needs it:
//!
//! 1. **The tools** ([`Place::Tools`], under [`TOOLS`]): binutils, then a
//!    GCC without a C library, then -- once the C library is in the
//!    sysroot -- the whole GCC, each built by the official Clang for the
//!    build machine as a cross toolchain for [`TARGET`].
//! 2. **The sysroot** ([`Place::Sysroot`], under [`SYSROOT`]): the kernel's
//!    headers and a first C library, built by the first GCC, which the
//!    whole GCC's runtime libraries are compiled and linked against.
//! 3. **The destination** ([`Place::Destination`], under
//!    [`super::plan::DESTINATION`]): the headers, the C library built again
//!    by the whole GCC, as glibc's own tooling builds the C library it tests,
//!    with C.UTF-8 compiled by its own `localedef` ([`Pass::locale`]), and
//!    the runtime every program links -- what the line ships and every
//!    later recipe is compiled against (`--sysroot`). No image carries a
//!    compiler: GCC's programs stay tools.
//!
//! The runtime is the LLVM release's own, built from its source by the
//! official Clang in `CMake` passes into the destination, each compiled for
//! [`TARGET`] against the root alone and linked by the root's link line
//! ([`Toolchain::link`]): LLD, and compiler-rt from the resource directory
//! the root itself holds ([`RESOURCES`]) -- never the official archive's,
//! which the target's name keeps out of the compiler's search, and no file
//! of any GCC. Its first pass builds compiler-rt's builtins and start files
//! before anything can be linked ([`Pass::links`]); the next build
//! `libgcc_s.so.1` (llvm-libgcc) and the C++ library on them; the last
//! builds nothing and lays the compiler's own headers beside the runtime,
//! from the release's top ([`Pass::directory`], [`Pass::components`]), so
//! that a compile and a link against the root go in one command.
//!
//! The build machine is named [`BUILD`], never by the host's own name. The
//! tools run on it and make code for [`TARGET`]; everything for the sysroot
//! and the destination is built for [`TARGET`] as its host, so configure
//! never runs a program it built for the line, and a cross compiler searches
//! only its sysroot (`--with-sysroot`): no header, library or program of the
//! environment reaches what the line ships.
//!
//! A configuration of GCC for the root it runs in is what GCC's own
//! three-stage bootstrap needs; this one targets the line's root, which
//! the environment is not, and GCC's manual builds such a compiler without
//! a bootstrap (`gcc/doc/install.texi`, "Building a cross compiler").
//!
//! The toolchain sets no processor level and no build profile of its own:
//! GCC's default level is the line's `baseline`, taken by the option its
//! recipe names ([`super::system::LevelOption`]), and the sysroot's and the
//! destination's passes take the line's compile line, as every recipe does.

use atomos_cryptography::digest::Framed;
use serde::Deserialize;

use super::key::{self, Digest};
use super::outputs::{Kind, Outputs};
use super::plan::{self, Machines, Placement, Plan, Root, Step};
use super::proof;
use super::reason::Reason;
use super::source::Source;
use super::system::{Build, ReleasePath, Switch, Targets, Unbuildable, Written};
use super::value::{Citations, Name, Version, Word};
use super::{Line, Recipe, Refused};

/// The machine the line's code runs on, by its GNU name: the toolchain's
/// target, and the host of everything the sysroot's and the destination's
/// passes make.
pub const TARGET: &str = "x86_64-pc-linux-gnu";

/// The build machine's GNU name in every pass: a name of no distribution,
/// so that no pass is native and none takes the environment's own files.
pub const BUILD: &str = "x86_64-build-linux-gnu";

/// Where the tools are installed, outside every image.
pub const TOOLS: &str = "/tools";

/// Where the first C library and the kernel's headers are laid for the
/// passes that build against them.
pub const SYSROOT: &str = "/sysroot";

/// Where the official LLVM release is laid in every pass.
pub const LLVM: &str = "/opt/llvm";

/// Where in the root its compiler's runtime lies -- compiler-rt's builtins
/// and start files, which every link against the root takes
/// (`--rtlib=compiler-rt`) -- as the resource directory of a Clang of the
/// line's release laid in the root's prefix would be: `lib/clang/` and its
/// major version, below `/usr`. The first runtime pass installs there
/// (compiler-rt's `COMPILER_RT_INSTALL_PATH`).
pub const RESOURCES: &str = "/usr/lib/clang";

/// The unwinder every link against the root takes: `libgcc_s.so.1`, which
/// the root's runtime gives (llvm-libgcc), as GCC's driver links it.
pub const UNWINDER: &str = "--unwindlib=libgcc";

/// The C++ library every C++ program built against the root takes: the
/// root's libc++, compiled against and linked.
pub const CXX: &str = "-stdlib=libc++";

/// Where a C++ compile against the root finds libc++'s headers: named, as
/// the official archive's own, which its Clang would search first, are
/// not the root's.
pub const CXX_HEADERS: &str = "-stdlib++-isystem";

/// The programs every pass runs: the tools first, then LLVM's, then the
/// environment's.
pub const PATH: &str = "/tools/bin:/opt/llvm/bin:/usr/bin";

/// The link line, after the profile's, for what the official Clang links
/// against the root laid at `root`, whose compiler's runtime lies at
/// `resources` in it ([`Toolchain::link`], [`crate::Line::resources`]):
/// LLD, the official Clang's own linker, and compiler-rt as every link's
/// runtime, from the root's resource directory -- so that neither the
/// official archive's runtime nor a file of any GCC is linked.
#[must_use]
pub fn linked_against(root: &str, resources: &str) -> Vec<String> {
    vec![
        "-fuse-ld=lld".to_owned(),
        "--rtlib=compiler-rt".to_owned(),
        format!("-resource-dir={root}{resources}"),
    ]
}

/// The C++ line, after the line's compile line, for C++ the official Clang
/// compiles against the root laid at `root` ([`Toolchain::cxx`]): libc++
/// ([`CXX`]) from the root's headers ([`CXX_HEADERS`]).
#[must_use]
pub fn compiled_against(root: &str) -> Vec<String> {
    vec![
        CXX.to_owned(),
        CXX_HEADERS.to_owned(),
        format!("{root}/usr/include/c++/v1"),
    ]
}

/// The sysroot's links, laid before any pass: the line's one library
/// directory under the names the C library's merged layout and x86-64's ABI
/// give it -- `/lib`, and the loader at `/lib64/ld-linux-x86-64.so.2`
/// (`gcc/config/i386/linux64.h:31`).
pub const SYSROOT_LINKS: [(&str, &str); 2] =
    [("/sysroot/lib", "usr/lib"), ("/sysroot/lib64", "usr/lib")];

/// The destination's links, laid before its passes: the merged layout, and
/// the line's one library directory where a tool names x86-64's multilib
/// directory: Clang's driver looks for the C library's start files in
/// `lib/../lib64` and `usr/lib/../lib64` (the runtime's link maps), and
/// glibc puts `ldconfig` in `/sbin` whatever its switches say
/// (`sysdeps/gnu/configure.ac:24`). Through the links they lie in
/// `/usr/lib` and `/usr/sbin`, and the line's image lays the same links.
pub const DESTINATION_LINKS: [(&str, &str); 4] = [
    ("/destination/lib", "usr/lib"),
    ("/destination/lib64", "usr/lib"),
    ("/destination/sbin", "usr/sbin"),
    ("/destination/usr/lib64", "lib"),
];

/// The proof that the destination is a root a program is built against and
/// runs in: a C and a C++ program, each built by the official Clang against
/// the destination alone and run under the destination's loader -- the C
/// one cancels a thread and walks its stack back, which glibc does through
/// `libgcc_s.so.1`, the C++ one throws through libc++ and that unwinder,
/// leaves a thread by `pthread_exit`, cancels one that sleeps, and finds
/// the unwinder one object under both its names -- and their breakers, a
/// C program that runs both again without `libgcc_s.so.1` and without the
/// unwinder, and holds each to failing as it should. Each with its
/// compiler, and whether it is the breakers', which run last and are handed
/// the root's libraries, its loader and the two probes.
const PROBES: [(&str, proof::Language, &str, bool); 3] = [
    (
        "probe.c",
        proof::Language::C,
        include_str!("../data/probe/probe.c"),
        false,
    ),
    (
        "probe.cpp",
        proof::Language::Cxx,
        include_str!("../data/probe/probe.cpp"),
        false,
    ),
    (
        "breaker.c",
        proof::Language::C,
        include_str!("../data/probe/breaker.c"),
        true,
    ),
];

/// The toolchain `text`, held to `recipes`: every pass names one of them,
/// of a kind a pass builds, with switches its build spells.
///
/// # Errors
///
/// [`Refused::Read`] where the text is no toolchain, at its line and
/// column; [`Refused::Toolchain`] where a pass cannot be planned.
pub fn read(text: &str, recipes: &[Recipe]) -> Result<Toolchain, Refused> {
    let toolchain: Toolchain = atomos_yaml::read(text).map_err(|cause| Refused::Read {
        name: "toolchain".to_owned(),
        cause: Box::new(cause),
    })?;
    toolchain.passes(recipes).map_err(Refused::Toolchain)?;
    Ok(toolchain)
}

/// The toolchain: its environment, its compiler and its passes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// What every pass runs on.
    pub environment: Environment,
    /// What builds its tools.
    pub compiler: Compiler,
    /// The passes, in the order they are built.
    pub passes: Vec<Pass>,
}

/// The Debian stable environment the passes run on (D-20261224-0205): the
/// packages it is laid with, by the bootstrapper of Debian environments,
/// and what the releases ask of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    /// The packages laid besides Debian's required set: tools, and the
    /// development files the official Clang compiles the tools against --
    /// never against the line's root.
    pub packages: Vec<Word>,
    /// The packages of Debian's required set a release names: every
    /// environment is laid with that set, so a requirement may name one.
    pub required: Vec<Word>,
    /// What each release's own installation notes ask of a tool at least.
    pub requires: Vec<Requirement>,
}

/// A tool a release asks for at least a version of, and the environment's
/// package that brings it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    /// The tool, as the release names it.
    pub tool: Word,
    /// The environment's package that brings it.
    pub package: Word,
    /// The least version the release asks for.
    pub at_least: Word,
    /// The recipe whose release asks it.
    pub recipe: Name,
    /// Where the release's installation notes say it.
    pub verified_in: Citations,
}

/// The compiler that builds the tools and the root's runtime: a release
/// fetched finished.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compiler {
    /// Its project.
    pub name: Name,
    /// Its release.
    pub version: Version,
    /// What its compiler and its linker write into the `.comment` section
    /// of every file they make, which the leak check takes as the line's
    /// own (`atomos_engine::contamination`).
    pub comments: Vec<String>,
    /// Its archive, pinned and authenticated, unpacked into [`LLVM`].
    pub source: Source,
}

/// Where a pass installs what it builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// The tools, for the build machine, under [`TOOLS`].
    Tools,
    /// The first C library and the kernel's headers, under [`SYSROOT`].
    Sysroot,
    /// What the line ships and builds against, into the destination.
    Destination,
}

/// One pass: a recipe of the line built for a place.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pass {
    /// The recipe.
    pub recipe: Name,
    /// Where it goes.
    pub place: Place,
    /// Why the pass is needed: what of the line would lack without it.
    pub because: String,
    /// Whether the recipe's own switches are passed (a first GCC, built
    /// before any C library, takes its own set).
    #[serde(default = "own")]
    pub own: bool,
    /// The pass's switches, after the recipe's own: spelled and held by
    /// its recipe's build ([`Toolchain::passes`]).
    #[serde(default)]
    pub switches: Vec<Written>,
    /// The targets it makes, where they are not the Makefile's default.
    #[serde(default)]
    pub make: Option<Targets>,
    /// The targets it installs by, where they are not `install`.
    #[serde(default)]
    pub install: Option<Targets>,
    /// Whether a program can be linked against the root when a `CMake` pass
    /// is configured: not before the root's start files are built, which
    /// the first pass of the runtime builds itself; its configuration's
    /// checks then compile and never link.
    #[serde(default = "own")]
    pub links: bool,
    /// The release's directory a `CMake` pass is configured from, where it
    /// is not its recipe's: the LLVM project's top for the compiler's own
    /// headers, its runtimes' for the runtime.
    #[serde(default)]
    pub directory: Option<ReleasePath>,
    /// The install components of a `CMake` pass that builds nothing: its
    /// configuration's install rules lay their files from the release, one
    /// component at a time, and nothing is compiled -- the compiler's own
    /// headers, which its release installs as such components.
    #[serde(default)]
    pub components: Vec<Word>,
    /// Whether a `CMake` pass compiles C++ against the root's libc++
    /// ([`Toolchain::cxx`]), as a configuration's checks of the C++
    /// library do: only once a pass has laid it.
    #[serde(default)]
    pub cxx: bool,
    /// The locale the C library's pass into the destination compiles into
    /// the root after its install, which its install lays none of.
    #[serde(default)]
    pub locale: Option<Locale>,
}

fn own() -> bool {
    true
}

/// A locale the C library's pass compiles into the root after its install,
/// by the library's own make target for its locales as files
/// (`localedata/install-locale-files`, glibc's `INSTALL`): the program
/// `localedef` of the pass's own build, run by the build's own loader,
/// from the release's `localedata`, into `/usr/lib/locale` under the
/// destination. The target compiles every locale its list names; the
/// step names the one ([`LocaleName::supported`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Locale {
    /// Which locale.
    pub name: LocaleName,
    /// Where the release says the target and the locale.
    pub verified_in: Citations,
    /// Why the root carries it.
    pub reason: Reason,
}

/// The locales the root carries: C.UTF-8 alone, the locale every build's
/// sandbox and every image's services name (`LC_ALL`, `LANG`), which the
/// C library builds in none of (glibc's `NEWS` of 2.35: "The locale is not
/// built into glibc, and must be installed"). A language is an image's
/// matter, never the root's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum LocaleName {
    /// C.UTF-8: the C locale's rules with UTF-8 as its character set.
    #[serde(rename = "C.UTF-8")]
    CUtf8,
}

impl LocaleName {
    /// Every locale the root may carry.
    pub const ALL: [Self; 1] = [Self::CUtf8];

    /// The locale and its character set, as the C library's list of the
    /// locales it builds names them (`localedata/SUPPORTED`) and its
    /// Makefile reads them (`SUPPORTED-LOCALES`).
    #[must_use]
    pub fn supported(self) -> &'static str {
        match self {
            Self::CUtf8 => "C.UTF-8/UTF-8",
        }
    }

    /// The directory the locale is laid as in the root: below the C
    /// library's locale directory (`/usr/lib/locale`, its library
    /// directory's `locale`), under the name `localedef` gives it, the
    /// character set's normalised (`utf8`), where `setlocale` looks for it.
    #[must_use]
    pub fn laid(self) -> &'static str {
        match self {
            Self::CUtf8 => "/usr/lib/locale/C.utf8",
        }
    }
}

impl Pass {
    /// The first of what only a `CMake` pass takes that it names: a root
    /// that links nothing yet, a directory of its own, install components,
    /// the root's C++ library; none where it names none.
    fn cmake_s_own(&self) -> Option<&'static str> {
        [
            (!self.links, "a root that links nothing yet"),
            (self.directory.is_some(), "a directory of its own"),
            (!self.components.is_empty(), "install components"),
            (self.cxx, "the root's C++ library"),
        ]
        .into_iter()
        .find_map(|(named, what)| named.then_some(what))
    }
}

atomos_error::error! {
    /// Why the toolchain cannot be planned with the line's recipes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unplanned {
        /// A pass names no recipe of the line.
        #[error("pass {pass} builds {recipe}, which is no recipe of the line")]
        Unknown {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// The name it gives.
            recipe: String,
        },
        /// A pass of a recipe that no pass of the toolchain can build: only the
        /// GNU build and the kernel's headers are bootstrapped, and a `CMake`
        /// build is the root's runtime's.
        #[error(
            "pass {pass} builds {recipe}, a {build} build: a pass is an autotools or headers build, \
             or a cmake build into the destination"
        )]
        Kind {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// The recipe.
            recipe: String,
            /// Its build's kind.
            build: &'static str,
        },
        /// A pass of the kernel's headers that names targets, leaves its
        /// recipe's own out, or is for the tools.
        #[error(
            "pass {pass} installs the kernel's headers, which take no targets, are built whole, and \
             are for the sysroot or the destination"
        )]
        Headers {
            /// The pass's place in the order, from 1.
            pass: usize,
        },
        /// A pass whose recipe declares inputs: a pass is built from the
        /// passes before it and the environment, and the toolchain's key holds
        /// no input's artefact.
        #[error(
            "pass {pass} builds {recipe}, which declares inputs: a pass is built from the passes \
             before it, never from another recipe's artefact"
        )]
        Inputs {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// The recipe named.
            recipe: String,
        },
        /// A `CMake` pass for the tools or the sysroot: the runtime's passes are
        /// built against the root, into it.
        #[error(
            "pass {pass} builds {recipe}, a cmake build, for the {place}: a cmake pass is built \
             against the root, into the destination"
        )]
        Unrooted {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// The recipe.
            recipe: String,
            /// The place it names.
            place: &'static str,
        },
        /// A pass that says what only a `CMake` pass takes -- a root that links
        /// nothing yet, a directory of its own, install components, the root's
        /// C++ library -- of a build that is not `CMake`'s.
        #[error("pass {pass} names {what}, which only a cmake pass takes")]
        NotCmake {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// What it names.
            what: &'static str,
        },
        /// A `CMake` pass that names make's targets, which `CMake`'s own build
        /// and install do not take.
        #[error("pass {pass} names make's targets, which a cmake pass does not take")]
        CmakeTargets {
            /// The pass's place in the order, from 1.
            pass: usize,
        },
        /// A pass that lays a locale but is not the C library's last pass into
        /// the destination: an autotools build apart from its source, by its
        /// Makefile's default targets, whose make target lays it, of a recipe
        /// whose outputs ship the locale's directory.
        #[error(
            "pass {pass} lays the locale {laid}, which only its recipe's last pass into the \
             destination lays, an autotools build apart by its default targets, of a recipe that \
             ships it"
        )]
        LocaleMisplaced {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// The directory the locale is laid as.
            laid: &'static str,
        },
        /// A recipe that ships a locale no pass of it lays.
        #[error("{recipe} ships the locale {laid}, which no pass of it lays")]
        LocaleUnlaid {
            /// The recipe.
            recipe: String,
            /// The directory it ships.
            laid: &'static str,
        },
        /// A switch of the pass that its recipe's build does not take.
        #[error("pass {pass} has a switch its recipe's build does not take")]
        Switch {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// What the build says of it.
            #[source]
            cause: Unbuildable,
        },
        /// A pass that says no reason.
        #[error("pass {pass} says no reason: why it is needed is part of the toolchain")]
        Unreasoned {
            /// The pass's place in the order, from 1.
            pass: usize,
        },
        /// A requirement of the environment on a recipe the toolchain builds
        /// in no pass.
        #[error("{tool} is required by {recipe}, which no pass builds")]
        Unrequired {
            /// The tool.
            tool: String,
            /// The recipe named.
            recipe: String,
        },
        /// A requirement on a package the environment is not laid with.
        #[error(
            "{tool} is required in the package {package}, which is neither of the environment's \
             packages nor of Debian's required set it names"
        )]
        Unlaid {
            /// The tool.
            tool: String,
            /// The package named.
            package: String,
        },
        /// No pass places what the line ships.
        #[error("no pass builds into the destination: the toolchain makes nothing the line ships")]
        NothingShipped,
    }
}

impl Toolchain {
    /// Each pass with its recipe from `recipes`, held to what a pass can
    /// be, and the environment's requirements held to the passes and the
    /// packages.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], for the first pass that names no recipe of `recipes`,
    /// one of a kind no pass builds, a `CMake` pass not into the destination
    /// or with make's targets, what only a `CMake` pass takes named by
    /// another, one whose recipe declares inputs, one that lays a locale
    /// and is not its recipe's last pass into the destination by an
    /// autotools build apart from its source and its Makefile's default
    /// targets, of a recipe that ships the locale, or one without its
    /// reason; a requirement of a recipe no pass builds or of a package the
    /// environment lacks; when none builds into the destination; or for a
    /// recipe that ships a locale no pass of it lays.
    pub fn passes<'a>(&'a self, recipes: &'a [Recipe]) -> Result<Vec<Planned<'a>>, Unplanned> {
        let mut passes = Vec::with_capacity(self.passes.len());
        for (index, pass) in self.passes.iter().enumerate() {
            let number = index + 1;
            let recipe = recipes
                .iter()
                .find(|recipe| recipe.name == pass.recipe)
                .ok_or_else(|| Unplanned::Unknown {
                    pass: number,
                    recipe: pass.recipe.to_string(),
                })?;
            if !matches!(
                recipe.build,
                Build::Autotools(_) | Build::Headers(_) | Build::Cmake(_)
            ) {
                return Err(Unplanned::Kind {
                    pass: number,
                    recipe: recipe.name.to_string(),
                    build: recipe.build.kind(),
                });
            }
            let cmake = matches!(recipe.build, Build::Cmake(_));
            if cmake && pass.place != Place::Destination {
                return Err(Unplanned::Unrooted {
                    pass: number,
                    recipe: recipe.name.to_string(),
                    place: pass.place.word(),
                });
            }
            if let Some(what) = pass.cmake_s_own().filter(|_| !cmake) {
                return Err(Unplanned::NotCmake { pass: number, what });
            }
            if cmake && (pass.make.is_some() || pass.install.is_some()) {
                return Err(Unplanned::CmakeTargets { pass: number });
            }
            if recipe.inputs.iter().next().is_some() {
                return Err(Unplanned::Inputs {
                    pass: number,
                    recipe: recipe.name.to_string(),
                });
            }
            // The kernel's headers are installed, never configured or made:
            // a pass of them names no targets, keeps its recipe whole, and
            // is for the sysroot or the destination, never the tools.
            if matches!(recipe.build, Build::Headers(_))
                && (pass.make.is_some()
                    || pass.install.is_some()
                    || !pass.own
                    || !pass.switches.is_empty()
                    || pass.place == Place::Tools)
            {
                return Err(Unplanned::Headers { pass: number });
            }
            self.held_locale(index, recipe)?;
            if pass.because.trim().is_empty() {
                return Err(Unplanned::Unreasoned { pass: number });
            }
            let mut switches = Vec::with_capacity(pass.switches.len());
            for written in &pass.switches {
                switches.push(recipe.build.planned(written.clone()).map_err(|cause| {
                    Unplanned::Switch {
                        pass: number,
                        cause,
                    }
                })?);
            }
            passes.push(Planned {
                pass,
                recipe,
                switches,
            });
        }
        for requirement in &self.environment.requires {
            if !self
                .passes
                .iter()
                .any(|pass| pass.recipe == requirement.recipe)
            {
                return Err(Unplanned::Unrequired {
                    tool: requirement.tool.to_string(),
                    recipe: requirement.recipe.to_string(),
                });
            }
            if !(self.environment.packages.contains(&requirement.package)
                || self.environment.required.contains(&requirement.package))
            {
                return Err(Unplanned::Unlaid {
                    tool: requirement.tool.to_string(),
                    package: requirement.package.to_string(),
                });
            }
        }
        if !self
            .passes
            .iter()
            .any(|pass| pass.place == Place::Destination)
        {
            return Err(Unplanned::NothingShipped);
        }
        laid_locales(&passes)?;
        Ok(passes)
    }

    /// Every pass's plan, in order, each with its title (`binutils, tools:
    /// <why>`), after the sysroot's links ([`SYSROOT_LINKS`]) and before the
    /// proof that the destination is a root: a C and a C++ program built by
    /// the official Clang against it and run under its loader.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn plan(&self, recipes: &[Recipe], line: &Line) -> Result<Vec<(String, Plan)>, Unplanned> {
        let passes = self.passes(recipes)?;
        let rooted = self.link(plan::DESTINATION);
        let cxx = self.cxx(plan::DESTINATION);
        let mut plans = vec![("sysroot".to_owned(), sysroot())];
        for (planned, plan) in passes.iter().zip(placed(&passes, line, (&rooted, &cxx))) {
            let Planned { pass, recipe, .. } = planned;
            plans.push((
                format!("{}, {}: {}", recipe.name, pass.place.word(), pass.because),
                plan,
            ));
        }
        plans.push(("probe".to_owned(), probed(line, (&rooted, &cxx))));
        Ok(plans)
    }

    /// The pass at `index`, of `recipe`, held to what a pass that lays a
    /// locale is: the C library's own make target lays it, run in the
    /// build directory its Makefile's default targets built, after its
    /// install into the destination by the last pass of its recipe there,
    /// which declares the recipe's outputs, and it is shipped as they
    /// declare it. Returns nothing where the pass lays none.
    ///
    /// # Errors
    ///
    /// [`Unplanned::LocaleMisplaced`], where it lays one and is not such a
    /// pass.
    fn held_locale(&self, index: usize, recipe: &Recipe) -> Result<(), Unplanned> {
        let pass = &self.passes[index];
        let Some(locale) = &pass.locale else {
            return Ok(());
        };
        let laid = locale.name.laid();
        let apart =
            matches!(&recipe.build, Build::Autotools(autotools) if autotools.apart().is_some());
        let last = !(self.passes[index + 1..].iter())
            .any(|later| later.recipe == pass.recipe && later.place == Place::Destination);
        if pass.place == Place::Destination
            && last
            && apart
            && pass.make.is_none()
            && ships(recipe, laid)
        {
            Ok(())
        } else {
            Err(Unplanned::LocaleMisplaced {
                pass: index + 1,
                laid,
            })
        }
    }

    /// The link line, after the profile's, for what is built by the
    /// official Clang against the root laid at `root` -- the destination
    /// for the toolchain's own passes and its probe, a proof's system
    /// ([`super::proof::SYSTEM`]) for a proof's programs: LLD, the official
    /// Clang's own linker, and compiler-rt as every link's runtime, from
    /// the resource directory the root holds ([`RESOURCES`] and the
    /// compiler's major version), so that neither the official archive's
    /// runtime nor a file of any GCC is linked.
    #[must_use]
    pub fn link(&self, root: &str) -> Vec<String> {
        linked_against(root, &self.resources())
    }

    /// The C++ line, after the line's compile line, for C++ compiled
    /// against the root laid at `root`: libc++ ([`CXX`]) from the root's
    /// headers ([`CXX_HEADERS`]), never from the official archive's, which
    /// Clang's driver would search first.
    #[must_use]
    pub fn cxx(&self, root: &str) -> Vec<String> {
        compiled_against(root)
    }

    /// Where in the root its compiler's runtime lies: [`RESOURCES`] and the
    /// compiler's major version, as a Clang of its release names its own
    /// resource directory (`lib/clang/23`).
    #[must_use]
    pub fn resources(&self) -> String {
        let version = self.compiler.version.as_str();
        let major = version.split('.').next().unwrap_or(version);
        format!("{RESOURCES}/{major}")
    }

    /// The toolchain's key, under which the line's run keeps what its
    /// passes built (`atomos_engine::line`, M24.4) -- what every other
    /// recipe of the line is built with ([`super::key::Environment`]). It
    /// is made of the
    /// Debian environment its packages are laid in (`environment`, the
    /// bootstrapper's: its output digest and its description's), the
    /// compiler's pin, the sysroot's links, every pass's recipe and place,
    /// its plan's build ([`Plan::build_text`]), and the `source`
    /// part of its recipe's key ([`super::key`]) -- every source and switch
    /// -- the `line` part once, the baseline and the profile, the proof, and
    /// the `protocol`, the epoch of the code that carries a plan out; and
    /// nothing that does not make its bytes: no pass's reason, no
    /// requirement's citation, no output's owner or licence. A pass's
    /// recipe is keyed by these parts and not by its whole key, which names
    /// the compilers the line is built with: the toolchain makes them.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn key(
        &self,
        recipes: &[Recipe],
        line: &Line,
        (environment, protocol): (&key::Environment, &Digest),
    ) -> Result<[u8; 32], Unplanned> {
        let passes = self.passes(recipes)?;
        let mut framed = Framed::new("atomos toolchain");
        framed
            .field(&environment.output)
            .field(&environment.description)
            .field(self.compiler.name.as_str().as_bytes());
        self.compiler.source.pin.keyed(&mut framed);
        framed.field(sysroot().to_string().as_bytes());
        for (planned, plan) in passes.iter().zip(placed(
            &passes,
            line,
            (&self.link(plan::DESTINATION), &self.cxx(plan::DESTINATION)),
        )) {
            framed
                .field(planned.recipe.name.as_str().as_bytes())
                .field(planned.pass.place.word().as_bytes())
                .field(plan.build_text().as_bytes())
                .field(&key::source(planned.recipe).digest);
        }
        framed
            .field(&key::line_part(line).digest)
            .field(
                probed(
                    line,
                    (&self.link(plan::DESTINATION), &self.cxx(plan::DESTINATION)),
                )
                .to_string()
                .as_bytes(),
            )
            .field(protocol);
        Ok(framed.finish())
    }
}

/// A pass with its recipe and its own switches, spelled and held by the
/// recipe's build.
#[derive(Debug, Clone)]
pub struct Planned<'a> {
    /// The pass.
    pub pass: &'a Pass,
    /// Its recipe.
    pub recipe: &'a Recipe,
    /// Its own switches.
    pub switches: Vec<Switch>,
}

/// Each pass's plan, in order: the destination's links laid before the
/// first pass into it. A `CMake` pass is built by the official Clang
/// against the root, linked by `rooted`, the root's link line
/// ([`Toolchain::link`]), and, where it says so, its C++ compiled by
/// `cxx`, the root's C++ line ([`Toolchain::cxx`]); a recipe built in several passes into the
/// destination declares its outputs with its last, when all of them are
/// there.
fn placed(passes: &[Planned<'_>], line: &Line, (rooted, cxx): (&[String], &[String])) -> Vec<Plan> {
    let environment = [("PATH", PATH)];
    let mut laid = false;
    let mut plans = Vec::with_capacity(passes.len());
    for (index, planned) in passes.iter().enumerate() {
        let Planned {
            pass,
            recipe,
            switches,
        } = planned;
        let (prefix, destination, host) = match pass.place {
            Place::Tools => (TOOLS, None, BUILD),
            Place::Sysroot => ("", Some(SYSROOT), TARGET),
            Place::Destination => ("", Some(plan::DESTINATION), TARGET),
        };
        let cmake = matches!(recipe.build, Build::Cmake(_));
        let completing: Vec<Step> = (pass.locale.iter())
            .map(|locale| compiled(locale.name))
            .collect();
        let placement = Placement {
            prefix,
            destination,
            machines: (!cmake).then_some(Machines {
                build: BUILD,
                host,
                target: TARGET,
            }),
            own: pass.own,
            switches,
            make: pass.make.as_ref(),
            install: pass.install.as_ref(),
            profile: pass.place != Place::Tools,
            compiler: cmake || pass.place == Place::Tools,
            environment: &environment,
            against: plan::Against::Environment,
            root: cmake.then_some(Root {
                target: TARGET,
                path: plan::DESTINATION,
                link: rooted,
                links: pass.links,
                cxx: if pass.cxx { cxx } else { &[] },
                directory: pass.directory.as_ref(),
                components: &pass.components,
            }),
            completing: &completing,
        };
        let mut placed = plan::placed(recipe, line, &placement);
        if pass.place == Place::Destination && !laid {
            placed.steps.splice(0..0, linked(&DESTINATION_LINKS));
            laid = true;
        }
        let later = passes[index + 1..].iter().any(|later| {
            later.recipe.name == recipe.name && later.pass.place == Place::Destination
        });
        if later {
            placed.outputs = Outputs::default();
        }
        plans.push(placed);
    }
    plans
}

/// Every locale a recipe of `passes` ships, held to being laid by a pass of
/// that recipe.
///
/// # Errors
///
/// [`Unplanned::LocaleUnlaid`], for the first recipe that ships a locale no
/// pass of it lays.
fn laid_locales(passes: &[Planned<'_>]) -> Result<(), Unplanned> {
    for name in LocaleName::ALL {
        let laid = name.laid();
        let unlaid = passes.iter().find(|planned| {
            ships(planned.recipe, laid)
                && !passes.iter().any(|other| {
                    other.recipe.name == planned.recipe.name
                        && other.pass.locale.as_ref().map(|locale| locale.name) == Some(name)
                })
        });
        if let Some(planned) = unlaid {
            return Err(Unplanned::LocaleUnlaid {
                recipe: planned.recipe.name.to_string(),
                laid,
            });
        }
    }
    Ok(())
}

/// Whether `recipe`'s outputs ship the directory `laid` in the image.
fn ships(recipe: &Recipe, laid: &str) -> bool {
    (recipe.outputs.runtime.iter())
        .any(|output| matches!(output.kind, Kind::Directory) && output.path.as_str() == laid)
}

/// The step that compiles `locale` into the destination: the C library's
/// own make target for its locales as files, in its build directory,
/// limited by the list it reads to the one locale -- its `localedef`, as
/// its build made it, run by its build's loader under the C locale, from
/// the release's `localedata`, `--no-archive`, into `/usr/lib/locale`
/// under `DESTDIR`, whose directory it makes first.
fn compiled(locale: LocaleName) -> Step {
    Step::Run {
        directory: plan::BUILD.to_owned(),
        command: vec![
            "make".to_owned(),
            "localedata/install-locale-files".to_owned(),
            format!("SUPPORTED-LOCALES={}", locale.supported()),
            format!("DESTDIR={}", plan::DESTINATION),
        ],
    }
}

/// The sysroot's links, which no recipe makes.
fn sysroot() -> Plan {
    Plan {
        environment: Vec::new(),
        steps: linked(&SYSROOT_LINKS).collect(),
        outputs: Outputs::default(),
        effective: None,
    }
}

impl Place {
    /// Its word, as the toolchain's file writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tools => "tools",
            Self::Sysroot => "sysroot",
            Self::Destination => "destination",
        }
    }
}

/// The steps that lay these links.
fn linked(links: &'static [(&str, &str)]) -> impl Iterator<Item = Step> {
    links.iter().map(|(path, target)| Step::Link {
        path: (*path).to_owned(),
        target: (*target).to_owned(),
    })
}

/// The proof's plan: each probe written into the build directory, then
/// compiled and linked in one command against the destination alone, as
/// every program of atomos's is built against the root
/// ([`proof::compile`]): `rooted` is the root's link line
/// ([`Toolchain::link`]) and `cxx` its C++ line ([`Toolchain::cxx`]); the
/// root's resource directory holds the compiler's own headers beside its
/// runtime, so it serves the compile and the link alike. Each runs under
/// the destination's loader with the destination's libraries and not its
/// cache -- so that a program of the line is built and runs with nothing of
/// the environment, marked for the shadow stack as the line's programs are.
fn probed(line: &Line, (rooted, cxx): (&[String], &[String])) -> Plan {
    let destination = plan::DESTINATION;
    let libraries = format!("{destination}/usr/lib");
    let loader = format!("{libraries}/ld-linux-x86-64.so.2");
    let mut steps = Vec::new();
    let mut probes = Vec::new();
    for (file, language, text, breaker) in PROBES {
        let program = format!("{}/{}", plan::BUILD, file.replace('.', "-"));
        let source = format!("{}/{file}", plan::BUILD);
        steps.push(Step::Write {
            path: source.clone(),
            lines: text.lines().map(str::to_owned).collect(),
        });
        steps.push(proof::compile(
            line,
            (rooted, cxx),
            destination,
            (language, &source),
            &program,
            &[],
        ));
        let mut run = vec![
            loader.clone(),
            "--inhibit-cache".to_owned(),
            "--library-path".to_owned(),
            libraries.clone(),
            program.clone(),
        ];
        if breaker {
            run.extend([libraries.clone(), loader.clone()]);
            run.append(&mut probes);
        } else {
            probes.push(program);
        }
        steps.push(Step::Run {
            directory: plan::BUILD.to_owned(),
            command: run,
        });
    }
    Plan {
        environment: vec![("PATH".to_owned(), PATH.to_owned())],
        steps,
        outputs: Outputs::default(),
        effective: None,
    }
}
