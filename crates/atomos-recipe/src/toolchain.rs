// SPDX-License-Identifier: Apache-2.0

//! The base's toolchain: Linux's headers and the GNU C library, built from
//! their releases in the Debian build environment -- glibc by that
//! environment's own GCC, natively -- and the runtime of the LLVM release
//! the line pins -- compiler-rt, libunwind as `libgcc_s.so.1`, libc++ -- as
//! the root every other recipe of the line is compiled against (decision
//! 0300; roadmap M24.5; the owner, D-20261224-0205, D-20261227-0946).
//!
//! The toolchain is a recipe of its own kind: the line's
//! (`atomos-base-line`'s `data/toolchain.yaml`) names
//! its environment -- the Debian stable packages it runs on, the one of
//! them whose version is its GCC's, and what of them its releases ask for
//! at least -- the official LLVM release fetched finished
//! (D-20261224-0014), which builds the runtime, and its passes, each a
//! recipe of the line built into the root. Its [`Toolchain::key`] keys the
//! toolchain in the line's run (`atomos_engine::line`, M24.4), whose
//! artefact is every other recipe's environment
//! ([`super::key::Environment`]): a changed environment, compiler, pass,
//! switch, source, baseline or profile rebuilds the whole line, and nothing
//! else.
//!
//! ## The passes
//!
//! Every pass builds into the root, [`super::plan::DESTINATION`]: what the
//! line ships and every later recipe is compiled against (`--sysroot`). No
//! compiler is built (D-20261227-0946): the kernel's headers are installed,
//! then the C library is built by the environment's GCC, natively -- its
//! release asks GCC (D-20261224-0016), and Debian stable's is one its
//! `INSTALL` supports -- with its configuration's own `--with-headers`
//! naming the root's headers, so that it is compiled against the kernel's
//! interface the line ships and links nothing of the environment but
//! GCC's own helpers (`libgcc.a`), which every GCC-built program takes. A
//! native build of a C library needs no cross compiler: given its headers,
//! glibc compiles itself without the system's (`-nostdinc`, its configure's
//! `SYSINCLUDES`) and links its own programs against itself, as its
//! `INSTALL` builds it on any system. Its pass then compiles C.UTF-8 by
//! the library's own `localedef` into the root ([`Pass::locale`]).
//!
//! The runtime is the LLVM release's own, built from its source by the
//! official Clang in `CMake` passes, each compiled for [`TARGET`] against
//! the root alone and linked by the root's link line ([`Toolchain::link`]):
//! LLD, and compiler-rt from the resource directory the root itself holds
//! ([`RESOURCES`]) -- never the official archive's, which the target's name
//! keeps out of the compiler's search, and no file of any GCC. Its first
//! pass builds compiler-rt's builtins and start files before anything can
//! be linked ([`Pass::links`]); the next build `libgcc_s.so.1`
//! (llvm-libgcc) and the C++ library on them; the last builds nothing and
//! lays the compiler's own headers beside the runtime, from the release's
//! top ([`Pass::directory`], [`Pass::components`]), so that a compile and a
//! link against the root go in one command.
//!
//! The toolchain sets no processor level and no build profile of its own:
//! every pass takes the line's compile line, as every recipe does.

use atomos_cryptography::digest::Framed;
use serde::Deserialize;

use super::key::{self, Digest};
use super::outputs::{Kind, Outputs};
use super::plan::{self, Placement, Plan, Root, Step};
use super::proof;
use super::reason::Reason;
use super::source::Source;
use super::system::{Build, ReleasePath, Switch, Unbuildable, Written};
use super::value::{Citations, Name, Version, Word};
use super::{Line, Recipe, Refused};

/// The machine the line's code runs on, by its GNU name: what the runtime's
/// passes and the proof compile for.
pub const TARGET: &str = "x86_64-pc-linux-gnu";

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

/// The programs every pass runs: LLVM's, then the environment's. The
/// official archive names its tools by LLVM's own names (`clang`,
/// `ld.lld`, `llvm-ar`), so the environment's GCC and binutils keep theirs.
pub const PATH: &str = "/opt/llvm/bin:/usr/bin";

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

/// The destination's links, laid before the first pass: the root's
/// ([`atomos_objects::ROOT_LINKS`], the one table the line's image lays)
/// under the destination's place -- so that where a tool names x86-64's
/// multilib directory or the merged layout's, what it installs or finds
/// lies in the line's one place: Clang's driver looks for the C library's
/// start files in `lib/../lib64` and `usr/lib/../lib64` (the runtime's link
/// maps), and glibc puts `ldconfig` in `/sbin` whatever its switches say
/// (`sysdeps/gnu/configure.ac:24`); through the links they lie in
/// `/usr/lib` and `/usr/sbin`.
pub fn destination_links() -> impl Iterator<Item = (String, &'static str)> {
    atomos_objects::ROOT_LINKS
        .iter()
        .map(|link| (format!("{}{}", plan::DESTINATION, link.path), link.target))
}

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
/// the one whose version is its GCC's, and what the releases ask of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    /// The packages laid besides Debian's required set: tools, Debian's GCC
    /// and binutils, and the development files a native build links
    /// against -- never the line's root.
    pub packages: Vec<Word>,
    /// The package of the GCC that builds every recipe whose compiler is
    /// GCC ([`super::compiler::Compiler::Gcc`]), glibc among them: one of
    /// [`Environment::packages`], whose version, as the environment's lock
    /// pins it, is the GCC's own ([`Environment::gcc_comment`]).
    pub gcc: Word,
    /// The packages of Debian's required set a release names: every
    /// environment is laid with that set, so a requirement may name one.
    pub required: Vec<Word>,
    /// What each release's own installation notes ask of a tool at least.
    pub requires: Vec<Requirement>,
}

impl Environment {
    /// What its GCC writes into the `.comment` section of every file it
    /// compiles, with its package's version as `laid` -- each package's
    /// name and Debian version, as the environment's lock pins them -- says
    /// it: `GCC: (Debian 14.2.0-19) 14.2.0` -- the package's version as the
    /// build's own identification, then the release's (`gcc/version.cc`),
    /// as Debian 13's GCC wrote it into every file of glibc the study
    /// debianbuild built. None where the package is not laid, its version
    /// is none Debian Policy allows, or it has an epoch, which no `gcc-N`
    /// package of Debian has had and whose writing no build of one shows:
    /// the leak check then takes no file of that GCC as the line's and
    /// refuses each by name, rather than allow a guess.
    #[must_use]
    pub fn gcc_comment(&self, laid: &[(&str, &str)]) -> Option<String> {
        let (_, version) = laid
            .iter()
            .find(|(package, _)| *package == self.gcc.as_str())?;
        let read = atomos_debian::version::read(version).ok()?;
        let epochless = read.epoch == 0 && !version.contains(':');
        epochless.then(|| format!("GCC: (Debian {version}) {}", read.upstream))
    }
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

/// The compiler that builds the root's runtime and proves the root: a
/// release fetched finished.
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

/// One pass: a recipe of the line built into the root.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pass {
    /// The recipe.
    pub recipe: Name,
    /// Why the pass is needed: what of the line would lack without it.
    pub because: String,
    /// The pass's switches, after the recipe's own: spelled and held by
    /// its recipe's build ([`Toolchain::passes`]).
    #[serde(default)]
    pub switches: Vec<Written>,
    /// Whether a program can be linked against the root when a `CMake` pass
    /// is configured: not before the root's start files are built, which
    /// the first pass of the runtime builds itself; its configuration's
    /// checks then compile and never link.
    #[serde(default = "links")]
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

fn links() -> bool {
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
        /// A pass of a recipe that no pass of the toolchain can build: the C
        /// library's GNU build, the kernel's headers, and the runtime's `CMake`
        /// builds.
        #[error(
            "pass {pass} builds {recipe}, a {build} build: a pass is an autotools, headers or cmake \
         build"
        )]
        Kind {
            /// The pass's place in the order, from 1.
            pass: usize,
            /// The recipe.
            recipe: String,
            /// Its build's kind.
            build: &'static str,
        },
        /// A pass of the kernel's headers that names switches of its own.
        #[error("pass {pass} installs the kernel's headers, which take no switches of a pass")]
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
        /// A pass that lays a locale but is not the C library's last pass: an
        /// autotools build apart from its source, whose make target lays it,
        /// of a recipe whose outputs ship the locale's directory.
        #[error(
            "pass {pass} lays the locale {laid}, which only its recipe's last pass lays, an autotools \
         build apart from its source, of a recipe that ships it"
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
        /// The environment's GCC is of no package the environment is laid with.
        #[error(
            "the environment's GCC is the package {package}, which is not among the environment's \
         packages"
        )]
        UnlaidGcc {
            /// The package named.
            package: String,
        },
        /// No pass at all: the toolchain makes nothing the line ships.
        #[error("no pass builds the line's root: the toolchain makes nothing the line ships")]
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
    /// one of a kind no pass builds, what only a `CMake` pass takes named
    /// by another, the kernel's headers with switches, one whose recipe
    /// declares inputs, one that lays a locale and is not its recipe's last
    /// pass by an autotools build apart from its source, of a recipe that
    /// ships the locale, or one without its reason; a requirement of a
    /// recipe no pass builds or of a package the environment lacks; a GCC
    /// of no package it is laid with; when there is no pass; or for a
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
            if let Some(what) = pass.cmake_s_own().filter(|_| !cmake) {
                return Err(Unplanned::NotCmake { pass: number, what });
            }
            if recipe.inputs.iter().next().is_some() {
                return Err(Unplanned::Inputs {
                    pass: number,
                    recipe: recipe.name.to_string(),
                });
            }
            // The kernel's headers are installed, never configured: a pass
            // of them names no switches.
            if matches!(recipe.build, Build::Headers(_)) && !pass.switches.is_empty() {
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
        let environment = &self.environment;
        if !environment.packages.contains(&environment.gcc) {
            return Err(Unplanned::UnlaidGcc {
                package: environment.gcc.to_string(),
            });
        }
        if passes.is_empty() {
            return Err(Unplanned::NothingShipped);
        }
        laid_locales(&passes)?;
        Ok(passes)
    }

    /// Every pass's plan, in order, each with its title (`glibc: <why>`),
    /// and after them the proof that the destination is a root: a C and a
    /// C++ program built by the official Clang against it and run under its
    /// loader.
    ///
    /// # Errors
    ///
    /// [`Unplanned`], as [`Toolchain::passes`] says.
    pub fn plan(&self, recipes: &[Recipe], line: &Line) -> Result<Vec<(String, Plan)>, Unplanned> {
        let passes = self.passes(recipes)?;
        let rooted = self.link(plan::DESTINATION);
        let cxx = self.cxx(plan::DESTINATION);
        let mut plans = Vec::with_capacity(passes.len() + 1);
        for (planned, plan) in passes.iter().zip(placed(&passes, line, (&rooted, &cxx))) {
            let Planned { pass, recipe, .. } = planned;
            plans.push((format!("{}: {}", recipe.name, pass.because), plan));
        }
        plans.push(("probe".to_owned(), probed(line, (&rooted, &cxx))));
        Ok(plans)
    }

    /// The pass at `index`, of `recipe`, held to what a pass that lays a
    /// locale is: the C library's own make target lays it, run in the
    /// build directory its Makefile's default targets built, after its
    /// install into the destination by the last pass of its recipe,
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
        let last = !(self.passes[index + 1..].iter()).any(|later| later.recipe == pass.recipe);
        if last && apart && ships(recipe, laid) {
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
    /// is made of the Debian environment its packages are laid in
    /// (`environment`, the bootstrapper's: its output digest and its
    /// description's -- its GCC's package among what the output holds),
    /// which of its packages is the GCC, the compiler's pin, every pass's recipe, its plan's build
    /// ([`Plan::build_text`]), and the `source` part of its recipe's key
    /// ([`super::key`]) -- every source and switch -- the `line` part once, the baseline and the profile, the proof, and
    /// the `protocol`, the epoch of the code that carries a plan out; and
    /// nothing that does not make its bytes: no pass's reason, no
    /// requirement's citation, no output's owner or licence. A pass's
    /// recipe is keyed by these parts and not by its whole key, whose
    /// environment is to be the toolchain's own result. Which package is
    /// the GCC ([`Environment::gcc`]) makes no byte, but is keyed: it says
    /// which `.comment` the leak check takes as the line's, and a result
    /// kept under another choice was checked against another.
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
            .field(self.environment.gcc.as_str().as_bytes())
            .field(self.compiler.name.as_str().as_bytes());
        self.compiler.source.pin.keyed(&mut framed);
        for (planned, plan) in passes.iter().zip(placed(
            &passes,
            line,
            (&self.link(plan::DESTINATION), &self.cxx(plan::DESTINATION)),
        )) {
            framed
                .field(planned.recipe.name.as_str().as_bytes())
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
/// first pass. A GNU build is configured natively and built by its
/// recipe's compiler from the environment (`CC`), as an image's recipe is;
/// a `CMake` pass is built by the official Clang against the root, linked
/// by `rooted`, the root's link line ([`Toolchain::link`]), and, where it
/// says so, its C++ compiled by `cxx`, the root's C++ line
/// ([`Toolchain::cxx`]); a recipe built in several passes into the
/// destination declares its outputs with its last, when all of them are
/// there.
fn placed(passes: &[Planned<'_>], line: &Line, (rooted, cxx): (&[String], &[String])) -> Vec<Plan> {
    let environment = [("PATH", PATH)];
    let mut plans = Vec::with_capacity(passes.len());
    for (index, planned) in passes.iter().enumerate() {
        let Planned {
            pass,
            recipe,
            switches,
        } = planned;
        let cmake = matches!(recipe.build, Build::Cmake(_));
        let completing: Vec<Step> = (pass.locale.iter())
            .map(|locale| compiled(locale.name))
            .collect();
        let placement = Placement {
            switches,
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
        if index == 0 {
            placed.steps.splice(0..0, linked(destination_links()));
        }
        let later = (passes[index + 1..].iter()).any(|later| later.recipe.name == recipe.name);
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

/// The steps that lay these links, each where it lies with its target.
fn linked(links: impl Iterator<Item = (String, &'static str)>) -> impl Iterator<Item = Step> {
    links.map(|(path, target)| Step::Link {
        path,
        target: target.to_owned(),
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
