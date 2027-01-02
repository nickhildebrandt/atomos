// SPDX-License-Identifier: Apache-2.0

//! A library's proof: atomos's own tests of the finished system for a
//! library the base line ships (roadmap M24.92). A foreign project's own
//! suite is never run -- whoever releases it has tested it; the tests of
//! the finished system are atomos's own, the project's suite at most read
//! as their model (the owner, D-20261225-0414-8) -- so what a library does
//! that atomos relies on is held by programs of atomos's, each a C or C++
//! source that calls the library and ends 0 only where every case it
//! checks holds, saying each case that does not with what it expected and
//! what it got.
//!
//! A proof is carried out in two plans, against the line's own build of
//! the library as an image carries it:
//!
//! 1. **Compiled** ([`Proof::compiled`]): in the build environment, every
//!    program compiled and linked in one command by the official Clang
//!    for [`TARGET`] against the **system** laid at [`SYSTEM`] -- the
//!    toolchain's root with the recipes the proof names laid over it, as
//!    an image lays them under one `/usr` -- with the line's compile line
//!    (its level and profile), the profile's link line and the root's
//!    after it ([`Toolchain::link`]), as the toolchain's probe is
//!    compiled; each program into [`DESTINATION`], which the plan's run
//!    reads back, and held there as every C build's programs are
//!    ([`Step::Variadic`]).
//! 2. **Run** ([`Proof::ran`]): in the system itself, as the sandbox's
//!    root, the programs laid at [`PROGRAMS`]: each started as a program
//!    of an image is, by the system's own loader from its own place, its
//!    libraries found where the loader looks of itself, a converter or a
//!    locale where the C library looks of itself -- no variable of the
//!    plan's own, none that points anywhere: the sandbox's own alone, as
//!    every program of a build has them (the time zone, the locale's name,
//!    the home and the search path). A program that ends
//!    other than 0 fails the plan, and the proof with it.
//!
//! The proofs themselves are the line's data (`atomos-base-line`'s
//! `data/proofs`); the line's run (`atomos_engine::line`) runs each once
//! what it lays is built, keyed apart from every build ([`Proof::key`]):
//! a program changed runs its proof again and builds nothing, and a
//! library built again into other bytes runs its proof again.

use std::collections::BTreeMap;

use atomos_cryptography::digest::Framed;

use super::Line;
use super::key::{Digest, Environment};
use super::outputs::Outputs;
use super::plan::{BUILD, DESTINATION, Plan, Step};
use super::profile::{Changes, Language as ProfileLanguage, Phase};
use super::toolchain::{PATH, TARGET, Toolchain, UNWINDER};

/// Where the compiled plan lays the system its programs are compiled
/// against: read-only, nothing in it run.
pub const SYSTEM: &str = "/system";

/// Where the run lays the compiled programs in the system: read-only,
/// executable.
pub const PROGRAMS: &str = "/programs";

/// The language a program is written in, which names its compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// C, compiled by `clang`.
    C,
    /// C++, compiled by `clang++` against the root's libc++
    /// ([`Toolchain::cxx`]).
    Cxx,
}

impl Language {
    /// Its compiler, as the official release names it in `/opt/llvm/bin`.
    #[must_use]
    pub fn compiler(self) -> &'static str {
        match self {
            Self::C => "clang",
            Self::Cxx => "clang++",
        }
    }
}

/// A program of a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    /// Its source file's name: one name, no slash. The program is called
    /// by it, its dot a dash (`format.c` is `format-c`).
    pub file: &'static str,
    /// The language it is written in.
    pub language: Language,
    /// Its source.
    pub text: &'static str,
    /// The libraries its link names after its source, each as `-l` takes
    /// it (`mpfr` for `libmpfr.so`), in the order a linker needs them.
    pub libraries: &'static [&'static str],
}

impl Program {
    /// Its name as a program: its file's, the dot a dash.
    #[must_use]
    pub fn name(&self) -> String {
        self.file.replace('.', "-")
    }
}

/// A library's proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof {
    /// The library it proves, by the name its recipe gives it: `mpfr`, or
    /// `glibc` for the toolchain's root.
    pub name: &'static str,
    /// The recipes of the line laid over the toolchain's root for it, each
    /// by its name -- the library and every library of the line it needs;
    /// none for a library of the root.
    pub laid: &'static [&'static str],
    /// Its programs, in the order they are compiled and run.
    pub programs: &'static [Program],
}

/// What a proof's key is made of beside the proof itself: each given by
/// the run that carries it out.
#[derive(Debug, Clone, Copy)]
pub struct Given<'a> {
    /// The epoch of the code that carries a plan out.
    pub protocol: &'a Digest,
    /// The build environment its programs are compiled in.
    pub environment: &'a Environment,
    /// The official Clang's identity: the archive of its release.
    pub compiler: &'a Digest,
    /// The toolchain's root: its output digest.
    pub root: &'a Digest,
    /// Each recipe laid over the root by its name: its output digest.
    pub laid: &'a BTreeMap<String, Digest>,
}

atomos_error::error! {
    /// Why a proof cannot be keyed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unkeyed {
        /// A recipe it lays was not given.
        #[error("the proof of {proof} lays {recipe}, which it was not given")]
        Unlaid {
            /// The proof.
            proof: String,
            /// The recipe.
            recipe: String,
        },
        /// A recipe given that it does not lay.
        #[error("the proof of {proof} was given {recipe}, which it does not lay")]
        Unasked {
            /// The proof.
            proof: String,
            /// The recipe.
            recipe: String,
        },
    }
}

impl Proof {
    /// The plan that compiles its programs against the system laid at
    /// [`SYSTEM`], each into [`DESTINATION`] by its name
    /// ([`Program::name`]).
    #[must_use]
    pub fn compiled(&self, line: &Line, toolchain: &Toolchain) -> Plan {
        let (rooted, cxx) = (toolchain.link(SYSTEM), toolchain.cxx(SYSTEM));
        let mut steps = Vec::new();
        for program in self.programs {
            let source = format!("{BUILD}/{}", program.file);
            steps.push(Step::Write {
                path: source.clone(),
                lines: program.text.lines().map(str::to_owned).collect(),
            });
            steps.push(compile(
                line,
                (&rooted, &cxx),
                SYSTEM,
                (program.language, &source),
                &format!("{DESTINATION}/{}", program.name()),
                program.libraries,
            ));
        }
        // The programs held as every C build's are: none hands a variadic
        // function's floating-point arguments on from a frame the official
        // Clang probes in a loop (REQ-BUILD-795).
        steps.push(Step::Variadic);
        Plan {
            environment: vec![("PATH".to_owned(), PATH.to_owned())],
            steps,
            outputs: Outputs::default(),
            effective: None,
        }
    }

    /// The plan that runs its programs in the system, laid at
    /// [`PROGRAMS`], each in [`BUILD`] with no argument and no variable of
    /// its own.
    #[must_use]
    pub fn ran(&self) -> Plan {
        let steps = (self.programs.iter())
            .map(|program| Step::Run {
                directory: BUILD.to_owned(),
                command: vec![format!("{PROGRAMS}/{}", program.name())],
            })
            .collect();
        Plan {
            environment: Vec::new(),
            steps,
            outputs: Outputs::default(),
            effective: None,
        }
    }

    /// Its key, under which the line's run keeps that it held: both its
    /// plans as printed -- every program's source, compile line and
    /// libraries, so the line's level and profile -- the environment's
    /// digests, the official Clang, the toolchain's root and each recipe
    /// it lays by its name and output digest, and the epoch of the code
    /// that carries a plan out. A recipe's own key is none of it: a
    /// program changed runs the proof again and builds nothing.
    ///
    /// # Errors
    ///
    /// [`Unkeyed`]: a recipe it lays that is not given, or one given that
    /// it does not lay.
    pub fn key(
        &self,
        line: &Line,
        toolchain: &Toolchain,
        given: &Given<'_>,
    ) -> Result<[u8; 32], Unkeyed> {
        if let Some(recipe) = (self.laid.iter()).find(|recipe| !given.laid.contains_key(**recipe)) {
            return Err(Unkeyed::Unlaid {
                proof: self.name.to_owned(),
                recipe: (*recipe).to_owned(),
            });
        }
        if let Some(recipe) =
            (given.laid.keys()).find(|recipe| !self.laid.contains(&recipe.as_str()))
        {
            return Err(Unkeyed::Unasked {
                proof: self.name.to_owned(),
                recipe: recipe.clone(),
            });
        }
        let mut framed = Framed::new("atomos proof");
        framed
            .field(self.name.as_bytes())
            .field(self.compiled(line, toolchain).to_string().as_bytes())
            .field(self.ran().to_string().as_bytes())
            .field(&given.environment.output)
            .field(&given.environment.description)
            .field(given.compiler)
            .field(given.root);
        for (recipe, digest) in given.laid {
            framed.field(recipe.as_bytes()).field(digest);
        }
        framed.field(given.protocol);
        Ok(framed.finish())
    }
}

/// The step that compiles and links `source`, written in `language`, in
/// one command, as a configuring script's check is (autoconf's `ac_link`,
/// meson's link checks), into `program`: by the official Clang for
/// [`TARGET`] against `root` alone (`--sysroot`) -- in C++, against its
/// libc++ by `cxx`, the root's C++ line ([`Toolchain::cxx`]) -- with the
/// line's compile line (its level and profile, at `-O2`), the profile's
/// link line and `rooted`, the root's after it ([`Toolchain::link`]), with
/// the root's unwinder ([`UNWINDER`]), each of `libraries` after the
/// source. So a program of atomos's is built against the root as the
/// line's programs are, marked for the shadow stack as they are: the
/// toolchain's probe and every proof's programs alike.
pub(crate) fn compile(
    line: &Line,
    (rooted, cxx): (&[String], &[String]),
    root: &str,
    (language, source): (Language, &str),
    program: &str,
    libraries: &[&str],
) -> Step {
    let profile = line
        .profile
        .applied(ProfileLanguage::C, &Changes::default());
    let settings = |wanted: Phase| {
        profile
            .iter()
            .filter(move |(phase, _)| *phase == wanted)
            .map(|(_, setting)| setting.clone())
    };
    let mut command = vec![
        language.compiler().to_owned(),
        format!("--target={TARGET}"),
        format!("--sysroot={root}"),
        format!("-march={}", line.baseline.word()),
        "-O2".to_owned(),
    ];
    command.extend(settings(Phase::Compile));
    if language == Language::Cxx {
        command.extend(cxx.iter().cloned());
    }
    command.extend(settings(Phase::Link));
    command.extend(rooted.iter().cloned());
    command.extend([
        UNWINDER.to_owned(),
        "-pthread".to_owned(),
        "-o".to_owned(),
        program.to_owned(),
        source.to_owned(),
    ]);
    command.extend(libraries.iter().map(|library| format!("-l{library}")));
    Step::Run {
        directory: BUILD.to_owned(),
        command,
    }
}
