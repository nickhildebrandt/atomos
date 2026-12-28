// SPDX-License-Identifier: Apache-2.0

//! Whether a file the toolchain built names the environment it was built
//! in: host contamination, as cross builds call it (roadmap M24.5). The
//! passes run on a Debian stable environment ([`atomos_recipe::toolchain`])
//! and make what every image of the line ships; none of it may take a header,
//! a library, a start file or a search path of that environment, or be
//! made by its compiler.
//!
//! The same holds a recipe of the line built against the environment and
//! its inputs ([`Own::line`]): what it makes may name what the toolchain's
//! root and the line's recipes ship, and its compiler is the line's Clang
//! as well (the brief glib, the coordinator's ruling of 2026-12-28).
//!
//! What a file may name is said positively, from the line's own: an ELF
//! file's interpreter is [`INTERPRETER`] -- or [`LOADER`], the same loader
//! where glibc installs it, for glibc's own files -- each library it needs is one the
//! line ships, it searches for libraries only beside itself (`$ORIGIN`, in
//! `DT_RUNPATH` or `DT_RPATH`, as glibc's gconv modules do), and each string
//! of its `.comment` section is one of the line's own compilers' ([`Own`]).
//! An object file -- a start file, and each member of a static library --
//! is held to its `.comment` as well: every program later linked with it
//! carries what made it. Its bytes, ELF or not -- an object file and an
//! archive too -- name no directory of the environment ([`ENVIRONMENT`]):
//! the Debian multiarch directories, the tools, the sysroot and the
//! official LLVM. Every ELF fact is read by the one reader of ELF,
//! [`atomos_elf`]; every archive by the one reader of `ar`.
//!
//! What it proves, and what not: a file that passes names no directory of
//! the environment and says no compiler of it made it -- the traces a host
//! leaves in a cross build. It does not prove that nothing of the
//! environment shaped the bytes: a compiler can be built by another one
//! and say the same, and code can be inlined from a header without naming
//! it, and a fault of the environment's tools leaves no name in the code
//! it changed. That the line's root is a function of its sources alone is
//! not shown here; a second build in another environment, which would
//! have, is struck (D-20261224-0010). The cross build rests on this check
//! as a named departure (`docs/build/toolchain.md`).

use atomos_archive_read::ar;
use atomos_recipe::Recipe;
use atomos_recipe::toolchain::{Place, Toolchain};

/// The interpreter the x86-64 psABI names, which the line's root lays as a
/// link to its loader ([`atomos_recipe::toolchain::DESTINATION_LINKS`]).
pub const INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";

/// The loader itself, where glibc installs it (`libc_cv_rtlddir`): the
/// interpreter glibc's own programs and `libc.so.6` ask for, as glibc links
/// them (`Makeconfig:581`, `-dynamic-linker=$(rtlddir)/...`).
pub const LOADER: &str = "/usr/lib/ld-linux-x86-64.so.2";

/// What of the environment no file the line ships names: Debian's
/// multiarch directories (`/usr/lib/x86_64-linux-gnu`,
/// `/usr/include/x86_64-linux-gnu` and its GCC's), and the toolchain's own
/// places outside the line's root ([`atomos_recipe::toolchain::TOOLS`],
/// [`atomos_recipe::toolchain::SYSROOT`], [`atomos_recipe::toolchain::LLVM`]).
pub const ENVIRONMENT: [&str; 4] = ["/x86_64-linux-gnu", "/tools/", "/sysroot/", "/opt/llvm/"];

/// What the line's own files may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// The strings the line's compilers write into `.comment`.
    pub comments: Vec<String>,
    /// The libraries the line ships, by their file names.
    pub libraries: Vec<String>,
}

impl Own {
    /// What the toolchain's own files may name: GCC's identification,
    /// `GCC: (GNU)` and its release, as a GCC built without a package
    /// version writes it (`gcc/version.cc`); and every file and link the
    /// destination's passes ship.
    #[must_use]
    pub fn of(toolchain: &Toolchain, recipes: &[Recipe]) -> Self {
        let shipped = |place: Place| {
            recipes.iter().filter(move |recipe| {
                (toolchain.passes.iter())
                    .any(|pass| pass.place == place && pass.recipe == recipe.name)
            })
        };
        let comments = shipped(Place::Tools)
            .filter(|recipe| recipe.name.as_str() == GCC)
            .map(|recipe| format!("GCC: (GNU) {}", recipe.version))
            .collect::<Vec<_>>();
        let mut libraries = shipped(Place::Destination)
            .flat_map(|recipe| recipe.outputs.shipped_names())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        libraries.sort();
        libraries.dedup();
        Self {
            comments,
            libraries,
        }
    }

    /// What a file of a recipe of the line may name: what the toolchain's
    /// own may ([`Own::of`]), and the official Clang the recipes are
    /// compiled with, as it says itself ([`Toolchain::compiler`]'s
    /// `comment`); and every file and link the runtime parts of `recipes`,
    /// the line's, ship.
    #[must_use]
    pub fn line(toolchain: &Toolchain, toolchain_recipes: &[Recipe], recipes: &[Recipe]) -> Self {
        let mut own = Self::of(toolchain, toolchain_recipes);
        own.comments.push(toolchain.compiler.comment.clone());
        own.libraries.extend(
            (recipes.iter())
                .flat_map(|recipe| recipe.outputs.shipped_names())
                .map(str::to_owned),
        );
        own.libraries.sort();
        own.libraries.dedup();
        own
    }
}

/// The recipe whose tools compile the line's root.
const GCC: &str = "gcc";

/// How a file names the environment it was built in, or why that cannot
/// be said of it: each a sentence about "it", for a message that names the
/// file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Contamination {
    /// Its bytes name a directory of the environment.
    #[error("it names {0}, of the build environment")]
    Path(&'static str),
    /// An ELF file the one reader of ELF cannot read, of which nothing can
    /// be said.
    #[error("it is an ELF file that cannot be read")]
    Unreadable(#[source] atomos_elf::Error),
    /// Another interpreter than the line's.
    #[error("it asks for the interpreter {0}, and the line's is {INTERPRETER} or {LOADER}")]
    Interpreter(String),
    /// A library the line does not ship.
    #[error("it needs {0}, which the line does not ship")]
    Needed(String),
    /// A directory it searches for libraries other than beside itself.
    #[error(
        "it searches {0} for libraries, and the line's files search only beside themselves ($ORIGIN)"
    )]
    SearchPath(String),
    /// A compiler or a linker that is not the line's.
    #[error("it says it was made by {0:?}, which is no compiler of the line")]
    Comment(String),
    /// A static library that cannot be read member by member, of which
    /// nothing can be said.
    #[error("it is an ar archive that cannot be read")]
    Archive(#[source] ar::Error),
    /// A member of a static library that names the environment.
    #[error("its member {name}: {why}")]
    Member {
        /// The member's name, as the archive writes it.
        name: String,
        /// How it names the environment, said of the member.
        why: Box<Contamination>,
    },
}

/// How `bytes`, a file the toolchain built, names its environment, in the
/// order [`Contamination`] lists the ways: none for a file of the line's
/// own. Every file is held to [`ENVIRONMENT`] by its bytes; a program or a
/// library to all the rest; an object file -- a start file, `crt1.o` -- to
/// what made it, as every program later linked with it carries it; a static
/// library member by member, as an object file each ([`ar::members`]) --
/// a thin one, whose members lie outside it, is refused; a file of no ELF
/// to its bytes alone.
#[must_use]
pub fn contaminations(bytes: &[u8], own: &Own) -> Vec<Contamination> {
    let mut found: Vec<Contamination> = ENVIRONMENT
        .iter()
        .filter(|path| bytes.windows(path.len()).any(|at| at == path.as_bytes()))
        .map(|path| Contamination::Path(path))
        .collect();
    if !(bytes.starts_with(ar::MAGIC) || bytes.starts_with(ar::THIN)) {
        found.extend(made(bytes, own));
        return found;
    }
    match ar::members(bytes) {
        Ok(members) => found.extend(members.into_iter().flat_map(|(name, member)| {
            made(member, own)
                .into_iter()
                .map(move |why| Contamination::Member {
                    name: String::from_utf8_lossy(name).into_owned(),
                    why: Box::new(why),
                })
        })),
        Err(error) => found.push(Contamination::Archive(error)),
    }
    found
}

/// How an ELF file `bytes` -- a program, a library or an object file --
/// says it was made against or by the environment: none for another file,
/// whose bytes [`contaminations`] holds alone.
fn made(bytes: &[u8], own: &Own) -> Vec<Contamination> {
    let mut found = Vec::new();
    match atomos_elf::read(bytes) {
        Ok(object) => {
            found.extend(
                (object.interpreter)
                    .filter(|interpreter| ![INTERPRETER, LOADER].contains(&interpreter.as_str()))
                    .map(Contamination::Interpreter),
            );
            found.extend(
                (object.needed.into_iter())
                    .filter(|needed| !own.libraries.contains(needed))
                    .map(Contamination::Needed),
            );
            found.extend(
                (object.runpath.into_iter())
                    .chain(object.rpath)
                    .flatten()
                    .filter(|directory| !beside_itself(directory))
                    .map(Contamination::SearchPath),
            );
        }
        // An object file, or a core: what made it is read below, and a core
        // ([`atomos_elf::comments`] refuses it as no object) holds nothing a
        // compiler wrote.
        Err(atomos_elf::Error::NotProgram) => {}
        Err(atomos_elf::Error::Short | atomos_elf::Error::NotElf) => return found,
        Err(error) => {
            found.push(Contamination::Unreadable(error));
            return found;
        }
    }
    match atomos_elf::comments(bytes) {
        Ok(comments) => found.extend(
            (comments.into_iter())
                .filter(|comment| !own.comments.contains(comment))
                .map(Contamination::Comment),
        ),
        Err(atomos_elf::Error::NotObject) => {}
        Err(error) => found.push(Contamination::Unreadable(error)),
    }
    found
}

/// Whether a search path's directory is the file's own or below it
/// (`$ORIGIN`, the loader's word for the directory the file is in).
fn beside_itself(directory: &str) -> bool {
    directory == "$ORIGIN" || directory.starts_with("$ORIGIN/")
}
