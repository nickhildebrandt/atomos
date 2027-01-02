// SPDX-License-Identifier: Apache-2.0

//! Whether a file the line built names the environment it was built in
//! beyond what the line takes of it: host contamination (roadmap M24.5).
//! The toolchain's passes and every recipe run on a Debian stable
//! environment ([`atomos_recipe::toolchain`]) and make what every image of
//! the line ships. Of that environment the line takes one thing on
//! purpose, its GCC (D-20261227-0946), which compiles glibc -- and so every
//! program, which takes glibc's start files, and every library that takes
//! a member of `libc_nonshared.a`, carries what it wrote -- and nothing
//! else: none of it may take a header, a library or a search path of it,
//! or be made by another compiler of it. One check for the toolchain's root
//! and every recipe's destination alike, before the store keeps it
//! (`crate::line`; decisions-r11 R11-5).
//!
//! What a file may name is said positively, from the line's own: an ELF
//! file's interpreter is [`INTERPRETER`] -- or [`LOADER`], the same loader
//! where glibc installs it, for glibc's own files -- each library it needs
//! is one the line ships, it searches for libraries only where glibc's
//! gconv modules do, beside itself (`$ORIGIN`, in `DT_RUNPATH` or
//! `DT_RPATH`), and only below [`SEARCHING`], and each string of its
//! `.comment` section is one of the line's own compilers' ([`Own`]): the
//! official LLVM's Clang and LLD, and the environment's GCC at the version
//! its lock pins -- another version of it, a GCC of any other build or
//! another compiler of the environment is said; and a file of the runtime,
//! which the official Clang builds, names the official LLVM's alone. An object file -- a start
//! file, and each member of a static library -- is held to its `.comment`
//! as well: every program later linked with it carries what made it. Its
//! bytes, ELF or not -- an object file and an archive too -- name no
//! directory of the environment ([`ENVIRONMENT`]): the Debian multiarch
//! directories and the official LLVM. Every ELF fact is read by the one
//! reader of ELF, [`atomos_elf`]; every archive by the one reader of `ar`.
//!
//! What it proves, and what not: a file that passes names no directory of
//! the environment and says no compiler made it but the line's -- the
//! traces a host leaves in a build. It does not prove that nothing of the
//! environment shaped the bytes: a compiler can say another's name, code
//! can be inlined from a header without naming it, and a fault of the
//! environment's tools leaves no name in the code it changed. That the
//! line's root is a function of its sources alone is not shown here; a
//! second build in another environment, which would have, is struck
//! (D-20261224-0010) (`docs/build/toolchain.md`).

use atomos_archive_read::ar;
use atomos_recipe::Recipe;
use atomos_recipe::toolchain::Toolchain;

/// The interpreter the x86-64 psABI names, which the line's root reaches
/// through its link `/lib64` to its loader ([`atomos_objects::ROOT_LINKS`]).
pub const INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";

/// The loader itself, where glibc installs it (`libc_cv_rtlddir`): the
/// interpreter glibc's own programs and `libc.so.6` ask for, as glibc links
/// them (`Makeconfig:581`, `-dynamic-linker=$(rtlddir)/...`).
pub const LOADER: &str = "/usr/lib/ld-linux-x86-64.so.2";

/// What of the environment no file the line ships names: Debian's
/// multiarch directories (`/usr/lib/x86_64-linux-gnu`,
/// `/usr/include/x86_64-linux-gnu` and its GCC's), the official LLVM's
/// place outside the line's root ([`atomos_recipe::toolchain::LLVM`]), and
/// the place the root is laid for a recipe's build
/// ([`atomos_recipe::plan::ROOT`]).
pub const ENVIRONMENT: [&str; 3] = ["/x86_64-linux-gnu", "/sysroot/", "/opt/llvm/"];

/// The one directory of the root whose files may search for libraries, and
/// only beside themselves: glibc's gconv modules (measurement 0355: 14 of
/// them carry `$ORIGIN`, and no other file of the root a search path).
pub const SEARCHING: &str = "/usr/lib/gconv/";

/// What the line's own files may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// The strings the line's compilers write into `.comment`.
    pub comments: Vec<String>,
    /// The strings the official LLVM's Clang and LLD write, which alone
    /// build the runtime ([`Own::clang_built`]).
    pub clang: Vec<String>,
    /// The paths in the root of what the passes the official Clang builds
    /// install -- the runtime's files, and its directories with everything
    /// below them -- each from the root, `/usr/lib/libc++.so.1`: a file
    /// there may say no other compiler made it, not even the environment's
    /// GCC, which builds glibc alone.
    pub clang_built: Vec<String>,
    /// The libraries the line ships, by their file names.
    pub libraries: Vec<String>,
}

impl Own {
    /// What the toolchain's own files may name: the official LLVM's
    /// identification, as its Clang and its LLD write theirs
    /// ([`atomos_recipe::toolchain::Compiler`]), which build the root's
    /// runtime; the environment's GCC's, at its package's version as
    /// `laid` -- each package's name and Debian version, as the
    /// environment's lock pins them -- says it
    /// ([`atomos_recipe::toolchain::Environment::gcc_comment`]), none where
    /// its package is not laid; every path the passes the official Clang
    /// builds -- a `CMake` pass's -- install, held to the official LLVM's
    /// alone; and every file and link the passes ship.
    #[must_use]
    pub fn of(toolchain: &Toolchain, recipes: &[Recipe], laid: &[(&str, &str)]) -> Self {
        let clang = toolchain.compiler.comments.clone();
        let comments = (clang.iter().cloned())
            .chain(toolchain.environment.gcc_comment(laid))
            .collect::<Vec<_>>();
        let passed = || {
            recipes
                .iter()
                .filter(|recipe| (toolchain.passes.iter()).any(|pass| pass.recipe == recipe.name))
        };
        let mut libraries = passed()
            .flat_map(|recipe| recipe.outputs.shipped_names())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        libraries.sort();
        libraries.dedup();
        let mut clang_built = passed()
            .filter(|recipe| matches!(recipe.build, atomos_recipe::system::Build::Cmake(_)))
            .flat_map(|recipe| recipe.outputs.all())
            .map(|output| output.path.as_str().to_owned())
            .collect::<Vec<_>>();
        clang_built.sort();
        clang_built.dedup();
        Self {
            comments,
            clang,
            clang_built,
            libraries,
        }
    }

    /// What a recipe's files may name: this, and each library `recipes`
    /// ship -- the recipe's own and its inputs', what its build was given
    /// to link against beside the toolchain's root.
    #[must_use]
    pub fn and_shipped_by<'a>(&self, recipes: impl IntoIterator<Item = &'a Recipe>) -> Self {
        let mut libraries = self.libraries.clone();
        libraries.extend(
            (recipes.into_iter())
                .flat_map(|recipe| recipe.outputs.shipped_names())
                .map(str::to_owned),
        );
        libraries.sort();
        libraries.dedup();
        Self {
            libraries,
            ..self.clone()
        }
    }

    /// Whether the file at `path` in the root is one a pass the official
    /// Clang builds installed: at one of [`Own::clang_built`] or below it.
    fn built_by_clang(&self, path: &str) -> bool {
        let path = format!("/{}", path.trim_start_matches('/'));
        (self.clang_built.iter()).any(|built| {
            path == *built
                || path
                    .strip_prefix(built.as_str())
                    .is_some_and(|below| below.starts_with('/'))
        })
    }
}

atomos_error::error! {
    /// How a file names the environment it was built in, or why that cannot
    /// be said of it: each a sentence about "it", for a message that names the
    /// file.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A directory it searches for libraries, where it is no file of
        /// [`SEARCHING`] or the directory is not beside it.
        #[error(
            "it searches {0} for libraries, and only the line's gconv modules search, beside \
         themselves ($ORIGIN)"
        )]
        SearchPath(String),
        /// A compiler or a linker that is not the line's.
        #[error("it says it was made by {0:?}, which is no compiler of the line")]
        Comment(String),
        /// A compiler of the line other than the official LLVM's, in a file of
        /// the runtime, which the official Clang and LLD alone build.
        #[error(
            "it says it was made by {0:?}, and the runtime the official Clang builds is made by it \
         and its LLD alone"
        )]
        NotClang(String),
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
}

/// How `bytes`, the file the toolchain built at `path` in the root, names
/// its environment, in the order [`Contamination`] lists the ways: none
/// for a file of the line's own. Every file is held to [`ENVIRONMENT`] by
/// its bytes; a program or a
/// library to all the rest; an object file -- a start file, `crt1.o` -- to
/// what made it, as every program later linked with it carries it; a static
/// library member by member, as an object file each ([`ar::read`] in the
/// dialect [`ar::Dialect::StaticLibrary`]) -- a thin one, whose members lie
/// outside it, is refused; a file of no ELF to its bytes alone.
#[must_use]
pub fn contaminations(path: &str, bytes: &[u8], own: &Own) -> Vec<Contamination> {
    let mut found: Vec<Contamination> = ENVIRONMENT
        .iter()
        .filter(|path| bytes.windows(path.len()).any(|at| at == path.as_bytes()))
        .map(|path| Contamination::Path(path))
        .collect();
    if !(bytes.starts_with(ar::MAGIC) || bytes.starts_with(ar::THIN)) {
        found.extend(made(path, bytes, own));
        return found;
    }
    match ar::read(bytes, ar::Dialect::StaticLibrary) {
        Ok(members) => found.extend(members.into_iter().flat_map(|member| {
            made(path, member.contents, own)
                .into_iter()
                .map(move |why| Contamination::Member {
                    name: String::from_utf8_lossy(member.name).into_owned(),
                    why: Box::new(why),
                })
        })),
        Err(error) => found.push(Contamination::Archive(error)),
    }
    found
}

/// How an ELF file `bytes` at `path` -- a program, a library or an object
/// file -- says it was made against or by the environment: none for
/// another file, whose bytes [`contaminations`] holds alone.
fn made(path: &str, bytes: &[u8], own: &Own) -> Vec<Contamination> {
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
            let searching = format!("/{}", path.trim_start_matches('/')).starts_with(SEARCHING);
            found.extend(
                (object.runpath.into_iter())
                    .chain(object.rpath)
                    .flatten()
                    .filter(|directory| !(searching && beside_itself(directory)))
                    .map(Contamination::SearchPath),
            );
        }
        // An object file: what made it is read below.
        Err(atomos_elf::Error::NotProgram) => {}
        // No ELF file, and a core, which holds nothing a compiler wrote, or
        // a file of another type.
        Err(
            atomos_elf::Error::Short | atomos_elf::Error::NotElf | atomos_elf::Error::NotObject,
        ) => return found,
        Err(error) => {
            found.push(Contamination::Unreadable(error));
            return found;
        }
    }
    let clang_built = own.built_by_clang(path);
    match atomos_elf::comments(bytes) {
        Ok(comments) => found.extend((comments.into_iter()).filter_map(|comment| {
            if !own.comments.contains(&comment) {
                Some(Contamination::Comment(comment))
            } else if clang_built && !own.clang.contains(&comment) {
                Some(Contamination::NotClang(comment))
            } else {
                None
            }
        })),
        Err(error) => found.push(Contamination::Unreadable(error)),
    }
    found
}

/// Whether a search path's directory is the file's own or below it
/// (`$ORIGIN`, the loader's word for the directory the file is in).
fn beside_itself(directory: &str) -> bool {
    directory == "$ORIGIN" || directory.starts_with("$ORIGIN/")
}
