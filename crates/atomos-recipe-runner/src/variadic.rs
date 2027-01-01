// SPDX-License-Identifier: Apache-2.0

//! Every program and library a C or C++ build installed held to its
//! variadic functions handing their floating-point arguments on
//! ([`atomos_recipe::plan::Step::Variadic`]; REQ-BUILD-795).
//!
//! LLVM's x86-64 backend saves the vector registers a variadic function's
//! floating-point arguments come in at the start of its first block, and
//! looks for that saving there alone when it writes it out
//! (`X86ExpandPseudo.cpp`, `expandPseudosWhichAffectControlFlow`). Where
//! `-fstack-clash-protection` probes the function's frame in a loop -- a
//! frame of more than eight probes, 32 KiB, or one aligned to the probe
//! size -- the loop moves the rest of that block into another, and the
//! saving is never written: the function reads each such argument as zero
//! (measurement 0584; Clang 19.1.7 and the line's 23.1.8 alike, at every
//! level of optimisation). GCC's code is right. So a recipe whose build
//! has such a function is built by GCC, as the line's choice of compiler
//! allows (D-20261224-0014), with the whole profile.
//!
//! Which functions those are is read from what the build made, never
//! guessed from its sources: of every program, shared library and object
//! file under the destination, and of every member of each static library
//! (an `ar` archive, read by the one reader of `ar`), before its debugging
//! information is separated ([`super::debug`]), each variadic function
//! that information describes, the compiler of its compile unit, and
//! whether its first instructions probe its stack in a loop -- by the one
//! reader of ELF ([`atomos_elf::variadic`]), which lays an object out as a
//! linker would first. A static library is held here, in the recipe that
//! builds it: its debugging information is separated before another
//! recipe links it, which could then no longer tell its functions. A
//! build with any such function LLVM compiled is refused, every one of
//! them named with its file. What the reader cannot tell ends the build
//! too, naming the file: code that no debugging information describes --
//! a file its build stripped, or compiled without `-g` -- among it. A file
//! for another machine holds no code of this backend's.

use std::path::{Path, PathBuf};

use atomos_archive_read::ar;
use atomos_recipe::plan::DESTINATION;

use super::debug::{Object, objects};

atomos_error::error! {
    /// Why a build's programs and libraries were refused or could not be read.
    #[derive(Debug)]
    pub enum Refused {
        /// The destination could not be walked, or a file read.
        #[error("{} could not be read", path.display())]
        Io {
            /// The path.
            path: PathBuf,
            /// What the system said.
            #[source]
            cause: std::io::Error,
        },
        /// A file is no program, library or object the reader of ELF reads,
        /// its debugging information cannot be read whole, or it has code
        /// that none describes.
        #[error("{file} could not be read for its variadic functions")]
        Unread {
            /// The file, below the destination; a member of a static library
            /// as `<library>(<member>)`.
            file: String,
            /// What the reader of ELF said.
            #[source]
            cause: atomos_elf::Error,
        },
        /// A static library's members cannot be read.
        #[error("{file} could not be read as a static library")]
        Archive {
            /// The file, below the destination.
            file: String,
            /// What the reader of `ar` said.
            #[source]
            cause: ar::Error,
        },
        /// Variadic functions LLVM compiled with a prologue that probes the
        /// stack in a loop, each by its file, its name and its entry.
        #[error(
            "variadic functions LLVM compiled with a prologue that probes the stack in a loop, \
             which read their floating-point arguments as zero (measurement 0584): {}; the recipe is \
             built by GCC",
            exposed.join(", ")
        )]
        Exposed {
            /// Each function, as `<file>: <name> at <entry>`.
            exposed: Vec<String>,
        },
    }
}

/// Every program, library and object below the destination in `root`, and
/// every member of each static library there, held to no variadic
/// function LLVM compiled with a prologue that probes its stack in a loop.
///
/// # Errors
///
/// [`Refused`]: a file that could not be read, or every such function.
pub fn held(root: &Path) -> Result<(), Refused> {
    let destination = root.join(DESTINATION.trim_start_matches('/'));
    let objects = objects(&destination).map_err(|(path, cause)| Refused::Io { path, cause })?;
    let mut exposed = Vec::new();
    for (relative, object) in objects {
        let path = destination.join(&relative);
        let bytes = std::fs::read(&path).map_err(|cause| Refused::Io { path, cause })?;
        if object != Object::Archive {
            exposed_in(&relative, &bytes, &mut exposed)?;
            continue;
        }
        let members =
            ar::read(&bytes, ar::Dialect::StaticLibrary).map_err(|cause| Refused::Archive {
                file: relative.clone(),
                cause,
            })?;
        // Its table of symbols and of long names are no ELF files.
        for member in members
            .iter()
            .filter(|each| atomos_elf::is_elf(each.contents))
        {
            let named = format!("{relative}({})", String::from_utf8_lossy(member.name));
            exposed_in(&named, member.contents, &mut exposed)?;
        }
    }
    if exposed.is_empty() {
        Ok(())
    } else {
        Err(Refused::Exposed { exposed })
    }
}

/// Adds to `exposed` each variadic function of `bytes`, the file `file`,
/// that LLVM compiled with a prologue that probes its stack in a loop.
///
/// # Errors
///
/// [`Refused::Unread`]: a file for this machine that cannot be read.
fn exposed_in(file: &str, bytes: &[u8], exposed: &mut Vec<String>) -> Result<(), Refused> {
    let functions = match atomos_elf::variadic(bytes) {
        Ok(functions) => functions,
        // Code for another machine.
        Err(cause) if cause.foreign() => return Ok(()),
        Err(cause) => {
            return Err(Refused::Unread {
                file: file.to_owned(),
                cause,
            });
        }
    };
    exposed.extend(
        (functions.iter())
            .filter(|function| function.exposed())
            .map(|function| format!("{file}: {} at {:#x}", function.name, function.entry)),
    );
    Ok(())
}
