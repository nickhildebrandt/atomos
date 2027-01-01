// SPDX-License-Identifier: Apache-2.0

//! The debug information of every ELF file the build installed, separated
//! into an artefact of its own ([`super::DEBUG`]), never shipped
//! ([`atomos_recipe::plan::Step::SeparateDebug`]).
//!
//! As the GNU and LLVM tools document it (`objcopy(1)`, "--only-keep-debug";
//! `llvm-objcopy(1)`): for each ELF file of the destination, its debug
//! sections are copied into `<path>.debug` below [`super::DEBUG`], then
//! stripped from the file, which is given a `.gnu_debuglink` naming that
//! file and its CRC -- what a debugger follows to find it. A static
//! library, an `ar` archive of objects, is treated member by member by the
//! same tool, and given no link: no debugger loads an archive. The tool is
//! the official LLVM's `llvm-objcopy`, which the line's compilers come
//! with ([`atomos_recipe::toolchain::LLVM`]), started as every program of a
//! plan is, through the sandbox's door.
//!
//! A file whose debug information is there already -- separated by an
//! earlier pass into the same destination, carried with it -- is left as
//! it is.
//!
//! A file is an ELF file by its first four bytes, as the one reader of
//! ELF tells one ([`atomos_elf::is_elf`]), an archive by its eight, as the
//! one reader of `ar` does ([`atomos_archive_read::ar::MAGIC`]); nothing
//! else is touched, whatever its name.

use std::path::{Path, PathBuf};

use atomos_recipe::plan::DESTINATION;
use atomos_recipe::toolchain::LLVM;

use super::{DEBUG, Ended, Output, Program, Start};

/// The tool that separates it: the official LLVM's.
fn objcopy() -> String {
    format!("{LLVM}/bin/llvm-objcopy")
}

atomos_error::error! {
    /// Why the debug information was not separated.
    #[derive(Debug)]
    pub enum Unseparated {
        /// The destination could not be walked, or a file read.
        #[error("{} could not be read", path.display())]
        Io {
            /// The path.
            path: PathBuf,
            /// What the system said.
            #[source]
            cause: std::io::Error,
        },
        /// The tool could not be started for a file.
        #[error("llvm-objcopy could not be started for {file}")]
        Unstarted {
            /// The file, below the destination.
            file: String,
            /// What the system said.
            #[source]
            cause: std::io::Error,
        },
        /// The tool failed on a file.
        #[error("llvm-objcopy ended with {status} for {file}")]
        Failed {
            /// The file, below the destination.
            file: String,
            /// How it ended.
            status: String,
        },
    }
}

/// What a file of the destination is, by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Object {
    /// An ELF file: a program, a shared library, an object.
    Elf,
    /// An `ar` archive: a static library.
    Archive,
}

/// The debug information of every ELF file and archive below the
/// destination in `root` separated, each program started with `variables`
/// through `start`.
///
/// # Errors
///
/// [`Unseparated`], naming the file.
pub fn separated(
    root: &Path,
    variables: &[(String, String)],
    start: &mut Start<'_>,
) -> Result<(), Unseparated> {
    let destination = root.join(DESTINATION.trim_start_matches('/'));
    for (relative, object) in objects(&destination)? {
        let file = format!("{DESTINATION}/{relative}");
        let kept = format!("{DEBUG}/{relative}.debug");
        let kept_on_disk = root.join(kept.trim_start_matches('/'));
        // Separated already: by an earlier pass of the toolchain into the
        // same destination, whose debug information is carried with it.
        // Separated again, it would be the stripped file's, and empty.
        if std::fs::symlink_metadata(&kept_on_disk).is_ok() {
            continue;
        }
        // The directories it is kept in: the debug place's own for a file
        // the destination holds at its top.
        let within = relative
            .rsplit_once('/')
            .map_or("", |(directories, _)| directories);
        let directories = root.join(DEBUG.trim_start_matches('/')).join(within);
        std::fs::create_dir_all(&directories).map_err(|cause| Unseparated::Io {
            path: directories.clone(),
            cause,
        })?;
        let tool = objcopy();
        let mut stripped = vec![tool.clone(), "--strip-debug".to_owned()];
        if object == Object::Elf {
            stripped.push(format!("--add-gnu-debuglink={kept}"));
        }
        stripped.push(file.clone());
        let commands = [
            vec![
                tool.clone(),
                "--only-keep-debug".to_owned(),
                file.clone(),
                kept,
            ],
            stripped,
        ];
        for command in &commands {
            let ended = start(Program {
                directory: "/",
                command,
                variables,
                output: Output::Logged,
            })
            .map_err(|cause| Unseparated::Unstarted {
                file: relative.clone(),
                cause,
            })?;
            let Ended { success, status } = ended;
            if !success {
                return Err(Unseparated::Failed {
                    file: relative,
                    status,
                });
            }
        }
    }
    Ok(())
}

/// Every regular file below `top` that is an ELF file or an archive, by its
/// path below it, in the order of their paths: no link is followed.
fn objects(top: &Path) -> Result<Vec<(String, Object)>, Unseparated> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |cause| Unseparated::Io { path, cause }
    };
    let mut found = Vec::new();
    let mut pending = vec![top.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            // A build that installs nothing has no destination.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && directory == top => {
                return Ok(found);
            }
            Err(error) => return Err(io(&directory)(error)),
        };
        for entry in entries {
            let path = entry.map_err(io(&directory))?.path();
            let kind = std::fs::symlink_metadata(&path)
                .map_err(io(&path))?
                .file_type();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file()
                && let Some(object) = object(&path).map_err(io(&path))?
            {
                let relative = path
                    .strip_prefix(top)
                    .ok()
                    .map_or_default(|relative| relative.to_string_lossy().into_owned());
                found.push((relative, object));
            }
        }
    }
    found.sort();
    Ok(found)
}

/// What the file at `path` is by its first bytes, if an object at all.
fn object(path: &Path) -> Result<Option<Object>, std::io::Error> {
    use std::io::Read as _;
    let mut start = [0u8; 8];
    let mut file = std::fs::File::open(path)?;
    let mut read = 0;
    while read < start.len() {
        match file.read(&mut start[read..])? {
            0 => break,
            more => read += more,
        }
    }
    let start = &start[..read];
    Ok(if atomos_elf::is_elf(start) {
        Some(Object::Elf)
    } else if start.starts_with(atomos_archive_read::ar::MAGIC) {
        Some(Object::Archive)
    } else {
        None
    })
}
