// SPDX-License-Identifier: Apache-2.0

//! What a program of the workspace is linked against, as its ELF header
//! says: the loader that runs it and the shared objects it needs. Each
//! program's own `tests/linked.rs` holds the list to Debian's names
//! ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)):
//! a `-sys` crate that found no library falls back to compiling its own
//! copy, which leaves its name out, and a library added is one more
//! package the image needs.

use std::path::Path;

/// A program's loader and the libraries it needs besides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    /// The loader's file name, from the interpreter's path.
    pub loader: Option<String>,
    /// The shared objects it needs, sorted, the loader left out: a debug
    /// build names it among its libraries as well, and it is the
    /// interpreter either way.
    pub libraries: Vec<String>,
}

atomos_error::error! {
    /// Why a program's links could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The program could not be read.
        #[error("cannot read {program}: {why}")]
        Unreadable {
            /// The program.
            program: String,
            /// What the system said.
            why: std::io::Error,
        },
        /// The program is no ELF program for this machine.
        #[error("{program} is no program for this machine: {why}")]
        Foreign {
            /// The program.
            program: String,
            /// What its header said.
            why: atomos_elf::Error,
        },
    }
}

/// What the program at `program` is linked against.
///
/// # Errors
///
/// Where it cannot be read, or is no ELF program for this machine.
pub fn read(program: impl AsRef<Path>) -> Result<Linked, Error> {
    let program = program.as_ref();
    let named = || program.display().to_string();
    let binary = std::fs::read(program).map_err(|why| Error::Unreadable {
        program: named(),
        why,
    })?;
    let header = atomos_elf::read(&binary).map_err(|why| Error::Foreign {
        program: named(),
        why,
    })?;
    let loader = header
        .interpreter
        .as_deref()
        .and_then(|path| path.rsplit('/').next())
        .map(str::to_owned);
    let mut libraries: Vec<String> = header
        .needed
        .into_iter()
        .filter(|name| Some(name) != loader.as_ref())
        .collect();
    libraries.sort_unstable();
    Ok(Linked { loader, libraries })
}

#[cfg(test)]
mod tests {
    use super::{Error, read};

    #[test]
    fn a_program_that_is_not_there_or_not_a_program_is_said_so() {
        let place = tempfile::tempdir().expect("a directory");
        let absent = place.path().join("absent");
        assert!(matches!(read(&absent), Err(Error::Unreadable { .. })));
        let text = place.path().join("text");
        std::fs::write(&text, "not a program").expect("the file");
        let Err(error) = read(&text) else {
            panic!("text is no program");
        };
        assert!(error.to_string().starts_with(&format!(
            "{} is no program for this machine: ",
            text.display()
        )));
    }

    #[test]
    fn the_test_runner_itself_has_a_loader_and_no_loader_among_its_libraries() {
        let linked = read(std::env::current_exe().expect("this test")).expect("a program");
        let loader = linked.loader.expect("a dynamically linked test");
        assert!(
            !linked.libraries.contains(&loader),
            "{:?}",
            linked.libraries
        );
        assert!(linked.libraries.is_sorted());
    }
}
