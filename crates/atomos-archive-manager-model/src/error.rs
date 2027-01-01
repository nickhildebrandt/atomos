// SPDX-License-Identifier: GPL-3.0-or-later

//! Why an operation failed. Each variant is one thing a person can be told
//! and do something about; the program words it in their language, and the
//! journal reads it whole with every cause under it (§5d rule 39).
//!
//! **No text names a person's file** (CONTRIBUTING §12d, "No entry holds a
//! person's content"; REQ-SEC-250). An error's text says what failed by its
//! kind -- a file could not be opened, an entry is encrypted, a name is
//! taken -- and never which: the archive's path, an entry's name and a name
//! the person typed are fields for the program, which shows the person their
//! own, and no text formats them.

use std::io;
use std::path::PathBuf;

use atomos_archive::name::{Name, Refusal};

use crate::format::Format;

atomos_error::error! {
    /// Why an operation on an archive failed.
    #[derive(Debug)]
    pub enum Error {
        /// The person stopped it.
        #[error("the operation was stopped")]
        Cancelled,
        /// A file could not be opened.
        #[error("a file could not be opened")]
        Open {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The file is no archive of a type the engine reads.
        #[error("the file is no archive of a type that can be read")]
        Unsupported,
        /// The archive could not be read through: damaged, cut short, or a
        /// method of compression the engine does not have.
        #[error("the archive could not be read")]
        Damaged {
            /// The archive.
            path: PathBuf,
            /// What the reader said.
            #[source]
            source: io::Error,
        },
        /// The archive's reader failed: it could not be started, said nothing
        /// for its deadline, ended before its answer -- its limits or its
        /// filter ended it -- or answered out of turn. It was ended.
        #[error("the archive could not be read by its reader")]
        Reader {
            /// How the reader failed.
            #[source]
            source: crate::reading::Failure,
        },
        /// An entry is encrypted, which this release does not read.
        #[error("an entry is encrypted")]
        Encrypted {
            /// The entry's name.
            entry: String,
        },
        /// The archive has more entries than the limit.
        #[error("the archive has more than {limit} entries")]
        TooManyEntries {
            /// The limit.
            limit: usize,
        },
        /// The archive's names make more folders than the limit of its
        /// entries: each name makes the folders it lies under, named or not.
        #[error("the archive's names make more than {limit} folders")]
        TooManyFolders {
            /// The limit.
            limit: usize,
        },
        /// A file could not be written.
        #[error("a file could not be written")]
        Write {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// A file or folder to add could not be read.
        #[error("a file or folder to add could not be read")]
        Source {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// A file or folder to add changed after it was chosen: its size while
        /// it was read, the file in its place, or a folder above it replaced by
        /// a symbolic link.
        #[error("a file or folder to add changed while it was read")]
        Changed {
            /// The file.
            path: PathBuf,
        },
        /// The destination has not the room the files need.
        #[error("{needed} bytes are needed and {available} are free")]
        NoSpace {
            /// Bytes needed.
            needed: u64,
            /// Bytes free.
            available: u64,
        },
        /// The archive's type cannot be changed, only read.
        #[error("archives of type {format:?} cannot be modified")]
        NotModifiable {
            /// The type.
            format: Format,
        },
        /// The type cannot hold what was given: a single compressed file holds
        /// one file.
        #[error("archives of type {format:?} hold a single file")]
        SingleFile {
            /// The type.
            format: Format,
        },
        /// The archive itself was among the files to add.
        #[error("an archive cannot be added to itself")]
        AddedToItself,
        /// A name given for an entry is not one.
        #[error("a name given is no name for an entry")]
        InvalidName {
            /// The name.
            name: String,
            /// Why not.
            #[source]
            refusal: Refusal,
        },
        /// A name or a link's target that is not UTF-8, which a ZIP archive
        /// this program writes says its names are: refused, never written as
        /// another.
        #[error("a name is not UTF-8, which a ZIP archive's names are said to be")]
        NotUtf8 {
            /// The entry's name, as a person reads it.
            name: String,
        },
        /// The archive holds entries whose names were refused, which a changed
        /// archive could not carry over: it is only read.
        #[error("the archive holds {count} entries whose names were refused")]
        HasRefused {
            /// How many.
            count: usize,
        },
        /// An entry of that name is already there.
        #[error("the name is already in the archive")]
        NameTaken {
            /// The name.
            path: Name,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use atomos_archive::name::{Bounds, Form, Name, Refusal};

    use super::Error;
    use crate::reading::{Breach, Failure, NAME};

    /// Verifies: REQ-SEC-250. Technique: partition -- every variant that
    /// holds a path, an entry's name or a name typed, each with one that
    /// names a person's file. Oracle: the journal's content rule
    /// (CONTRIBUTING §12d): each text says what failed by its kind, and is
    /// exactly that text, whatever the file; a refused name's reason is its
    /// cause, said once beneath it.
    #[test]
    fn no_text_names_the_file_the_name_or_the_entry_it_failed_on() {
        let path = || PathBuf::from("/home/ada/letters to Lovelace.zip");
        let system = || io::Error::from(io::ErrorKind::PermissionDenied);
        let taken = Name::read(
            b"letters/to Lovelace.txt",
            Form::Normalised,
            Bounds::default(),
        )
        .unwrap_or_else(|refusal| panic!("{refusal:?}"));
        let said = [
            (
                Error::Open {
                    path: path(),
                    source: system(),
                },
                "a file could not be opened",
            ),
            (
                Error::Unsupported,
                "the file is no archive of a type that can be read",
            ),
            (
                Error::Damaged {
                    path: path(),
                    source: system(),
                },
                "the archive could not be read",
            ),
            (
                Error::Reader {
                    source: Failure::Breach {
                        helper: NAME,
                        breach: Breach::OutOfTurn {
                            said: "no format first",
                        },
                    },
                },
                "the archive could not be read by its reader",
            ),
            (
                Error::Encrypted {
                    entry: "letters/to Lovelace.txt".to_owned(),
                },
                "an entry is encrypted",
            ),
            (
                Error::Write {
                    path: path(),
                    source: system(),
                },
                "a file could not be written",
            ),
            (
                Error::Source {
                    path: path(),
                    source: system(),
                },
                "a file or folder to add could not be read",
            ),
            (
                Error::Changed { path: path() },
                "a file or folder to add changed while it was read",
            ),
            (
                Error::InvalidName {
                    name: "to Lovelace/again".to_owned(),
                    refusal: Refusal::Separator,
                },
                "a name given is no name for an entry",
            ),
            (
                Error::NotUtf8 {
                    name: "to Lovelace\u{fffd}".to_owned(),
                },
                "a name is not UTF-8, which a ZIP archive's names are said to be",
            ),
            (
                Error::NameTaken { path: taken },
                "the name is already in the archive",
            ),
        ];
        for (error, text) in said {
            assert_eq!(error.to_string(), text, "{}", atomos_error::said(&error));
            assert!(
                !atomos_error::said(&error).contains("Lovelace"),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
