// SPDX-License-Identifier: GPL-3.0-or-later

//! Why an operation failed. Each variant is one thing a person can be told
//! and do something about; the program words it in their language, and the
//! journal reads it whole with every cause under it (§5d rule 39).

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
        #[error("{} could not be opened", path.display())]
        Open {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// The file is no archive of a type the engine reads.
        #[error("{} is no archive of a type that can be read", path.display())]
        Unsupported {
            /// The file.
            path: PathBuf,
        },
        /// The archive could not be read through: damaged, cut short, or a
        /// method of compression the engine does not have.
        #[error("{} could not be read", path.display())]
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
        #[error("{} could not be read by its reader", path.display())]
        Reader {
            /// The archive.
            path: PathBuf,
            /// How the reader failed.
            #[source]
            source: crate::reading::Failure,
        },
        /// An entry is encrypted, which this release does not read.
        #[error("{entry} is encrypted")]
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
        #[error("{} could not be written", path.display())]
        Write {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: io::Error,
        },
        /// A file or folder to add could not be read.
        #[error("{} could not be read", path.display())]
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
        #[error("{} changed while it was read", path.display())]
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
        #[error("{name:?} is no name for an entry")]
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
        #[error("{name:?} is not UTF-8, which a ZIP archive's names are said to be")]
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
        #[error("{path} is already in the archive")]
        NameTaken {
            /// The name.
            path: Name,
        },
    }
}
