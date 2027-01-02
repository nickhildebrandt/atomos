// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask build tablets --release-archive <FILE>`: libwacom's
//! release archive, which the drawing tablets' database is generated from
//! (`atomos-drawing-tablets`), taken into the tree as it was fetched by
//! hand.
//!
//! `libwacom.release`, in [`DIRECTORY`], names the release, where libwacom
//! publishes its archive, and the archive's SHA-256 as published beside it.
//! The step checks the archive against that digest, and only then lays it
//! as [`ARCHIVE`], whole and unpacked by nothing: the crate's generator
//! reads the release's tablet and stylus files out of it, checking the
//! same digest first, and the oracle test builds libwacom of it. A new
//! release is its row changed by hand, then this step, then the tables
//! written again (`cargo xtask build golden --package atomos-drawing-tablets
//! --test carried`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;

use crate::task::{Misread, required};

/// The crate's data, from the repository's root.
pub const DIRECTORY: &str = "crates/atomos-drawing-tablets/data/";

/// The record of the release, in [`DIRECTORY`].
pub const RELEASE: &str = "libwacom.release";

/// The archive as published, in [`DIRECTORY`].
pub const ARCHIVE: &str = "libwacom.tar.xz";

atomos_error::error! {
    /// Why the release could not be taken in.
    #[derive(Debug)]
    pub enum Error {
        /// The directory the task was started in could not be read.
        #[error("the working directory could not be read")]
        Unplaced(#[source] std::io::Error),
        /// The repository could not be found.
        #[error(transparent)]
        Repository(#[from] crate::repository::Error),
        /// A file could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file could not be written.
        #[error("{} could not be written", path.display())]
        Unwritten {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A line of the record is not a release, its place and its SHA-256.
        #[error("{RELEASE} holds a line that is not a release, its place and its SHA-256")]
        Malformed(#[source] atomos_tsv::Refused),
        /// The record names no release, or more than one.
        #[error("{RELEASE} names {0} releases, and names one")]
        Releases(usize),
        /// The archive is not the one libwacom published.
        #[error(
            "{} is not the archive libwacom published: its SHA-256 is {found}, and {RELEASE} \
         records {recorded}; fetch it again from {place}",
            archive.display()
        )]
        Digest {
            /// The archive.
            archive: PathBuf,
            /// Where libwacom publishes it.
            place: String,
            /// The published digest the record holds.
            recorded: String,
            /// The archive's.
            found: String,
        },
    }
}

/// The record's one row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    /// Where libwacom publishes its archive.
    place: String,
    /// The archive's SHA-256 as published.
    published: String,
}

/// `cargo xtask build tablets --release-archive <FILE>`, run in the repository
/// the working directory is in: 0 where the archive was taken in or is
/// the tree's already, 1 otherwise.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let archive: PathBuf = required(invocation, &atomos_task_grammar::tablets::ARCHIVE)?;
    Ok(task(
        std::env::current_dir().map_err(Error::Unplaced),
        &archive,
        output,
    ))
}

/// The task run in `here`, the directory it was started in, showing what
/// it did on `output`.
fn task(here: Result<PathBuf, Error>, archive: &Path, output: &Output) -> ExitCode {
    let root = here.and_then(|here| Ok(crate::repository::root(&here)?));
    match root.and_then(|root| taken(&root, archive)) {
        Ok(Some(path)) => {
            output.relayed(format!("written {path}\n"));
            ExitCode::SUCCESS
        }
        Ok(None) => {
            output.relayed(format!("{DIRECTORY}{ARCHIVE} is that archive already\n"));
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The release's archive `archive` taken into the repository at `root`:
/// checked against its published SHA-256, then laid as [`ARCHIVE`]; the
/// path written from the root, or none where the tree holds that archive
/// already.
///
/// # Errors
///
/// The record does not read, the archive is not the one published -- in
/// which case nothing is written -- or it cannot be read or written.
pub fn taken(root: &Path, archive: &Path) -> Result<Option<String>, Error> {
    let directory = root.join(DIRECTORY);
    let release = release(&read_text(&directory.join(RELEASE))?)?;
    // Read once: what is laid is what was summed, whatever the file
    // becomes meanwhile.
    let bytes = read_bytes(archive)?;
    let found = crate::digest::of_bytes(&bytes);
    if found != release.published {
        return Err(Error::Digest {
            archive: archive.to_owned(),
            place: release.place,
            recorded: release.published,
            found,
        });
    }
    let kept = directory.join(ARCHIVE);
    if read_bytes(&kept).ok().as_deref() == Some(bytes.as_slice()) {
        return Ok(None);
    }
    write(&kept, &bytes)?;
    Ok(Some(format!("{DIRECTORY}{ARCHIVE}")))
}

/// The columns of the record's row.
const RELEASE_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["release", "place", "published"]);

/// The one release the record `text` names.
fn release(text: &str) -> Result<Release, Error> {
    let rows: Vec<Release> = RELEASE_FORM
        .rows(text)
        .map(|row| {
            let [_, place, published] = row.map_err(Error::Malformed)?.values;
            Ok(Release {
                place: place.to_owned(),
                published: published.to_owned(),
            })
        })
        .collect::<Result<_, Error>>()?;
    match <[Release; 1]>::try_from(rows) {
        Ok([release]) => Ok(release),
        Err(rows) => Err(Error::Releases(rows.len())),
    }
}

/// The bytes of `path`.
fn read_bytes(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })
}

/// The text of `path`.
fn read_text(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Unread {
        path: path.to_owned(),
        source,
    })
}

/// `bytes` written to `path`.
fn write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    std::fs::write(path, bytes).map_err(|source| Error::Unwritten {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests;
