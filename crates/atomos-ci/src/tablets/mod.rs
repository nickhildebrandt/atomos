// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask tablets <archive>`: libwacom's release archive, which the
//! drawing tablets' database is generated from (`atomos-drawing-tablets`),
//! taken into the tree as it was fetched by hand.
//!
//! `libwacom.release`, in [`DIRECTORY`], names the release, where libwacom
//! publishes its archive, and the archive's SHA-256 as published beside it.
//! The step checks the archive against that digest, and only then lays it
//! as [`ARCHIVE`], whole and unpacked by nothing: the crate's generator
//! reads the release's tablet and stylus files out of it, checking the
//! same digest first, and the oracle test builds libwacom of it. A new
//! release is its row changed by hand, then this step, then the tables
//! written again (`cargo xtask bless atomos-drawing-tablets carried`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::process::Program;

/// The crate's data, from the repository's root.
pub const DIRECTORY: &str = "crates/atomos-drawing-tablets/data/";

/// The record of the release, in [`DIRECTORY`].
pub const RELEASE: &str = "libwacom.release";

/// The archive as published, in [`DIRECTORY`].
pub const ARCHIVE: &str = "libwacom.tar.xz";

/// How long `sha256sum` may take over the archive.
const WITHIN: Duration = Duration::from_mins(2);

/// The program that says the archive's SHA-256: coreutils', as the
/// secrets stage's digest (ci/tools.tsv); the driver chooses no
/// cryptography of its own (CONTRIBUTING §4).
const SUMMER: &str = "sha256sum";

/// Why the release could not be taken in.
#[derive(Debug, thiserror::Error)]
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
    /// No directory could be made to sum the archive in.
    #[error("no directory could be made to sum the archive in")]
    Scratch(#[source] std::io::Error),
    /// `sha256sum` failed, or said no digest of the archive.
    #[error("sha256sum gave no digest of the archive: {said}")]
    Unsummed {
        /// What it said.
        said: String,
    },
    /// `sha256sum` could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
}

/// The record's one row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    /// Where libwacom publishes its archive.
    place: String,
    /// The archive's SHA-256 as published.
    published: String,
}

/// The task: `cargo xtask tablets <archive>`, run in the repository.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
    task(
        std::env::current_dir().map_err(Error::Unplaced),
        arguments,
        output,
    )
}

/// The task run in `here`, the directory it was started in, showing what
/// it did on `output`.
fn task(here: Result<PathBuf, Error>, arguments: &[String], output: &Output) -> ExitCode {
    let [archive] = arguments else {
        output.error(
            "usage: cargo xtask tablets <archive>: libwacom's release archive, as fetched from \
             where libwacom.release names it",
        );
        return ExitCode::from(crate::task::USAGE);
    };
    let root = here.and_then(|here| Ok(crate::repository::root(&here)?));
    match root.and_then(|root| taken(&root, Path::new(archive))) {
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
    let scratch = tempfile::tempdir().map_err(Error::Scratch)?;
    let copy = scratch.path().join("archive");
    write(&copy, &bytes)?;
    let found = digest_by(SUMMER, &copy)?;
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

/// The SHA-256 of the file `path`, as `summer` says it in `sha256sum`'s
/// form -- a name it escapes begins its line with a backslash.
fn digest_by(summer: &str, path: &Path) -> Result<String, Error> {
    let said = Program::new(summer).arg("--").arg(path).output(WITHIN)?;
    let text = String::from_utf8_lossy(&said.output);
    let digest = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix('\\').unwrap_or(line).get(..64));
    match digest {
        Some(digest) if said.exit.success() => Ok(digest.to_owned()),
        _ => Err(Error::Unsummed {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        }),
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
