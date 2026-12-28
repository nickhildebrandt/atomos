// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask tablets <archive>`: the files of libwacom's release the
//! drawing tablets' database is made of (`atomos-drawing-tablets`), taken
//! into the tree from the release's archive as it was fetched by hand.
//!
//! `libwacom.release`, in [`DIRECTORY`], names the release, where libwacom
//! publishes its archive, and the archive's SHA-256 as published beside it.
//! The step checks the archive against that digest before it unpacks it;
//! only then does it lay every `.tablet` and `.stylus` file of the
//! release's `data/`, its udev rules ([`RULES`]) and its `COPYING` in
//! [`HELD`] as the release has them, take out of it every file the release
//! does not have, record each held file's SHA-256 in [`DIGESTS`], which the
//! crate's tests hold every file to, and lay the archive itself as
//! [`ARCHIVE`], which the oracle test builds libwacom of. A new release is
//! its row changed by hand, then this step, then the tables written again
//! (`cargo xtask bless atomos-drawing-tablets carried`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::process::Program;

/// The crate's data, from the repository's root.
pub const DIRECTORY: &str = "crates/atomos-drawing-tablets/data/";

/// The record of the release, in [`DIRECTORY`].
pub const RELEASE: &str = "libwacom.release";

/// The directory of the release's files, in [`DIRECTORY`].
pub const HELD: &str = "libwacom/";

/// The record of the held files' SHA-256, in [`DIRECTORY`], in
/// `sha256sum`'s form.
pub const DIGESTS: &str = "libwacom.sha256";

/// The archive as published, in [`DIRECTORY`].
pub const ARCHIVE: &str = "libwacom.tar.xz";

/// The release's licence, which is held beside its files.
const LICENCE: &str = "COPYING";

/// The release's udev rules, which look a device up in the hardware
/// database the crate writes, by its name and its place in the release:
/// held as the release has it, and installed without its `.in`, which
/// libwacom's build copies as it is.
pub const RULES: (&str, &str) = ("65-libwacom.rules.in", "tools/65-libwacom.rules.in");

/// The ends of the names of the release's files the database is made of.
const KINDS: [&str; 2] = [".tablet", ".stylus"];

/// How long `sha256sum` may take over the files, or `tar` over the
/// archive.
const WITHIN: Duration = Duration::from_mins(2);

/// The program that says the files' SHA-256: coreutils', as the secrets
/// stage's digest (ci/tools.tsv); the driver chooses no cryptography of its
/// own (CONTRIBUTING §4).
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
    /// A file or a directory could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file could not be written or taken out.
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
    /// No directory could be made to unpack the archive in.
    #[error("no directory could be made to unpack the archive in")]
    Scratch(#[source] std::io::Error),
    /// `tar` could not unpack the archive.
    #[error("tar could not unpack the archive: {said}")]
    Unpacked {
        /// What it said.
        said: String,
    },
    /// The archive holds no file of a kind.
    #[error("the archive's data/ holds no {0} file")]
    Empty(&'static str),
    /// A name of the archive's data/ is no plain file's, or no UTF-8.
    #[error("the archive's {} is no file", path.display())]
    Unfiled {
        /// Its path.
        path: PathBuf,
    },
    /// `sha256sum` failed, or said no digest of a file.
    #[error("sha256sum gave no digest of the files: {said}")]
    Unsummed {
        /// What it said.
        said: String,
    },
    /// `sha256sum` or `tar` could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
}

/// The record's one row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    /// The release's version.
    version: String,
    /// Where libwacom publishes its archive.
    place: String,
    /// The archive's SHA-256 as published.
    published: String,
}

/// What the step changed, each path from the repository's root.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Taken {
    /// The files written.
    pub written: Vec<String>,
    /// The files taken out, which the release does not have.
    pub removed: Vec<String>,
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
        Ok(taken) => {
            for path in &taken.written {
                output.relayed(format!("written {path}\n"));
            }
            for path in &taken.removed {
                output.relayed(format!("removed {path}\n"));
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The release's archive `archive` taken into the repository at `root`:
/// checked against its published SHA-256, unpacked, its files laid in
/// [`HELD`] and theirs alone, their SHA-256 recorded, and the archive laid
/// as [`ARCHIVE`].
///
/// # Errors
///
/// The record does not read, the archive is not the one published -- in
/// which case nothing is written -- or does not unpack into the files, or a
/// file cannot be written.
pub fn taken(root: &Path, archive: &Path) -> Result<Taken, Error> {
    let directory = root.join(DIRECTORY);
    let release = release(&read_text(&directory.join(RELEASE))?)?;
    // Read once: what is unpacked is what was summed, whatever the file
    // becomes meanwhile.
    let bytes = read_bytes(archive)?;
    let scratch = tempfile::tempdir().map_err(Error::Scratch)?;
    let copy = scratch.path().join("archive");
    write(&copy, &bytes)?;
    // One path, so one digest.
    let found = digests_by(SUMMER, std::slice::from_ref(&copy))?.concat();
    if found != release.published {
        return Err(Error::Digest {
            archive: archive.to_owned(),
            place: release.place,
            recorded: release.published,
            found,
        });
    }
    let into = tempfile::tempdir().map_err(Error::Scratch)?;
    unpacked(&copy, into.path())?;
    let top = into.path().join(format!("libwacom-{}", release.version));
    let files = release_files(&top)?;
    let names: Vec<String> = files.iter().map(|(name, _)| name.clone()).collect();
    let held = directory.join(HELD);
    let mut taken = Taken::default();
    for (name, from) in &files {
        let bytes = read_bytes(from)?;
        let path = held.join(name);
        if read_bytes(&path).ok().as_deref() != Some(bytes.as_slice()) {
            write(&path, &bytes)?;
            taken.written.push(format!("{DIRECTORY}{HELD}{name}"));
        }
    }
    for name in entries(&held)? {
        if !names.contains(&name) {
            let path = held.join(&name);
            std::fs::remove_file(&path).map_err(|source| Error::Unwritten { path, source })?;
            taken.removed.push(format!("{DIRECTORY}{HELD}{name}"));
        }
    }
    let paths: Vec<PathBuf> = names.iter().map(|name| held.join(name)).collect();
    let mut recorded = String::new();
    for (name, digest) in names.iter().zip(digests_by(SUMMER, &paths)?) {
        let _ = writeln!(recorded, "{digest}  {name}");
    }
    let record = directory.join(DIGESTS);
    if read_text(&record).ok().as_deref() != Some(recorded.as_str()) {
        write(&record, recorded.as_bytes())?;
        taken.written.push(format!("{DIRECTORY}{DIGESTS}"));
    }
    let kept = directory.join(ARCHIVE);
    if read_bytes(&kept).ok().as_deref() != Some(bytes.as_slice()) {
        write(&kept, &bytes)?;
        taken.written.push(format!("{DIRECTORY}{ARCHIVE}"));
    }
    Ok(taken)
}

/// The columns of the record's row.
const RELEASE_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["release", "place", "published"]);

/// The one release the record `text` names.
fn release(text: &str) -> Result<Release, Error> {
    let rows: Vec<Release> = RELEASE_FORM
        .rows(text)
        .map(|row| {
            let [version, place, published] = row.map_err(Error::Malformed)?.values;
            Ok(Release {
                version: version.to_owned(),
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

/// `archive` unpacked into `into` by `tar`, which knows its compression.
fn unpacked(archive: &Path, into: &Path) -> Result<(), Error> {
    let said = Program::new("tar")
        .args([
            "--extract",
            "--no-same-owner",
            "--no-same-permissions",
            "--file",
        ])
        .arg(archive)
        .arg("--directory")
        .arg(into)
        .output(WITHIN)?;
    if said.exit.success() {
        Ok(())
    } else {
        Err(Error::Unpacked {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// The release's files in its directory `top`, by name, each with its
/// path: every file of its `data` whose name ends in one of [`KINDS`], at
/// least one of each, its [`LICENCE`] and its [`RULES`]; each a plain
/// file, never a link to another.
fn release_files(top: &Path) -> Result<Vec<(String, PathBuf)>, Error> {
    let data = top.join("data");
    let mut files: Vec<(String, PathBuf)> = entries(&data)?
        .into_iter()
        .filter(|name| KINDS.iter().any(|kind| name.ends_with(kind)))
        .map(|name| {
            let path = data.join(&name);
            (name, path)
        })
        .collect();
    for kind in KINDS {
        if !files.iter().any(|(name, _)| name.ends_with(kind)) {
            return Err(Error::Empty(kind));
        }
    }
    files.push((LICENCE.to_owned(), top.join(LICENCE)));
    files.push((RULES.0.to_owned(), top.join(RULES.1)));
    files.sort();
    for (_, path) in &files {
        if !std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()) {
            return Err(Error::Unfiled { path: path.clone() });
        }
    }
    Ok(files)
}

/// The names of the entries of `directory`, each refused that is no UTF-8.
fn entries(directory: &Path) -> Result<Vec<String>, Error> {
    let unread = |source| Error::Unread {
        path: directory.to_owned(),
        source,
    };
    std::fs::read_dir(directory)
        .map_err(unread)?
        .map(|entry| {
            let name = entry.map_err(unread)?.file_name();
            name.into_string().map_err(|name| Error::Unfiled {
                path: directory.join(name),
            })
        })
        .collect()
}

/// The SHA-256 of each file of `paths`, in their order, as `summer` says
/// them, a line each in `sha256sum`'s form -- a name it escapes begins its
/// line with a backslash.
fn digests_by(summer: &str, paths: &[PathBuf]) -> Result<Vec<String>, Error> {
    for path in paths {
        read_bytes(path)?;
    }
    let said = Program::new(summer).arg("--").args(paths).output(WITHIN)?;
    let text = String::from_utf8_lossy(&said.output);
    let digests: Vec<String> = text
        .lines()
        .filter_map(|line| line.strip_prefix('\\').unwrap_or(line).get(..64))
        .map(str::to_owned)
        .collect();
    if !said.exit.success() || digests.len() != paths.len() {
        return Err(Error::Unsummed {
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(digests)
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
