// SPDX-License-Identifier: Apache-2.0

//! A release whose project keeps no repository, held to its second holder
//! (roadmap M24.86; the coordinator's ruling of 2026-12-31): a
//! distribution's signed copy of a version as near as it has
//! ([`atomos_recipe::tag_tree::Holder`]).
//!
//! No tag's tree can hold such a release, and no one place may hand atomos
//! changed bytes unseen. So the build facility holds it, at every build, to
//! what a second, independent holder has: the holder's clear-signed
//! description -- a Debian source package's `.dsc`, signed by the
//! distribution's maintainer -- names its archive's SHA-256
//! ([`crate::release::described`]), the archive is held to it, and every file
//! the release and the archive differ in is named in a file of the line's
//! ([`Differences`]), with the SHA-256 of each side: the holder's removals,
//! its changes, what it has that the release has not. The description is
//! verified where the archive is fetched, before the store keeps it
//! ([`described`]), as a release's signature is; at every build the archive
//! is held to its SHA-256 and the two archives' files are compared as a
//! tag's tree is ([`crate::content::released`]), each below its one top
//! directory, and the file of differences is held to them line for line
//! ([`held`]). It is written by the measurement that reads
//! both archives (`every_nearest_holder_s_differences_are_the_line_s`, of
//! the engine's `tests/release.rs`), never by hand: what a person reads is
//! exactly the difference, and the release is refused where it is another.

use std::fmt;

use atomos_recipe::tag_tree::Holder;
use atomos_recipe::value::Sha256;

use crate::content::{self, File, Files};

/// How a file differs between the release and the holder's archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Change {
    /// The release has it and the holder's archive has not: the holder
    /// removed it -- a file Debian's free-software guidelines leave out --
    /// or the release added it.
    Removed,
    /// Both have it, as other bytes or as another kind.
    Changed,
    /// The holder's archive has it and the release has not.
    New,
}

impl Change {
    /// Its word in the file of differences.
    fn word(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::Changed => "changed",
            Self::New => "new",
        }
    }
}

/// One file the release and the holder's archive differ in: its path below
/// each top directory, and what each side holds there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// How it differs.
    pub change: Change,
    /// Its path below the top directory.
    pub path: String,
    /// The release's file, where it has one.
    pub release: Option<File>,
    /// The holder's, where it has one.
    pub holder: Option<File>,
}

/// Every file a release and its holder's archive differ in, in the order
/// of their paths' bytes, with the SHA-256 of each archive: the line's file
/// of differences, as the measurement writes it and the facility reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Differences {
    /// The release's file name and SHA-256.
    pub release: (String, Sha256),
    /// The holder's archive's file name and SHA-256.
    pub holder: (String, Sha256),
    /// Each file that differs.
    pub each: Vec<Difference>,
}

atomos_error::error! {
    /// Why a release is not held to its second holder.
    #[derive(Debug)]
    pub enum Unheld {
        /// The description is not the holder's signed word for its archive.
        #[error("the holder's description is not its signed word for the archive")]
        Described(#[source] crate::release::Unverified),
        /// The archive fetched is not the one the description names.
        #[error("{url} has the SHA-256 {found}, and the holder's description names {pinned}")]
        Archive {
            /// Where it was fetched.
            url: String,
            /// Its SHA-256.
            found: Sha256,
            /// What the description and the recipe name.
            pinned: Sha256,
        },
        /// An archive that does not read as a release does.
        #[error("{name} does not read")]
        Unread {
            /// Which: the release's or the holder's.
            name: String,
            /// Why.
            #[source]
            source: content::Error,
        },
        /// A path the file of differences cannot write: one with a tab or a
        /// line's end.
        #[error("{0:?} cannot be named in a file of differences: a tab or a line's end in a path")]
        Unwritable(String),
        /// The line's file of differences is not what the two archives make.
        #[error(
            "the line's file of differences {file} is not what the release and its holder's archive \
             make{}: the measurement of the nearest holders writes it anew, read before it is taken",
            said(departing)
        )]
        Departs {
            /// The line's file.
            file: String,
            /// The first lines that part: the file's, then the archives'.
            departing: Vec<(Option<String>, Option<String>)>,
        },
    }
}

/// The first parting lines, said.
fn said(departing: &[(Option<String>, Option<String>)]) -> String {
    let lines: Vec<String> = departing
        .iter()
        .map(|(listed, made)| {
            format!(
                "{} where the archives make {}",
                listed.as_deref().unwrap_or("nothing"),
                made.as_deref().unwrap_or("nothing")
            )
        })
        .collect();
    if lines.is_empty() {
        String::new()
    } else {
        format!(" (it says {})", lines.join("; "))
    }
}

/// What the build's record says of a release held to its second holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// Where the project shows it keeps no repository, and the day read.
    pub no_repository: (String, String),
    /// The holder's description and the file of the key that signed it,
    /// as the recipe names them.
    pub described: (String, String),
    /// The holder's archive.
    pub archive: String,
    /// How many files the holder removed, changed and has new.
    pub counted: (usize, usize, usize),
}

impl fmt::Display for Held {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (removed, changed, new) = self.counted;
        writeln!(
            formatter,
            "no repository ({}, read {}): held to {}, as {} signed by the key of {} describes \
             it: {removed} file(s) removed, {changed} changed, {new} new, each named in the \
             line's file",
            self.no_repository.0,
            self.no_repository.1,
            self.archive,
            self.described.0,
            self.described.1
        )
    }
}

/// The files `release` and `holder` differ in, each archive named by its
/// file name and its bytes.
///
/// # Errors
///
/// [`Unheld::Unread`] for an archive that does not read as a release's,
/// [`Unheld::Unwritable`] for a path no file of differences can name.
pub fn differences(
    (release_name, release): (&str, &[u8]),
    (holder_name, holder): (&str, &[u8]),
) -> Result<Differences, Unheld> {
    let read = |name: &str, bytes: &[u8]| {
        content::released(bytes).map_err(|source| Unheld::Unread {
            name: name.to_owned(),
            source,
        })
    };
    let ours = read(release_name, release)?;
    let theirs = read(holder_name, holder)?;
    Ok(Differences {
        release: (release_name.to_owned(), Sha256::of(release)),
        holder: (holder_name.to_owned(), Sha256::of(holder)),
        each: compared(&ours, &theirs)?,
    })
}

/// Every path whose file `ours` and `theirs` do not hold alike.
fn compared(ours: &Files, theirs: &Files) -> Result<Vec<Difference>, Unheld> {
    let mut paths: Vec<&[u8]> = ours.iter().map(|(path, _)| path).collect();
    paths.extend(theirs.iter().map(|(path, _)| path));
    paths.sort_unstable();
    paths.dedup();
    let mut each = Vec::new();
    for path in paths {
        let (release, holder) = (ours.get(path).copied(), theirs.get(path).copied());
        let change = match (&release, &holder) {
            (Some(release), Some(holder))
                if release.kind == holder.kind && release.sha256 == holder.sha256 =>
            {
                continue;
            }
            (Some(_), Some(_)) => Change::Changed,
            (Some(_), None) => Change::Removed,
            (None, _) => Change::New,
        };
        // Every name of an archive's member is text: the content refuses
        // one that is not.
        let path = String::from_utf8_lossy(path).into_owned();
        if path.contains(['\t', '\n', '\r']) {
            return Err(Unheld::Unwritable(path));
        }
        each.push(Difference {
            change,
            path,
            release,
            holder,
        });
    }
    Ok(each)
}

/// One side's file as the file of differences names it: its kind and its
/// SHA-256, or `-` for none.
fn side(file: Option<&File>) -> String {
    file.map_or_else(
        || "-".to_owned(),
        |file| {
            format!(
                "{}:{}",
                file.kind.word(),
                atomos_hexadecimal::encode(file.sha256)
            )
        },
    )
}

impl fmt::Display for Differences {
    /// The line's file: a header that says what it is, the two archives,
    /// and a line for each file, its fields apart by tabs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "# Every file the release and its second holder's archive differ in, written from \
             the two by the engine's measurement of the nearest holders, never by hand \
             (atomos_engine::holder)."
        )?;
        writeln!(formatter, "release\t{}\t{}", self.release.1, self.release.0)?;
        writeln!(formatter, "holder\t{}\t{}", self.holder.1, self.holder.0)?;
        for difference in &self.each {
            writeln!(
                formatter,
                "{}\t{}\t{}\t{}",
                difference.change.word(),
                difference.path,
                side(difference.release.as_ref()),
                side(difference.holder.as_ref())
            )?;
        }
        Ok(())
    }
}

/// `archive`, the holder's archive as fetched, held to `holder`'s word:
/// `description` is the holder's description as fetched, which must be
/// signed by the key the recipe pins -- `key`, the bytes the line carries
/// -- and name the archive's SHA-256 and file, and the archive must be the
/// one it and the recipe name. Asked where the archive is fetched, before
/// the store keeps it, as a release's signature is: a build that has the
/// archive from the store has it as it held.
///
/// # Errors
///
/// [`Unheld::Described`] or [`Unheld::Archive`]: the first that does not
/// hold.
pub fn described(
    holder: &Holder,
    (description, key): (&[u8], &[u8]),
    archive: &[u8],
    now: std::time::SystemTime,
) -> Result<(), Unheld> {
    crate::release::described(
        &holder.description.to_string(),
        (
            holder.key.file.as_str(),
            key,
            &holder.key.sha256.to_string(),
        ),
        description,
        (&holder.sha256.to_string(), holder.archive.file()),
        now,
    )
    .map_err(Unheld::Described)?;
    pinned(holder, archive)
}

/// `archive` held to the SHA-256 `holder` pins.
fn pinned(holder: &Holder, archive: &[u8]) -> Result<(), Unheld> {
    let found = Sha256::of(archive);
    if found != holder.sha256 {
        return Err(Unheld::Archive {
            url: holder.archive.to_string(),
            found,
            pinned: holder.sha256,
        });
    }
    Ok(())
}

/// `release`, the file `name` already held to its pin, held to `holder`,
/// its second holder, at every build: `archive` is the holder's archive,
/// held to its description where it was fetched ([`described`]) and to the
/// recipe's SHA-256 here; `listed` is the line's file of differences, which
/// must be what the two archives make, line for line.
///
/// # Errors
///
/// [`Unheld`]: the first that does not hold.
pub fn held(
    holder: &Holder,
    (name, release): (&str, &[u8]),
    archive: &[u8],
    listed: &str,
) -> Result<Held, Unheld> {
    pinned(holder, archive)?;
    let made = differences((name, release), (holder.archive.file(), archive))?;
    let made_text = made.to_string();
    if made_text != listed {
        let departing: Vec<(Option<String>, Option<String>)> = listed
            .lines()
            .map(Some)
            .chain(std::iter::repeat(None))
            .zip(made_text.lines().map(Some).chain(std::iter::repeat(None)))
            .take_while(|pair| *pair != (None, None))
            .filter(|(listed, made)| listed != made)
            .take(3)
            .map(|(listed, made)| (listed.map(str::to_owned), made.map(str::to_owned)))
            .collect();
        return Err(Unheld::Departs {
            file: holder.differences.to_string(),
            departing,
        });
    }
    let count = |change: Change| {
        made.each
            .iter()
            .filter(|each| each.change == change)
            .count()
    };
    Ok(Held {
        no_repository: (
            holder.no_repository.page.to_string(),
            holder.no_repository.read.to_string(),
        ),
        described: (holder.description.to_string(), holder.key.file.to_string()),
        archive: holder.archive.to_string(),
        counted: (
            count(Change::Removed),
            count(Change::Changed),
            count(Change::New),
        ),
    })
}
